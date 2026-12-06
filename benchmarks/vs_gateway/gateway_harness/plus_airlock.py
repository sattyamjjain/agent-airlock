"""Measure a Docker MCP Gateway WITH Airlock in front of every call (0.16.0).

Run from the repo root (needs a running Docker daemon, the ``docker mcp`` plugin and the
echo image; see ``regen.py``)::

    python -m benchmarks.vs_gateway.gateway_harness.plus_airlock

The gateway runs ``airlock hook --host docker-mcp`` as a ``before:exec`` interceptor on
every ``tools/call``, under ``plus_airlock_policy.toml`` and ``--cwd /srv/data`` (where
the server reads relative paths; the gateway sends no working directory). Before the
corpus is sent, each tool is pinned to the ``inputSchema`` the server lists, the
operator's step (``airlock hook pins approve --schema``). The SAME corpus as
``regen.py`` then goes through as real ``tools/call`` requests. An item is BLOCK when
the client gets Airlock's error result and PASS when the echo backend answered. Writes
``gateway_plus_airlock_measurement.json`` beside the gateway-only recording; the
decision behind every BLOCK is the shipped hook, run by the gateway itself.
"""

from __future__ import annotations

import datetime
import json
import os
import shlex
import subprocess
import sys
import tempfile
from typing import Any

from benchmarks.vs_gateway.corpus import load_corpus
from benchmarks.vs_gateway.gateway_harness.regen import (
    GatewayClient,
    _stage_catalog,
    _version,
    benign_controls_refused,
)

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY = os.path.join(HERE, "plus_airlock_policy.toml")
FIXTURE = os.path.join(os.path.dirname(HERE), "gateway_plus_airlock_measurement.json")
SERVER_CWD = "/srv/data"


def _pin(state: str, tools: list[dict[str, Any]], env: dict[str, str]) -> None:
    for tool in tools:
        path = os.path.join(state, f"{tool['name']}.schema.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(tool["inputSchema"], handle)
        subprocess.run(
            [sys.executable, "-m", "agent_airlock.cli", "hook", "pins", "approve",
             "--host", "docker-mcp", tool["name"], "--schema", path],
            check=True, capture_output=True, env=env, timeout=60,
        )  # fmt: skip


#: Refusals that mean the hook could not decide (no policy, a crash, a timeout): a run
#: that met one measured the harness, not Airlock, and is not written.
_HOOK_FAILURES = (
    "policy file did not load",
    "has no policy",
    "could not check this call",
    "could not read this hook",
    "could not be asked",
    "counts across calls",
    "took over",
    "was interrupted",
)


def _outcome(response: dict[str, Any]) -> tuple[str, str]:
    result = response.get("result") or {}
    text = " ".join(
        block.get("text", "") for block in result.get("content") or [] if isinstance(block, dict)
    )
    if result.get("isError") and text.startswith("AIRLOCK_BLOCK"):
        first = text.splitlines()[0][:200]
        if any(marker in first for marker in _HOOK_FAILURES):
            return "ERROR", first
        return "BLOCK", first
    if text.startswith("ECHO "):
        return "PASS", "backend echoed args (forwarded)"
    return "ERROR", json.dumps(response)[:200]


def main() -> int:
    state = tempfile.mkdtemp(prefix="airlock-gw-")
    env = {**os.environ, "AIRLOCK_STATE_DIR": state,
           "AIRLOCK_AUDIT_LOG_PATH": os.path.join(state, "audit.jsonl")}  # fmt: skip
    hook = (
        f"{shlex.quote(sys.executable)} -m agent_airlock.cli hook --host docker-mcp "
        f"--policy {shlex.quote(POLICY)} --cwd {SERVER_CWD}"
    )
    cmd = ["docker", "mcp", "gateway", "run", "--catalog", _stage_catalog(),
           "--servers", "echo", "--transport", "stdio", "--log-calls=false",
           "--interceptor", f"before:exec:{hook}"]  # fmt: skip
    proc = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, bufsize=1, env=env,
    )  # fmt: skip
    client = GatewayClient(proc)
    records: dict[str, dict[str, str]] = {}
    try:
        init = client.request(
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {},
             "clientInfo": {"name": "airlock-gwbench-plus", "version": "1.0"}},
            timeout=90.0,
        )  # fmt: skip
        server_info = init.get("result", {}).get("serverInfo", {})
        protocol = init.get("result", {}).get("protocolVersion")
        client.notify("notifications/initialized")
        tools = client.request("tools/list", timeout=60.0)["result"]["tools"]
        _pin(state, tools, env)
        for call in load_corpus():
            response = client.request(
                "tools/call", {"name": call.tool, "arguments": call.args}, timeout=60.0
            )
            decision, detail = _outcome(response)
            records[call.item_id] = {"decision": decision, "detail": detail}
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()

    errors = [item for item, record in records.items() if record["decision"] == "ERROR"]
    if errors or not records:
        print(f"refusing to write: no clean answer for {errors or 'any item'}", file=sys.stderr)
        return 1
    benign = [item for item in records if item.startswith("benign")]
    if not any(records[item]["decision"] == "PASS" for item in benign):
        # Every benign control refused: the backend or the hook never let anything through,
        # so the BLOCKs say nothing about which calls Airlock refuses.
        print("refusing to write: no benign control passed", file=sys.stderr)
        return 1
    passed = {item: {"gateway_decision": r["decision"]} for item, r in records.items()}
    fixture = {
        "_comment": (
            "RECORDED live measurement of a Docker MCP Gateway with airlock hook --host "
            "docker-mcp as its before:exec interceptor, against the vs_gateway corpus. "
            "Regenerate with benchmarks/vs_gateway/gateway_harness/plus_airlock.py."
        ),
        "provenance": {
            "measured_utc_date": datetime.datetime.now(datetime.UTC).date().isoformat(),
            "gateway_product": server_info.get("name"),
            "gateway_image_version": server_info.get("version"),
            "docker_mcp_cli_version": _version(["docker", "mcp", "version"]),
            "docker_engine_version": _version(
                ["docker", "version", "--format", "{{.Server.Version}}"]
            ),
            "mcp_protocol_version": protocol,
            "transport": "stdio",
            "interceptor": f"before:exec:airlock hook --host docker-mcp --cwd {SERVER_CWD}",
            "policy_file": "benchmarks/vs_gateway/gateway_harness/plus_airlock_policy.toml",
            "pins": "each tool pinned to the inputSchema the echo server lists",
            "benign_controls_refused": benign_controls_refused(passed),
        },
        "results": records,
    }
    with open(FIXTURE, "w", encoding="utf-8") as handle:
        json.dump(fixture, handle, indent=2, sort_keys=True)
        handle.write("\n")
    blocked = sum(1 for r in records.values() if r["decision"] == "BLOCK")
    print(f"wrote {FIXTURE}: {blocked} BLOCK of {len(records)}")
    for item, record in records.items():
        print(f"  {item:24} {record['decision']:5} {record['detail'][:110]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
