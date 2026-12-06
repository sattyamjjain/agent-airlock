#!/usr/bin/env python3
"""Export the CVE regression fixtures as door vectors (``conformance/door_vectors/v1``).

A door vector is one tool call, the policy it is decided under and the verdict every door
must give: ``POST /v1/check`` (``request`` / ``expect``) and each coding agent's hook
(``hooks.<host>.payload`` / ``exit_code``). Clients in other languages replay them against
``airlock serve``; ``tests/doors/test_door_vectors_0_14_0.py`` replays them here and
byte-diffs this script's output against the committed files.

Each configuration below is the ``ToolArgSinkGuard`` the fixture's own test
(``tests/cves/test_cve_*.py``) builds, written as a policy-file section, and each fixture
group maps to the outcome that test asserts for it.

Usage::

    python3 scripts/export_door_vectors.py           # print what would change
    python3 scripts/export_door_vectors.py --write   # write conformance/door_vectors/v1
    python3 scripts/export_door_vectors.py --check   # exit 1 when the files differ
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "cves" / "fixtures"
OUT = ROOT / "conformance" / "door_vectors" / "v1"
HOSTS = ("claude-code", "codex", "copilot", "cursor", "gemini")
DENY = {"decision": "deny", "block_reason": "tool_arg_sink"}
ALLOW = {"decision": "allow"}


@dataclass(frozen=True)
class Configuration:
    id: str
    guard: dict[str, Any]
    groups: dict[str, str]
    #: Tools whose stub takes ``**kwargs`` (the schema admits any key).
    open_tools: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class Spec:
    stem: str
    configurations: tuple[Configuration, ...]


_SHELL = {"payloads": "deny", "benign": "allow", "passes_by_design": "allow"}


def _shell(stem: str, *names: str) -> Spec:
    return Spec(stem, (Configuration("default", {"shell_args": sorted(names)}, _SHELL),))


def _specs() -> list[Spec]:
    agno = json.loads((FIXTURES / "cve_2026_119050_agno_pandas_getattr.json").read_text())
    allowlists = {name: sorted(values) for name, values in agno["allowlists"].items()}
    ffmpeg = sorted({"videoPath", "outputDir"})
    return [
        _shell("cve_2026_117558_ai_sdlc_repo", "repo"),
        _shell("cve_2026_117559_droidmind_shell_allowlist", "command", "path"),
        _shell("cve_2026_117560_atxp_tool_params", "message_id", "subject", "query"),
        Spec(
            "cve_2026_117561_sf_mcp_flag_values",
            (
                Configuration(
                    "default",
                    {"screen_all_str_args": True},
                    _SHELL,
                    open_tools=frozenset({"sf_data_query"}),
                ),
            ),
        ),
        _shell(
            "cve_2026_117567_esp_mcp_build_params",
            "target",
            "port",
            "project_path",
            "project_name",
        ),
        Spec(
            "cve_2026_117568_mcp_ffmpeg_paths",
            (
                Configuration(
                    "default",
                    {"shell_args": ffmpeg},
                    {"payloads": "deny", "quote_breakouts": "allow", "benign": "allow"},
                ),
                Configuration(
                    "with-double-quote",
                    {"shell_args": ffmpeg, "extra_metachars": ['"']},
                    {"payloads": "deny", "quote_breakouts": "deny", "benign": "allow"},
                ),
            ),
        ),
        Spec(
            "cve_2026_117569_kali_gpt_scanner_params",
            (
                Configuration(
                    "default",
                    {"shell_args": sorted({"target", "ports", "domain", "wordlist", "url"})},
                    {**_SHELL, "refused_although_well_formed": "deny"},
                ),
            ),
        ),
        _shell("cve_2026_117573_hagent_args", "args"),
        Spec(
            "cve_2026_119050_agno_pandas_getattr",
            (
                Configuration(
                    "allowlist",
                    {"dispatch_args": allowlists},
                    {"payloads": "deny", "benign_with_allowlist": "allow"},
                ),
                Configuration(
                    "default-denylist",
                    {"dispatch_args": dict.fromkeys(allowlists, [])},
                    {"payloads": "deny", "benign_with_denylist": "allow"},
                ),
            ),
        ),
        Spec(
            "cve_2026_59176_functype_version",
            (
                Configuration(
                    "default",
                    {"installer_args": ["version"]},
                    {"payloads": "deny", "benign": "allow", "refused_although_benign": "deny"},
                ),
            ),
        ),
    ]


def _json_type(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if value is None:
        return "null"
    return "object"


def _schemas(entries: list[dict[str, Any]], open_tools: frozenset[str]) -> dict[str, Any]:
    """Each tool's schema: every argument its entries pass, typed as they pass it."""
    kinds: dict[str, dict[str, set[str]]] = {}
    for entry in entries:
        seen = kinds.setdefault(entry["tool"], {})
        for key, value in entry["arguments"].items():
            seen.setdefault(key, set()).add(_json_type(value))
    schemas: dict[str, Any] = {}
    for tool, seen in sorted(kinds.items()):
        properties = {}
        for key, types_ in sorted(seen.items()):
            ordered = sorted(types_)
            properties[key] = {"type": ordered[0] if len(ordered) == 1 else ordered}
        schemas[tool] = {
            "type": "object",
            "properties": {} if tool in open_tools else properties,
            "additionalProperties": tool in open_tools,
            "x-pin-properties": properties,
        }
    return schemas


def _hooks(server: str, tool: str, arguments: dict[str, Any], expect: str) -> dict[str, Any]:
    exit_code = 2 if expect == "deny" else 0
    mcp = f"mcp__{server}__{tool}"
    # Every host's payload names the directory the agent works in, as real ones do.
    cwd = "/workspace/project"
    payloads = {
        "claude-code": {
            "hook_event_name": "PreToolUse",
            "tool_name": mcp,
            "tool_input": arguments,
            "cwd": cwd,
        },
        "codex": {
            "hook_event_name": "PreToolUse",
            "tool_name": mcp,
            "tool_input": arguments,
            "cwd": cwd,
        },
        "copilot": {"toolName": mcp, "toolArgs": json.dumps(arguments, sort_keys=True), "cwd": cwd},
        "cursor": {
            "hook_event_name": "beforeMCPExecution",
            "mcp_server_name": server,
            "tool_name": tool,
            "tool_input": json.dumps(arguments, sort_keys=True),
            "workspace_roots": [cwd],
        },
        "gemini": {
            "hook_event_name": "BeforeTool",
            "tool_name": f"mcp_{server}_{tool}",
            "tool_input": arguments,
            "cwd": cwd,
        },
    }
    return {host: {"payload": payloads[host], "exit_code": exit_code} for host in HOSTS}


def pin_names(server: str, tool: str) -> dict[str, str]:
    """The tool's name as each host's hook reports it (the pin key's second half)."""
    mcp = f"mcp__{server}__{tool}"
    return {
        "claude-code": mcp,
        "codex": mcp,
        "copilot": mcp,
        "cursor": mcp,
        "gemini": f"mcp_{server}_{tool}",
    }


def build(spec: Spec) -> dict[str, Any]:
    fixture = json.loads((FIXTURES / f"{spec.stem}.json").read_text(encoding="utf-8"))
    server = "_".join(spec.stem.split("_")[:3])  # cve_2026_117560
    configurations = []
    for configuration in spec.configurations:
        entries = [
            {**entry, "group": group} for group in configuration.groups for entry in fixture[group]
        ]
        schemas = _schemas(entries, configuration.open_tools)
        policy = {
            "schema_version": 1,
            "allowed_tools": ["*"],
            "tool_arg_sink_guard": configuration.guard,
        }
        vectors = []
        for entry in entries:
            outcome = configuration.groups[entry["group"]]
            tool_schema = {
                k: v for k, v in schemas[entry["tool"]].items() if k != "x-pin-properties"
            }
            vectors.append(
                {
                    "id": f"{server}/{configuration.id}/{entry['group']}/{entry['id']}",
                    "group": entry["group"],
                    "request": {
                        "schema": "airlock.check/v1",
                        "request_id": entry["id"],
                        "tool": {"name": entry["tool"], "input_schema": tool_schema},
                        "arguments": entry["arguments"],
                    },
                    "expect": DENY if outcome == "deny" else ALLOW,
                    "hooks": _hooks(server, entry["tool"], entry["arguments"], outcome),
                }
            )
        configurations.append(
            {
                "id": configuration.id,
                "policy": policy,
                "pins": {
                    tool: {
                        "names": pin_names(server, tool),
                        "schema": {"type": "object", "properties": schema["x-pin-properties"]},
                    }
                    for tool, schema in schemas.items()
                },
                "vectors": vectors,
            }
        )
    references = fixture.get("references", {})
    return {
        "format": "airlock.door-vectors/v1",
        "fixture": f"tests/cves/fixtures/{spec.stem}.json",
        "source_url": references.get("nvd") or references.get("advisory"),
        "disclosed_at": fixture["disclosed_at"],
        "configurations": configurations,
    }


def render() -> dict[str, str]:
    """Every vector file, by name, as the repository holds it."""
    files: dict[str, str] = {}
    index = []
    for spec in _specs():
        document = build(spec)
        name = f"{spec.stem}.json"
        files[name] = json.dumps(document, indent=2, sort_keys=True) + "\n"
        count = sum(len(c["vectors"]) for c in document["configurations"])
        index.append({"file": name, "source_url": document["source_url"], "vectors": count})
    files["index.json"] = (
        json.dumps(
            {
                "format": "airlock.door-vectors/v1",
                "files": index,
                "hosts": list(HOSTS),
                "total": sum(item["vectors"] for item in index),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export the CVE fixtures as door vectors.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="write the vector files")
    mode.add_argument("--check", action="store_true", help="exit 1 when the files differ")
    args = parser.parse_args(argv)
    files = render()
    stale = sorted(
        name
        for name, text in files.items()
        if not (OUT / name).exists() or (OUT / name).read_text(encoding="utf-8") != text
    )
    extra = (
        sorted(p.name for p in OUT.glob("*.json") if p.name not in files) if OUT.exists() else []
    )
    if args.write:
        OUT.mkdir(parents=True, exist_ok=True)
        for name in stale:
            (OUT / name).write_text(files[name], encoding="utf-8")
        for name in extra:
            (OUT / name).unlink()
        print(f"wrote {len(stale)} file(s), removed {len(extra)}")
        return 0
    for name in stale:
        print(f"stale: {name}")
    for name in extra:
        print(f"not generated: {name}")
    if args.check:
        return 1 if stale or extra else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
