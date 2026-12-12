"""MCP gateways in front of Airlock (0.16.0): each gateway's own request shape is read and
each verdict answered in the shape that gateway enforces; what a gateway cannot do (apply
changed arguments, ask a person) is a refusal, never an allow."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOOK_HANDLERS, HOSTS, decide_hook
from agent_airlock.doors.hosts.docker_mcp import tool_result
from agent_airlock.doors.pins import PinStore
from airlock_hook_client import refusal

DOCKER = HOSTS["docker-mcp"]


def _engine(tmp_path: Path, policy: SecurityPolicy | None = None) -> DecisionEngine:
    return DecisionEngine(
        policy or SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path / "state"
    )


def _docker(tool: str, arguments: Any, *, key: str = "Params") -> dict[str, Any]:
    """The request as docker/mcp-gateway marshals it (Go field names, no JSON tags)."""
    return {"Session": {}, key: {"name": tool, "arguments": arguments}, "Extra": None}


class TestDockerMcpGateway:
    def test_an_allowed_call_prints_nothing(self, tmp_path: Path) -> None:
        answer = decide_hook(_engine(tmp_path), DOCKER, _docker("lookup", {"city": "Pune"}))
        assert answer.as_dict() == {"exit_code": 0, "stdout": "", "stderr": ""}

    def test_a_refusal_is_an_error_result_the_gateway_returns(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        answer = decide_hook(_engine(tmp_path, policy), DOCKER, _docker("wipe", {"all": True}))
        assert answer.exit_code == 0  # a non-zero exit is a gateway error, not a refusal
        result = json.loads(answer.stdout)
        assert result["isError"] is True and result["content"][0]["type"] == "text"
        assert result["content"][0]["text"].startswith("AIRLOCK_BLOCK")

    def test_the_lowercase_params_of_the_proposed_payload(self, tmp_path: Path) -> None:
        call = DOCKER.parse(_docker("lookup", {"city": "Pune"}, key="params"))
        assert (call.tool, call.arguments) == ("lookup", {"city": "Pune"})

    def test_no_arguments_is_an_empty_object(self) -> None:
        assert DOCKER.parse(_docker("ping", None)).arguments == {}

    @pytest.mark.parametrize(
        "payload",
        [
            [],
            {"Session": {}},
            {"Params": "x"},
            {"Params": {"arguments": {}}},
            {"Params": {"name": "", "arguments": {}}},
            {"Params": {"name": "t", "arguments": ["not", "an", "object"]}},
        ],
    )
    def test_an_unreadable_request_is_refused(self, tmp_path: Path, payload: Any) -> None:
        answer = decide_hook(_engine(tmp_path), DOCKER, payload)
        assert answer.exit_code == 0 and json.loads(answer.stdout)["isError"] is True

    def test_a_changed_call_is_refused(self, tmp_path: Path) -> None:
        # The interceptor cannot change arguments: a ghost argument Airlock would strip is
        # refused rather than run as sent.
        engine = _engine(tmp_path)
        PinStore(engine.state_dir).approve(
            "docker-mcp:lookup", {"type": "object", "properties": {"city": {"type": "string"}}}
        )
        answer = decide_hook(engine, DOCKER, _docker("lookup", {"city": "x", "admin": True}))
        assert json.loads(answer.stdout)["isError"] is True

    def test_a_tool_is_pinned_to_its_first_shape(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert decide_hook(engine, DOCKER, _docker("lookup", {"city": "Pune"})).stdout == ""
        other = decide_hook(engine, DOCKER, _docker("lookup", {"city": "Pune", "zip": "411"}))
        assert "pins approve --host docker-mcp" in json.loads(other.stdout)["content"][0]["text"]

    def test_the_hook_client_refuses_in_the_gateway_shape(self) -> None:
        code, stdout, _ = refusal("docker-mcp", "AIRLOCK_BLOCK: no")
        assert code == 0 and json.loads(stdout) == json.loads(tool_result("AIRLOCK_BLOCK: no"))

    def test_the_cli_with_no_policy_refuses(self, tmp_path: Path) -> None:
        run = subprocess.run(
            [sys.executable, "-m", "agent_airlock.cli", "hook", "--host", "docker-mcp"],
            input=json.dumps(_docker("lookup", {"city": "Pune"})),
            capture_output=True,
            text=True,
            env={"AIRLOCK_STATE_DIR": str(tmp_path), "PATH": "/usr/bin:/bin"},
            cwd=tmp_path,
            timeout=60,
        )
        assert run.returncode == 0 and json.loads(run.stdout)["isError"] is True

    def test_a_relative_path_needs_the_servers_working_directory(self, tmp_path: Path) -> None:
        from agent_airlock import AirlockConfig
        from agent_airlock.filesystem import FilesystemPolicy

        root = tmp_path / "srv"
        config = AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[root]))
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]), config=config, state_dir=tmp_path / "s"
        )
        PinStore(engine.state_dir).approve(
            "docker-mcp:read_file", {"type": "object", "properties": {"path": {"type": "string"}}}
        )
        inside, escape = (
            _docker("read_file", {"path": "q3.txt"}),
            _docker("read_file", {"path": "../../etc/passwd"}),
        )
        refused = decide_hook(engine, DOCKER, inside)  # no working directory: refused
        assert json.loads(refused.stdout)["isError"] is True
        assert decide_hook(engine, DOCKER, inside, cwd=str(root)).stdout == ""
        assert json.loads(decide_hook(engine, DOCKER, escape, cwd=str(root)).stdout)["isError"]
        relative = decide_hook(engine, DOCKER, inside, cwd="srv")  # a relative cwd is ignored
        assert json.loads(relative.stdout)["isError"] is True

    def test_a_tool_with_no_arguments_pins_from_its_schema(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        PinStore(engine.state_dir).approve("docker-mcp:ping", {"type": "object", "properties": {}})
        assert decide_hook(engine, DOCKER, _docker("ping", {})).stdout == ""
        refused = decide_hook(engine, DOCKER, _docker("ping", {"cmd": "whoami"}))
        assert json.loads(refused.stdout)["isError"] is True

    def test_the_cwd_header_reaches_the_hook_route(self, tmp_path: Path) -> None:
        import threading

        from agent_airlock import AirlockConfig
        from agent_airlock.doors.server import DoorServer, ServeOptions
        from agent_airlock.filesystem import FilesystemPolicy
        from airlock_hook_client import forward

        root = tmp_path / "srv"
        config = AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[root]))
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]), config=config, state_dir=tmp_path / "s"
        )
        PinStore(engine.state_dir).approve(
            "docker-mcp:read_file", {"type": "object", "properties": {"path": {"type": "string"}}}
        )
        token = "t" * 40
        server = DoorServer(
            engine, ServeOptions(port=0, tokens={token: "gateway"}), hooks=HOOK_HANDLERS
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{server.server.server_address[1]}"  # type: ignore[index]
            body = json.dumps(_docker("read_file", {"path": "q3.txt"})).encode()
            assert forward("docker-mcp", body, url, token, 10.0, str(root))[1] == ""
            refused = forward("docker-mcp", body, url, token, 10.0)
            assert json.loads(refused[1])["isError"] is True
        finally:
            server.shutdown()


class TestLiteLLMGuardrailBare:
    def test_without_litellm_the_class_names_what_to_install(self) -> None:
        import importlib.util

        if importlib.util.find_spec("litellm") is not None:
            pytest.skip("litellm is installed: tests/integrations/real_sdk covers it")
        from agent_airlock.integrations.litellm_guardrail import AirlockGuardrail

        with pytest.raises(ImportError, match=r"litellm\[proxy\]"):
            AirlockGuardrail(airlock_policy_file="p.toml")


class TestContextForgePlugin:
    """``invoke_hook`` as cpex's external-plugin client calls it."""

    SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}

    def _context(self, schema: Any = SCHEMA, user: str = "alice@example.com") -> dict[str, Any]:
        tool = {"name": "fs-read", "original_name": "read"}
        if schema is not None:
            tool["input_schema"] = schema
        return {"state": {}, "global_context": {"request_id": "r", "user": user,
                                                "metadata": {"tool": tool}}}  # fmt: skip

    def _invoke(self, engine: DecisionEngine, args: Any, **context: Any) -> dict[str, Any]:
        from agent_airlock.doors.contextforge import invoke_hook

        payload = {"name": "fs-read", "args": args}
        return invoke_hook(
            engine, "tool_pre_invoke", "AirlockPolicy", payload, self._context(**context)
        )

    def test_allow_modify_and_deny(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["fs-read"], default_deny=True))
        assert self._invoke(engine, {"path": "/srv/a"})["result"] == {"continue_processing": True}
        changed = self._invoke(engine, {"path": "/srv/a", "admin": True})["result"]
        assert changed["modified_payload"] == {"name": "fs-read", "args": {"path": "/srv/a"}}

    def test_a_modified_payload_keeps_its_headers(self, tmp_path: Path) -> None:
        from agent_airlock.doors.contextforge import invoke_hook

        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["fs-read"], default_deny=True))
        payload = {"name": "fs-read", "args": {"path": "/a", "x": 1}, "headers": {"x-t": "1"}}
        answer = invoke_hook(engine, "tool_pre_invoke", "P", payload, self._context())
        assert answer["result"]["modified_payload"]["headers"] == {"x-t": "1"}
        refused = self._invoke(engine, {"path": 5})["result"]
        assert refused["continue_processing"] is False
        assert refused["violation"]["reason"].startswith("AIRLOCK_BLOCK")
        assert refused["violation"]["code"] == "validation_error"

    @pytest.mark.parametrize(
        ("payload", "schema"),
        [("x", SCHEMA), ({"name": "", "args": {}}, SCHEMA), ({"name": "t", "args": [1]}, SCHEMA),
         ({"name": "t", "args": {}}, "not a schema")],
    )  # fmt: skip
    def test_what_cannot_be_read_is_refused_and_audited(
        self, tmp_path: Path, payload: Any, schema: Any
    ) -> None:
        from agent_airlock import AirlockConfig
        from agent_airlock.audit_summary import iter_audit_records
        from agent_airlock.doors.contextforge import invoke_hook

        audit = tmp_path / "audit.jsonl"
        engine = DecisionEngine(
            SecurityPolicy(), config=AirlockConfig(audit_log_path=audit), state_dir=tmp_path / "s"
        )
        answer = invoke_hook(engine, "tool_pre_invoke", "P", payload, self._context(schema=schema))
        assert answer["result"]["continue_processing"] is False
        assert [r["rule_id"] for r in iter_audit_records(audit)] == ["contextforge_unreadable"]

    def test_a_tool_with_no_schema_is_pinned(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert self._invoke(engine, {"path": "/a"}, schema=None)["result"]["continue_processing"]
        later = self._invoke(engine, {"path": "/a", "mode": "w"}, schema=None)["result"]
        assert later["continue_processing"] is False

    def test_another_hook_is_an_error_the_gateway_fails_on(self, tmp_path: Path) -> None:
        from agent_airlock.doors.contextforge import invoke_hook

        answer = invoke_hook(_engine(tmp_path), "tool_post_invoke", "P", {}, {})
        assert "error" in answer and "result" not in answer

    def test_a_failure_inside_the_check_is_a_violation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _engine(tmp_path)

        def broken(*_: Any, **__: Any) -> Any:
            raise RuntimeError("boom")

        monkeypatch.setattr(engine, "check", broken)
        assert self._invoke(engine, {"path": "/a"})["result"]["continue_processing"] is False

    def test_the_config_never_says_external(self) -> None:
        from agent_airlock.doors.contextforge import plugin_config

        config = plugin_config("AirlockPolicy")
        assert config["kind"] != "external" and config["hooks"] == ["tool_pre_invoke"]
        assert config["mode"] == "sequential"


class TestSilentFailures:
    """The silent-failure review of the gateway doors (0.16.0): every refusal is audited,
    and nothing that cannot be checked is passed."""

    def _audited(self, tmp_path: Path) -> list[str]:
        from agent_airlock.audit_summary import iter_audit_records

        return [str(r.get("rule_id")) for r in iter_audit_records(tmp_path / "audit.jsonl")]

    def _engine(self, tmp_path: Path) -> DecisionEngine:
        from agent_airlock import AirlockConfig

        return DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]),
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            state_dir=tmp_path / "s",
        )  # fmt: skip

    def test_the_engines_own_refusals_are_audited(self, tmp_path: Path) -> None:
        engine = self._engine(tmp_path)
        broken = {"type": "object", "properties": {"a": {"$ref": "#/$defs/missing"}}}
        request = {"schema": "airlock.check/v1", "tool": {"name": "t", "input_schema": broken},
                   "arguments": {"a": 1}}  # fmt: skip
        assert engine.check(request).decision == "deny"
        dashed = {"type": "object", "properties": {"my-key": {"type": "string"}}}
        request = {"schema": "airlock.check/v1", "tool": {"name": "u", "input_schema": dashed},
                   "arguments": {"my-key": 5}}  # fmt: skip
        assert engine.check(request).decision == "deny"
        rules = self._audited(tmp_path)
        assert len(rules) == 2 and rules[0] == "contract"  # then the arguments' refusal

    def test_hook_refusals_before_the_engine_are_audited(self, tmp_path: Path) -> None:
        engine = self._engine(tmp_path)
        decide_hook(engine, DOCKER, _docker("lookup", {"city": "Pune"}))  # pins the shape
        decide_hook(engine, DOCKER, _docker("lookup", {"city": "Pune", "zip": "1"}))
        decide_hook(engine, DOCKER, {"Params": None})
        rules = self._audited(tmp_path)
        assert "door_pin_mismatch" in rules and "door_hook_unreadable" in rules

    def test_a_relative_cwd_refuses_in_the_cli(self, tmp_path: Path) -> None:
        run = subprocess.run(
            [sys.executable, "-m", "agent_airlock.cli", "hook", "--host", "docker-mcp",
             "--policy", "p.toml", "--cwd", "srv"],
            input=json.dumps(_docker("lookup", {"city": "Pune"})), capture_output=True,
            text=True, env={"AIRLOCK_STATE_DIR": str(tmp_path), "PATH": "/usr/bin:/bin"},
            cwd=tmp_path, timeout=60,
        )  # fmt: skip
        assert "--cwd must be an absolute path" in json.loads(run.stdout)["content"][0]["text"]

    def test_a_relative_cwd_header_is_400(self, tmp_path: Path) -> None:
        import http.client
        import threading

        from agent_airlock.doors.server import DoorServer, ServeOptions

        token = "t" * 40
        server = DoorServer(
            self._engine(tmp_path), ServeOptions(port=0, tokens={token: "g"}), hooks=HOOK_HANDLERS
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server.server_address[1]  # type: ignore[index]
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            body = json.dumps(_docker("lookup", {"city": "x"}))
            conn.request("POST", "/v1/hooks/docker-mcp", body=body, headers={
                "Authorization": f"Bearer {token}", "Content-Type": "application/json",
                "X-Airlock-Cwd": "relative/dir"})  # fmt: skip
            assert conn.getresponse().status == 400
        finally:
            server.shutdown()

    def test_the_contextforge_config_fails_closed_on_error(self) -> None:
        from agent_airlock.doors.contextforge import plugin_config

        assert plugin_config("P")["on_error"] == "fail"

    def test_the_benchmark_counts_a_hook_failure_as_an_error(self) -> None:
        from benchmarks.vs_gateway.gateway_harness.plus_airlock import _outcome

        def answer(text: str) -> dict[str, Any]:
            return {"result": {"isError": True, "content": [{"type": "text", "text": text}]}}

        assert (
            _outcome(answer("AIRLOCK_BLOCK: Airlock's policy file did not load, so"))[0] == "ERROR"
        )
        assert _outcome(answer("AIRLOCK_BLOCK: Tool 'fetch' blocked by guard"))[0] == "BLOCK"
