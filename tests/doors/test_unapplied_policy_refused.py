"""What no door applies: refused (``data_flow_policy``) or warned (``capability_policy``).

``data_flow_policy`` (``@Airlock`` step 2.4) reads the ``@source`` / ``@sink`` tags on the
tool's own Python function, and ``capability_policy`` (step 4, on the policy or in the
``[airlock]`` table) its ``@requires`` capabilities. A door checks a call through a proxy
built from the tool's JSON Schema, which carries none of them, so under a door both gates
never ran and a policy that set them was accepted without a word.

Every door refuses a policy that sets ``data_flow_policy``. A door whose host runs on
without it when it fails to start (the ContextForge plug-in, Claude Code's permission-prompt
server) starts and refuses every call with the reason; every other door refuses to start. A
reload that adds it refuses every call, with the reason and an audit record, until the file
drops it, and the contract a self-test reads is refused meanwhile.

``capability_policy`` is set by Airlock's own postures (``STRICT_POLICY``,
``READ_ONLY_POLICY``, ``CAMOUFLAGE_RESISTANT_POLICY``), so a door starts under it and says
once, where its operator reads it, that it is not applied there; the contract names it, and
no call is refused because of it.
"""

from __future__ import annotations

import asyncio
import http.client
import io
import json
import os
import sys
import threading
import time
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import airlock_hook_client
from agent_airlock import AirlockConfig, DataFlowPolicy, SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.capabilities import Capability, CapabilityPolicy
from agent_airlock.doors import DecisionEngine, DoorPolicyError
from agent_airlock.doors import engine as engine_module
from agent_airlock.doors.server import DoorServer, ServeOptions
from agent_airlock.doors.wire import stateful_features
from agent_airlock.policy_file import PolicyFile

PLAIN = 'schema_version = 1\nallowed_tools = ["*"]\n'
WITH_DATA_FLOW = PLAIN + '\n[data_flow_policy]\non_sink_after_source = "deny"\n'
WITH_CAPABILITY = PLAIN + '\n[capability_policy]\ndenied = ["PROCESS_SHELL"]\n'
WITH_AIRLOCK_CAPABILITIES = PLAIN + '\n[airlock.capabilities]\ndenied = ["PROCESS_SHELL"]\n'
SCHEMA = {"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]}
TOKEN = "t" * 40

VARIANTS = [pytest.param("data_flow_policy", WITH_DATA_FLOW, id="data_flow_policy")]
WARNED = [
    pytest.param(WITH_CAPABILITY, id="capability_policy"),
    pytest.param(WITH_AIRLOCK_CAPABILITIES, id="airlock-capabilities"),
]
NOT_APPLIED_EVENT = "door_setting_not_applied"
STATELESS = pytest.mark.parametrize(
    "extra", [[], ["--stateless-ok"]], ids=["plain", "stateless-ok"]
)


def _policy_file(tmp_path: Path, text: str, name: str = "policy.toml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _rewrite(path: Path, text: str) -> None:
    """Rewrite a policy file dated a minute back, so the next check loads it: since 1.3.10
    a fresh change waits one check to settle (``PolicyFile``)."""
    path.write_text(text, encoding="utf-8")
    dated = time.time() - 60
    os.utime(path, (dated, dated))


def _request(tool: str = "send_email") -> dict[str, Any]:
    return {
        "schema": "airlock.check/v1",
        "tool": {"name": tool, "input_schema": SCHEMA},
        "arguments": {"to": "bob@example.com"},
    }


def _names_the_setting(text: str, name: str = "data_flow_policy") -> None:
    assert name in text
    assert "no door applies" in text


def _audit(tmp_path: Path) -> list[dict[str, Any]]:
    return list(iter_audit_records(tmp_path / "state" / "audit.jsonl"))


def _warnings(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, Any]]]:
    """What the engine module logs at warning level, in place of its logger."""
    events: list[tuple[str, dict[str, Any]]] = []

    class _Recorder:
        def __getattr__(self, level: str) -> Any:
            if level == "warning":
                return lambda event, **fields: events.append((event, fields))
            return lambda *args, **kwargs: None

    monkeypatch.setattr(engine_module, "logger", _Recorder())
    return events


def _said_not_applied(events: list[tuple[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    said = [fields for event, fields in events if event == NOT_APPLIED_EVENT]
    for fields in said:
        assert fields["settings"] == "capability_policy"
        assert "@requires" in fields["why"]
    return said


def _lines_saying_not_applied(text: str) -> list[str]:
    return [line for line in text.splitlines() if NOT_APPLIED_EVENT in line]


@pytest.fixture(autouse=True)
def _state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("AIRLOCK_AUDIT_LOG_PATH", raising=False)
    monkeypatch.delenv("AIRLOCK_SERVE_URL", raising=False)
    monkeypatch.delenv("AIRLOCK_POLICY_FILE", raising=False)


@pytest.fixture
def fake_fastmcp(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """FastMCP stand-in: records each server, the tool it registers and whether it ran."""
    servers: list[Any] = []

    class _Server:
        def __init__(self, name: str) -> None:
            self.name, self.tools, self.ran = name, [], False
            servers.append(self)

        def tool(self, fn: Any = None, **kwargs: Any) -> Any:
            if fn is None:
                return lambda inner: self.tools.append(inner)
            self.tools.append(fn)
            return None

        def run(self) -> None:
            self.ran = True

    monkeypatch.setitem(sys.modules, "fastmcp", types.SimpleNamespace(FastMCP=_Server))
    return servers


def _ask(server: Any, tool: str = "Bash") -> dict[str, Any]:
    (prompt,) = server.tools
    answer: dict[str, Any] = json.loads(
        asyncio.run(prompt(tool_name=tool, input={"command": "ls"}, tool_use_id="tu-1"))
    )
    return answer


class TestTheEngine:
    def test_a_policy_that_sets_it_is_refused_at_construction(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        with pytest.raises(DoorPolicyError) as raised:
            DecisionEngine(policy, state_dir=tmp_path)
        _names_the_setting(str(raised.value))
        assert raised.value.settings == ("data_flow_policy",)

    def test_only_the_refused_setting_is_named_when_both_are_set(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            data_flow_policy=DataFlowPolicy(),
            capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL),
        )
        with pytest.raises(DoorPolicyError) as raised:
            DecisionEngine(policy, state_dir=tmp_path)
        assert raised.value.settings == ("data_flow_policy",)

    def test_the_error_is_not_a_value_error(self) -> None:
        """LiteLLM starts the proxy without a guardrail whose constructor raises
        ``ValueError`` or ``TypeError``, so the refusal must be neither."""
        assert not issubclass(DoorPolicyError, (ValueError, TypeError))

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_a_policy_file_that_sets_one_is_refused_at_construction(
        self, tmp_path: Path, name: str, text: str
    ) -> None:
        resolver = PolicyFile(_policy_file(tmp_path, text))
        with pytest.raises(DoorPolicyError) as raised:
            DecisionEngine(resolver, state_dir=tmp_path / "state")
        _names_the_setting(str(raised.value), name)

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_a_reload_that_adds_one_refuses_every_call_with_the_reason(
        self, tmp_path: Path, name: str, text: str
    ) -> None:
        path = _policy_file(tmp_path, PLAIN)
        engine = DecisionEngine(PolicyFile(path, check_interval=0), state_dir=tmp_path / "state")
        assert engine.check(_request()).decision == "allow"

        _rewrite(path, text)
        refused = engine.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "door_policy_unapplied")
        _names_the_setting(refused.reason, name)
        assert [r.get("blocked") for r in _audit(tmp_path)] == [False, True]
        with pytest.raises(DoorPolicyError):
            engine.policy_digest()  # what /v1/contract and a self-test read

        _rewrite(path, PLAIN + "# fixed\n")
        assert engine.check(_request()).decision == "allow"
        assert isinstance(engine.policy_digest(), str)

    def test_an_engine_started_anyway_refuses_every_call_with_the_reason(
        self, tmp_path: Path
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        engine = DecisionEngine(policy, state_dir=tmp_path / "state", refuse_at_start=False)
        refused = engine.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "door_policy_unapplied")
        _names_the_setting(refused.reason)
        assert [(r["tool_name"], r["blocked"]) for r in _audit(tmp_path)] == [("send_email", True)]

    def test_a_resolver_that_returns_one_refuses_the_call(self, tmp_path: Path) -> None:
        policies = {
            "plain": SecurityPolicy(allowed_tools=["*"]),
            "flow": SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy()),
        }
        current = ["plain"]
        engine = DecisionEngine(lambda _ctx: policies[current[0]], state_dir=tmp_path)
        assert engine.check(_request()).decision == "allow"
        current[0] = "flow"
        refused = engine.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "door_policy_unapplied")

    def test_a_resolvers_own_policy_attribute_is_not_judged(self, tmp_path: Path) -> None:
        """Only a ``PolicyFile``'s last load is judged at construction: another resolver's
        ``.policy`` may be anything, or raise, and its calls are judged one by one."""

        class _Resolver:
            policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())

            def __call__(self, _ctx: Any) -> SecurityPolicy:
                return SecurityPolicy(allowed_tools=["*"])

        class _Raising(_Resolver):
            @property  # type: ignore[override]
            def policy(self) -> SecurityPolicy:
                raise RuntimeError("not a policy file")

        for resolver in (_Resolver(), _Raising()):
            engine = DecisionEngine(resolver, state_dir=tmp_path)
            assert engine.check(_request()).decision == "allow"

    def test_the_standards_sibling_built_after_a_reload_refuses_per_call(
        self, tmp_path: Path
    ) -> None:
        path = _policy_file(tmp_path, PLAIN)
        resolver = PolicyFile(path, check_interval=3600)
        engine = DecisionEngine(resolver, state_dir=tmp_path / "state")
        path.write_text(WITH_DATA_FLOW, encoding="utf-8")
        assert resolver.reload()  # SIGHUP, before the first AuthZEN or ACS request
        sibling = engine.without_deferral()  # built lazily, after the reload
        refused = sibling.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "door_policy_unapplied")

    def test_neither_is_a_setting_that_counts_across_calls(self) -> None:
        """A one-shot door must not advise ``airlock serve`` for them: serve applies
        neither."""
        policy = SecurityPolicy(
            allowed_tools=["*"],
            data_flow_policy=DataFlowPolicy(),
            capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL),
        )
        assert stateful_features(policy) == []


class TestTheInProcessAdapters:
    def test_the_tool_call_gate_applies_it(self, tmp_path: Path) -> None:
        """An adapter hands each call the tool's own declarations, so the gate applies
        (tests/integrations/test_engine_run_context.py::TestTheScopedRefusal)."""
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        gate = ToolCallGate(policy, host="strands", config=AirlockConfig(audit_log_path=None))
        assert gate.engine.not_applied() == ()

    @pytest.mark.parametrize("screen_input", [True, False], ids=["screened", "by-name"])
    def test_the_permission_prompt_server_serves_and_denies_every_request(
        self, fake_fastmcp: list[Any], screen_input: bool
    ) -> None:
        from agent_airlock.mcp.permission_prompt import permission_prompt_server

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        permission_prompt_server(policy, screen_input=screen_input)
        answer = _ask(fake_fastmcp[0])
        assert answer["behavior"] == "deny"
        _names_the_setting(answer["message"])

    def test_decide_by_name_denies_under_it(self) -> None:
        from agent_airlock.mcp.permission_prompt import decide

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        answer = asyncio.run(decide(policy, "Bash", {"command": "ls"}))
        assert answer["behavior"] == "deny"
        _names_the_setting(answer["message"])


@pytest.fixture
def serving(tmp_path: Path) -> Iterator[tuple[DoorServer, Path, PolicyFile]]:
    path = _policy_file(tmp_path, PLAIN)
    resolver = PolicyFile(path, check_interval=3600)
    engine = DecisionEngine(resolver, state_dir=tmp_path / "state")
    door = DoorServer(engine, ServeOptions(port=0, tokens={TOKEN: "alice"}), reload=resolver.reload)
    threading.Thread(target=door.serve_forever, daemon=True).start()
    yield door, path, resolver
    door.shutdown()


def _call(door: DoorServer, path: str, body: Any = None) -> tuple[int, dict[str, Any]]:
    port = int(door.server.server_address[1])  # type: ignore[index]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Authorization": f"Bearer {TOKEN}"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    conn.request("GET" if body is None else "POST", path, body=data, headers=headers)
    response = conn.getresponse()
    answer = json.loads(response.read() or b"{}")
    conn.close()
    return response.status, answer


class TestServeAfterAReload:
    """``airlock serve`` reloads a policy file on SIGHUP; a reload that adds a setting no
    door applies refuses every route's calls with their usual deny, before the AuthZEN /
    ACS engine was ever built too, and the contract is refused meanwhile."""

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_every_route_denies_and_the_contract_is_refused(
        self,
        tmp_path: Path,
        serving: tuple[DoorServer, Path, PolicyFile],
        name: str,
        text: str,
    ) -> None:
        door, path, resolver = serving
        path.write_text(text, encoding="utf-8")
        assert resolver.reload()

        status, body = _call(door, "/v1/check", _request())
        assert (status, body["decision"], body["rule_id"]) == (200, "deny", "door_policy_unapplied")
        evaluation = {
            "subject": {"type": "identity", "id": "alice@example.com"},
            "action": {"name": "tools/call"},
            "resource": {
                "type": "tool",
                "id": "send_email",
                "properties": {"input_schema": SCHEMA},
            },
            "context": {"arguments": {"to": "bob@example.com"}},
        }
        status, body = _call(door, "/access/v1/evaluation", evaluation)
        assert (status, body["decision"]) == (200, False)
        hello = {
            "jsonrpc": "2.0", "id": "0", "method": "handshake/hello",
            "params": {"acs_version": "0.1.0", "request_id": "r0", "payload": {
                "acs_versions_supported": ["0.1.0"], "methods_implemented": ["steps/toolCallRequest"],
                "transports_supported": ["http"], "provenance_producer": "none"}},
        }  # fmt: skip
        status, body = _call(door, "/v1/acs", hello)
        assert status == 200 and body["result"]["payload"]["on_decision_failure"] == "deny"
        step = {
            "jsonrpc": "2.0", "id": "1", "method": "steps/toolCallRequest",
            "params": {
                "acs_version": "0.1.0", "request_id": "b3e1c9f0-3b21-4b7a-9f2e-6a6d2e6a9a11",
                "timestamp": "2026-12-07T10:00:00Z",
                "metadata": {"agent_id": "a", "session_id": "5b7a6e2a-6a2e-4b7a-9f2e-6a6d2e6a9a22"},
                "payload": {"tool": {"name": "send_email", "input_schema": SCHEMA},
                            "arguments": {"to": {"value": "bob@example.com"}}},
            },
        }  # fmt: skip
        status, body = _call(door, "/v1/acs", step)
        assert status == 200 and body["result"]["decision"] == "deny"
        assert [r["blocked"] for r in _audit(tmp_path)] == [True, True, True]

        status, body = _call(door, "/v1/contract")
        assert status == 503
        _names_the_setting(body["error"], name)
        port = int(door.server.server_address[1])  # type: ignore[index]
        with pytest.raises(airlock_hook_client.HookClientError) as raised:
            airlock_hook_client.self_test("opencode", f"http://127.0.0.1:{port}", TOKEN, 5.0)
        _names_the_setting(str(raised.value), name)


class TestTheCommands:
    def _stdin(self, monkeypatch: pytest.MonkeyPatch, data: bytes) -> None:
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))

    @STATELESS
    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_check(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        extra: list[str],
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli.check import main

        self._stdin(monkeypatch, json.dumps(_request()).encode())
        code = main(["--policy", str(_policy_file(tmp_path, text)), *extra])
        out, err = capsys.readouterr()
        assert (code, out) == (2, "")
        _names_the_setting(json.loads(err)["error"], name)

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_check_names_it_before_advising_serve(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        name: str,
        text: str,
    ) -> None:
        """A policy that also counts across calls is not sent to ``airlock serve``, which
        would refuse it too."""
        from agent_airlock.cli.check import main

        self._stdin(monkeypatch, json.dumps(_request()).encode())
        counted = text.replace(PLAIN, PLAIN + 'rate_limits = { "*" = "5/hour" }\n')
        assert main(["--policy", str(_policy_file(tmp_path, counted))]) == 2
        error = json.loads(capsys.readouterr().err)["error"]
        _names_the_setting(error, name)
        assert "airlock serve" not in error

    @STATELESS
    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_hook_in_process(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        extra: list[str],
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli.hook import main

        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(tmp_path)}
        self._stdin(monkeypatch, json.dumps(payload).encode())
        policy = _policy_file(tmp_path, text)
        code = main(["--host", "claude-code", "--policy", str(policy), *extra])
        _, err = capsys.readouterr()
        assert code == 2 and err.startswith("AIRLOCK_BLOCK")
        _names_the_setting(err, name)

    @pytest.mark.parametrize("self_test", [[], ["--self-test"]], ids=["call", "self-test"])
    def test_hook_names_it_before_advising_serve(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        self_test: list[str],
    ) -> None:
        from agent_airlock.cli.hook import main

        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(tmp_path)}
        self._stdin(monkeypatch, b"" if self_test else json.dumps(payload).encode())
        counted = WITH_DATA_FLOW.replace(PLAIN, PLAIN + 'rate_limits = { "*" = "5/hour" }\n')
        policy = _policy_file(tmp_path, counted)
        host = "opencode" if self_test else "claude-code"
        assert main(["--host", host, "--policy", str(policy), *self_test]) == 2
        err = capsys.readouterr().err
        _names_the_setting(err)
        assert "airlock serve" not in err

    @STATELESS
    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_hook_self_test(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        extra: list[str],
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli.hook import main

        self._stdin(monkeypatch, b"")
        policy = _policy_file(tmp_path, text)
        code = main(["--host", "opencode", "--policy", str(policy), "--self-test", *extra])
        out, err = capsys.readouterr()
        assert (code, out) == (2, "")
        assert err.startswith("AIRLOCK: the self-test failed")
        _names_the_setting(err, name)

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_serve_will_not_start(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli import serve
        from agent_airlock.doors import server

        built: list[Any] = []

        def never(*args: Any, **kwargs: Any) -> Any:
            built.append(args)
            raise OSError("the server was built")

        monkeypatch.setattr(server, "DoorServer", never)
        sock = tmp_path / "sock"
        sock.mkdir(mode=0o700)
        policy = _policy_file(tmp_path, text)
        code = serve.main(["--policy", str(policy), "--socket", str(sock / "s.sock")])
        assert code == 2 and built == []
        _names_the_setting(capsys.readouterr().err, name)

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_run_does_not_start_the_server(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli import run as run_cli

        started: list[Any] = []

        def never(*args: Any, **kwargs: Any) -> Any:
            started.append(args)
            raise OSError("the server was started")

        monkeypatch.setattr(run_cli.subprocess, "Popen", never)
        policy = _policy_file(tmp_path, text)
        argv = ["--policy", str(policy), "--no-package-check", "--", "python3", "server.py"]
        assert run_cli.main(argv) == 2 and started == []
        _names_the_setting(capsys.readouterr().err, name)

    @pytest.mark.parametrize("extra", [[], ["--no-screen-input"]], ids=["screened", "by-name"])
    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_permission_prompt_serves_and_denies_every_request(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        fake_fastmcp: list[Any],
        extra: list[str],
        name: str,
        text: str,
    ) -> None:
        """Whether Claude Code runs on when its permission-prompt server exits is not
        verified, so the server starts and refuses every request instead."""
        from agent_airlock.cli import permission_prompt

        policy = _policy_file(tmp_path, text)
        assert permission_prompt.main(["--policy", str(policy), *extra]) == 0
        (server,) = fake_fastmcp
        assert server.ran
        _names_the_setting(capsys.readouterr().err, name)
        answer = _ask(server)
        assert answer["behavior"] == "deny"
        _names_the_setting(answer["message"], name)

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_contextforge_plugin_starts_and_refuses_every_call(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        name: str,
        text: str,
    ) -> None:
        """ContextForge skips a plug-in that fails to start unless told not to, and runs
        on without it, so the plug-in starts and refuses every call instead."""
        from agent_airlock.cli import contextforge_plugin
        from agent_airlock.doors import contextforge

        engines: list[DecisionEngine] = []

        class _Served:
            ran = False

            def run(self) -> None:
                self.ran = True

        served = _Served()

        def serve(engine: DecisionEngine, plugin_name: str = "AirlockPolicy") -> Any:
            engines.append(engine)
            return served

        monkeypatch.setattr(contextforge, "contextforge_server", serve)
        policy = _policy_file(tmp_path, text)
        assert contextforge_plugin.main(["--policy", str(policy)]) == 0
        assert served.ran
        _names_the_setting(capsys.readouterr().err, name)
        payload = {"name": "send_email", "args": {"to": "bob@example.com"}}
        context = {"global_context": {"metadata": {"tool": {"input_schema": SCHEMA}}}}
        answer = contextforge.invoke_hook(
            engines[0], "tool_pre_invoke", "AirlockPolicy", payload, context
        )
        result = answer["result"]
        assert result["continue_processing"] is False
        _names_the_setting(result["violation"]["reason"], name)
        assert [r["blocked"] for r in _audit(tmp_path)] == [True]

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_ext_mcp(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli import ext_mcp
        from agent_airlock.doors import ext_mcp as ext_mcp_door

        listened: list[Any] = []

        def never(*args: Any, **kwargs: Any) -> Any:
            listened.append(args)
            raise RuntimeError("the service listened")

        monkeypatch.setattr(ext_mcp_door, "serve_ext_mcp", never)
        policy = _policy_file(tmp_path, text)
        assert ext_mcp.main(["--policy", str(policy)]) == 2 and listened == []
        _names_the_setting(capsys.readouterr().err, name)

    @pytest.mark.parametrize("output", ["text", "json", "sarif"])
    @pytest.mark.parametrize(
        ("name", "text"),
        [
            *VARIANTS,
            pytest.param("capability_policy", WITH_CAPABILITY, id="capability_policy"),
            pytest.param("capability_policy", WITH_AIRLOCK_CAPABILITIES, id="airlock-caps"),
        ],
    )
    def test_red_team_runs_and_says_what_it_did_not_exercise(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        output: str,
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli import red_team

        tools = tmp_path / "tools.json"
        tools.write_text(json.dumps({"tools": [{"name": "send_email", "inputSchema": SCHEMA}]}))
        policy = _policy_file(tmp_path, text)
        code = red_team.main([str(tools), "--policy", str(policy), "--output", output])
        out, err = capsys.readouterr()
        assert code in (0, 1)
        if output == "sarif":
            log = json.loads(out)
            assert log["version"] == "2.1.0"
            (invocation,) = log["runs"][0]["invocations"]
            shown = [n["message"]["text"] for n in invocation["toolConfigurationNotifications"]]
            assert "single-call" not in err
        else:
            shown = out.splitlines()
        notes = [line for line in shown if "single-call" in line]
        assert len(notes) == 1 and name in notes[0]
        if output == "json":
            assert any(name in warning for warning in json.loads(out)["warnings"])


@pytest.mark.parametrize("in_config", [False, True], ids=["policy", "config"])
def test_the_python_red_team_runs_and_names_both(tmp_path: Path, in_config: bool) -> None:
    from agent_airlock.red_team import red_team

    caps = CapabilityPolicy(denied=Capability.PROCESS_SHELL)
    policy = SecurityPolicy(
        allowed_tools=["*"],
        data_flow_policy=DataFlowPolicy(),
        capability_policy=None if in_config else caps,
    )
    config = AirlockConfig(capability_policy=caps) if in_config else None
    report = red_team([{"name": "send_email", "inputSchema": SCHEMA}], policy=policy, config=config)
    assert report.tools and report.tools[0].baseline_allowed
    (note,) = [w for w in report.warnings if "single-call" in w]
    assert "data_flow_policy (left out" in note
    assert "capability_policy (not applied" in note
    with pytest.raises(DoorPolicyError):  # the door engine itself still refuses the policy
        DecisionEngine(policy, state_dir=tmp_path)


def test_the_python_red_team_names_a_warned_setting_alone(tmp_path: Path) -> None:
    from agent_airlock.red_team import red_team

    policy = SecurityPolicy(
        allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
    )
    report = red_team([{"name": "send_email", "inputSchema": SCHEMA}], policy=policy)
    (note,) = [w for w in report.warnings if "single-call" in w]
    assert "capability_policy (not applied" in note and "data_flow_policy" not in note


class TestWhatADoorWarnsAbout:
    """``capability_policy`` is not applied in a door; a door starts under it and says so
    once, where its operator reads it."""

    @pytest.mark.parametrize("where", ["policy", "config"])
    def test_an_engine_starts_under_it_and_says_so_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
    ) -> None:
        events = _warnings(monkeypatch)
        caps = CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=caps if where == "policy" else None
        )
        config = AirlockConfig(capability_policy=caps) if where == "config" else None
        engine = DecisionEngine(policy, config=config, state_dir=tmp_path)
        assert len(_said_not_applied(events)) == 1
        assert engine.check(_request()).decision == "allow"
        assert engine.check(_request()).decision == "allow"
        assert len(_said_not_applied(events)) == 1
        assert engine.not_applied() == ("capability_policy",)

    @pytest.mark.parametrize("text", WARNED)
    def test_a_policy_file_that_sets_it_starts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str
    ) -> None:
        events = _warnings(monkeypatch)
        engine = DecisionEngine(PolicyFile(_policy_file(tmp_path, text)), state_dir=tmp_path)
        assert len(_said_not_applied(events)) == 1
        assert engine.check(_request()).decision == "allow"
        assert isinstance(engine.policy_digest(), str)

    @pytest.mark.parametrize(
        "posture", ["STRICT_POLICY", "READ_ONLY_POLICY", "CAMOUFLAGE_RESISTANT_POLICY"]
    )
    def test_airlocks_own_postures_start_in_a_door_and_an_adapter(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, posture: str
    ) -> None:
        import agent_airlock.policy as policy_module
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        policy = getattr(policy_module, posture)
        assert policy.capability_policy is not None
        events = _warnings(monkeypatch)
        DecisionEngine(policy, state_dir=tmp_path)
        ToolCallGate(policy, host="strands", config=AirlockConfig(audit_log_path=None))
        # The door says so; the adapter applies capability_policy, as @Airlock does.
        assert len(_said_not_applied(events)) == 1

    @pytest.mark.parametrize("text", WARNED)
    def test_a_reload_that_adds_it_says_so_once_and_refuses_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str
    ) -> None:
        path = _policy_file(tmp_path, PLAIN)
        engine = DecisionEngine(PolicyFile(path, check_interval=0), state_dir=tmp_path / "state")
        sibling = engine.without_deferral()
        events = _warnings(monkeypatch)
        assert engine.check(_request()).decision == "allow"
        assert _said_not_applied(events) == []
        path.write_text(text, encoding="utf-8")
        for door in (engine, sibling, engine, sibling):
            assert door.check(_request()).decision == "allow"
        assert len(_said_not_applied(events)) == 1
        assert engine.not_applied() == ("capability_policy",)
        assert [r["blocked"] for r in _audit(tmp_path)] == [False] * 5

    def test_the_standards_sibling_does_not_say_it_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        events = _warnings(monkeypatch)
        policy = SecurityPolicy(
            allowed_tools=["*"],
            capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL),
        )
        engine = DecisionEngine(policy, state_dir=tmp_path)
        engine.without_deferral().check(_request())
        assert len(_said_not_applied(events)) == 1

    @pytest.mark.parametrize("text", WARNED)
    def test_the_contract_names_it(
        self,
        serving: tuple[DoorServer, Path, PolicyFile],
        monkeypatch: pytest.MonkeyPatch,
        text: str,
    ) -> None:
        door, path, resolver = serving
        status, body = _call(door, "/v1/contract")
        assert (status, body["not_applied"]) == (200, [])
        path.write_text(text, encoding="utf-8")
        assert resolver.reload()
        events = _warnings(monkeypatch)
        status, body = _call(door, "/v1/contract")
        assert (status, body["not_applied"]) == (200, ["capability_policy"])
        assert len(_said_not_applied(events)) == 1  # the read after the reload says it
        status, body = _call(door, "/v1/check", _request())
        assert (status, body["decision"]) == (200, "allow")


class TestTheCommandsSayItOnce:
    def _stdin(self, monkeypatch: pytest.MonkeyPatch, data: bytes) -> None:
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))

    @pytest.mark.parametrize("text", WARNED)
    def test_check(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        text: str,
    ) -> None:
        from agent_airlock.cli.check import main

        self._stdin(monkeypatch, json.dumps(_request()).encode())
        assert main(["--policy", str(_policy_file(tmp_path, text))]) == 0
        out, err = capsys.readouterr()
        assert json.loads(out)["decision"] == "allow"
        assert len(_lines_saying_not_applied(err)) == 1

    @pytest.mark.parametrize("text", WARNED)
    def test_serve(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        text: str,
    ) -> None:
        from agent_airlock.cli import serve
        from agent_airlock.doors import server

        built: list[DecisionEngine] = []

        class _Door:
            address = "test"

            def __init__(self, engine: DecisionEngine, *args: Any, **kwargs: Any) -> None:
                built.append(engine)

            def serve_forever(self) -> None:
                return None

            def shutdown(self) -> None:
                return None

        monkeypatch.setattr(server, "DoorServer", _Door)
        monkeypatch.setattr(server, "install_signals", lambda door: None)
        sock = tmp_path / "sock"
        sock.mkdir(mode=0o700)
        policy = _policy_file(tmp_path, text)
        assert serve.main(["--policy", str(policy), "--socket", str(sock / "s.sock")]) == 0
        assert len(built) == 1
        assert len(_lines_saying_not_applied(capsys.readouterr().err)) == 1

    @pytest.mark.parametrize("text", WARNED)
    def test_run(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        text: str,
    ) -> None:
        from agent_airlock.cli import run as run_cli

        def started(*args: Any, **kwargs: Any) -> Any:
            raise OSError("stopped by the test")

        monkeypatch.setattr(run_cli.subprocess, "Popen", started)
        policy = _policy_file(tmp_path, text)
        argv = ["--policy", str(policy), "--no-package-check", "--", "python3", "server.py"]
        assert run_cli.main(argv) == 2
        err = capsys.readouterr().err
        assert "cannot start the server: stopped by the test" in err  # past the policy
        assert len(_lines_saying_not_applied(err)) == 1

    @pytest.mark.parametrize("text", WARNED)
    def test_ext_mcp(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        text: str,
    ) -> None:
        from agent_airlock.cli import ext_mcp
        from agent_airlock.doors import ext_mcp as ext_mcp_door

        def listened(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("stopped by the test")

        monkeypatch.setattr(ext_mcp_door, "serve_ext_mcp", listened)
        assert ext_mcp.main(["--policy", str(_policy_file(tmp_path, text))]) == 2
        err = capsys.readouterr().err
        assert "stopped by the test" in err  # past the policy
        assert len(_lines_saying_not_applied(err)) == 1

    @pytest.mark.parametrize("self_test", [[], ["--self-test"]], ids=["call", "self-test"])
    @pytest.mark.parametrize("text", WARNED)
    def test_the_in_process_hook_says_it_in_hook_log(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        text: str,
        self_test: list[str],
    ) -> None:
        from agent_airlock.cli.hook import main

        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(tmp_path)}
        self._stdin(monkeypatch, b"" if self_test else json.dumps(payload).encode())
        policy = _policy_file(tmp_path, text)
        host = "opencode" if self_test else "claude-code"
        assert main(["--host", host, "--policy", str(policy), *self_test]) == 0
        assert _lines_saying_not_applied(capsys.readouterr().err) == []
        log = (tmp_path / "state" / "hook.log").read_text(encoding="utf-8")
        assert len(_lines_saying_not_applied(log)) == 1

    @pytest.mark.parametrize("extra", [[], ["--no-screen-input"]], ids=["screened", "by-name"])
    @pytest.mark.parametrize("text", WARNED)
    def test_permission_prompt(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        fake_fastmcp: list[Any],
        extra: list[str],
        text: str,
    ) -> None:
        from agent_airlock.cli import permission_prompt

        policy = _policy_file(tmp_path, text)
        assert permission_prompt.main(["--policy", str(policy), *extra]) == 0
        (server,) = fake_fastmcp
        assert server.ran
        assert len(_lines_saying_not_applied(capsys.readouterr().err)) == 1
        assert _ask(server)["behavior"] == "allow"

    @pytest.mark.parametrize(
        ("extra", "after"),
        [([], "deny"), (["--no-screen-input"], "allow")],
        ids=["screened", "by-name"],
    )
    def test_permission_prompt_by_name_decides_from_its_start_time_policy(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        fake_fastmcp: list[Any],
        extra: list[str],
        after: str,
    ) -> None:
        """By name it holds the policy it started with; screened, its engine follows the
        file, a reload that adds data_flow_policy included."""
        from agent_airlock import policy_file as policy_file_module
        from agent_airlock.cli import permission_prompt

        class _Eager(PolicyFile):  # reads the file again on every call, not every 2 seconds
            def __init__(self, path: Any, **kwargs: Any) -> None:
                super().__init__(path, check_interval=0, **kwargs)

        monkeypatch.setattr(policy_file_module, "PolicyFile", _Eager)
        policy = _policy_file(tmp_path, PLAIN)
        assert permission_prompt.main(["--policy", str(policy), *extra]) == 0
        (server,) = fake_fastmcp
        assert _ask(server)["behavior"] == "allow"
        _rewrite(policy, WITH_DATA_FLOW + "# edited\n")
        assert _ask(server)["behavior"] == after

    @pytest.mark.parametrize("text", WARNED)
    def test_contextforge_plugin(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        text: str,
    ) -> None:
        from agent_airlock.cli import contextforge_plugin
        from agent_airlock.doors import contextforge

        engines: list[DecisionEngine] = []

        class _Served:
            def run(self) -> None:
                return None

        def serve(engine: DecisionEngine, plugin_name: str = "AirlockPolicy") -> Any:
            engines.append(engine)
            return _Served()

        monkeypatch.setattr(contextforge, "contextforge_server", serve)
        assert contextforge_plugin.main(["--policy", str(_policy_file(tmp_path, text))]) == 0
        assert len(_lines_saying_not_applied(capsys.readouterr().err)) == 1
        payload = {"name": "send_email", "args": {"to": "bob@example.com"}}
        context = {"global_context": {"metadata": {"tool": {"input_schema": SCHEMA}}}}
        answer = contextforge.invoke_hook(
            engines[0], "tool_pre_invoke", "AirlockPolicy", payload, context
        )
        assert answer["result"]["continue_processing"] is True


class TestTheRedTeamCopy:
    """red-team strips only the refused setting, and its copy keeps everything else: the
    class, the freeze and the runtime state the policy carries."""

    @staticmethod
    def _strip(policy: SecurityPolicy) -> SecurityPolicy:
        stripped, found = engine_module._without_unapplied(policy)
        assert found == ("data_flow_policy",) and stripped.data_flow_policy is None
        assert isinstance(stripped, SecurityPolicy)
        return stripped

    def test_a_frozen_policy_stays_frozen(self) -> None:
        frozen = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy()).freeze()
        stripped = self._strip(frozen)
        assert stripped.is_frozen()
        stripped.verify_frozen()

    def test_a_subclass_stays_itself(self) -> None:
        class Mine(SecurityPolicy):
            pass

        stripped = self._strip(Mine(allowed_tools=["*"], data_flow_policy=DataFlowPolicy()))
        assert type(stripped) is Mine

    def test_capability_policy_is_kept(self) -> None:
        caps = CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        policy = SecurityPolicy(
            allowed_tools=["*"], data_flow_policy=DataFlowPolicy(), capability_policy=caps
        )
        assert self._strip(policy).capability_policy is caps
        warned_only = SecurityPolicy(allowed_tools=["*"], capability_policy=caps)
        assert engine_module._without_unapplied(warned_only) == (warned_only, ())

    def test_a_spent_rate_limit_stays_spent(self) -> None:
        from agent_airlock.policy import PolicyViolation

        policy = SecurityPolicy(
            allowed_tools=["*"], rate_limits={"*": "1/hour"}, data_flow_policy=DataFlowPolicy()
        )
        policy.check("t")
        stripped = self._strip(policy)
        with pytest.raises(PolicyViolation):
            stripped.check("t")

    def test_a_revoked_grant_stays_revoked(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        policy._revoked_grants.add("grant-1")
        stripped = self._strip(policy)
        assert "grant-1" in stripped._revoked_grants
        policy._revoked_grants.add("grant-2")  # shared, as the door's own copies share it
        assert "grant-2" in stripped._revoked_grants


class TestAResolverThatDependsOnTheCall:
    """A resolver that returns ``data_flow_policy`` only for some calls is refused by name,
    as every other path refuses it, not as a failed resolver."""

    @staticmethod
    def _flow_for_alice(ctx: Any) -> SecurityPolicy:
        if ctx is not None and ctx.agent_id == "alice":
            return SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        return SecurityPolicy(allowed_tools=["*"])

    @staticmethod
    def _needs_a_context(ctx: Any) -> SecurityPolicy:
        if ctx is None:
            raise RuntimeError("needs a context")
        return SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())

    @pytest.mark.parametrize("resolver", ["_flow_for_alice", "_needs_a_context"])
    def test_the_refusal_names_the_setting(self, tmp_path: Path, resolver: str) -> None:
        engine = DecisionEngine(getattr(self, resolver), state_dir=tmp_path / "state")
        refused = engine.check(_request(), principal="alice")
        assert (refused.decision, refused.rule_id) == ("deny", "door_policy_unapplied")
        _names_the_setting(refused.reason)
        assert [(r["blocked"], r.get("rule_id")) for r in _audit(tmp_path)] == [
            (True, "door_policy_unapplied")
        ]

    def test_another_caller_is_decided_as_usual(self, tmp_path: Path) -> None:
        engine = DecisionEngine(self._flow_for_alice, state_dir=tmp_path / "state")
        assert engine.check(_request(), principal="bob").decision == "allow"


class TestTheHookLogSaysWhy:
    """The in-process hook's refusals before a call is decided reach the host as a refusal
    only: ``hook.log`` says why, at warning level."""

    @pytest.mark.parametrize("extra", [[], ["--stateless-ok"]], ids=["plain", "stateless-ok"])
    def test_a_refusal_at_start_is_logged_with_its_reason(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: list[str]
    ) -> None:
        from agent_airlock.cli.hook import main

        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(tmp_path)}
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
        policy = _policy_file(tmp_path, WITH_DATA_FLOW)
        assert main(["--host", "claude-code", "--policy", str(policy), *extra]) == 2
        log = (tmp_path / "state" / "hook.log").read_text(encoding="utf-8")
        (line,) = [line for line in log.splitlines() if "hook_refused" in line]
        assert "warning" in line and "data_flow_policy" in line

    def test_a_refusal_raised_by_the_engine_is_logged(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The engine's own refusal at construction (a check that raced the first one)."""
        from agent_airlock.cli.hook import main
        from agent_airlock.doors import engine as engine_module

        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(tmp_path)}
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))

        class _Refused:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                raise DoorPolicyError(("data_flow_policy",))

        monkeypatch.setattr(engine_module, "DecisionEngine", _Refused)
        policy = _policy_file(tmp_path, PLAIN)
        assert main(["--host", "claude-code", "--policy", str(policy)]) == 2
        log = (tmp_path / "state" / "hook.log").read_text(encoding="utf-8")
        (line,) = [line for line in log.splitlines() if "hook_refused" in line]
        assert "warning" in line and "data_flow_policy" in line

    def test_a_policy_file_that_does_not_load_is_logged_with_why(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.cli.hook import main

        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(tmp_path)}
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
        policy = _policy_file(tmp_path, "schema_version = 1\nallowed_tools = [\n")
        assert main(["--host", "claude-code", "--policy", str(policy)]) == 2
        log = (tmp_path / "state" / "hook.log").read_text(encoding="utf-8")
        (line,) = [line for line in log.splitlines() if "hook_refused" in line]
        assert "did not load" in line and str(policy) in line


@pytest.fixture
def answering() -> Iterator[tuple[str, list[tuple[int, bytes]]]]:
    """A local server that answers every request with the next (status, body) queued."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    queued: list[tuple[int, bytes]] = []

    class _Handler(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            status, body = queued.pop(0)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = _answer

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - base signature
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", queued
    server.shutdown()
    server.server_close()


class TestTheHookClientReadsADeepBody:
    """A body nested deeper than the JSON reader recurses raises ``RecursionError``, not
    ``ValueError``: the client still answers with its own error, naming the status."""

    DEEP = b"[" * 200_000 + b"]" * 200_000

    def test_a_refusal_with_a_deep_body_still_reports_its_status(
        self, answering: tuple[str, list[tuple[int, bytes]]]
    ) -> None:
        url, queued = answering
        queued.append((503, self.DEEP))
        with pytest.raises(airlock_hook_client.HookClientError, match="HTTP 503"):
            airlock_hook_client.self_test("opencode", url, TOKEN, 5.0)

    def test_a_deep_contract_is_not_json(
        self, answering: tuple[str, list[tuple[int, bytes]]]
    ) -> None:
        url, queued = answering
        queued.append((200, self.DEEP))
        with pytest.raises(airlock_hook_client.HookClientError, match="not JSON"):
            airlock_hook_client.self_test("opencode", url, TOKEN, 5.0)

    def test_a_deep_answer_is_not_json(
        self, answering: tuple[str, list[tuple[int, bytes]]]
    ) -> None:
        url, queued = answering
        queued.append((200, self.DEEP))
        with pytest.raises(airlock_hook_client.HookClientError, match="not JSON"):
            airlock_hook_client.forward("claude-code", b"{}", url, TOKEN, 5.0)


class TestTheRedTeamSarif:
    """SARIF carries the report's warnings in the run's invocation (2.1.0 has a place for
    them: ``toolConfigurationNotifications``), not on stderr."""

    def test_no_policy_is_a_configuration_notification(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from agent_airlock.cli import red_team

        tools = tmp_path / "tools.json"
        tools.write_text(json.dumps({"tools": [{"name": "send_email", "inputSchema": SCHEMA}]}))
        red_team.main([str(tools), "--output", "sarif"])
        out, err = capsys.readouterr()
        (invocation,) = json.loads(out)["runs"][0]["invocations"]
        assert invocation["executionSuccessful"] is True
        notes = invocation["toolConfigurationNotifications"]
        assert [n["message"]["text"] for n in notes] == [
            "no policy: only Airlock's defaults were attacked"
        ]
        assert all(n["level"] == "warning" for n in notes)
        assert "toolExecutionNotifications" not in invocation
        assert err == ""

    def test_a_skipped_definition_is_an_execution_notification(self) -> None:
        from agent_airlock.red_team import red_team, to_sarif

        report = red_team(
            [{"name": "send_email", "inputSchema": SCHEMA}, {"description": "no name"}],
            policy=SecurityPolicy(allowed_tools=["*"]),
        )
        (invocation,) = to_sarif(report, version="0", source="t.json")["runs"][0]["invocations"]
        (note,) = invocation["toolExecutionNotifications"]
        assert note["message"]["text"].startswith("skipped a tool")
        assert "toolConfigurationNotifications" not in invocation


def _errors(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, Any]]]:
    """What the engine module logs at error level, in place of its logger."""
    events: list[tuple[str, dict[str, Any]]] = []

    class _Recorder:
        def __getattr__(self, level: str) -> Any:
            if level == "error":
                return lambda event, **fields: events.append((event, fields))
            return lambda *args, **kwargs: None

    monkeypatch.setattr(engine_module, "logger", _Recorder())
    return events


def _logged_refusals(events: list[tuple[str, dict[str, Any]]]) -> int:
    return sum(event == "door_policy_unapplied" for event, _ in events)


class TestTheRefusalIsLoggedOnce:
    """Every refused call keeps its verdict and audit record; the log line comes once per
    engine for each distinct (settings, policy digest)."""

    def test_three_refused_calls_then_a_reload_to_another_such_policy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = _policy_file(tmp_path, PLAIN)
        engine = DecisionEngine(PolicyFile(path, check_interval=0), state_dir=tmp_path / "state")
        events = _errors(monkeypatch)
        _rewrite(path, WITH_DATA_FLOW)
        for _ in range(3):
            assert engine.check(_request()).rule_id == "door_policy_unapplied"
        assert _logged_refusals(events) == 1

        _rewrite(path, WITH_DATA_FLOW.replace('["*"]', '["*", "other"]'))
        for _ in range(2):
            assert engine.check(_request()).rule_id == "door_policy_unapplied"
        assert _logged_refusals(events) == 2
        records = _audit(tmp_path)
        assert [(r["blocked"], r.get("rule_id")) for r in records] == [
            (True, "door_policy_unapplied")
        ] * 5

    def test_an_engine_started_anyway_logs_it_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        engine = DecisionEngine(policy, state_dir=tmp_path / "state", refuse_at_start=False)
        events = _errors(monkeypatch)
        for _ in range(3):
            assert engine.check(_request()).decision == "deny"
        assert _logged_refusals(events) == 1
        assert len(_audit(tmp_path)) == 3

    def test_a_resolver_logs_once_for_each_answer_that_differs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        answers = {
            "a": SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy()),
            "b": SecurityPolicy(allowed_tools=["*", "b"], data_flow_policy=DataFlowPolicy()),
        }
        current = ["a"]
        engine = DecisionEngine(lambda _ctx: answers[current[0]], state_dir=tmp_path / "state")
        events = _errors(monkeypatch)
        for answer in ("a", "a", "b", "b", "a"):
            current[0] = answer
            assert engine.check(_request()).rule_id == "door_policy_unapplied"
        assert _logged_refusals(events) == 2
        assert len(_audit(tmp_path)) == 5

    def test_each_engine_logs_its_own(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        events = _errors(monkeypatch)
        for _ in range(2):
            engine = DecisionEngine(policy, state_dir=tmp_path / "state", refuse_at_start=False)
            engine.check(_request())
            engine.check(_request())
        assert _logged_refusals(events) == 2

    def test_what_it_remembers_is_bounded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A resolver with endless answers cannot grow the memory: the oldest answer is
        forgotten, and logged again when it comes back."""
        monkeypatch.setattr(engine_module, "MAX_LOGGED_REFUSALS", 2)
        answers = {
            name: SecurityPolicy(allowed_tools=["*", name], data_flow_policy=DataFlowPolicy())
            for name in ("a", "b", "c")
        }
        current = ["a"]
        engine = DecisionEngine(lambda _ctx: answers[current[0]], state_dir=tmp_path / "state")
        events = _errors(monkeypatch)
        for answer in ("a", "b", "c", "a", "c"):
            current[0] = answer
            engine.check(_request())
        assert _logged_refusals(events) == 4
        assert len(engine._logged_refusals) == 2


def _flow(*allowed: str) -> SecurityPolicy:
    return SecurityPolicy(allowed_tools=["*", *allowed], data_flow_policy=DataFlowPolicy())


def _caps(*allowed: str) -> SecurityPolicy:
    return SecurityPolicy(
        allowed_tools=["*", *allowed],
        capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL),
    )


def _ambient_agent() -> str | None:
    """The agent of the context set around the resolver call, as a resolver that reads
    ``get_current_context()`` instead of its argument sees it."""
    from agent_airlock.context import get_current_context

    context = get_current_context()
    return context.agent_id if context is not None else None


class TestAResolverReadingTheAmbientContext:
    """A resolver that reads ``get_current_context()`` rather than its argument is asked
    inside the call's context, so it is judged on the caller's policy: the refusal comes by
    name and the warning is said."""

    def test_the_refusal_names_the_setting(self, tmp_path: Path) -> None:
        engine = DecisionEngine(
            lambda _ctx: (
                _flow() if _ambient_agent() == "alice" else SecurityPolicy(allowed_tools=["*"])
            ),
            agent_id="alice",
            state_dir=tmp_path / "state",
        )
        refused = engine.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "door_policy_unapplied")
        _names_the_setting(refused.reason)

    def test_the_warning_is_said(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        events = _warnings(monkeypatch)
        engine = DecisionEngine(
            lambda _ctx: (
                _caps() if _ambient_agent() == "alice" else SecurityPolicy(allowed_tools=["*"])
            ),
            agent_id="alice",
            state_dir=tmp_path / "state",
        )
        assert engine.check(_request()).decision == "allow"
        assert len(_said_not_applied(events)) == 1


class TestAFrozenPolicyChangedAfterFreeze:
    """A copy of a frozen policy that changed since ``freeze()`` does not verify either, so
    the change stays refused (``frozen_policy_digest``) instead of being frozen afresh: in
    red-team's copy and in the copy a door makes to defer to the host."""

    @staticmethod
    def _changed(**fields: Any) -> SecurityPolicy:
        frozen = SecurityPolicy(allowed_tools=["*"], denied_tools=["send_email"], **fields)
        frozen = frozen.freeze()
        frozen.denied_tools.clear()  # after freeze(): the digest no longer verifies
        return frozen

    def test_red_teams_copy_does_not_verify(self) -> None:
        from agent_airlock.policy import PolicyMutationError

        stripped, found = engine_module._without_unapplied(
            self._changed(data_flow_policy=DataFlowPolicy())
        )
        assert found == ("data_flow_policy",) and stripped.is_frozen()
        with pytest.raises(PolicyMutationError):
            stripped.verify_frozen()

    def test_red_teams_baseline_is_refused_for_the_change(self, tmp_path: Path) -> None:
        from agent_airlock.red_team import red_team

        report = red_team(
            [{"name": "send_email", "inputSchema": SCHEMA}],
            policy=self._changed(data_flow_policy=DataFlowPolicy()),
            state_dir=tmp_path,
        )
        (tool,) = report.tools
        assert not tool.baseline_allowed
        assert "mutated after freeze()" in str(tool.baseline_reason)
        assert tool.results == [] and tool.gaps == []

    @pytest.mark.parametrize("defer_to_host", [True, False])
    def test_a_door_refuses_it(self, tmp_path: Path, defer_to_host: bool) -> None:
        engine = DecisionEngine(
            self._changed(), state_dir=tmp_path / "state", defer_to_host=defer_to_host
        )
        refused = engine.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "frozen_policy_digest")

    def test_a_change_the_copy_would_undo_stays_refused(self, tmp_path: Path) -> None:
        """Frozen with an approver, then the approver dropped: the door's copy puts its own
        approver back, which the digest reads as "has an approver" again. It still does not
        verify."""
        frozen = SecurityPolicy(allowed_tools=["*"], approver=lambda request: None).freeze()
        frozen.approver = None
        engine = DecisionEngine(frozen, state_dir=tmp_path / "state")
        refused = engine.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "frozen_policy_digest")

    @pytest.mark.parametrize("defer_to_host", [True, False])
    def test_a_door_refuses_a_change_after_its_first_call(
        self, tmp_path: Path, defer_to_host: bool
    ) -> None:
        frozen = SecurityPolicy(allowed_tools=["*"], denied_tools=["send_email"]).freeze()
        engine = DecisionEngine(frozen, state_dir=tmp_path / "state", defer_to_host=defer_to_host)
        assert engine.check(_request("read")).decision == "allow"
        frozen.denied_tools.clear()
        for tool in ("read", "send_email"):
            refused = engine.check(_request(tool))
            assert (refused.decision, refused.rule_id) == ("deny", "frozen_policy_digest")
        frozen.denied_tools.append("send_email")  # put back: the digest verifies again
        assert engine.check(_request("read")).decision == "allow"
        assert engine.check(_request("send_email")).decision == "deny"

    def test_an_unchanged_frozen_policy_keeps_its_copy(self, tmp_path: Path) -> None:
        frozen = SecurityPolicy(allowed_tools=["*"]).freeze()
        engine = DecisionEngine(frozen, state_dir=tmp_path / "state")
        first = engine._with_deferral(frozen)
        assert engine._with_deferral(frozen) is first

    @pytest.mark.parametrize("defer_to_host", [True, False])
    def test_the_verdict_names_the_policy_that_decided(
        self, tmp_path: Path, defer_to_host: bool
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["*"])
        engine = DecisionEngine(policy, state_dir=tmp_path / "state", defer_to_host=defer_to_host)
        before = policy._compute_policy_digest()
        assert engine.check(_request("read")).policy_digest == before
        policy.denied_tools.append("nothing_called_this")  # changed in place
        after = policy._compute_policy_digest()
        # The copy built before the change decides on, and the verdict says so; without a
        # copy the changed policy decides, and the verdict names it.
        named = engine.check(_request("read")).policy_digest
        assert named == (before if defer_to_host else after)

    def test_a_frozen_policy_changed_after_its_copy_is_named_as_changed(
        self, tmp_path: Path
    ) -> None:
        frozen = SecurityPolicy(allowed_tools=["*"]).freeze()
        engine = DecisionEngine(frozen, state_dir=tmp_path / "state")
        assert engine.check(_request("read")).policy_digest == frozen._frozen_digest
        frozen.denied_tools.append("nothing_called_this")
        refused = engine.check(_request("read"))
        assert refused.rule_id == "frozen_policy_digest"
        assert refused.policy_digest == frozen._compute_policy_digest()

    def test_an_unchanged_frozen_policy_still_verifies(self, tmp_path: Path) -> None:
        frozen = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy()).freeze()
        stripped, _ = engine_module._without_unapplied(frozen)
        stripped.verify_frozen()
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]).freeze(), state_dir=tmp_path / "state"
        )
        copy = engine._with_deferral(engine._source)  # type: ignore[arg-type]
        assert copy.is_frozen() and isinstance(copy.approver, engine_module._DeferToHost)
        copy.verify_frozen()
        assert engine.check(_request()).decision == "allow"


class TestASecurityPolicySubclass:
    """A door copies a policy that names no approver to defer to the host: the copy is the
    subclass, so its own ``check()`` keeps applying; a subclass it cannot rebuild from
    ``SecurityPolicy``'s fields is refused by name, never copied as a plain policy."""

    @staticmethod
    def _no_send() -> SecurityPolicy:
        from dataclasses import dataclass

        from agent_airlock.policy import PolicyViolation

        @dataclass
        class NoSend(SecurityPolicy):
            def check(self, tool_name: str, *args: Any, **kwargs: Any) -> Any:
                if tool_name == "send_email":
                    raise PolicyViolation("send is refused by the subclass", "tool_denied")
                return super().check(tool_name, *args, **kwargs)

        return NoSend(allowed_tools=["*"])

    @staticmethod
    def _tenanted() -> SecurityPolicy:
        class Tenanted(SecurityPolicy):
            def __init__(self, tenant: str) -> None:
                super().__init__(allowed_tools=["*"])
                self.tenant = tenant

        return Tenanted("acme")

    @pytest.mark.parametrize("defer_to_host", [True, False])
    def test_its_own_check_applies(self, tmp_path: Path, defer_to_host: bool) -> None:
        engine = DecisionEngine(
            self._no_send(), state_dir=tmp_path / "state", defer_to_host=defer_to_host
        )
        refused = engine.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "tool_denied")
        assert engine.check(_request("lookup")).decision == "allow"

    def test_the_copy_is_the_subclass(self, tmp_path: Path) -> None:
        policy = self._no_send()
        engine = DecisionEngine(policy, state_dir=tmp_path / "state")
        copy = engine._with_deferral(policy)
        assert type(copy) is type(policy) and copy is not policy
        assert isinstance(copy.approver, engine_module._DeferToHost)

    def test_one_it_cannot_rebuild_is_refused_at_construction(self, tmp_path: Path) -> None:
        policy = self._tenanted()
        with pytest.raises(DoorPolicyError) as raised:
            DecisionEngine(policy, state_dir=tmp_path / "state")
        assert raised.value.policy_class is type(policy)
        assert raised.value.settings == ()
        assert "Tenanted" in str(raised.value)

    def test_one_that_needs_no_copy_starts(self, tmp_path: Path) -> None:
        engine = DecisionEngine(self._tenanted(), state_dir=tmp_path / "state", defer_to_host=False)
        assert engine.check(_request()).decision == "allow"

    def test_a_resolvers_is_refused_per_call(self, tmp_path: Path) -> None:
        policy = self._tenanted()
        engine = DecisionEngine(lambda _ctx: policy, state_dir=tmp_path / "state")
        refused = engine.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "policy_resolver_error")


class TestTheNoticeRemembersWhatItSaid:
    """The warning about ``capability_policy`` comes once for each (settings, policy digest)
    an engine meets, until the policy source reloads."""

    def test_alternating_callers_warn_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        events = _warnings(monkeypatch)
        caps, plain = _caps(), SecurityPolicy(allowed_tools=["*"])
        engine = DecisionEngine(
            lambda ctx: caps if ctx is not None and ctx.agent_id == "alice" else plain,
            state_dir=tmp_path / "state",
        )
        for turn in range(10):
            who = "alice" if turn % 2 == 0 else "bob"
            assert engine.check(_request(), principal=who).decision == "allow"
        assert len(_said_not_applied(events)) == 1

    def test_each_policy_that_sets_it_is_said_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        events = _warnings(monkeypatch)
        answers = {name: _caps(name) for name in ("a", "b")}
        current = ["a"]
        engine = DecisionEngine(lambda _ctx: answers[current[0]], state_dir=tmp_path / "state")
        for answer in ("a", "b", "a", "b"):
            current[0] = answer
            engine.check(_request())
        assert len(_said_not_applied(events)) == 2

    def test_a_reload_that_adds_it_back_says_it_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = _policy_file(tmp_path, WITH_CAPABILITY)
        events = _warnings(monkeypatch)
        engine = DecisionEngine(PolicyFile(path, check_interval=0), state_dir=tmp_path / "state")
        for text in (PLAIN, WITH_CAPABILITY, WITH_CAPABILITY + "# again\n"):
            path.write_text(text, encoding="utf-8")
            engine.check(_request())
            engine.check(_request())
        assert len(_said_not_applied(events)) == 3

    def test_what_it_remembers_is_bounded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(engine_module, "MAX_LOGGED_REFUSALS", 2)
        events = _warnings(monkeypatch)
        answers = {name: _caps(name) for name in ("a", "b", "c")}
        current = ["a"]
        engine = DecisionEngine(lambda _ctx: answers[current[0]], state_dir=tmp_path / "state")
        for answer in ("a", "b", "c", "a", "c"):
            current[0] = answer
            engine.check(_request())
        assert len(_said_not_applied(events)) == 4
        assert len(engine._notice._said) == 2


class TestTheRefusalIsLoggedAgain:
    """The refusal's error line is remembered until a call's policy, read, sets none of the
    refused settings: refused, allowed, refused again logs twice."""

    def test_refused_allowed_refused_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = _policy_file(tmp_path, PLAIN)
        engine = DecisionEngine(PolicyFile(path, check_interval=0), state_dir=tmp_path / "state")
        events = _errors(monkeypatch)
        decided = []
        for text in (WITH_DATA_FLOW, PLAIN, WITH_DATA_FLOW):
            _rewrite(path, text)
            decided += [engine.check(_request()).decision for _ in range(3)]
        assert decided == ["deny"] * 3 + ["allow"] * 3 + ["deny"] * 3
        assert _logged_refusals(events) == 2

    def test_a_failing_resolver_clears_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = _flow()
        # One answer per resolver call, one call per check: refused, then a failed read
        # (the call's own check refuses it as a failed resolver, from the same answer), then
        # refused again.
        answers: list[SecurityPolicy | None] = [policy, None, policy]

        def flaky(_ctx: Any) -> SecurityPolicy:
            answer = answers.pop(0)
            if answer is None:
                raise RuntimeError("policy service timeout")
            return answer

        engine = DecisionEngine(flaky, config=AirlockConfig(), state_dir=tmp_path / "state")
        events = _errors(monkeypatch)
        rules = [engine.check(_request()).rule_id for _ in range(3)]
        assert rules == ["door_policy_unapplied", "policy_resolver_error", "door_policy_unapplied"]
        assert answers == []
        assert _logged_refusals(events) == 1


class TestTheRefusalNamesThePolicy:
    """The ``door_policy_unapplied`` verdict and its audit record carry the policy digest."""

    def test_verdict_and_record(self, tmp_path: Path) -> None:
        policy = _flow()
        engine = DecisionEngine(policy, state_dir=tmp_path / "state", refuse_at_start=False)
        refused = engine.check(_request())
        assert refused.rule_id == "door_policy_unapplied"
        assert refused.policy_digest == policy._compute_policy_digest()
        (record,) = _audit(tmp_path)
        assert record["policy_digest"] == refused.policy_digest

    def test_a_record_without_one_has_no_key(self, tmp_path: Path) -> None:
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path / "state")
        refused = engine.check({**_request(), "arguments": {"to": 1}})
        assert refused.decision == "deny"
        assert all("policy_digest" not in record for record in _audit(tmp_path))


class TestTheRedTeamSarifInvocation:
    """The invocation carries the run's exit status, and ``executionSuccessful`` says
    whether the run was complete."""

    @pytest.mark.parametrize(
        ("fields", "exit_code", "complete"),
        [
            pytest.param({"allowed_tools": ["other"]}, 0, True, id="refused"),
            pytest.param({"allowed_tools": ["*"]}, 1, True, id="gaps"),
            pytest.param(
                {"allowed_tools": ["*"], "rate_limits": {"send_email": "1/hour"}},
                2,
                False,
                id="incomplete",
            ),
        ],
    )
    def test_exit_code_and_completeness(
        self, fields: dict[str, Any], exit_code: int, complete: bool
    ) -> None:
        from agent_airlock.red_team import red_team, to_sarif

        report = red_team(
            [{"name": "send_email", "inputSchema": SCHEMA}], policy=SecurityPolicy(**fields)
        )
        assert report.exit_code == exit_code
        (invocation,) = to_sarif(report, version="0", source="t.json")["runs"][0]["invocations"]
        assert invocation["exitCode"] == exit_code
        assert invocation["executionSuccessful"] is complete
