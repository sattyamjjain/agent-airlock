"""A refusal a door makes outside the ``@Airlock`` proxy halts the call's run as one the
proxy makes does: under a ``RunGuard`` whose ``halt_on`` names its block reason, or whose
``irreversible_tools`` names the tool (``core.refusal_halt_reason``)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.doors.stdio_proxy import PinFile, StdioProxy
from agent_airlock.run_guard import RunGuard

POST = {
    "type": "object",
    "properties": {"url": {"type": "string", "x-airlock": {"allow_hosts": ["api.example.com"]}}},
    "required": ["url"],
    "additionalProperties": False,
}
READ = {"type": "object", "properties": {"x": {"type": "string"}}}
GUARDED = SecurityPolicy(
    allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=["http_post", "mcp__srv__wipe"])
)


def _engine(tmp_path: Path, policy: SecurityPolicy = GUARDED) -> DecisionEngine:
    return DecisionEngine(policy, agent_id="svc", state_dir=tmp_path / "state")


def _says(
    engine: DecisionEngine,
    tool: str,
    schema: dict[str, Any],
    arguments: dict[str, Any],
    session: str | None = "s1",
) -> str:
    context = {"session_id": session} if session else {}
    verdict = engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": tool, "input_schema": schema},
            "arguments": arguments,
            "context": context,
        }
    )
    return "allow" if verdict.decision == "allow" else str(verdict.rule_id)


class TestARefusalInCheck:
    @pytest.mark.parametrize(
        ("schema", "arguments", "rule"),
        [
            (POST, {"url": "https://evil.example.net/x"}, "x-airlock"),
            (
                {"type": "object", "properties": {"my-key": {"type": "string"}}},
                {"my-key": 5},
                "validation_error",
            ),
            (POST, {"url": "https://api.example.com/x", "n": 2**53 + 1}, "number_reading"),
            (
                {"type": "object", "properties": {"url": {"$ref": "#/$defs/missing"}}},
                {"url": "https://api.example.com/x"},
                "contract",
            ),
            (
                {**POST, "enum": [{"url": "https://api.example.com/a"}]},
                {"url": "https://api.example.com/b"},
                "contract",
            ),
        ],
        ids=["limit", "extras", "unreadable", "schema", "listed"],
    )
    def test_of_an_irreversible_tool_halts_the_session(
        self, tmp_path: Path, schema: dict[str, Any], arguments: dict[str, Any], rule: str
    ) -> None:
        engine = _engine(tmp_path)
        refused = _says(engine, "http_post", schema, arguments)
        assert refused != "allow"
        assert _says(engine, "read", READ, {"x": "v"}) == "run_halted"
        assert _says(engine, "read", READ, {"x": "v"}, session="s2") == "allow"

    def test_of_another_tool_does_not(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _says(engine, "fetch", POST, {"url": "https://evil.example.net/x"}) == "x-airlock"
        assert _says(engine, "read", READ, {"x": "v"}) == "allow"

    def test_a_check_that_failed_halts_under_the_default_halt_on(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _engine(
            tmp_path, SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(detect_loops=False))
        )

        def broken(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("boom")

        with monkeypatch.context() as patched:
            patched.setattr(engine, "_run", broken)
            assert _says(engine, "read", READ, {"x": "v"}) == "door_error"
        assert _says(engine, "read", READ, {"x": "v"}) == "run_halted"

    def test_with_no_session_nothing_is_kept(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _says(engine, "http_post", POST, {"url": "https://evil.net"}, session=None) != (
            "allow"
        )
        assert len(engine._runs) == 0

    def test_a_refusal_that_does_not_halt_opens_no_run(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _says(engine, "fetch", POST, {"url": "https://evil.example.net/x"}) == "x-airlock"
        assert len(engine._runs) == 0


class _StandInAuth:
    """LiteLLM's ``UserAPIKeyAuth`` where LiteLLM is not installed: the fields the guardrail
    reads, each None (or False) unless given."""

    def __init__(self, **fields: Any) -> None:
        for name in ("api_key", "token", "user_id", "team_id", "user_email", "jwt_claims"):
            setattr(self, name, fields.pop(name, None))
        self.is_session_token = fields.pop("is_session_token", False)
        self.via_virtual_key = False
        self.authenticated_by_custom_auth = False
        for name, value in fields.items():
            setattr(self, name, value)


def _litellm(engine: DecisionEngine, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The LiteLLM guardrail on ``engine``, with LiteLLM's refusal class and its
    ``UserAPIKeyAuth`` stood in for when LiteLLM is not installed (the guardrail's own logic
    is what is checked here)."""
    import importlib.util
    import sys
    import types

    from agent_airlock.integrations.litellm_guardrail import AirlockGuardrail

    if "litellm" not in sys.modules and importlib.util.find_spec("litellm") is None:

        class GuardrailRaisedException(Exception):
            def __init__(self, guardrail_name: Any = None, message: str = "", **_: Any) -> None:
                super().__init__(message)

        exceptions = types.ModuleType("litellm.exceptions")
        exceptions.GuardrailRaisedException = GuardrailRaisedException  # type: ignore[attr-defined]
        proxy_types = types.ModuleType("litellm.proxy._types")
        proxy_types.UserAPIKeyAuth = _StandInAuth  # type: ignore[attr-defined]
        proxy = types.ModuleType("litellm.proxy")
        proxy._types = proxy_types  # type: ignore[attr-defined]
        package = types.ModuleType("litellm")
        package.exceptions = exceptions  # type: ignore[attr-defined]
        package.proxy = proxy  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "litellm", package)
        monkeypatch.setitem(sys.modules, "litellm.exceptions", exceptions)
        monkeypatch.setitem(sys.modules, "litellm.proxy", proxy)
        monkeypatch.setitem(sys.modules, "litellm.proxy._types", proxy_types)
    guardrail = AirlockGuardrail.__new__(AirlockGuardrail)
    guardrail.airlock_engine = engine
    guardrail.guardrail_name = "airlock"
    return guardrail


def _caller(key: str | None = None, *, issued: bool = True, **fields: Any) -> Any:
    """The ``UserAPIKeyAuth`` LiteLLM hands the hook (LiteLLM's own class when installed;
    call :func:`_litellm` first otherwise). ``key`` is the caller's ``api_key``; ``issued``
    marks it a key LiteLLM issued, ``via_virtual_key``, which LiteLLM sets after building
    the object, as its virtual-key path does."""
    import importlib

    auth_class = importlib.import_module("litellm.proxy._types").UserAPIKeyAuth
    auth = auth_class(api_key=key or None, **fields)
    if key and issued:
        auth.via_virtual_key = True
    return auth


def _key_tenant(key: str) -> str:
    """The tenant the guardrail keeps a LiteLLM-issued key's calls under."""
    from agent_airlock.integrations.litellm_guardrail import _tenant

    tenant = _tenant(_caller(key))
    assert tenant is not None and tenant.startswith("litellm-key:")
    return tenant


def _through_litellm(
    guardrail: Any,
    tool: str,
    schema: Any,
    arguments: Any,
    key: str,
    headers: dict[str, str] | None = None,
    *,
    data: dict[str, Any] | None = None,
) -> str:
    """One call through the guardrail, as LiteLLM's MCP ``tools/call`` path hands it over:
    the caller on the hook's ``user_api_key_dict`` (a key LiteLLM issued, or none when
    ``key`` is empty), the request's headers (credentials taken out) under ``metadata``,
    and ``data``'s entries added to the call's data."""
    import asyncio

    call = {
        "mcp_tool_name": tool,
        "mcp_arguments": arguments,
        "mcp_input_schema": schema,
        "metadata": {"headers": headers or {}},
        **(data or {}),
    }
    try:
        asyncio.run(guardrail.async_pre_call_hook(_caller(key), None, call, "call_mcp_tool"))
    except Exception as exc:  # noqa: BLE001 - LiteLLM's refusal
        return str(exc)
    return "allow"


class TestARefusalOfTheGatewaysOwn:
    GUARDED = SecurityPolicy(
        allowed_tools=["transfer", "read"], run_guard=RunGuard(irreversible_tools=["transfer"])
    )

    @pytest.mark.parametrize(
        ("schema", "arguments"),
        [(READ, ["x"]), ({"type": "object", "properties": {}}, {"x": "v"})],
        ids=["litellm_check_failed", "litellm_all_arguments_stripped"],
    )
    def test_litellms_halts_the_sessions_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, schema: Any, arguments: Any
    ) -> None:
        engine = DecisionEngine(self.GUARDED, agent_id="litellm", state_dir=tmp_path / "s")
        guardrail = _litellm(engine, monkeypatch)
        one = {"mcp-session-id": "S1"}
        assert "AIRLOCK_BLOCK" in _through_litellm(
            guardrail, "transfer", schema, arguments, "k" * 40, one
        )
        assert "halted" in _through_litellm(guardrail, "read", READ, {"x": "v"}, "k" * 40, one)
        assert engine._runs.run(_key_tenant("k" * 40), "S1").halted
        other = {"mcp-session-id": "S2"}
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, "k" * 40, other) == "allow"
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, "k" * 40) == "allow"

    def test_litellms_refusal_in_a_call_naming_no_session_halts_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = DecisionEngine(self.GUARDED, agent_id="litellm", state_dir=tmp_path / "s")
        guardrail = _litellm(engine, monkeypatch)
        assert "AIRLOCK_BLOCK" in _through_litellm(guardrail, "transfer", READ, ["x"], "k" * 40)
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, "k" * 40) == "allow"
        assert len(engine._runs) == 0  # the key names no run the engine keeps

    @pytest.mark.parametrize(
        ("schema", "arguments", "halted"),
        [(READ, ["x"], True), ({"type": "object", "properties": {}}, {"x": "v"}, False)],
        ids=["litellm_check_failed", "litellm_all_arguments_stripped"],
    )
    def test_litellms_definite_refusal_halts_nothing_by_default(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        schema: Any,
        arguments: Any,
        halted: bool,
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(detect_loops=False))
        engine = DecisionEngine(policy, agent_id="litellm", state_dir=tmp_path / "s")
        guardrail = _litellm(engine, monkeypatch)
        session = {"x-litellm-session-id": "S1"}
        refused = _through_litellm(guardrail, "send", schema, arguments, "k" * 40, session)
        assert "AIRLOCK_BLOCK" in refused
        assert engine._runs.run(_key_tenant("k" * 40), "S1").halted is halted

    def test_the_hook_doors_failed_check_halts_the_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors.hosts import _base

        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard()))
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": "/w/a.txt"},
            "session_id": "S",
            "cwd": "/w",
        }

        def broken(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("boom")

        with monkeypatch.context() as patched:
            patched.setattr(_base, "hook_verdict", broken)
            assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 2
        assert engine._runs.run("svc", "S").halted


class TestAStandardsDoorsRefusal:
    """The AuthZEN and OWASP ACS routes' own refusals halt the session's run as the hook
    doors' do."""

    WIPE = SecurityPolicy(
        allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=["wipe"], detect_loops=False)
    )

    @staticmethod
    def _authzen(
        engine: DecisionEngine,
        tool: str,
        arguments: dict[str, Any],
        *,
        schema: dict[str, Any] | None = None,
        action: str = "tools/call",
        session: str | None = "s1",
    ) -> str:
        from agent_airlock.doors.standards import authzen_evaluation

        context: dict[str, Any] = {"arguments": arguments}
        if session is not None:
            context["session_id"] = session
        _, answer = authzen_evaluation(
            engine,
            {
                "subject": {"type": "agent", "id": "a"},
                "action": {"name": action},
                "resource": {
                    "type": "tool",
                    "id": tool,
                    "properties": {"input_schema": schema} if schema else {},
                },
                "context": context,
            },
            "p",
        )
        airlock = answer["context"].get("airlock") or {}
        return "allow" if answer["decision"] else str(airlock.get("rule_id") or "refused")

    def _engine(self, tmp_path: Path, policy: SecurityPolicy | None = None) -> DecisionEngine:
        return DecisionEngine(
            policy or self.WIPE, state_dir=tmp_path / "state", defer_to_host=False
        )

    def test_authzens_pin_pending_of_an_irreversible_tool_halts_the_session(
        self, tmp_path: Path
    ) -> None:
        engine = self._engine(tmp_path)
        assert self._authzen(engine, "wipe", {"x": "1"}) == "allow"  # pins the shape
        assert self._authzen(engine, "wipe", {"y": "1"}) == "pin_pending"
        assert self._authzen(engine, "read", {"x": "1"}, schema=READ) == "run_halted"
        assert self._authzen(engine, "read", {"x": "1"}, schema=READ, session="s2") == "allow"

    def test_acss_pin_pending_of_an_irreversible_tool_halts_the_session(
        self, tmp_path: Path
    ) -> None:
        from agent_airlock.doors.standards import acs_guardian

        engine = self._engine(tmp_path)

        def acs(tool: str, arguments: dict[str, Any], request: int) -> str:
            params = {
                "acs_version": "0.1.0",
                "request_id": f"r{request}",
                "metadata": {"session_id": "s3", "agent_id": "a"},
                "payload": {
                    "tool": {"name": tool},
                    "arguments": {key: {"value": value} for key, value in arguments.items()},
                },
            }
            document = {"jsonrpc": "2.0", "id": request, "method": "steps/toolCallRequest"}
            _, answer = acs_guardian(engine, {**document, "params": params}, "p")
            return str(answer["result"]["decision"])

        assert acs("wipe", {"x": "1"}, 1) == "allow"
        assert acs("wipe", {"y": "1"}, 2) == "deny"
        assert acs("read", {"x": "1"}, 3) == "deny"
        assert engine._runs.run("p", "s3").halted

    def test_a_check_that_failed_halts_under_the_default_halt_on(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors import standards

        engine = self._engine(
            tmp_path, SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(detect_loops=False))
        )

        def broken(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("boom")

        with monkeypatch.context() as patched:
            patched.setattr(standards, "_engine_check", broken)
            assert self._authzen(engine, "read", {"x": "1"}, schema=READ) == "standard_check_failed"
        assert self._authzen(engine, "read", {"x": "1"}, schema=READ) == "run_halted"

    @pytest.mark.parametrize(("tool", "halted"), [("wipe", True), ("read", False)])
    def test_an_action_airlock_does_not_decide_halts_only_an_irreversible_tool(
        self, tmp_path: Path, tool: str, halted: bool
    ) -> None:
        engine = self._engine(tmp_path)
        assert self._authzen(engine, tool, {"x": "1"}, action="tools/list") == "refused"
        assert engine._runs.run("p", "s1").halted is halted

    def test_a_refusal_naming_no_session_halts_nothing(self, tmp_path: Path) -> None:
        engine = self._engine(tmp_path)
        # Pinned, and refused by the run guard: the call belongs to no run.
        assert self._authzen(engine, "wipe", {"x": "1"}, session=None) == "policy_violation"
        assert self._authzen(engine, "wipe", {"y": "1"}, session=None) == "pin_pending"
        assert len(engine._runs) == 0


class TestARefusalBeforeCheck:
    def test_a_hooks_pin_mismatch_halts_the_session(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        claude = HOSTS["claude-code"]

        def hook(tool: str, tool_input: dict[str, Any]) -> int:
            payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": tool_input,
                "session_id": "S",
                "tool_use_id": "t",
            }
            return decide_hook(engine, claude, payload).exit_code

        assert hook("mcp__srv__wipe", {"path": "a"}) == 0  # pins the shape
        assert hook("mcp__srv__lookup", {"city": "Pune"}) == 0
        assert hook("mcp__srv__wipe", {"path": "a", "force": True}) == 2  # door_pin_mismatch
        assert hook("mcp__srv__lookup", {"city": "Pune"}) == 2  # the run is halted

    @staticmethod
    def _proxy(tmp_path: Path, guard: RunGuard) -> Any:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], run_guard=guard),
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            state_dir=tmp_path / "state",
            defer_to_host=False,
        )
        proxy = StdioProxy(engine, pin_file=PinFile(tmp_path / "pins.json"))
        ids = iter(range(10, 40))

        def call(name: str, arguments: Any = None) -> list[bytes]:
            message = {
                "jsonrpc": "2.0",
                "id": next(ids),
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {"city": "Pune"}},
            }
            sent, _ = proxy.from_client(json.dumps(message).encode() + b"\n")
            return sent

        listing = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        proxy.from_client(json.dumps(listing).encode() + b"\n")
        app_only = {"name": "panel", "inputSchema": READ, "_meta": {"ui": {"visibility": ["app"]}}}
        tools = [{"name": "lookup", "inputSchema": READ}, app_only]
        reply = {"jsonrpc": "2.0", "id": 2, "result": {"tools": tools}}
        proxy.from_server(json.dumps(reply).encode() + b"\n")
        return call

    def test_the_stdio_proxys_unreadable_arguments_halt_the_connections_run(
        self, tmp_path: Path
    ) -> None:
        call = self._proxy(tmp_path, RunGuard(detect_loops=False))
        assert call("lookup") != []
        assert call("lookup", ["Pune"]) == []  # unreadable_arguments: undecided, in halt_on
        assert call("lookup") == []

    @pytest.mark.parametrize("refused", ["unlisted", "panel"], ids=["unknown_tool", "app_only"])
    def test_the_stdio_proxys_definite_refusal_halts_nothing_by_default(
        self, tmp_path: Path, refused: str
    ) -> None:
        call = self._proxy(tmp_path, RunGuard(detect_loops=False))
        assert call(refused) == []
        assert call("lookup") != []
        records = list(iter_audit_records(tmp_path / "audit.jsonl"))
        assert [r["block_reason"] for r in records if r.get("blocked")] == ["policy_indeterminate"]

    def test_the_stdio_proxys_unknown_irreversible_tool_halts_the_run(self, tmp_path: Path) -> None:
        call = self._proxy(tmp_path, RunGuard(detect_loops=False, irreversible_tools=["wipe*"]))
        assert call("wipe_all") == []
        assert call("lookup") == []

    @pytest.mark.parametrize(
        ("guard", "halted"),
        [
            (RunGuard(detect_loops=False), False),
            (RunGuard(detect_loops=False, irreversible_tools=["apply_patch"]), True),
        ],
        ids=["default_halt_on", "irreversible"],
    )
    def test_a_hooks_derived_argument_halts_only_an_irreversible_tool(
        self, tmp_path: Path, guard: RunGuard, halted: bool
    ) -> None:
        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], run_guard=guard))
        patch = "*** Begin Patch\n*** Add File: /w/a.txt\n+x\n*** End Patch"
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "apply_patch",
            "tool_input": {"command": patch, "files": ["/w/b.txt"]},
            "session_id": "S",
            "cwd": "/w",
        }
        assert decide_hook(engine, HOSTS["codex"], payload).exit_code == 2
        assert engine._runs.run("svc", "S").halted is halted

    def test_a_session_less_refusal_halts_nothing(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        engine.halt_on_refusal("http_post", "validation_error")
        assert len(engine._runs) == 0
        engine.halt_on_refusal("http_post", "validation_error", session_id="s1")
        assert _says(engine, "read", READ, {"x": "v"}) == "run_halted"


def _by_metadata(name: str, value: str, halting: SecurityPolicy) -> Any:
    """A resolver that answers ``halting`` only when the call's metadata carries ``name``
    set to ``value``, as a resolver keyed on a tenant's tag does."""
    from agent_airlock.context import get_current_context

    def resolve(context: Any = None) -> SecurityPolicy:
        context = context if context is not None else get_current_context()
        metadata = getattr(context, "metadata", None) or {}
        return halting if metadata.get(name) == value else SecurityPolicy(allowed_tools=["*"])

    return resolve


class TestAHaltAsksTheResolverAsTheCallDid:
    """A refusal made outside ``check()`` halts the run under the policy the call was
    decided by: the resolver is asked with the request's metadata and the host's context,
    as ``check()`` asks it, not with the identity alone."""

    WIPE = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=["wipe"]))

    def test_the_gates_own_refusal(self) -> None:
        from agent_airlock import AirlockContext
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        gate = ToolCallGate(_by_metadata("tenant", "acme", self.WIPE), host="t", agent_id="a")
        with AirlockContext(agent_id="a", metadata={"tenant": "acme"}) as run:
            assert gate.check("wipe", None, {"x": "1"}).rule_id == "adapter_error"
            assert run.halted

    def test_a_context_of_another_agent_lends_its_metadata(self) -> None:
        from agent_airlock import AirlockContext
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        gate = ToolCallGate(_by_metadata("tenant", "acme", self.WIPE), host="t", agent_id="a")
        with AirlockContext(agent_id="other", metadata={"tenant": "acme"}):
            refused = gate.check("wipe", None, {"x": "1"}, session_id="S1")
        assert refused.rule_id == "adapter_error"
        assert gate.engine._runs.run("a", "S1").halted  # the engine's run, not the context

    def test_a_person_refusal_the_gate_records(self) -> None:
        from agent_airlock import AirlockContext
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        gate = ToolCallGate(_by_metadata("tenant", "acme", self.WIPE), host="t", agent_id="a")
        with AirlockContext(agent_id="a", metadata={"tenant": "acme"}) as run:
            gate.record(
                "wipe",
                blocked=True,
                reason="a person refused",
                block_reason="escalation_denied",
                rule_id="person_refused",
                session_id=None,
            )
            assert run.halted

    def test_the_hook_doors_own_refusal(self, tmp_path: Path) -> None:
        from agent_airlock.filesystem import FilesystemPolicy

        halting = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=["Write"])
        )
        engine = DecisionEngine(
            _by_metadata("door", "claude-code", halting),
            state_dir=tmp_path,
            config=AirlockConfig(
                filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path.resolve()])
            ),
        )
        host = HOSTS["claude-code"]
        adapter = host() if callable(host) else host

        def hook(tool: str, tool_input: dict[str, Any], **extra: Any) -> Any:
            payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": tool_input,
                "tool_use_id": f"tu-{tool}",
                "session_id": "S1",
                **extra,
            }
            return decide_hook(engine, adapter, payload, principal="tok")

        refused = hook("Write", {"file_path": "notes.txt", "content": "x"})  # no cwd
        assert "AIRLOCK_BLOCK" in (refused.stdout + refused.stderr)
        assert engine._runs.run("tok", "S1").halted

    def test_a_standards_routes_own_refusal(self, tmp_path: Path) -> None:
        from agent_airlock.doors.standards import authzen_evaluation

        engine = DecisionEngine(
            _by_metadata("authzen_subject", {"type": "agent", "id": "alice"}, self.WIPE),  # type: ignore[arg-type]
            state_dir=tmp_path,
        ).without_deferral()

        def ask(arguments: dict[str, Any]) -> bool:
            _, answer = authzen_evaluation(
                engine,
                {
                    "subject": {"type": "agent", "id": "alice"},
                    "action": {"name": "tools/call"},
                    "resource": {"type": "tool", "id": "wipe", "properties": {}},
                    "context": {"arguments": arguments, "session_id": "S1"},
                },
                "p",
            )
            return bool(answer["decision"])

        assert ask({"x": "1"})  # pins the shape
        assert not ask({"y": "1"})  # pin_pending: the route's own refusal
        assert engine._runs.run("p", "S1").halted

    def test_litellms_own_refusal(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import asyncio

        engine = DecisionEngine(
            _by_metadata("litellm_user_id", "u1", self.WIPE), agent_id="litellm", state_dir=tmp_path
        )
        from agent_airlock.integrations.litellm_guardrail import _tenant

        guardrail = _litellm(engine, monkeypatch)
        caller = _caller("k" * 40, user_id="u1")
        data = {
            "mcp_tool_name": "wipe",
            "mcp_arguments": ["not", "an", "object"],
            "mcp_input_schema": READ,
            "user_api_key_user_id": "u1",
            "metadata": {"headers": {"mcp-session-id": "S1"}},
        }
        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            asyncio.run(guardrail.async_pre_call_hook(caller, None, data, "call_mcp_tool"))
        assert engine._runs.run(str(_tenant(caller)), "S1").halted
