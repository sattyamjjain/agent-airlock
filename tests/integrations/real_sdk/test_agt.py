"""AirlockPolicyBackend through the Agent Governance Toolkit's own evaluator (1.4.0).

Every decision here is made by ``agent_os.policies.PolicyEvaluator.evaluate`` with the
backend registered through ``add_backend()``, as the toolkit's tutorial 08 registers one.
``TestThroughAToolkitKernel`` asks through a kernel's ``pre_execute``, and pins what the
toolkit's own CrewAI and OpenAI Agents kernels hand the evaluator on their own. Read against
agent-governance-toolkit-core 5.0.0. CI's ``integrations`` job installs ``.[agt]`` and
fails on a skip.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("agent_os.policies")

from agent_os.integrations.crewai_adapter import CrewAIKernel  # noqa: E402
from agent_os.policies import PolicyEvaluator  # noqa: E402
from agent_os.policies.backends import BackendDecision, ExternalPolicyBackend  # noqa: E402
from agent_os.policies.schema import (  # noqa: E402
    PolicyAction,
    PolicyCondition,
    PolicyDefaults,
    PolicyDocument,
    PolicyOperator,
    PolicyRule,
)

from agent_airlock import (  # noqa: E402
    AirlockConfig,
    AirlockContext,
    SecurityPolicy,
    UnknownArgsMode,
)
from agent_airlock.argument_secret_guard import ArgumentSecretGuard  # noqa: E402
from agent_airlock.audit_summary import iter_audit_records  # noqa: E402
from agent_airlock.integrations.agt import AirlockPolicyBackend  # noqa: E402
from agent_airlock.oversight import (  # noqa: E402
    OversightRequest,
    OversightResponse,
    OversightVerdict,
)

READ_FILE = {
    "type": "object",
    "properties": {"path": {"type": "string", "maxLength": 200}},
    "required": ["path"],
}


TRANSFER = {
    "type": "object",
    "properties": {
        "account": {"type": "string"},
        "amount": {"type": "integer", "exclusiveMinimum": 0},
    },
    "required": ["account", "amount"],
}
CONTRACTS: dict[str, Any] = {"transfer": TRANSFER, "read_file": READ_FILE}
GOOD = {"account": "acct-1", "amount": 100}


def _config(tmp_path: Path, **kwargs: Any) -> AirlockConfig:
    return AirlockConfig(audit_log_path=tmp_path / "audit.jsonl", **kwargs)


def _backend(
    tmp_path: Path, policy: SecurityPolicy | None = None, **config: Any
) -> AirlockPolicyBackend:
    return AirlockPolicyBackend(
        policy or SecurityPolicy(allowed_tools=["transfer", "read_file"]),
        CONTRACTS,
        config=_config(tmp_path, **config),
    )


def _evaluator(*backends: Any, policies: list[PolicyDocument] | None = None) -> PolicyEvaluator:
    evaluator = PolicyEvaluator(policies=policies)
    for backend in backends:
        evaluator.add_backend(backend)
    return evaluator


def _call(tool: Any, tool_args: Any, **extra: Any) -> dict[str, Any]:
    """The context the toolkit's own integrations build (``_build_cedar_context``)."""
    return {
        "agent_id": "did:mesh:test",
        "action_type": "tool_call",
        "tool_name": tool,
        "tool_args": tool_args,
        **extra,
    }


def _rule(tool: str, action: PolicyAction, name: str = "by-name") -> PolicyDocument:
    condition = PolicyCondition(field="tool_name", operator=PolicyOperator.EQ, value=tool)
    return PolicyDocument(
        name="yaml", rules=[PolicyRule(name=name, condition=condition, action=action)]
    )


class _Counting:
    """Counts how often the evaluator asks the backend it wraps."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.asked = 0

    @property
    def name(self) -> str:
        return str(self.inner.name)

    def evaluate(self, context: dict[str, Any]) -> Any:
        self.asked += 1
        return self.inner.evaluate(context)


class _AllowEverything:
    name = "allow-everything"

    def evaluate(self, context: dict[str, Any]) -> BackendDecision:  # noqa: ARG002
        return BackendDecision(allowed=True, action="allow", reason="allowed", backend=self.name)


def _blocked(tmp_path: Path) -> list[dict[str, Any]]:
    return [r for r in iter_audit_records(tmp_path / "audit.jsonl") if r.get("blocked")]


class TestTheProtocol:
    def test_it_is_an_external_policy_backend(self, tmp_path: Path) -> None:
        backend = _backend(tmp_path)
        assert isinstance(backend, ExternalPolicyBackend)
        assert backend.name == "airlock"
        assert isinstance(backend.evaluate(_call("transfer", GOOD)), BackendDecision)

    def test_an_allowed_call_is_admitted(self, tmp_path: Path) -> None:
        decision = _evaluator(_backend(tmp_path)).evaluate(_call("transfer", GOOD))
        assert decision.allowed is True and decision.action == "allow"
        assert decision.audit_entry["policy"] == "external:airlock"
        assert decision.audit_entry["backend"] == "airlock"
        assert not _blocked(tmp_path)

    def test_a_json_schema_contract_admits_its_call(self, tmp_path: Path) -> None:
        call = _call("read_file", {"path": "reports/q3.txt"})
        assert _evaluator(_backend(tmp_path)).evaluate(call).allowed is True

    def test_the_tutorials_arguments_key_is_read_too(self, tmp_path: Path) -> None:
        evaluator = _evaluator(_backend(tmp_path))
        assert evaluator.evaluate({"tool_name": "transfer", "arguments": GOOD}).allowed is True
        bad = {"tool_name": "transfer", "arguments": {**GOOD, "amount": "100"}}
        assert evaluator.evaluate(bad).allowed is False


class TestEachRefusalIsADeny:
    def test_a_ghost_argument_is_denied_under_block(self, tmp_path: Path) -> None:
        backend = _backend(tmp_path, unknown_args=UnknownArgsMode.BLOCK)
        decision = _evaluator(backend).evaluate(_call("transfer", {**GOOD, "force": True}))
        assert decision.allowed is False and decision.action == "deny"
        assert "AIRLOCK_BLOCK" in decision.reason and "force" in decision.reason
        (record,) = _blocked(tmp_path)
        assert record["tool_name"] == "transfer"

    def test_a_ghost_argument_the_checks_would_strip_is_denied(self, tmp_path: Path) -> None:
        """The default ``unknown_args`` strips it, and the host would still send it: the
        toolkit hands a backend's changed arguments to no one, so the call is refused."""
        backend = _backend(tmp_path)
        decision = _evaluator(backend).evaluate(_call("transfer", {**GOOD, "force": True}))
        assert decision.allowed is False
        assert "would change" in decision.reason
        (record,) = _blocked(tmp_path)
        assert record["rule_id"] == "agt_arguments_changed"
        # The engine's own record of the check comes first, not blocked: the docs say so.
        records = list(iter_audit_records(tmp_path / "audit.jsonl"))
        assert [r["blocked"] for r in records] == [False, True]

    def test_a_wrong_type_is_denied(self, tmp_path: Path) -> None:
        decision = _evaluator(_backend(tmp_path)).evaluate(
            _call("transfer", {**GOOD, "amount": "100"})
        )
        assert decision.allowed is False and "AIRLOCK_BLOCK" in decision.reason

    def test_a_value_outside_the_bound_is_denied(self, tmp_path: Path) -> None:
        decision = _evaluator(_backend(tmp_path)).evaluate(
            _call("transfer", {**GOOD, "amount": -1})
        )
        assert decision.allowed is False and "AIRLOCK_BLOCK" in decision.reason

    def test_a_tool_outside_the_policy_allowlist_is_denied(self, tmp_path: Path) -> None:
        backend = _backend(tmp_path, SecurityPolicy(allowed_tools=["read_file"]))
        decision = _evaluator(backend).evaluate(_call("transfer", GOOD))
        assert decision.allowed is False and "transfer" in decision.reason
        (record,) = _blocked(tmp_path)
        assert record["block_reason"] == "policy_violation"

    def test_a_tool_with_no_contract_is_denied(self, tmp_path: Path) -> None:
        backend = _backend(tmp_path, SecurityPolicy(allowed_tools=["*"]))
        decision = _evaluator(backend).evaluate(_call("delete_path", {"path": "x"}))
        assert decision.allowed is False and "no argument contract" in decision.reason
        (record,) = _blocked(tmp_path)
        assert record["tool_name"] == "delete_path" and record["rule_id"] == "agt_no_contract"

    def test_a_guard_refuses(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard(mode="block")
        )
        decision = _evaluator(_backend(tmp_path, policy)).evaluate(
            _call("transfer", {**GOOD, "account": "mail bob@example.com"})
        )
        assert decision.allowed is False and "AIRLOCK_BLOCK" in decision.reason
        assert "bob@example.com" not in decision.reason

    def test_a_guard_that_would_mask_the_value_is_denied(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard(mode="mask")
        )
        decision = _evaluator(_backend(tmp_path, policy)).evaluate(
            _call("transfer", {**GOOD, "account": "mail bob@example.com"})
        )
        assert decision.allowed is False and "would change" in decision.reason

    def test_an_escalation_with_no_approver_is_denied(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"transfer": "moves money"})
        decision = _evaluator(_backend(tmp_path, policy)).evaluate(_call("transfer", GOOD))
        assert decision.allowed is False and decision.action == "deny"
        assert "no approver" in decision.reason.lower()

    def test_an_ask_verdict_is_a_deny(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The engine is built never to answer ask here; if it ever did, no person would
        be asked, so the backend denies it rather than read it as an allow."""
        from agent_airlock.doors.schema import Verdict

        backend = _backend(tmp_path)
        ask = Verdict(request_id="r", decision="ask", reason="asks", input_digest="d")
        monkeypatch.setattr(backend._gate, "check", lambda *_, **__: ask)
        decision = _evaluator(backend).evaluate(_call("transfer", GOOD))
        assert decision.allowed is False and decision.action == "deny"

    def test_an_escalation_its_approver_grants_is_admitted(self, tmp_path: Path) -> None:
        asked: list[str] = []

        def approver(request: OversightRequest) -> OversightResponse:
            asked.append(request.tool_name)
            return OversightResponse(
                request_id=request.request_id, verdict=OversightVerdict.GRANT, approver="alice"
            )

        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"transfer": "moves money"}, approver=approver
        )
        decision = _evaluator(_backend(tmp_path, policy)).evaluate(_call("transfer", GOOD))
        assert decision.allowed is True and asked == ["transfer"]

    def test_a_call_the_engine_did_not_admit_is_audited(self, tmp_path: Path) -> None:
        """An effect guard replays a framework call id it has seen: the engine's proxy never
        runs, no gate refuses, and the engine answers ``door_not_admitted``."""
        from agent_airlock.context import tool_call_scope
        from agent_airlock.effect_guard import EffectGuard

        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        evaluator = _evaluator(_backend(tmp_path, policy))
        decisions = []
        for _ in range(2):
            with tool_call_scope("call-1"):
                decisions.append(evaluator.evaluate(_call("read_file", {"path": "a.txt"})))
        assert [d.allowed for d in decisions] == [True, False]
        (record,) = _blocked(tmp_path)
        assert record["rule_id"] == "door_not_admitted"

    def test_shadow_mode_admits_and_says_what_would_have_refused(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["other"], enforcement="shadow")
        decision = _evaluator(_backend(tmp_path, policy)).evaluate(_call("transfer", GOOD))
        assert decision.allowed is True
        assert "shadow mode" in decision.reason and "would have refused" in decision.reason

    def test_the_identity_comes_from_the_context_around_the_call(self, tmp_path: Path) -> None:
        """The toolkit context's ``agent_id`` is not read: a policy that needs an identity
        refuses until the ``AirlockContext`` around the evaluation names one."""
        policy = SecurityPolicy(allowed_tools=["*"], require_agent_id=True)
        evaluator = _evaluator(_backend(tmp_path, policy))
        assert evaluator.evaluate(_call("transfer", GOOD)).allowed is False
        with AirlockContext(agent_id="did:mesh:test"):
            assert evaluator.evaluate(_call("transfer", GOOD)).allowed is True


class TestTheAsyncEvaluator:
    """``AsyncPolicyEvaluator`` runs ``evaluate`` in an executor thread, which does not carry
    context variables: an ``AirlockContext`` around the ``await`` never reaches the check."""

    _CALL = {"tool_name": "read_file", "tool_args": {"path": "a.txt"}}

    def _decide(self, backend: AirlockPolicyBackend) -> Any:
        from agent_os.policies import AsyncPolicyEvaluator

        async def run() -> Any:
            with AirlockContext(agent_id="agent-7"):
                return await AsyncPolicyEvaluator(_evaluator(backend)).evaluate(self._CALL)

        return asyncio.run(run())

    def test_the_ambient_identity_is_lost_and_the_call_refused(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], require_agent_id=True)
        decision = self._decide(_backend(tmp_path, policy))
        assert decision.allowed is False

    def test_the_backends_own_identity_is_kept(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], require_agent_id=True)
        backend = AirlockPolicyBackend(
            policy, CONTRACTS, config=_config(tmp_path), agent_id="agent-7"
        )
        assert self._decide(backend).allowed is True


class TestWhatTheBackendCannotReadIsADeny:
    @pytest.mark.parametrize(
        "context",
        [
            {"tool_args": GOOD},
            _call("", GOOD),
            _call(7, GOOD),
            _call("transfer" + "x" * 300, GOOD),
            {"tool_name": "transfer"},
            _call("transfer", None),
            _call("transfer", ["acct-1", 100]),
            _call("transfer", GOOD, arguments={**GOOD, "amount": 5}),
            _call("transfer", {**GOOD, "amount": 1}, arguments={**GOOD, "amount": True}),
            _call("transfer", {**GOOD, "amount": 1}, arguments={**GOOD, "amount": 1.0}),
            _call("transfer", GOOD, action_type="node_execution"),
            _call("transfer", GOOD, action_type="invoke_agent"),
            _call("transfer", {**GOOD, "amount": float("nan")}),
        ],
        ids=[
            "no tool name",
            "empty tool name",
            "tool name not a string",
            "tool name over 256 characters",
            "no arguments",
            "arguments null",
            "arguments a list",
            "tool_args and arguments differ",
            "tool_args and arguments equal only to Python (1 and True)",
            "tool_args and arguments equal only to Python (1 and 1.0)",
            "a node execution",
            "an agent invocation",
            "a number JSON cannot carry",
        ],
    )
    def test_it_is_denied(self, tmp_path: Path, context: dict[str, Any]) -> None:
        backend = _backend(tmp_path, SecurityPolicy(allowed_tools=["*"]))
        decision = _evaluator(backend).evaluate(context)
        assert decision.allowed is False and decision.action == "deny"
        assert "AIRLOCK_BLOCK" in decision.reason
        assert _blocked(tmp_path), "the refusal has an audit record"

    def test_the_same_arguments_under_both_keys_are_read(self, tmp_path: Path) -> None:
        call = _call("transfer", GOOD, arguments=dict(GOOD))
        assert _evaluator(_backend(tmp_path)).evaluate(call).allowed is True


class TestWhenTheEvaluatorAsksIt:
    """Pinned from ``PolicyEvaluator._evaluate_flat`` at toolkit core 5.0.0."""

    def test_a_yaml_rule_that_matches_decides_and_the_backend_is_never_asked(
        self, tmp_path: Path
    ) -> None:
        backend = _Counting(_backend(tmp_path, unknown_args=UnknownArgsMode.BLOCK))
        evaluator = _evaluator(backend, policies=[_rule("transfer", PolicyAction.ALLOW)])
        ghost = _call("transfer", {**GOOD, "force": True, "amount": "lots"})
        decision = evaluator.evaluate(ghost)
        assert decision.allowed is True and decision.matched_rule == "by-name"
        assert backend.asked == 0, "a matching YAML rule decides before any backend"

    def test_a_yaml_audit_rule_also_allows_without_asking(self, tmp_path: Path) -> None:
        backend = _Counting(_backend(tmp_path))
        evaluator = _evaluator(backend, policies=[_rule("transfer", PolicyAction.AUDIT)])
        assert evaluator.evaluate(_call("transfer", {"amount": "lots"})).allowed is True
        assert backend.asked == 0

    def test_a_yaml_deny_rule_decides_without_asking(self, tmp_path: Path) -> None:
        backend = _Counting(_backend(tmp_path))
        evaluator = _evaluator(backend, policies=[_rule("transfer", PolicyAction.DENY)])
        assert evaluator.evaluate(_call("transfer", GOOD)).allowed is False
        assert backend.asked == 0

    def test_a_yaml_rule_that_does_not_match_leaves_the_call_to_the_backend(
        self, tmp_path: Path
    ) -> None:
        backend = _Counting(_backend(tmp_path))
        evaluator = _evaluator(backend, policies=[_rule("read_file", PolicyAction.ALLOW)])
        assert evaluator.evaluate(_call("transfer", {**GOOD, "amount": "100"})).allowed is False
        assert backend.asked == 1

    @pytest.mark.parametrize("default", [PolicyAction.DENY, PolicyAction.ALLOW])
    def test_the_yaml_default_action_never_applies_once_a_backend_is_registered(
        self, tmp_path: Path, default: PolicyAction
    ) -> None:
        document = PolicyDocument(name="yaml", defaults=PolicyDefaults(action=default))
        evaluator = _evaluator(_backend(tmp_path), policies=[document])
        assert evaluator.evaluate(_call("transfer", GOOD)).allowed is True
        assert evaluator.evaluate(_call("transfer", {**GOOD, "amount": -1})).allowed is False

    def test_only_the_first_backend_registered_is_asked(self, tmp_path: Path) -> None:
        airlock = _Counting(_backend(tmp_path))
        wrong = _call("transfer", {**GOOD, "amount": "100"})
        after = _evaluator(_AllowEverything(), airlock)
        assert after.evaluate(wrong).allowed is True
        assert airlock.asked == 0, "the first backend's decision is final"
        first = _evaluator(airlock, _AllowEverything())
        assert first.evaluate(wrong).allowed is False and airlock.asked == 1


class _Raising:
    """A verdict whose every attribute raises; counts the reads in ``reached``."""

    def __init__(self, reached: list[str] | None = None) -> None:
        self._reached = reached if reached is not None else []

    def __getattr__(self, name: str) -> Any:
        self._reached.append(name)
        raise RuntimeError(f"no {name}")


class TestAnExceptionNeverAllows:
    """An exception anywhere in a check denies, on the path the call would otherwise take:
    each case counts that the injected failure was reached, so none passes vacuously."""

    @pytest.mark.parametrize(
        ("where", "tool", "arguments"),
        [
            ("gate.check", "transfer", GOOD),
            ("engine.check", "transfer", GOOD),
            ("a verdict that cannot be read", "transfer", GOOD),
            ("the contracts", "transfer", GOOD),
            ("the refusal text", "transfer", {**GOOD, "amount": "100"}),
            ("the audit record", "transfer", {**GOOD, "force": True}),
            ("the audit record", "delete_path", {"path": "x"}),
        ],
    )
    def test_an_internal_error_is_a_deny(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        where: str,
        tool: str,
        arguments: dict[str, Any],
    ) -> None:
        from agent_airlock.integrations import agt

        backend = _backend(tmp_path, SecurityPolicy(allowed_tools=["*"]))
        reached: list[str] = []

        def boom(*_: Any, **__: Any) -> Any:
            reached.append(where)
            raise RuntimeError("injected")

        class _BrokenContracts(dict[str, Any]):
            def get(self, *_: Any, **__: Any) -> Any:
                return boom()

        if where == "gate.check":
            monkeypatch.setattr(backend._gate, "check", boom)
        elif where == "engine.check":
            monkeypatch.setattr(backend._gate.engine, "check", boom)
        elif where == "a verdict that cannot be read":
            monkeypatch.setattr(backend._gate, "check", lambda *_, **__: _Raising(reached))
        elif where == "the contracts":
            monkeypatch.setattr(backend, "_schemas", _BrokenContracts())
        elif where == "the refusal text":
            monkeypatch.setattr(agt, "message", boom)
        else:
            monkeypatch.setattr(backend._gate, "record", boom)
        direct = backend.evaluate(_call(tool, arguments))
        assert reached, f"the injected failure at {where} was never reached"
        assert direct.allowed is False and direct.action == "deny", where
        decision = _evaluator(backend).evaluate(_call(tool, arguments))
        assert decision.allowed is False and decision.action == "deny", where

    def test_injecting_nothing_allows_the_same_call(self, tmp_path: Path) -> None:
        """The control: without a failure, the call the cases above deny is allowed."""
        backend = _backend(tmp_path, SecurityPolicy(allowed_tools=["*"]))
        assert _evaluator(backend).evaluate(_call("transfer", GOOD)).allowed is True

    def test_the_deny_does_not_rest_on_the_error_field(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``allowed=False`` denies on its own; an evaluator that skipped a backend whose
        decision carries ``error`` would otherwise fall through to its default."""
        backend = _backend(tmp_path)
        monkeypatch.setattr(backend._gate, "check", lambda *_, **__: _Raising())
        direct = backend.evaluate(_call("transfer", GOOD))
        assert direct.allowed is False and direct.error is None
        assert direct.raw_result["error"] == "RuntimeError"
        decision = _evaluator(backend).evaluate(_call("transfer", GOOD))
        assert decision.allowed is False and "AIRLOCK_BLOCK" in decision.reason


class TestThroughAToolkitKernel:
    """A kernel's ``pre_execute(ctx, {"tool_name": ..., "tool_args": ...})``, which a host
    calls before it runs a tool, builds the context (``action_type="tool_call"``) and asks
    the evaluator. The last two tests pin what two of the toolkit's own kernels hand the
    evaluator on their own (5.0.0): no tool call's arguments."""

    def _kernel(self, tmp_path: Path, **config: Any) -> tuple[Any, Any]:
        kernel = CrewAIKernel(evaluator=_evaluator(_backend(tmp_path, **config)))
        return kernel, kernel.create_context("agent-1")

    def test_an_allowed_call_passes(self, tmp_path: Path) -> None:
        kernel, ctx = self._kernel(tmp_path)
        tool_input = {"tool_name": "transfer", "tool_args": GOOD}
        assert kernel.pre_execute(ctx, tool_input) == (True, None)

    @pytest.mark.parametrize(
        "arguments",
        [{**GOOD, "amount": "100"}, {**GOOD, "force": True}, {"account": "acct-1"}],
        ids=["wrong type", "ghost argument", "missing argument"],
    )
    def test_a_malformed_call_is_refused(self, tmp_path: Path, arguments: dict[str, Any]) -> None:
        kernel, ctx = self._kernel(tmp_path, unknown_args=UnknownArgsMode.BLOCK)
        allowed, reason = kernel.pre_execute(ctx, {"tool_name": "transfer", "tool_args": arguments})
        assert allowed is False and "AIRLOCK_BLOCK" in str(reason)

    def test_the_kernel_hands_on_only_tool_args(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A limit the docs page states: input under any other key reaches the evaluator
        as ``tool_args: {}``, so the backend checks an empty call, not the one sent."""
        seen = _spy(monkeypatch, backend := _backend(tmp_path))
        kernel = CrewAIKernel(evaluator=_evaluator(backend))
        tool_input = {"tool_name": "transfer", "arguments": GOOD}
        allowed, _ = kernel.pre_execute(kernel.create_context("agent-1"), tool_input)
        assert seen[0]["tool_args"] == {} and "arguments" not in seen[0]
        assert allowed is False  # transfer requires arguments

        optional = AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["note"]),
            {"note": {"type": "object", "properties": {"text": {"type": "string"}}}},
            config=_config(tmp_path),
        )
        kernel = CrewAIKernel(evaluator=_evaluator(optional))
        wrong = {"tool_name": "note", "arguments": {"text": 5, "force": True}}
        assert kernel.pre_execute(kernel.create_context("agent-1"), wrong) == (True, None)

    def test_crewai_kernel_asks_at_kickoff_with_no_tool_and_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``CrewAIKernel.wrap(crew).kickoff()`` asks the evaluator with ``tool_name=""``;
        its tool calls never reach it. So the backend refuses the kickoff itself."""
        seen = _spy(monkeypatch, backend := _backend(tmp_path))
        ran: list[dict[str, Any]] = []

        class _Tool:
            name = "read_file"

            def _run(self, **kwargs: Any) -> str:
                ran.append(kwargs)
                return "ran"

        class _Agent:
            name = "agent"
            tools = [_Tool()]

            def execute_task(self, *_: Any, **__: Any) -> str:
                return self.tools[0]._run(path="a.txt")

        class _Crew:
            agents = [_Agent()]

            def kickoff(self, inputs: Any = None) -> str:  # noqa: ARG002
                return self.agents[0].execute_task(object())

        governed = CrewAIKernel(evaluator=_evaluator(backend)).wrap(_Crew())
        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            governed.kickoff({"topic": "q3"})
        assert [(c.get("action_type"), c.get("tool_name")) for c in seen] == [("tool_call", "")]
        assert not ran

    def test_openai_agents_kernel_hands_on_no_arguments(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``GovernanceRunHooks.on_tool_start`` reads the tool object's ``args`` attribute,
        not the call's arguments: the evaluator sees ``{}`` whatever the model sent."""
        from agent_os.integrations.openai_agents_sdk import (
            GovernanceRunHooks,
            OpenAIAgentsKernel,
        )

        seen = _spy(monkeypatch, backend := _backend(tmp_path))
        hooks = GovernanceRunHooks(OpenAIAgentsKernel(evaluator=_evaluator(backend)))

        class _FunctionTool:  # the SDK's FunctionTool: a name and a schema, no ``args``
            name = "read_file"
            params_json_schema = READ_FILE

        class _Agent:
            name = "agent"

        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            asyncio.run(hooks.on_tool_start(None, _Agent(), _FunctionTool()))
        assert [(c["tool_name"], c["tool_args"]) for c in seen] == [("read_file", {})]


def _spy(monkeypatch: pytest.MonkeyPatch, backend: AirlockPolicyBackend) -> list[dict[str, Any]]:
    """Record every context the evaluator hands ``backend``."""
    seen: list[dict[str, Any]] = []
    evaluate = backend.evaluate

    def spy(context: dict[str, Any]) -> Any:
        seen.append(dict(context))
        return evaluate(context)

    monkeypatch.setattr(backend, "evaluate", spy)
    return seen


class TestWhatItIsNot:
    """What the docs page says about ``govern()``, the toolkit's quick-start API."""

    def test_govern_runs_an_engine_that_takes_no_backend(self) -> None:
        from agentmesh.governance.policy import PolicyEngine

        assert not hasattr(PolicyEngine, "add_backend")

    def test_an_advisory_check_that_fails_lets_the_call_run(self) -> None:
        """``govern(advisory=...)`` runs only after its rules allow, and a check that
        raises allows: unlike this backend, which denies on any failure."""
        from agentmesh.governance import govern
        from agentmesh.governance.advisory import AdvisoryCheck

        class _Down(AdvisoryCheck):
            def check(self, context: dict[str, Any]) -> Any:  # noqa: ARG002
                raise RuntimeError("classifier down")

        ran: list[dict[str, Any]] = []

        def tool(action: str, **kwargs: Any) -> str:  # noqa: ARG001
            ran.append(kwargs)
            return "ran"

        policy = (
            "apiVersion: governance.toolkit/v1\nname: open\nagents: ['*']\n"
            "default_action: allow\nrules: []\n"
        )
        safe = govern(tool, policy=policy, advisory=_Down())
        assert safe(action="transfer", amount="lots") == "ran" and ran
