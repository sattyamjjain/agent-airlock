"""AirlockPolicyBackend through the Agent Governance Toolkit's own evaluator (1.4.0).

Every decision here is made by ``agent_os.policies.PolicyEvaluator.evaluate`` with the
backend registered through ``add_backend()``, as the toolkit's tutorial 08 registers one.
``TestTheLangGraphKernel`` runs the one kernel path measured to hand the evaluator a tool
call's own arguments (``LangGraphKernel.before_tool_call``, which the host calls) and a
graph the kernel wraps; ``TestWhatOtherKernelsHandOn`` pins what the CrewAI and OpenAI
Agents kernels hand it; ``TestPreExecuteCalledByHand`` calls a kernel's ``pre_execute`` as
a host would. Read against agent-governance-toolkit-core 5.0.0. CI's ``integrations`` job
installs ``.[agt]`` and ``langgraph`` and fails on a skip.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("agent_os.policies")

from agent_os.integrations.crewai_adapter import CrewAIKernel
from agent_os.policies import PolicyEvaluator
from agent_os.policies.backends import BackendDecision, ExternalPolicyBackend
from agent_os.policies.schema import (
    PolicyAction,
    PolicyCondition,
    PolicyDefaults,
    PolicyDocument,
    PolicyOperator,
    PolicyRule,
)

from agent_airlock import (
    AirlockConfig,
    AirlockContext,
    SecurityPolicy,
    UnknownArgsMode,
)
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.exceptions import AirlockError
from agent_airlock.integrations.agt import AirlockPolicyBackend
from agent_airlock.oversight import (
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

    def evaluate(self, context: dict[str, Any]) -> BackendDecision:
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
        toolkit hands a backend's changed arguments to no one, so the backend's checks read
        ghost arguments as ``BLOCK`` and refuse the call at step 1, before the run counts
        it. The host's config is left as it is."""
        backend = _backend(tmp_path)
        decision = _evaluator(backend).evaluate(_call("transfer", {**GOOD, "force": True}))
        assert decision.allowed is False
        assert "force" in decision.reason
        records = list(iter_audit_records(tmp_path / "audit.jsonl"))
        assert [(r["blocked"], r.get("rule_id")) for r in records] == [(True, "ghost_arguments")]
        assert _config(tmp_path).unknown_args == UnknownArgsMode.STRIP_AND_LOG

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
        # Refused at the policy check, before any gate admitted the call: no record of a
        # check the call passed.
        records = list(iter_audit_records(tmp_path / "audit.jsonl"))
        assert [r.get("rule_id") for r in records] == [
            "policy_resolver_error",
            "agt_arguments_changed",
        ]
        assert all(r["blocked"] for r in records)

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

    def test_a_honeypot_answer_is_not_admitted_and_audited(self, tmp_path: Path) -> None:
        """A configured honeypot answers instead of refusing: the engine's proxy never runs,
        no refusal comes back, and the engine answers ``door_not_admitted``. The honeypot's
        own record comes first, then the backend's."""
        from agent_airlock.honeypot import BlockStrategy, HoneypotConfig

        backend = AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["transfer"]),
            CONTRACTS,
            config=_config(
                tmp_path, honeypot_config=HoneypotConfig(strategy=BlockStrategy.HONEYPOT)
            ),
        )
        decision = _evaluator(backend).evaluate(_call("read_file", {"path": "a.txt"}))
        assert decision.allowed is False
        records = [(r["rule_id"], r.get("honeypot")) for r in _blocked(tmp_path)]
        assert records == [("tool_not_allowed", True), ("door_not_admitted", None)]

    def test_a_policy_with_an_effect_guard_is_refused_when_built(self, tmp_path: Path) -> None:
        from agent_airlock.effect_guard import EffectGuard

        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        with pytest.raises(AirlockError, match="never runs the tool"):
            AirlockPolicyBackend(policy, CONTRACTS, config=_config(tmp_path))

    def test_a_resolved_effect_guard_refuses_and_the_hosts_tool_still_runs(
        self, tmp_path: Path
    ) -> None:
        """Until the 1.4.0 review the backend's check stored the engine's stand-in result
        under the call id, so the host's own guarded tool on the same policy and id returned
        'airlock door: checked, not run' and never ran."""
        from agent_airlock import Airlock
        from agent_airlock.context import tool_call_scope
        from agent_airlock.effect_guard import EffectGuard

        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        backend = AirlockPolicyBackend(lambda _ctx: policy, CONTRACTS, config=_config(tmp_path))
        ran: list[str] = []

        @Airlock(policy=policy, config=_config(tmp_path))
        def read_file(path: str) -> str:
            ran.append(path)
            return "contents"

        with tool_call_scope("call-1"):
            decision = _evaluator(backend).evaluate(_call("read_file", {"path": "a.txt"}))
            result = read_file(path="a.txt")
        assert decision.allowed is False and "no result to store" in decision.reason
        assert (result, ran) == ("contents", ["a.txt"])
        # The engine's record of the refused resolver, then the backend's, which says why.
        blocked = [r["rule_id"] for r in _blocked(tmp_path)]
        assert blocked == ["policy_resolver_error", "agt_effect_guard"]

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

    def test_to_thread_with_evaluate_sync_keeps_the_ambient_identity(self, tmp_path: Path) -> None:
        """What the docs page offers in its place: ``asyncio.to_thread`` copies the
        caller's context into the thread, and ``evaluate_sync`` takes the same lock."""
        from agent_os.policies import AsyncPolicyEvaluator

        policy = SecurityPolicy(allowed_tools=["*"], require_agent_id=True)
        evaluator = AsyncPolicyEvaluator(_evaluator(_backend(tmp_path, policy)))

        async def run(agent: str | None) -> Any:
            if agent is None:
                return await asyncio.to_thread(evaluator.evaluate_sync, self._CALL)
            with AirlockContext(agent_id=agent):
                return await asyncio.to_thread(evaluator.evaluate_sync, self._CALL)

        assert asyncio.run(run("agent-7")).allowed is True
        assert asyncio.run(run(None)).allowed is False


def _direct(tmp_path: Path, policy: Any, name: str) -> Any:
    """``name`` as a tool under ``@Airlock`` on ``policy``, called in the same run."""
    from agent_airlock import Airlock

    def tool(path: str) -> str:
        return "ran"

    tool.__name__ = tool.__qualname__ = name
    return Airlock(policy=policy, config=_config(tmp_path))(tool)


def _refused_as(result: Any) -> str:
    """An ``@Airlock`` call's refusal's block reason, else ``allow``."""
    if isinstance(result, dict) and result.get("success") is False:
        return str(result["block_reason"])
    return "allow"


class TestTheRunThroughTheEvaluator:
    """The toolkit's evaluator decides each call inside the run of the ``AirlockContext``
    around it, which the ``@Airlock`` tools the host calls in that run share
    (``ToolCallGate``, as the hook adapters since 1.3.10)."""

    _READ = _call("read_file", {"path": "a.txt"})

    def _says(self, evaluator: PolicyEvaluator, context: dict[str, Any] | None = None) -> str:
        decision = evaluator.evaluate(context or self._READ)
        if decision.allowed:
            return "allow"
        return "run_halted" if "halted" in decision.reason else "refused"

    def test_a_loop_is_refused_then_halts_the_run(self, tmp_path: Path) -> None:
        from agent_airlock.run_guard import RunGuard

        guard = RunGuard(loop_repeats=3, max_loop_period=1)
        policy = SecurityPolicy(allowed_tools=["*"], run_guard=guard)
        evaluator = _evaluator(_backend(tmp_path, policy))
        with AirlockContext(agent_id="a"):
            said = [self._says(evaluator) for _ in range(4)]
            after = _refused_as(_direct(tmp_path, policy, "read_file")(path="a.txt"))
        assert said == ["allow", "allow", "refused", "run_halted"]
        assert after == "run_halted"
        assert "repeat" in str(_blocked(tmp_path)[0]["error"])

    def test_a_refusal_halts_the_run_both_ways(self, tmp_path: Path) -> None:
        from agent_airlock.run_guard import RunGuard

        policy = SecurityPolicy(
            allowed_tools=["read_file"], run_guard=RunGuard(irreversible_tools=["transfer"])
        )
        evaluator = _evaluator(_backend(tmp_path, policy))
        with AirlockContext(agent_id="a"):
            assert self._says(evaluator, _call("transfer", GOOD)) == "refused"
            assert _refused_as(_direct(tmp_path, policy, "read_file")(path="a")) == "run_halted"
        with AirlockContext(agent_id="a"):
            assert _refused_as(_direct(tmp_path, policy, "transfer")(path="a")) != "allow"
            assert self._says(evaluator) == "run_halted"

    def test_the_sequence_guard_reads_the_runs_trace(self, tmp_path: Path) -> None:
        from agent_airlock.sequence_guard import SequenceGuard

        dag = {"__entry__": ["read_file"], "read_file": ["read_file"]}
        guard = SequenceGuard(mode="declared", dag=dag)
        policy = SecurityPolicy(allowed_tools=["*"], sequence_guard=guard)
        evaluator = _evaluator(_backend(tmp_path, policy))
        with AirlockContext(agent_id="a", session_id="s1"):
            assert _refused_as(_direct(tmp_path, policy, "read_file")(path="a")) == "allow"
            assert self._says(evaluator) == "allow"
            refused = evaluator.evaluate(_call("transfer", GOOD))
        assert refused.allowed is False and "'read_file' -> 'transfer'" in refused.reason

    def test_the_amplification_budget_counts_the_runs_calls(self, tmp_path: Path) -> None:
        from agent_airlock.amplification import AmplificationBudget

        budget = AmplificationBudget(max_calls_per_run=2)
        policy = SecurityPolicy(allowed_tools=["*"], amplification_budget=budget)
        evaluator = _evaluator(_backend(tmp_path, policy))
        with AirlockContext(agent_id="a", session_id="s1"):
            assert _refused_as(_direct(tmp_path, policy, "read_file")(path="a")) == "allow"
            assert [self._says(evaluator), self._says(evaluator)] == ["allow", "refused"]
        assert [r["block_reason"] for r in _blocked(tmp_path)] == ["amplification_exceeded"]

    def test_an_effect_guard_is_refused_and_the_hosts_guard_keeps_at_most_once(
        self, tmp_path: Path
    ) -> None:
        from agent_airlock import Airlock
        from agent_airlock.context import tool_call_scope
        from agent_airlock.effect_guard import EffectGuard

        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        backend = AirlockPolicyBackend(lambda _ctx: policy, CONTRACTS, config=_config(tmp_path))
        evaluator = _evaluator(backend)
        ran: list[str] = []

        @Airlock(policy=policy, config=_config(tmp_path))
        def read_file(path: str) -> str:
            ran.append(path)
            return "contents"

        with AirlockContext(agent_id="a", session_id="s1"), tool_call_scope("call-1"):
            refused = evaluator.evaluate(self._READ)
            results = [read_file(path="a.txt"), read_file(path="a.txt")]
        assert refused.allowed is False and "no result to store" in refused.reason
        assert (results, ran) == (["contents", "contents"], ["a.txt"])

    def test_a_call_the_kernel_refuses_after_the_backend_still_counts(self, tmp_path: Path) -> None:
        """The documented limit: the kernel's own ``blocked_patterns`` refuse a call the
        backend admitted, and the run's sequence trace keeps it as a step."""
        from agent_os.integrations.base import GovernancePolicy

        from agent_airlock.sequence_guard import SequenceGuard

        dag = {"__entry__": ["read_file"], "read_file": ["transfer"]}
        policy = SecurityPolicy(
            allowed_tools=["*"], sequence_guard=SequenceGuard(mode="declared", dag=dag)
        )
        kernel = CrewAIKernel(
            policy=GovernancePolicy(blocked_patterns=["DROP"]),
            evaluator=_evaluator(_backend(tmp_path, policy)),
        )
        with AirlockContext(agent_id="a", session_id="s1"):
            context = kernel.create_context("a")
            read = kernel.pre_execute(
                context, {"tool_name": "read_file", "tool_args": {"path": "DROP"}}
            )
            transfer = kernel.pre_execute(context, {"tool_name": "transfer", "tool_args": GOOD})
            other = kernel.create_context("a")
        with AirlockContext(agent_id="a", session_id="s2"):
            first = kernel.pre_execute(other, {"tool_name": "transfer", "tool_args": GOOD})
        assert read[0] is False and "DROP" in str(read[1])
        assert transfer == (True, None)
        assert first[0] is False  # transfer first is out of sequence

    def test_to_thread_with_evaluate_sync_carries_the_run(self, tmp_path: Path) -> None:
        """``AsyncPolicyEvaluator.evaluate`` runs the backend where the run is not seen, so
        a halted run's call is admitted (the documented limit); ``asyncio.to_thread`` with
        ``evaluate_sync`` carries it, halt latch included."""
        from agent_os.policies import AsyncPolicyEvaluator

        evaluator = AsyncPolicyEvaluator(_evaluator(_backend(tmp_path)))

        async def run(carried: bool) -> Any:
            with AirlockContext(agent_id="a") as context:
                context.halt("operator stop")
                if carried:
                    return await asyncio.to_thread(evaluator.evaluate_sync, self._READ)
                return await evaluator.evaluate(self._READ)

        assert asyncio.run(run(carried=True)).allowed is False
        assert asyncio.run(run(carried=False)).allowed is True

    @pytest.mark.parametrize(
        "arguments",
        [{"path": "a.txt", "force": True}, {"path": "mail bob@example.com"}],
        ids=["ghost argument", "masked secret"],
    )
    def test_a_call_whose_arguments_would_change_is_not_a_step_of_the_run(
        self, tmp_path: Path, arguments: dict[str, Any]
    ) -> None:
        from agent_airlock.amplification import AmplificationBudget
        from agent_airlock.sequence_guard import SequenceGuard

        dag = {"__entry__": ["read_file"], "read_file": ["transfer"], "transfer": ["read_file"]}
        policy = SecurityPolicy(
            allowed_tools=["*"],
            sequence_guard=SequenceGuard(mode="declared", dag=dag),
            amplification_budget=AmplificationBudget(max_calls_per_run=1),
            argument_secret_guard=ArgumentSecretGuard(mode="mask"),
        )
        evaluator = _evaluator(_backend(tmp_path, policy))
        with AirlockContext(agent_id="a", session_id="s1"):
            refused = evaluator.evaluate(_call("read_file", arguments))
            said = [
                self._says(evaluator, _call("transfer", GOOD)),
                self._says(evaluator),
                self._says(evaluator, _call("transfer", GOOD)),
            ]
        assert refused.allowed is False
        assert said == ["refused", "allow", "refused"]
        assert [r["block_reason"] for r in _blocked(tmp_path)][-2:] == [
            "policy_violation",
            "amplification_exceeded",
        ]


class TestRequireRun:
    """Where no run of the backend's agent is visible (``AsyncPolicyEvaluator.evaluate``'s
    executor thread, a context naming another agent), a call is decided in no run and can
    be admitted; ``require_run=True`` refuses it. Each case both ways."""

    _READ = _call("read_file", {"path": "a.txt"})

    @staticmethod
    def _backend(tmp_path: Path, require_run: bool, **kwargs: Any) -> AirlockPolicyBackend:
        return AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["*"]),
            CONTRACTS,
            config=_config(tmp_path),
            require_run=require_run,
            **kwargs,
        )

    @pytest.mark.parametrize("require_run", [False, True])
    def test_a_halted_run_under_the_async_evaluator(
        self, tmp_path: Path, require_run: bool
    ) -> None:
        from agent_os.policies import AsyncPolicyEvaluator

        evaluator = AsyncPolicyEvaluator(_evaluator(self._backend(tmp_path, require_run)))

        async def run(carried: bool) -> Any:
            with AirlockContext(agent_id="a") as context:
                context.halt("operator stop")
                if carried:
                    return await asyncio.to_thread(evaluator.evaluate_sync, self._READ)
                return await evaluator.evaluate(self._READ)

        assert asyncio.run(run(carried=True)).allowed is False
        assert asyncio.run(run(carried=False)).allowed is not require_run

    @pytest.mark.parametrize("require_run", [False, True])
    def test_a_delegation_ceiling_under_the_async_evaluator(
        self, tmp_path: Path, require_run: bool
    ) -> None:
        from agent_os.policies import AsyncPolicyEvaluator

        backend = self._backend(tmp_path, require_run, agent_id="child")
        evaluator = AsyncPolicyEvaluator(_evaluator(backend))
        ceiling = SecurityPolicy(allowed_tools=["read_file"])
        transfer = _call("transfer", GOOD)

        async def run(carried: bool) -> Any:
            with AirlockContext(agent_id="child", session_id="s1") as parent:
                child = SecurityPolicy(allowed_tools=["read_file"])
                with parent.delegate(child, parent_policy=ceiling):
                    if carried:
                        return await asyncio.to_thread(evaluator.evaluate_sync, transfer)
                    return await evaluator.evaluate(transfer)

        assert asyncio.run(run(carried=True)).allowed is False
        assert asyncio.run(run(carried=False)).allowed is not require_run

    @pytest.mark.parametrize("require_run", [False, True])
    def test_a_context_naming_another_agent(self, tmp_path: Path, require_run: bool) -> None:
        from agent_os.policies import AsyncPolicyEvaluator

        backend = self._backend(tmp_path, require_run, agent_id="svc")
        evaluator = AsyncPolicyEvaluator(_evaluator(backend))

        async def run() -> Any:
            with AirlockContext(agent_id="agent-7", session_id="s1") as context:
                context.halt("operator stop")
                return await asyncio.to_thread(evaluator.evaluate_sync, self._READ)

        with AirlockContext(agent_id="agent-7", session_id="s1") as context:
            context.halt("operator stop")
            sync = evaluator.evaluate_sync(self._READ)
        assert sync.allowed is not require_run
        assert asyncio.run(run()).allowed is not require_run
        if require_run:
            assert {r["rule_id"] for r in _blocked(tmp_path)} == {"agt_no_run"}

    def test_a_data_flow_policy_is_refused(self, tmp_path: Path) -> None:
        """No tool function's ``@source`` / ``@sink`` tags reach a schema contract, so the
        setting could never apply: refused as at a door."""
        from agent_airlock import DataFlowPolicy
        from agent_airlock.doors import DoorPolicyError

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        with pytest.raises(DoorPolicyError, match="data_flow_policy"):
            _backend(tmp_path, policy)
        backend = AirlockPolicyBackend(lambda _ctx: policy, CONTRACTS, config=_config(tmp_path))
        assert _evaluator(backend).evaluate(self._READ).allowed is False
        assert [r["rule_id"] for r in _blocked(tmp_path)] == ["door_policy_unapplied"]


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
            ("the audit record", "transfer", {**GOOD, "account": "mail bob@example.com"}),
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

        # The masked secret is refused by the backend itself (agt_arguments_changed),
        # through the record a failure is injected at.
        guard = ArgumentSecretGuard(mode="mask") if where == "the audit record" else None
        backend = _backend(
            tmp_path, SecurityPolicy(allowed_tools=["*"], argument_secret_guard=guard)
        )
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


class TestPreExecuteCalledByHand:
    """A kernel's ``pre_execute(ctx, {"tool_name": ..., "tool_args": ...})`` called by the
    test as a host would call it before it runs a tool: it builds the context
    (``action_type="tool_call"``) and asks the evaluator. No kernel's own run calls it here;
    ``CrewAIKernel`` is only the ``BaseIntegration`` that carries it."""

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


class TestTheLangGraphKernel:
    """``LangGraphKernel.before_tool_call(tool_name, tool_input, ctx)`` is the one kernel
    path measured to hand the evaluator a tool call's own arguments; no toolkit code calls
    it, the host does. A graph the kernel wraps asks only about its nodes."""

    @pytest.fixture(autouse=True)
    def _langgraph(self) -> None:
        pytest.importorskip("langgraph")

    def _kernel(self, backend: AirlockPolicyBackend, **evaluator: Any) -> Any:
        from agent_os.integrations.langgraph_adapter import LangGraphKernel

        return LangGraphKernel(evaluator=_evaluator(backend, **evaluator))

    def test_before_tool_call_hands_on_the_calls_own_arguments(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen = _spy(monkeypatch, backend := _backend(tmp_path))
        kernel = self._kernel(backend)
        kernel.before_tool_call("transfer", GOOD, kernel.create_context("agent-1"))
        assert [(c["action_type"], c["tool_name"], c["tool_args"]) for c in seen] == [
            ("tool_call", "transfer", GOOD)
        ]

    @pytest.mark.parametrize(
        "arguments",
        [{**GOOD, "amount": "100"}, {**GOOD, "force": True}, {"account": "acct-1"}],
        ids=["wrong type", "ghost argument", "missing argument"],
    )
    def test_before_tool_call_raises_on_a_refusal(
        self, tmp_path: Path, arguments: dict[str, Any]
    ) -> None:
        from agent_os.integrations.base import PolicyViolationError

        kernel = self._kernel(_backend(tmp_path, unknown_args=UnknownArgsMode.BLOCK))
        with pytest.raises(PolicyViolationError, match="AIRLOCK_BLOCK"):
            kernel.before_tool_call("transfer", arguments, kernel.create_context("agent-1"))

    def test_a_wrapped_graph_asks_about_each_node_and_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typing import TypedDict

        from agent_os.integrations.base import PolicyViolationError
        from langgraph.graph import END, StateGraph

        seen = _spy(monkeypatch, backend := _backend(tmp_path))
        ran: list[str] = []

        class State(TypedDict):
            text: str

        def note(state: State) -> State:
            ran.append(state["text"])
            return state

        graph = StateGraph(State)
        graph.add_node("note", note)
        graph.set_entry_point("note")
        graph.add_edge("note", END)
        app = self._kernel(backend).wrap_graph(graph).compile()
        with pytest.raises(PolicyViolationError, match="not 'tool_call'"):
            app.invoke({"text": "hi"})
        assert [(c["action_type"], c["tool_name"]) for c in seen] == [("node_execution", "note")]
        assert not ran

    def test_a_tool_node_in_a_wrapped_graph_runs_its_tools_unasked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """With its nodes admitted by a YAML rule, the graph runs, and its ``ToolNode``
        runs a call the contract refuses without the evaluator being asked: a limit the
        docs page states."""
        from langchain_core.messages import AIMessage
        from langchain_core.tools import tool
        from langgraph.graph import END, MessagesState, StateGraph
        from langgraph.prebuilt import ToolNode

        seen = _spy(monkeypatch, backend := _backend(tmp_path))
        ran: list[Any] = []

        @tool
        def transfer(account: str, amount: int) -> str:
            """Move money."""
            ran.append((account, amount))
            return "moved"

        def model(_: MessagesState) -> dict[str, Any]:
            call = {"name": "transfer", "args": {"account": "a", "amount": -5}, "id": "c1"}
            return {"messages": [AIMessage(content="", tool_calls=[call])]}

        graph = StateGraph(MessagesState)
        graph.add_node("model", model)
        graph.add_node("tools", ToolNode([transfer]))
        graph.set_entry_point("model")
        graph.add_edge("model", "tools")
        graph.add_edge("tools", END)
        nodes = PolicyDocument(
            name="nodes",
            rules=[
                PolicyRule(
                    name="nodes",
                    condition=PolicyCondition(
                        field="action_type", operator=PolicyOperator.EQ, value="node_execution"
                    ),
                    action=PolicyAction.ALLOW,
                )
            ],
            defaults=PolicyDefaults(action=PolicyAction.DENY),
        )
        kernel = self._kernel(backend, policies=[nodes])
        kernel.wrap_graph(graph).compile().invoke({"messages": []})
        assert ran == [("a", -5)]  # amount must be > 0 under TRANSFER
        assert seen == []
        decision = _evaluator(backend).evaluate(_call("transfer", {"account": "a", "amount": -5}))
        assert decision.allowed is False


class TestWhatOtherKernelsHandOn:
    """What three of the toolkit's own integrations hand the evaluator on their own (5.0.0),
    each run with a stand-in for its framework's object: no tool call's arguments."""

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

            def kickoff(self, inputs: Any = None) -> str:
                return self.agents[0].execute_task(object())

        governed = CrewAIKernel(evaluator=_evaluator(backend)).wrap(_Crew())
        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            governed.kickoff({"topic": "q3"})
        assert [(c.get("action_type"), c.get("tool_name")) for c in seen] == [("tool_call", "")]
        assert not ran

    def test_agent_framework_middleware_asks_with_no_tool_and_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``GovernancePolicyMiddleware(evaluator=...)`` asks once per agent run with the
        agent's name and last message, and no tool name, so the backend refuses the run.
        The module imports without ``agent-framework``, whose classes it stubs."""
        from agent_os.integrations.maf_adapter import (
            GovernancePolicyMiddleware,
            MiddlewareTermination,
        )

        seen = _spy(monkeypatch, backend := _backend(tmp_path))
        ran: list[bool] = []

        class _Message:
            text = "move 100 to acct-1"

        class _Agent:
            name = "agent"

        class _Run:  # the shape of Agent Framework's AgentContext the middleware reads
            agent = _Agent()
            messages = [_Message()]
            stream = False
            metadata: dict[str, Any] = {}
            result: Any = None

        async def call_next() -> None:
            ran.append(True)

        middleware = GovernancePolicyMiddleware(evaluator=_evaluator(backend))
        with pytest.raises(MiddlewareTermination, match="AIRLOCK_BLOCK"):
            asyncio.run(middleware.process(_Run(), call_next))
        assert [set(c) for c in seen] == [
            {"agent", "message", "timestamp", "stream", "message_count"}
        ]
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
            def check(self, context: dict[str, Any]) -> Any:
                raise RuntimeError("classifier down")

        ran: list[dict[str, Any]] = []

        def tool(action: str, **kwargs: Any) -> str:
            ran.append(kwargs)
            return "ran"

        policy = (
            "apiVersion: governance.toolkit/v1\nname: open\nagents: ['*']\n"
            "default_action: allow\nrules: []\n"
        )
        safe = govern(tool, policy=policy, advisory=_Down())
        assert safe(action="transfer", amount="lots") == "ran" and ran
