"""The hook and middleware adapters decide a call inside the run their host set around it.

``ToolCallGate`` (Strands, Agent Framework, Haystack, Semantic Kernel, agno, DSPy,
LlamaIndex) decides each call through ``DecisionEngine``. In process, the engine now
decides it as ``@Airlock`` decides a call made inside ``with AirlockContext(...)``: with
that context's identity, roles, session, workspace and user ids and metadata, and inside
its run (halt latch, loop history, data-flow taint, untrusted-output counts,
``authorize_once`` grants, delegation chain). Each case is decided both ways, on a tool
decorated with ``@Airlock`` and through the gate, and the two verdicts must agree.
"""

from __future__ import annotations

import json
import warnings
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, DataFlowPolicy, SecurityPolicy
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires
from agent_airlock.core import ACCESS_TOKEN_CLAIMS_KEY
from agent_airlock.cost_tracking import ModelTierBudget, TierBudget
from agent_airlock.data_flow import sink, source
from agent_airlock.integrations._engine_hooks import ToolCallGate, tool_objects
from agent_airlock.roles import argument_roles
from agent_airlock.run_guard import RunGuard
from agent_airlock.sequence_guard import SequenceGuard

SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}
AUDIENCE = "https://mcp.example.test"


@pytest.fixture(autouse=True)
def _quiet() -> Iterator[None]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        yield


def _gate(policy: Any, **options: Any) -> ToolCallGate:
    return ToolCallGate(policy, host="test", **options)


def _gate_says(gate: ToolCallGate, name: str = "tool", **options: Any) -> str:
    """``allow``, else the refusal's block reason."""
    verdict = gate.check(name, SCHEMA, {"x": "v"}, **options)
    return "allow" if verdict.decision == "allow" else str(verdict.block_reason)


def _direct(policy: Any, name: str = "tool", config: AirlockConfig | None = None) -> Any:
    def tool(x: str) -> str:
        return "ran"

    tool.__name__ = tool.__qualname__ = name
    return Airlock(policy=policy, config=config or AirlockConfig())(tool)


def _says(result: Any) -> str:
    if isinstance(result, dict) and result.get("success") is False:
        return str(result["block_reason"])
    return "allow"


class TestTheContextsIds:
    """The workspace, user and metadata a policy resolver reads."""

    @staticmethod
    def _resolver(context: AirlockContext[Any]) -> SecurityPolicy:
        locked = (
            context.workspace_id == "locked"
            or context.user_id == "locked"
            or context.metadata.get("tenant") == "locked"
        )
        return SecurityPolicy(allowed_tools=[] if locked else ["*"])

    @pytest.mark.parametrize(
        "around",
        [{"workspace_id": "locked"}, {"user_id": "locked"}, {"metadata": {"tenant": "locked"}}],
        ids=["workspace_id", "user_id", "metadata"],
    )
    def test_a_resolver_reads_them(self, around: dict[str, Any]) -> None:
        gate = _gate(self._resolver)
        with AirlockContext(agent_id="a", **around):
            direct = _says(_direct(self._resolver)(x="v"))
            assert _gate_says(gate) == direct != "allow"


class TestTheContextsIdentity:
    def test_its_roles_count(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], allowed_roles=["ops"])
        with AirlockContext(agent_id="a", roles=["ops"]):
            assert _says(_direct(policy)(x="v")) == "allow"
            assert _gate_says(_gate(policy)) == "allow"

    def test_the_adapters_own_roles_win(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], allowed_roles=["ops"])
        with AirlockContext(agent_id="a", roles=["ops"]):
            assert _gate_says(_gate(policy, agent_roles=("guest",))) == "policy_violation"

    def test_a_refusal_before_the_gates_names_the_contexts_agent(self, tmp_path: Path) -> None:
        log = tmp_path / "audit.json"
        gate = _gate(SecurityPolicy(allowed_tools=["*"]), config=AirlockConfig(audit_log_path=log))
        limited = {"type": "string", "x-airlock": {"max_bytes": 4}}
        schema = {"type": "object", "properties": {"x": limited}}
        with AirlockContext(agent_id="planner"):
            assert gate.check("tool", schema, {"x": "too long"}).decision == "deny"
        records = [json.loads(line) for line in log.read_text().splitlines() if line[:1] == "{"]
        assert [record["agent_id"] for record in records] == ["planner"]

    def test_another_agents_context_lends_no_session(self) -> None:
        gate = _gate(SecurityPolicy(allowed_tools=["*"]), agent_id="mine")
        with AirlockContext(agent_id="theirs", session_id="their-run"):
            assert gate.identity(None) == ("mine", None)
        with AirlockContext(session_id="a-run"):
            assert gate.identity(None) == ("mine", "a-run")


class TestTheContextsMetadata:
    def test_token_claims_count(self) -> None:
        config = AirlockConfig(expected_token_audience=AUDIENCE, token_audience_mode="deny")
        policy = SecurityPolicy(allowed_tools=["*"])
        with AirlockContext(agent_id="a", metadata={ACCESS_TOKEN_CLAIMS_KEY: {"aud": AUDIENCE}}):
            assert _says(_direct(policy, config=config)(x="v")) == "allow"
            assert _gate_says(_gate(policy, config=config)) == "allow"

    def test_budget_tags_count(self) -> None:
        budget = ModelTierBudget(tiers={"small": TierBudget(max_cost_cents=1)}, strict_tier="small")
        policy = SecurityPolicy(allowed_tools=["*"], model_tier_budget=budget)
        tags = {"airlock_tier": "small", "input_tokens": 5_000_000}
        with AirlockContext(agent_id="a", metadata=tags):
            assert _says(_direct(policy)(x="v")) == "budget_exceeded"
            assert _gate_says(_gate(policy)) == "budget_exceeded"

    def test_a_transport_declaration_counts(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], require_pq_key_exchange=True)
        with AirlockContext(
            agent_id="a", metadata={"transport": {"key_exchange": "X25519MLKEM768"}}
        ):
            assert _says(_direct(policy)(x="v")) == "allow"
            assert _gate_says(_gate(policy)) == "allow"

    def test_another_agents_metadata_is_still_read_as_airlock_reads_it(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], require_pq_key_exchange=True)
        declared = {"transport": {"key_exchange": "X25519MLKEM768"}}
        with AirlockContext(agent_id="theirs", metadata=declared):
            assert _gate_says(_gate(policy, agent_id="mine")) == "allow"


class TestTheRunsState:
    def test_a_halted_run_refuses(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"])
        with AirlockContext(agent_id="a") as run:
            run.halt("operator stop")
            assert _says(_direct(policy)(x="v")) == "run_halted"
            assert _gate_says(_gate(policy)) == "run_halted"

    def test_a_loop_in_the_run_is_refused(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        gate = _gate(policy)
        with AirlockContext(agent_id="a"):
            said = [_gate_says(gate) for _ in range(5)]
        assert said[:2] == ["allow", "allow"] and said[2:] != ["allow"] * 3
        assert "run_halted" in said or "policy_violation" in said

    def test_a_refusal_halts_the_run_for_every_tool(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["read"], run_guard=RunGuard(irreversible_tools=["wipe"])
        )
        with AirlockContext(agent_id="a"):
            assert _gate_says(_gate(policy), "wipe") not in ("allow", "run_halted")
            assert _gate_says(_gate(policy), "read") == "run_halted"
            assert _says(_direct(policy, "read")(x="v")) == "run_halted"

    def test_the_delegation_ceiling_applies(self) -> None:
        parent = SecurityPolicy(allowed_tools=["read_*"])
        wide = SecurityPolicy(allowed_tools=["*"])
        with AirlockContext(agent_id="planner").delegate(
            parent.narrow(), parent_policy=parent, agent_id="researcher"
        ):
            assert _says(_direct(wide, "delete_db")(x="v")) != "allow"
            assert _gate_says(_gate(wide), "delete_db") != "allow"
            assert _gate_says(_gate(wide), "read_file") == "allow"

    def test_untrusted_content_read_in_the_run_stops_a_sink(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())

        @source(trust="untrusted")
        def fetch(x: str) -> str:
            return "page"

        @sink
        def send(x: str) -> str:
            return "sent"

        with AirlockContext(agent_id="a"):
            Airlock(policy=policy)(fetch)(x="v")
            said = _gate_says(_gate(policy), "send", tags_from=(send,))
        assert said == "policy_violation"

    def test_a_source_through_the_gate_taints_the_run(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())

        @source(trust="untrusted")
        def fetch(x: str) -> str:
            return "page"

        @sink
        def send(x: str) -> str:
            return "sent"

        with AirlockContext(agent_id="a") as run:
            assert _gate_says(_gate(policy), "fetch", tags_from=(fetch,)) == "allow"
            assert run.taint_sources
            assert _says(Airlock(policy=policy)(send)(x="v")) == "policy_violation"

    def test_reauthorisation_counts_and_grants_are_the_runs(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            reauth_on_untrusted_reinvocation=True,
            untrusted_reinvocation_threshold=1,
        )
        gate = _gate(policy)
        with AirlockContext(agent_id="a", session_id="s1") as run:
            first, second = _gate_says(gate, "send"), _gate_says(gate, "send")
            run.authorize_once("send")
            third = _gate_says(gate, "send")
        assert (first, second, third) == ("allow", "policy_violation", "allow")

    def test_another_agents_run_is_not_this_calls(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"])
        with AirlockContext(agent_id="theirs") as run:
            run.halt("their run stopped")
            assert _gate_says(_gate(policy, agent_id="mine")) == "allow"


class TestTheToolsDeclarations:
    def test_a_capability_the_policy_denies_is_refused(self) -> None:
        @requires(Capability.PROCESS_SHELL)
        def shell(x: str) -> str:
            return "ran"

        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        gate = _gate(policy)
        with AirlockContext(agent_id="a"):
            assert _gate_says(gate, "shell") == "allow"
            assert _gate_says(gate, "shell", tags_from=(shell,)) == "capability_denied"
            assert _gate_says(gate, "shell") == "allow"

    def test_a_role_on_the_function_applies(self) -> None:
        @argument_roles(x="path_segment")
        def fetch(x: str) -> str:
            return "ran"

        gate = _gate(SecurityPolicy(allowed_tools=["*"]))
        verdict = gate.check("fetch", SCHEMA, {"x": "../etc"}, tags_from=(fetch,))
        assert verdict.block_reason == "path_segment_escape"

    def test_unreadable_declarations_refuse_the_call(self) -> None:
        class Tool:
            __airlock_argument_roles__ = "not a map"

        gate = _gate(SecurityPolicy(allowed_tools=["*"]))
        assert gate.check("t", SCHEMA, {"x": "v"}, tags_from=(Tool(),)).decision == "deny"

    def test_tool_objects_lists_the_tool_and_its_function(self) -> None:
        def function(x: str) -> str:
            return x

        class Tool:
            func = staticmethod(function)
            other = None

        tool = Tool()
        assert tool_objects(tool, "func", "other", "missing") == (tool, function)
        assert tool_objects(None, "func") == ()


class TestWithNoContextAround:
    """No ``AirlockContext`` around the run: the framework's session is the run."""

    def test_a_session_is_a_run_the_engine_keeps(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        gate = _gate(policy, agent_id="a")
        said = [_gate_says(gate, session_id="s1") for _ in range(4)]
        assert said[:2] == ["allow", "allow"] and said[3] == "run_halted"
        assert _gate_says(gate, session_id="s2") == "allow"
        gate.end_run("s1")
        assert _gate_says(gate, session_id="s1") == "allow"

    def test_a_call_naming_no_session_belongs_to_no_run(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard())
        assert _gate_says(_gate(policy, agent_id="a")) == "policy_violation"

    def test_the_sequence_guard_keeps_its_own_keying(self) -> None:
        guard = SequenceGuard(mode="declared", dag={"__entry__": ["Read"], "Read": ["Bash"]})
        gate = _gate(SecurityPolicy(allowed_tools=["*"], sequence_guard=guard), agent_id="a")
        assert _gate_says(gate, "Read", session_id="s1") == "allow"
        assert _gate_says(gate, "Bash", session_id="s2") == "allow"  # the agent's trace


class TestTheScopedRefusal:
    """A door's request carries none of the tool's own declarations, so every door refuses
    ``data_flow_policy`` and warns of ``capability_policy``; an adapter hands the engine
    the declarations (``tags_unseen=False``), so both apply there as under ``@Airlock``."""

    @staticmethod
    def _flow() -> tuple[Any, Any]:
        @source(trust="untrusted")
        def fetch(x: str) -> str:
            return "page"

        @sink
        def send(x: str) -> str:
            return "sent"

        return fetch, send

    def test_an_adapter_refuses_a_sink_after_an_untrusted_source(self) -> None:
        fetch, send = self._flow()
        gate = _gate(SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy()))
        with AirlockContext(agent_id="a"):
            assert _gate_says(gate, "send", tags_from=(send,)) == "allow"
            assert _gate_says(gate, "fetch", tags_from=(fetch,)) == "allow"
            assert _gate_says(gate, "send", tags_from=(send,)) == "policy_violation"

    def test_an_adapter_with_no_context_keeps_the_taint_in_its_session(self) -> None:
        fetch, send = self._flow()
        gate = _gate(
            SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy()), agent_id="a"
        )
        assert _gate_says(gate, "fetch", session_id="s1", tags_from=(fetch,)) == "allow"
        assert _gate_says(gate, "send", session_id="s1", tags_from=(send,)) == "policy_violation"
        assert _gate_says(gate, "send", session_id="s2", tags_from=(send,)) == "allow"

    def test_a_door_refuses_the_policy(self, tmp_path: Path) -> None:
        from agent_airlock.doors import DecisionEngine, DoorPolicyError

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        with pytest.raises(DoorPolicyError):
            DecisionEngine(policy, state_dir=tmp_path)
        started = DecisionEngine(policy, state_dir=tmp_path, refuse_at_start=False)
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "send", "input_schema": SCHEMA},
            "arguments": {"x": "v"},
        }
        assert started.check(request).rule_id == "door_policy_unapplied"
        assert started.without_deferral().check(request).rule_id == "door_policy_unapplied"

    def test_an_adapter_applies_a_capability_policy_and_a_door_warns_of_it(
        self, tmp_path: Path
    ) -> None:
        from agent_airlock.doors import DecisionEngine

        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        assert _gate(policy).engine.not_applied() == ()
        assert DecisionEngine(policy, state_dir=tmp_path).not_applied() == ("capability_policy",)

    def test_an_adapters_engine_names_its_policy(self) -> None:
        """``/v1/contract``'s digest: a door's engine raises under the policy, an adapter's
        answers it."""
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        assert _gate(policy).engine.policy_digest() == policy._compute_policy_digest()

    def test_a_refused_config_setting_does_not_stop_an_adapter(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The ``[airlock]`` table's start check is scoped as the policy's is: refused for a
        door, applied in an adapter."""
        from agent_airlock.doors import DecisionEngine, DoorPolicyError
        from agent_airlock.doors import engine as engine_module

        monkeypatch.setattr(
            engine_module, "NOT_APPLIED_IN_A_DOOR", {"capability_policy": "not in a door"}
        )
        config = AirlockConfig(
            audit_log_path=None,
            capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL),
        )
        policy = SecurityPolicy(allowed_tools=["*"])
        _gate(policy, config=config)
        with pytest.raises(DoorPolicyError):
            DecisionEngine(policy, config=config)

    def test_the_sibling_keeps_the_setting(self) -> None:
        gate = _gate(SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy()))
        sibling = gate.engine.without_deferral()
        fetch, send = self._flow()
        with AirlockContext(agent_id="a"):
            request = {
                "schema": "airlock.check/v1",
                "tool": {"name": "fetch", "input_schema": SCHEMA},
                "arguments": {"x": "v"},
            }
            assert sibling.check(request, tags=dict(_tags(fetch))).decision == "allow"


def _tags(function: Any) -> Any:
    from agent_airlock._tool_tags import tool_tags

    return tool_tags(function)


class TestTheResolverIsAskedOnce:
    """``check()`` asks a resolver once per call, in the context the proxy runs in."""

    @staticmethod
    def _engine(tmp_path: Path, seen: list[Any], answer: Any = None) -> Any:
        from agent_airlock.context import get_current_context
        from agent_airlock.doors import DecisionEngine

        policy = answer or SecurityPolicy(allowed_tools=["*"])

        def resolver(context: Any) -> Any:
            seen.append((context, get_current_context()))
            if isinstance(policy, Exception):
                raise policy
            return policy

        return DecisionEngine(resolver, agent_id="door", state_dir=tmp_path)

    @staticmethod
    def _request(session: str | None = "s1") -> dict[str, Any]:
        return {
            "schema": "airlock.check/v1",
            "tool": {"name": "t", "input_schema": SCHEMA},
            "arguments": {"x": "v"},
            "context": {"session_id": session, "metadata": {"tenant": "t1"}},
        }

    def test_once_per_call(self, tmp_path: Path) -> None:
        seen: list[Any] = []
        engine = self._engine(tmp_path, seen)
        assert engine.check(self._request()).decision == "allow"
        assert len(seen) == 1
        context, current = seen[0]
        assert context is current
        assert (context.agent_id, context.session_id) == ("door", "s1")
        assert context.metadata["tenant"] == "t1"

    def test_a_failure_is_refused_once(self, tmp_path: Path) -> None:
        seen: list[Any] = []
        engine = self._engine(tmp_path, seen, RuntimeError("down"))
        verdict = engine.check(self._request())
        assert verdict.decision == "deny" and verdict.rule_id == "policy_resolver_error"
        assert len(seen) == 1

    def test_a_refused_call_joins_no_run(self, tmp_path: Path) -> None:
        seen: list[Any] = []
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        engine = self._engine(tmp_path, seen, policy)
        assert engine.check(self._request()).rule_id == "door_policy_unapplied"
        assert len(engine._runs) == 0

    def test_an_adapters_resolver_sees_the_hosts_identity(self) -> None:
        seen: list[Any] = []

        def resolver(context: Any) -> Any:
            seen.append(context)
            return SecurityPolicy(allowed_tools=["*"])

        gate = _gate(resolver)
        with AirlockContext(agent_id="host-agent", session_id="run-1", metadata={"k": "v"}):
            assert _gate_says(gate) == "allow"
        assert len(seen) == 1
        assert (seen[0].agent_id, seen[0].session_id) == ("host-agent", "run-1")
        assert seen[0].metadata["k"] == "v"


class TestACallContextThatCannotBeBuilt:
    def test_is_refused_not_raised(self) -> None:
        """A host context whose metadata is not a mapping cannot be decided in: the check
        refuses the call (``door_error``) rather than raise into the host."""
        gate = _gate(SecurityPolicy(allowed_tools=["*"]))
        broken = AirlockContext(agent_id="a")
        broken.metadata = ["not", "a", "mapping"]  # type: ignore[assignment]
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "tool", "input_schema": SCHEMA},
            "arguments": {"x": "v"},
        }
        verdict = gate.engine.check(request, ambient=broken)
        assert (verdict.decision, verdict.rule_id) == ("deny", "door_error")
        with broken:
            verdict = gate.check("tool", SCHEMA, {"x": "v"})
        assert (verdict.decision, verdict.rule_id) == ("deny", "door_error")

    def test_leaves_none_of_the_engines_context_variables_set(self) -> None:
        """The engine's per-call ContextVars are set only once the call's context is built,
        and reset whatever happens after, so a check that failed leaves the host's context
        as it found it."""
        from agent_airlock.core import _REFUSAL_OBSERVER
        from agent_airlock.doors import engine as door_engine

        names = ("_CAPTURED", "_ASKED", "_POLICY_USED", "_RESOLVED")
        variables = [_REFUSAL_OBSERVER] + [
            getattr(door_engine, name) for name in names if hasattr(door_engine, name)
        ]
        gate = _gate(SecurityPolicy(allowed_tools=["*"]), agent_id="mine")
        broken = AirlockContext(agent_id="theirs")
        broken.metadata = None  # type: ignore[assignment]
        with broken:
            verdict = gate.check("tool", SCHEMA, {"x": "v"})
            assert verdict.decision == "deny"
            assert [variable.get() for variable in variables] == [None] * len(variables)


class TestAHostContextOfAnotherAgent:
    """A context set around the call that names another agent is not the call's run, as
    under ``@Airlock``: the call takes the path it takes with no context (the run its
    session names, else none), and the context's delegation ceiling still applies."""

    RUN_GUARD = SecurityPolicy(
        allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
    )

    def test_with_no_session_the_call_is_in_no_run(self) -> None:
        gate = _gate(self.RUN_GUARD, agent_id="mine")
        with AirlockContext(agent_id="theirs"):
            said = [_gate_says(gate) for _ in range(2)]
        assert said == ["policy_violation"] * 2
        with AirlockContext(agent_id="theirs"):
            verdict = gate.check("tool", SCHEMA, {"x": "v"})
        assert "belongs to no run" in str(verdict.reason)

    def test_with_a_session_the_call_joins_the_sessions_run(self) -> None:
        gate = _gate(self.RUN_GUARD, agent_id="mine")
        with AirlockContext(agent_id="theirs", session_id="host"):
            said = [_gate_says(gate, session_id="fw") for _ in range(4)]
        alone = _gate(self.RUN_GUARD, agent_id="mine")
        assert said == [_gate_says(alone, session_id="fw") for _ in range(4)]
        assert said[0] == "allow" and said[-1] != "allow"

    def test_a_reauth_count_needs_a_run(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            reauth_on_untrusted_reinvocation=True,
            untrusted_reinvocation_threshold=1,
        )
        with AirlockContext(agent_id="theirs"):
            assert _gate_says(_gate(policy, agent_id="mine")) != "allow"

    def test_a_sink_outside_a_run_is_refused(self) -> None:
        @sink
        def send(x: str) -> str:
            return "sent"

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        with AirlockContext(agent_id="theirs"):
            said = _gate_says(_gate(policy, agent_id="mine"), "send", tags_from=(send,))
        assert said == "policy_violation"

    def test_the_contexts_delegation_ceiling_still_applies(self) -> None:
        parent = SecurityPolicy(allowed_tools=["read_*"])
        wide = SecurityPolicy(allowed_tools=["*"])
        gate = _gate(wide, agent_id="mine")
        with AirlockContext(agent_id="planner").delegate(
            parent.narrow(), parent_policy=parent, agent_id="researcher"
        ):
            assert _gate_says(gate, "delete_db") == "policy_violation"
            assert _gate_says(gate, "delete_db", session_id="fw") == "policy_violation"
            assert _gate_says(gate, "read_file") == "allow"

    def test_the_record_names_the_contexts_delegation_chain(self, tmp_path: Path) -> None:
        parent = SecurityPolicy(allowed_tools=["read_*"])
        gate = _gate(
            SecurityPolicy(allowed_tools=["*"]),
            agent_id="mine",
            config=AirlockConfig(audit_log_path=str(tmp_path / "audit.json")),
        )
        with AirlockContext(agent_id="planner").delegate(
            parent.narrow(), parent_policy=parent, agent_id="researcher"
        ):
            assert _gate_says(gate, "read_file") == "allow"
        lines = (tmp_path / "audit.json").read_text().splitlines()
        records = [json.loads(line) for line in lines if line.startswith("{")]
        assert records[-1]["delegation_chain"] == ["planner", "researcher"]

    def test_the_gate_names_the_host_run_only_for_its_own_agent(self) -> None:
        gate = _gate(self.RUN_GUARD, agent_id="mine")
        with AirlockContext(agent_id="theirs", session_id="host"):
            assert gate.host_run() is None
            assert gate.identity(None) == ("mine", None)
        with AirlockContext(agent_id="mine", session_id="host") as run:
            assert gate.host_run() is run
            assert gate.identity(None) == ("mine", "host")
        no_run = AirlockContext(agent_id="mine", session_id="host")
        no_run._not_a_run = True
        with no_run:
            assert gate.host_run() is None
            assert gate.identity(None) == ("mine", None)


class _Unreadable:
    def __getattr__(self, name: str) -> Any:
        raise RuntimeError("lazy")


class TestTheGatesOwnRefusal:
    """A refusal the gate makes before the engine sees the call (no input schema, arguments
    that are not an object, declarations it cannot read, a check that failed) halts the
    call's run when the policy's ``RunGuard`` says so, as the engine's own refusals do."""

    POLICY = SecurityPolicy(
        allowed_tools=["transfer", "read"], run_guard=RunGuard(irreversible_tools=["transfer"])
    )

    @pytest.mark.parametrize(
        "refused",
        [
            {"schema": None, "arguments": {"x": "v"}},
            {"schema": SCHEMA, "arguments": ["v"]},
            {"schema": SCHEMA, "arguments": {"x": "v"}, "tags_from": (_Unreadable(),)},
        ],
        ids=["no_schema", "arguments_not_an_object", "declarations_unreadable"],
    )
    def test_halts_the_hosts_run(self, refused: dict[str, Any]) -> None:
        gate = ToolCallGate(self.POLICY, host="t", agent_id="a")
        with AirlockContext(agent_id="a", session_id="run-1") as run:
            first = gate.check(
                "transfer",
                refused["schema"],
                refused["arguments"],
                tags_from=refused.get("tags_from", ()),
            )
            assert first.rule_id == "adapter_error"
            assert gate.check("read", SCHEMA, {"x": "v"}).rule_id == "run_halted"
        assert run.halted

    def test_halts_a_host_run_that_names_no_session(self) -> None:
        gate = ToolCallGate(self.POLICY, host="t", agent_id="a")
        with AirlockContext(agent_id="a") as run:
            assert gate.check("transfer", None, {"x": "v"}).rule_id == "adapter_error"
        assert run.halted

    def test_halts_the_engines_run_for_a_framework_session(self) -> None:
        gate = ToolCallGate(self.POLICY, host="t", agent_id="a")
        assert gate.check("transfer", None, {"x": "v"}, session_id="fw").rule_id == "adapter_error"
        assert gate.check("read", SCHEMA, {"x": "v"}, session_id="fw").rule_id == "run_halted"
        assert gate.check("read", SCHEMA, {"x": "v"}, session_id="other").decision == "allow"

    def test_a_check_that_failed_halts_too(self, monkeypatch: pytest.MonkeyPatch) -> None:
        gate = ToolCallGate(self.POLICY, host="t", agent_id="a")

        def broken(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("boom")

        with AirlockContext(agent_id="a", session_id="run-2") as run:
            monkeypatch.setattr(gate, "_decide", broken)
            assert gate.check("transfer", SCHEMA, {"x": "v"}).rule_id == "adapter_error"
        assert run.halted

    def test_another_agents_context_is_not_halted(self) -> None:
        gate = ToolCallGate(self.POLICY, host="t", agent_id="a")
        with AirlockContext(agent_id="b", session_id="theirs") as theirs:
            gate.check("transfer", None, {"x": "v"})
        assert not theirs.halted


class TestARefusalTheGateRecords:
    """A refusal an adapter records for a call that has not run (a person said no, an
    approval that no longer covers the call, no person to ask, arguments the framework
    would not run as admitted) halts the run under the policy's ``RunGuard``, as
    ``@Airlock`` halts it when an approver denies; a result withheld after the tool ran
    halts nothing."""

    IRREVERSIBLE = SecurityPolicy(
        allowed_tools=["wipe", "read"], run_guard=RunGuard(irreversible_tools=["wipe"])
    )

    @pytest.mark.parametrize(
        ("rule_id", "block_reason"),
        [
            ("person_refused", "escalation_denied"),
            ("approval_binding", "escalation_denied"),
            ("no_approver", "escalation_required"),
            ("arguments_not_applied", "policy_indeterminate"),
        ],
    )
    def test_of_an_irreversible_tool_halts_the_hosts_run(
        self, rule_id: str, block_reason: str
    ) -> None:
        gate = ToolCallGate(self.IRREVERSIBLE, host="t", agent_id="a")
        with AirlockContext(agent_id="a", session_id="run-1") as run:
            gate.record(
                "wipe", blocked=True, reason="refused", block_reason=block_reason,
                rule_id=rule_id, session_id=None,
            )  # fmt: skip
            assert gate.check("read", SCHEMA, {"x": "v"}).rule_id == "run_halted"
        assert run.halted

    def test_halts_the_engines_run_for_a_framework_session(self) -> None:
        gate = ToolCallGate(self.IRREVERSIBLE, host="t", agent_id="a")
        gate.record(
            "wipe", blocked=True, reason="refused", block_reason="escalation_denied",
            rule_id="person_refused", session_id="fw",
        )  # fmt: skip
        assert gate.check("read", SCHEMA, {"x": "v"}, session_id="fw").rule_id == "run_halted"
        assert gate.check("read", SCHEMA, {"x": "v"}, session_id="other").decision == "allow"

    @pytest.mark.parametrize(
        ("rule_id", "block_reason", "halted"),
        [
            ("arguments_not_applied", "policy_indeterminate", False),
            ("adapter_error", "policy_indeterminate", True),
            ("person_refused", "escalation_denied", False),
        ],
    )
    def test_under_the_default_halt_on_only_an_undecided_one_halts(
        self, rule_id: str, block_reason: str, halted: bool
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(detect_loops=False))
        gate = ToolCallGate(policy, host="t", agent_id="a")
        with AirlockContext(agent_id="a", session_id="run-2") as run:
            gate.record(
                "read", blocked=True, reason="refused", block_reason=block_reason,
                rule_id=rule_id, session_id=None,
            )  # fmt: skip
        assert run.halted is halted

    @pytest.mark.parametrize("ran", [True, False], ids=["withheld_result", "approved"])
    def test_a_withheld_result_or_an_approval_halts_nothing(self, ran: bool) -> None:
        gate = ToolCallGate(self.IRREVERSIBLE, host="t", agent_id="a")
        with AirlockContext(agent_id="a", session_id="run-3") as run:
            if ran:
                gate.record(
                    "wipe", blocked=True, reason="withheld", block_reason="output_unreadable",
                    rule_id="output_withheld", session_id=None, ran=True,
                )  # fmt: skip
            else:
                gate.record(
                    "wipe", blocked=False, reason=None, block_reason=None,
                    rule_id="person_approved", session_id=None, approver="person",
                )  # fmt: skip
        assert not run.halted

    def test_a_result_the_gate_withholds_halts_nothing(self) -> None:
        gate = ToolCallGate(self.IRREVERSIBLE, host="t", agent_id="a")

        class Unreadable(list):  # type: ignore[type-arg]
            def __iter__(self) -> Any:
                raise RuntimeError("no")

        with AirlockContext(agent_id="a", session_id="run-4") as run:
            masked, refusal = gate.sanitized(Unreadable([1]), "wipe")
        assert refusal is not None and masked is None
        assert not run.halted
