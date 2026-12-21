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
