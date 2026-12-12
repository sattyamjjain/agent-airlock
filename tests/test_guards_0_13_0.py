"""The call-guard protocol and step 2.78 (0.13.0, ``agent_airlock.guards``).

Until 0.13.0 a guard reached ``@Airlock`` only through a ``SecurityPolicy`` field of its
own, so the ``mcp_spec`` guards with an ``evaluate(args)`` method ran only where a host
called them by hand. ``SecurityPolicy(guards=...)`` binds any of them, or a guard of the
caller's own, and step 2.78 runs them over every call whose tool they match.
"""

from __future__ import annotations

import asyncio
import pickle
import warnings
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.delegation import subset_problems
from agent_airlock.guards import (
    DecisionAdapter,
    DeserializationAdapter,
    GuardBinding,
    GuardCall,
    GuardResult,
    SSRFCheckAdapter,
    as_call_guard,
    register_guard_adapter,
)
from agent_airlock.mcp_spec.code_sandbox_bridge_guard import CodeSandboxBridgeGuard
from agent_airlock.mcp_spec.codegen_delimiter_guard import CodegenDelimiterInjectionGuard
from agent_airlock.mcp_spec.eval_rce_guard import EvalRCEGuard
from agent_airlock.mcp_spec.filter_eval_rce_guard import FilterEvalRCEGuard
from agent_airlock.mcp_spec.readonly_sql_guard import ReadOnlySQLGuard
from agent_airlock.mcp_spec.stdio_command_injection_guard import StdioCommandInjectionGuard
from agent_airlock.policy import PolicyMutationError
from agent_airlock.safe_types import UnsafeDeserializationGuard
from agent_airlock.sequence_guard import ENTRY_SENTINEL, SequenceGuard
from agent_airlock.ssrf_egress_guard import SSRFEgressGuard
from agent_airlock.tool_arg_sink_guard import ToolArgSinkGuard
from agent_airlock.tool_output_trust_guard import ToolOutputTrustGuard

QUIET = AirlockConfig(enable_audit_log=False)


class Deny:
    """A guard of the caller's own: refuses any call whose ``sql`` mentions DROP."""

    def __init__(self, rule: str = "no_drop") -> None:
        self.rule = rule
        self.calls: list[GuardCall] = []

    def check_call(self, call: GuardCall) -> GuardResult:
        self.calls.append(call)
        if "drop" in str(call.arguments.get("sql", "")).lower():
            return GuardResult.deny(
                self.rule, "This tool may not drop tables.", detail="matched DROP at 0"
            )
        return GuardResult.allow()


class Raises:
    def check_call(self, call: GuardCall) -> GuardResult:
        raise RuntimeError("guard bug")


class ReturnsNone:
    def check_call(self, call: GuardCall) -> Any:
        return None


class Async:
    async def check_call(self, call: GuardCall) -> GuardResult:
        return GuardResult.allow()


def _tool(policy: SecurityPolicy, config: AirlockConfig = QUIET) -> Any:
    @Airlock(policy=policy, config=config)
    def run_sql(sql: str) -> str:
        return "ran"

    return run_sql


class TestGuardResult:
    def test_a_deny_without_a_rule_is_named_deny(self) -> None:
        assert GuardResult(allowed=False).rule == "deny"

    def test_fix_hints_list_becomes_a_tuple(self) -> None:
        assert GuardResult.deny("r", "m", fix_hints=["a"]).fix_hints == ("a",)

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"allowed": "no"},
            {"allowed": False, "rule": 3},
            {"allowed": False, "fix_hints": "retry"},
            {"allowed": False, "retryable": "yes"},
        ],
    )
    def test_a_malformed_result_is_refused(self, kwargs: dict[str, Any]) -> None:
        with pytest.raises(TypeError):
            GuardResult(**kwargs)

    def test_the_default_hint_when_none_given(self) -> None:
        assert GuardResult.deny("r", "m").hints


class TestAsCallGuard:
    def test_a_guard_with_check_call_is_itself(self) -> None:
        guard = Deny()
        assert as_call_guard(guard) is guard

    @pytest.mark.parametrize(
        ("guard", "adapter"),
        [
            (EvalRCEGuard(), DecisionAdapter),
            (ReadOnlySQLGuard(), DecisionAdapter),
            (ToolArgSinkGuard(shell_args=frozenset({"repo"})), DecisionAdapter),
            (UnsafeDeserializationGuard(), DeserializationAdapter),
            (SSRFEgressGuard(), SSRFCheckAdapter),
        ],
    )
    def test_shipped_guards_are_adapted(self, guard: object, adapter: type) -> None:
        assert isinstance(as_call_guard(guard), adapter)

    def test_a_class_is_refused(self) -> None:
        with pytest.raises(TypeError, match="instance of EvalRCEGuard"):
            as_call_guard(EvalRCEGuard)

    def test_an_output_guard_names_where_it_plugs_in(self) -> None:
        with pytest.raises(TypeError, match="output_trust_guard"):
            as_call_guard(ToolOutputTrustGuard())

    def test_a_policy_field_guard_names_its_field(self) -> None:
        guard = SequenceGuard(mode="declared", action="block", dag={ENTRY_SENTINEL: {"a"}})
        with pytest.raises(TypeError, match=r"sequence_guard=.*step 2\.5"):
            as_call_guard(guard)

    def test_an_unknown_object_points_at_the_protocol(self) -> None:
        with pytest.raises(TypeError, match="register_guard_adapter"):
            as_call_guard(object())

    def test_a_registered_adapter_and_its_subclasses(self) -> None:
        class Legacy:
            def verdict(self, args: dict[str, Any]) -> bool:
                return "bad" not in args.values()

        class Child(Legacy):
            pass

        class Adapter:
            def __init__(self, guard: Legacy) -> None:
                self.guard = guard

            def check_call(self, call: GuardCall) -> GuardResult:
                if self.guard.verdict(dict(call.arguments)):
                    return GuardResult.allow()
                return GuardResult.deny("bad", "no")

        register_guard_adapter(Legacy, Adapter)
        adapted = as_call_guard(Child())
        assert adapted.check_call(GuardCall("t", {"x": "bad"})).allowed is False


class TestGuardBinding:
    def test_the_id_defaults_to_the_class_name(self) -> None:
        assert GuardBinding(EvalRCEGuard()).id == "EvalRCEGuard"

    @pytest.mark.parametrize("ident", ["has space", "-lead", "x" * 65, "a:b"])
    def test_a_bad_id_is_refused(self, ident: str) -> None:
        with pytest.raises(ValueError, match="GuardBinding.id"):
            GuardBinding(Deny(), id=ident)

    @pytest.mark.parametrize("tools", ["run_*", (), ["ok", ""], [3]])
    def test_bad_tools_are_refused(self, tools: Any) -> None:
        with pytest.raises(TypeError, match="GuardBinding.tools"):
            GuardBinding(Deny(), tools=tools)

    def test_a_bad_mode_is_refused(self) -> None:
        with pytest.raises(ValueError, match="mode"):
            GuardBinding(Deny(), mode="warn")  # type: ignore[arg-type]

    def test_patterns_match_as_allowed_tools_does(self) -> None:
        binding = GuardBinding(Deny(), tools=["run_*", "exec"])
        assert binding.applies_to("run_sql") and binding.applies_to("exec")
        assert not binding.applies_to("fetch")

    def test_an_async_guard_is_refused_without_an_unawaited_warning(self) -> None:
        binding = GuardBinding(Async(), id="async_guard")
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            with pytest.raises(TypeError, match="async"):
                binding.check(GuardCall("t", {}))


class TestPolicyField:
    def test_bare_guards_are_bound(self) -> None:
        policy = SecurityPolicy(guards=[EvalRCEGuard(), GuardBinding(Deny(), id="d")])
        assert isinstance(policy.guards, tuple)
        assert [b.id for b in policy.guards] == ["EvalRCEGuard", "d"]

    def test_repeated_ids_are_refused(self) -> None:
        with pytest.raises(ValueError, match="repeats binding id"):
            SecurityPolicy(guards=(EvalRCEGuard(), EvalRCEGuard()))

    def test_a_non_sequence_is_refused(self) -> None:
        with pytest.raises(TypeError, match="SecurityPolicy.guards"):
            SecurityPolicy(guards=EvalRCEGuard())  # type: ignore[arg-type]

    def test_an_unbindable_guard_is_refused(self) -> None:
        with pytest.raises(TypeError, match="output_trust_guard"):
            SecurityPolicy(guards=(ToolOutputTrustGuard(),))

    def test_freeze_and_narrow_share_the_tuple(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], guards=(EvalRCEGuard(),))
        frozen = policy.freeze()
        assert frozen.guards is policy.guards
        child = frozen.narrow(allowed_tools=["run_sql"])
        assert child.guards is frozen.guards
        assert subset_problems(child, frozen) == []

    def test_a_child_without_the_parents_guards_is_wider(self) -> None:
        parent = SecurityPolicy(allowed_tools=["*"], guards=(EvalRCEGuard(),))
        child = SecurityPolicy(allowed_tools=["*"])
        assert any(problem.startswith("guards:") for problem in subset_problems(child, parent))

    def test_guards_are_in_the_digest_only_when_set(self) -> None:
        assert "guards" not in SecurityPolicy()._canonical_bytes().decode()
        frozen = SecurityPolicy(guards=(EvalRCEGuard(),)).freeze()
        frozen.guards = ()
        with pytest.raises(PolicyMutationError):
            frozen.verify_frozen()


class TestStep278:
    def test_a_refusal_shows_the_message_and_withholds_the_detail(self) -> None:
        refusal = _tool(
            SecurityPolicy(allowed_tools=["*"], guards=(GuardBinding(Deny(), id="no_drop"),))
        )(sql="DROP TABLE users")
        assert refusal["block_reason"] == "guard_denied"
        assert "This tool may not drop tables." in refusal["error"]
        assert "matched DROP" not in str(refusal)
        assert refusal["fix_hints"]

    def test_an_allowed_call_runs(self) -> None:
        assert _tool(SecurityPolicy(allowed_tools=["*"], guards=(Deny(),)))(sql="select 1") == "ran"

    def test_the_decision_record_names_the_layer_and_rule(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        config = AirlockConfig(enable_audit_log=False, decision_log=log)
        _tool(
            SecurityPolicy(allowed_tools=["*"], guards=(GuardBinding(Deny(), id="no_drop"),)),
            config,
        )(sql="drop")
        (decision,) = [record.details or {} for record in log.records()]
        assert decision["layer"] == "2.78:guards"
        assert decision["rule_id"] == "no_drop:no_drop"

    def test_the_first_refusal_wins(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        config = AirlockConfig(enable_audit_log=False, decision_log=log)
        policy = SecurityPolicy(
            allowed_tools=["*"],
            guards=(GuardBinding(Deny("first"), id="a"), GuardBinding(Deny("second"), id="b")),
        )
        _tool(policy, config)(sql="drop")
        assert (log.records()[0].details or {})["rule_id"] == "a:first"

    def test_a_binding_checks_only_the_tools_it_names(self) -> None:
        guard = Deny()
        assert _tool(
            SecurityPolicy(allowed_tools=["*"], guards=(GuardBinding(guard, tools=("fetch",)),))
        )(sql="drop") == ("ran")
        assert guard.calls == []

    @pytest.mark.parametrize("guard", [Raises(), ReturnsNone()])
    def test_a_guard_that_cannot_decide_refuses(self, guard: object, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        config = AirlockConfig(enable_audit_log=False, decision_log=log)
        refusal = _tool(
            SecurityPolicy(allowed_tools=["*"], guards=(GuardBinding(guard, id="broken"),)), config
        )(sql="select 1")
        assert refusal["block_reason"] == "policy_indeterminate"
        assert refusal["retryable"] is False
        assert "guard bug" not in str(refusal)
        assert (log.records()[0].details or {})["rule_id"] == "guard_error:broken"

    @pytest.mark.parametrize("guard", [Deny(), Raises()])
    def test_a_shadow_binding_lets_the_call_run(self, guard: object) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], guards=(GuardBinding(guard, id="s", mode="shadow"),)
        )
        assert _tool(policy)(sql="drop") == "ran"

    def test_a_warn_mode_guard_only_records(self) -> None:
        sink = ToolArgSinkGuard(shell_args=frozenset({"sql"}), mode="warn")
        assert _tool(SecurityPolicy(allowed_tools=["*"], guards=(sink,)))(sql="x; id") == "ran"

    def test_positional_arguments_are_read_by_name(self) -> None:
        guard = Deny()
        _tool(SecurityPolicy(allowed_tools=["*"], guards=(guard,)))("DROP TABLE t")
        assert guard.calls[0].arguments["sql"] == "DROP TABLE t"

    def test_the_guard_reads_identity_and_host_metadata(self) -> None:
        guard = Deny()
        with AirlockContext(agent_id="agent-7", metadata={"tenant": "acme"}):
            _tool(SecurityPolicy(allowed_tools=["*"], guards=(guard,)))(sql="select 1")
        call = guard.calls[0]
        assert (call.tool, call.agent_id, call.metadata["tenant"]) == (
            "run_sql",
            "agent-7",
            "acme",
        )

    def test_on_blocked_receives_the_detail(self) -> None:
        seen: list[tuple[str, dict[str, Any]]] = []
        config = AirlockConfig(
            enable_audit_log=False, on_blocked=lambda name, why, info: seen.append((why, info))
        )
        _tool(
            SecurityPolicy(allowed_tools=["*"], guards=(GuardBinding(Deny(), id="no_drop"),)),
            config,
        )(sql="drop")
        assert seen == [
            (
                "matched DROP at 0",
                {
                    "violation_type": "guard",
                    "guard": "no_drop",
                    "rule": "no_drop",
                    # 0.17.0: every info names the caller and the block reason.
                    "agent_id": None,
                    "session_id": None,
                    "block_reason": "guard_denied",
                },
            )
        ]

    def test_an_async_tool_is_checked(self) -> None:
        @Airlock(policy=SecurityPolicy(allowed_tools=["*"], guards=(Deny(),)), config=QUIET)
        async def run_sql(sql: str) -> str:
            return "ran"

        assert asyncio.run(run_sql(sql="drop"))["block_reason"] == "guard_denied"


class TestAdaptedGuardsOnTheCallPath:
    """Each shipped guard of the ``evaluate(args)`` family refuses its own payload through
    ``@Airlock``, keyed under the argument name that guard reads."""

    @pytest.mark.parametrize(
        ("guard", "name", "value"),
        [
            (CodeSandboxBridgeGuard(), "code", "import js; js.eval('x')"),
            (CodegenDelimiterInjectionGuard(), "code", "x\n'''\nimport os"),
            (EvalRCEGuard(), "code", "__import__('os')"),
            (FilterEvalRCEGuard(), "condition", "lambda u: u.role == 'admin' or exec('rce')"),
            (ReadOnlySQLGuard(), "sql", "DROP TABLE users"),
            (StdioCommandInjectionGuard(), "command", "ls; rm -rf /"),
            (SSRFEgressGuard(), "url", "http://169.254.169.254/latest/meta-data/"),
            (UnsafeDeserializationGuard(), "blob", pickle.dumps({"a": 1})),
        ],
    )
    def test_each_refuses_its_payload(self, guard: object, name: str, value: Any) -> None:
        @Airlock(policy=SecurityPolicy(allowed_tools=["*"], guards=(guard,)), config=QUIET)
        def tool(**kwargs: Any) -> str:
            return "ran"

        refusal = tool(**{name: value})
        assert isinstance(refusal, dict) and refusal["block_reason"] == "guard_denied"

    def test_the_sink_guard_names_the_argument_and_token(self) -> None:
        guard = ToolArgSinkGuard(shell_args=frozenset({"sql"}))
        refusal = _tool(SecurityPolicy(allowed_tools=["*"], guards=(guard,)))(sql="x; id")
        assert "'sql'" in refusal["error"] and refusal["retryable"] is True


class TestDeserializationTransport:
    """The transport an ``UnsafeDeserializationGuard`` checks is the host's declaration on
    the call's metadata, as at step 2.7; an argument named ``transport`` declares nothing."""

    GUARD = UnsafeDeserializationGuard(require_authenticated_transport=True)

    def _tool(self) -> Any:
        @Airlock(policy=SecurityPolicy(allowed_tools=["*"], guards=(self.GUARD,)), config=QUIET)
        def upload(blob: bytes, transport: Any = None) -> str:
            return "ran"

        return upload

    def test_bytes_without_a_declaration_are_refused(self) -> None:
        assert self._tool()(blob=b"\x00data")["block_reason"] == "guard_denied"

    def test_the_hosts_declaration_admits_them(self) -> None:
        with AirlockContext(metadata={"transport": {"authenticated": True, "tls": True}}):
            assert self._tool()(blob=b"\x00data") == "ran"

    def test_an_argument_declares_nothing(self) -> None:
        declared = {"authenticated": True, "tls": True}
        assert self._tool()(blob=b"\x00data", transport=declared)["block_reason"] == (
            "guard_denied"
        )
