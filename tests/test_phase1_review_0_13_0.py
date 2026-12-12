"""What the 0.13.0 review of the guard, shadow-mode and policy-file work found.

Each test failed before its fix: a revoked grant came back to life through
``PresetBundle.attach``; a delegation chain's post-quantum requirement could be shadowed;
shadow mode waived the config's own gates (paths, the sandbox requirement, endpoints); the
frozen digest could not see settings most shipped guards keep in private attributes; a
policy-file reload kept a stale guard, and an unexpected error during a reload skipped
``on_reload_error="deny"``; a pack could name one factory twice and lose one.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock import policy_file as pf
from agent_airlock.approvals import StandingGrant
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.guards import GuardBinding, GuardCall, GuardResult
from agent_airlock.mcp_spec.eval_rce_guard import EvalRCEGuard
from agent_airlock.pack.manifest import PackManifestError, load_manifest
from agent_airlock.policy import PolicyMutationError
from agent_airlock.policy_presets import build_preset, ssrf_egress_guard_defaults
from agent_airlock.safe_types import SafeURLValidator
from agent_airlock.trace_redaction import TraceRedactionPolicy

QUIET = AirlockConfig(enable_audit_log=False)


class TestAttachKeepsRuntimeState:
    def test_a_revoked_grant_stays_revoked(self) -> None:
        grant = StandingGrant(tool="refund", arguments={"order": "1"}, grant_id="g1")
        policy = SecurityPolicy(standing_grants=[grant])
        policy.revoke_standing_grant("g1")
        attached = ssrf_egress_guard_defaults().attach(policy)
        assert "g1" in attached._revoked_grants
        assert attached.standing_grant_for("refund", {"order": "1"}) is None

    def test_a_spent_rate_limit_stays_spent(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], rate_limits={"tool": "1/hour"})

        @Airlock(policy=policy, config=QUIET)
        def tool() -> str:
            return "ran"

        assert tool() == "ran"
        attached = ssrf_egress_guard_defaults().attach(policy)

        @Airlock(policy=attached, config=QUIET)
        def tool() -> str:  # noqa: F811 - the same tool under the attached policy
            return "ran"

        assert tool()["block_reason"] == "rate_limit"


class TestShadowModeLimits:
    def test_a_delegation_chains_pq_requirement_is_not_shadowed(self) -> None:
        parent = SecurityPolicy(allowed_tools=["send"], require_pq_key_exchange=True)

        @Airlock(policy=SecurityPolicy(allowed_tools=["*"], enforcement="shadow"), config=QUIET)
        def send(text: str) -> str:
            return "sent"

        lease = AirlockContext(agent_id="planner").delegate(
            parent.narrow(allowed_tools=["send"]), parent_policy=parent
        )
        with lease:
            refused = send(text="hi")
        assert isinstance(refused, dict) and refused["metadata"]["policy"] == "DelegationCeiling"

    def test_the_sandbox_requirement_is_not_shadowed(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            capability_policy=CapabilityPolicy(granted=Capability.PROCESS_SHELL),
            enforcement="shadow",
        )

        @Airlock(policy=policy, config=QUIET)
        @requires(Capability.PROCESS_SHELL)
        def shell(cmd: str) -> str:
            return "ran on the host"

        assert shell(cmd="ls")["block_reason"] == "capability_denied"

    def test_a_path_violation_is_not_shadowed(self, tmp_path: Path) -> None:
        config = AirlockConfig(
            enable_audit_log=False,
            filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]),
        )

        @Airlock(policy=SecurityPolicy(allowed_tools=["*"], enforcement="shadow"), config=config)
        def read(path: str) -> str:
            return "read"

        assert read(path="/etc/passwd")["block_reason"] == "path_violation"

    def test_every_guard_binding_records_under_a_shadow_policy(self, tmp_path: Path) -> None:
        class Deny:
            def __init__(self, rule: str) -> None:
                self.rule = rule

            def check_call(self, call: GuardCall) -> GuardResult:
                return GuardResult.deny(self.rule, "no")

        audit = tmp_path / "audit.jsonl"
        policy = SecurityPolicy(
            allowed_tools=["*"],
            guards=(GuardBinding(Deny("a"), id="a"), GuardBinding(Deny("b"), id="b")),
            enforcement="shadow",
        )

        @Airlock(policy=policy, config=AirlockConfig(audit_log_path=audit))
        def tool() -> str:
            return "ran"

        assert tool() == "ran"
        import json

        (record,) = [
            json.loads(line) for line in audit.read_text().splitlines() if line.startswith("{")
        ]
        assert [e["rule_id"] for e in record["shadow_refusals"]] == ["a:a", "b:b"]


class TestTheDigestSeesPrivateSettings:
    def test_a_guard_that_keeps_its_settings_private(self) -> None:
        wide = SecurityPolicy(guards=(EvalRCEGuard(),))
        narrow = SecurityPolicy(guards=(EvalRCEGuard(extra_sinks=frozenset({"run_it"})),))
        assert wide._compute_policy_digest() != narrow._compute_policy_digest()

    def test_a_callable_object_with_settings(self) -> None:
        one = SecurityPolicy(guards=(SafeURLValidator(allowed_hosts=["a.example"]),))
        two = SecurityPolicy(guards=(SafeURLValidator(allowed_hosts=["b.example"]),))
        assert one._compute_policy_digest() != two._compute_policy_digest()

    def test_swapping_in_a_differently_configured_guard_is_caught(self) -> None:
        frozen = SecurityPolicy(guards=(GuardBinding(EvalRCEGuard(), id="e"),)).freeze()
        frozen.guards = (GuardBinding(EvalRCEGuard(extra_sinks=frozenset({"x"})), id="e"),)
        with pytest.raises(PolicyMutationError):
            frozen.verify_frozen()

    def test_the_settings_digest_is_worked_out_once(self) -> None:
        guard = EvalRCEGuard()
        policy = SecurityPolicy(guards=(guard,)).freeze()
        policy.verify_frozen()
        assert "_airlock_settings_digest" in vars(guard)


def _write(tmp_path: Path, text: str, name: str = "policy.toml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


class TestPolicyFileReview:
    def test_a_rotated_secret_reaches_the_reloaded_guard(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        text = """schema_version = 1
[trace_redaction]
enabled = true
tenant_id = "t"
watermark_secret = { env = "AIRLOCK_REVIEW_SECRET" }
"""
        monkeypatch.setenv("AIRLOCK_REVIEW_SECRET", "old")
        path = _write(tmp_path, text)
        resolver = pf.PolicyFile(path, check_interval=0)
        monkeypatch.setenv("AIRLOCK_REVIEW_SECRET", "new")
        resolver.reload()
        trace = resolver.policy.trace_redaction
        assert isinstance(trace, TraceRedactionPolicy) and trace.watermark_secret == "new"

    def test_an_unexpected_error_during_a_reload_honours_deny(self, tmp_path: Path) -> None:
        good = 'schema_version = 1\nallowed_tools = ["fetch"]\n'
        path = _write(tmp_path, good)
        resolver = pf.PolicyFile(path, check_interval=0, on_reload_error="deny")
        _write(tmp_path, good + "\n[tool_arg_sink_guard]\nref = 5\n")
        os.utime(path, ns=(1, 1))
        for _ in range(2):
            with pytest.raises(pf.PolicyFileError, match="did not load"):
                resolver(None)

    def test_check_reports_it_rather_than_raising(self, tmp_path: Path) -> None:
        result = pf.check_policy_file(
            _write(tmp_path, "schema_version = 1\n[tool_arg_sink_guard]\nref = 5\n")
        )
        assert not result.ok

    def test_a_literal_is_matched_by_type(self) -> None:
        from typing import Literal

        with pytest.raises(pf.PolicyFileError):
            pf._convert(True, Literal[1], "x")

    def test_a_var_keyword_parameter_is_not_a_key(self) -> None:
        class Loose:
            def __init__(self, name: str = "", **extra: Any) -> None:
                self.extra = extra

        with pytest.raises(pf.PolicyFileError, match="unknown key"):
            pf._construct(Loose, {"extra": {"a": 1}}, "loose", refs={})


class TestRegistry:
    def test_build_preset_uses_the_registered_factory(self) -> None:
        assert build_preset("ssrf_egress_guard_defaults")["preset_id"] == "ssrf_egress_guard"

    def test_a_pack_naming_one_factory_twice_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "manifest.yaml"
        path.write_text(
            "pack_id: p\nversion: 1\nprimary_source: https://example.com\npresets:\n"
            "  - factory: ssrf_egress_guard_defaults\n"
            "  - factory: ssrf_egress_guard_defaults\n",
            encoding="utf-8",
        )
        with pytest.raises(PackManifestError, match="twice"):
            load_manifest(path)


class TestSecondReview:
    """The silent-failure review of the same work."""

    def test_shadow_mode_does_not_skip_an_approver(self) -> None:
        asked: list[str] = []

        def deny(request: Any) -> Any:
            from agent_airlock.oversight import OversightResponse, OversightVerdict

            asked.append(request.tool_name)
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.DENY)

        policy = SecurityPolicy(
            allowed_tools=["read_*"],
            default_deny=True,
            escalate_tools={"pay": "payments need review"},
            approver=deny,
            enforcement="shadow",
        )

        @Airlock(policy=policy, config=QUIET)
        def pay(amount: int) -> str:
            return "PAID"

        assert pay(amount=5) != "PAID"

    @pytest.mark.parametrize("gate", ["sink", "secret", "guard"])
    def test_unreadable_input_is_not_shadowed(self, gate: str) -> None:
        from agent_airlock.argument_secret_guard import ArgumentSecretGuard
        from agent_airlock.tool_arg_sink_guard import ToolArgSinkGuard

        fields: dict[str, Any] = {
            "sink": {"tool_arg_sink_guard": ToolArgSinkGuard(screen_all_str_args=True)},
            "secret": {"argument_secret_guard": ArgumentSecretGuard()},
            "guard": {"guards": (EvalRCEGuard(),)},
        }[gate]
        policy = SecurityPolicy(allowed_tools=["*"], enforcement="shadow", **fields)

        @Airlock(policy=policy, config=QUIET)
        def tool(data: Any) -> str:
            return "RAN"

        deep: Any = "x"
        for _ in range(40):
            deep = [deep]
        assert tool(data=deep) != "RAN"

    def test_preset_args_resolve_env(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_REVIEW_HOST", "internal.example")
        text = (
            'schema_version = 1\n[[guards]]\npreset = "ssrf_egress_guard_defaults"\n'
            'args = { allow_internal_hosts = [{ env = "AIRLOCK_REVIEW_HOST" }] }\n'
        )
        policy = pf.load_policy_file(_write(tmp_path, text)).policy
        assert policy.guards[0].guard.guard._allow_hosts == frozenset({"internal.example"})

    @pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="POSIX, not root")
    def test_an_unreadable_file(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "schema_version = 1\n")
        path.chmod(0o000)
        try:
            with pytest.raises(pf.PolicyFileError, match="cannot read"):
                pf.load_policy_file(path)
            assert not pf.check_policy_file(path).ok
        finally:
            path.chmod(0o600)

    def test_deep_json(self, tmp_path: Path) -> None:
        text = '{"schema_version": 1, "allowed_tools": ' + "[" * 200_000 + "]" * 200_000 + "}"
        path = _write(tmp_path, text, "policy.json")
        with pytest.raises(pf.PolicyFileError, match="too deeply"):
            pf.load_policy_file(path)
        assert not pf.check_policy_file(path).ok

    def test_check_still_reads_the_rest_when_refs_are_missing(self, tmp_path: Path) -> None:
        text = 'schema_version = 1\nescalation_timeout_seconds = -1\napprover = { ref = "a" }\n'
        assert not pf.check_policy_file(_write(tmp_path, text)).ok
        text = (
            'schema_version = 1\n[action_contradiction_gate]\npredicate = { ref = "p" }\n'
            'action = "bogus"\n'
        )
        assert not pf.check_policy_file(_write(tmp_path, text, "b.toml")).ok

    def test_a_guard_error_reaches_on_blocked(self) -> None:
        class Broken:
            def check_call(self, call: GuardCall) -> GuardResult:
                raise RuntimeError("bug")

        heard: list[dict[str, Any]] = []
        config = AirlockConfig(
            enable_audit_log=False, on_blocked=lambda name, why, info: heard.append(info)
        )

        @Airlock(
            policy=SecurityPolicy(allowed_tools=["*"], guards=(GuardBinding(Broken(), id="b"),)),
            config=config,
        )
        def tool() -> str:
            return "ran"

        assert tool()["block_reason"] == "policy_indeterminate"
        assert heard == [
            {
                "violation_type": "guard_error",
                "guard": "b",
                "agent_id": None,
                "session_id": None,
                "block_reason": "policy_indeterminate",
            }
        ]

    def test_a_call_inside_an_approver_reports_at_once(self) -> None:
        from agent_airlock.oversight import OversightResponse, OversightVerdict

        heard: list[str] = []
        config = AirlockConfig(
            enable_audit_log=False, on_blocked=lambda name, why, info: heard.append(name)
        )

        @Airlock(policy=SecurityPolicy(denied_tools=["lookup_denied"]), config=config)
        def lookup_denied() -> str:
            return "x"

        def approver(request: Any) -> Any:
            lookup_denied()
            assert heard == ["lookup_denied"], "the inner refusal waited for the outer call"
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.GRANT)

        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"pay": "review"}, approver=approver
        )

        @Airlock(policy=policy, config=config)
        def pay() -> str:
            return "PAID"

        assert pay() == "PAID"
        assert heard == ["lookup_denied"]

    def test_every_string_reads_nested_and_refuses_unreadable(self) -> None:
        from agent_airlock.policy_presets import mobile_mcp_intent_guard_2026_05

        policy = mobile_mcp_intent_guard_2026_05().attach(SecurityPolicy(allowed_tools=["*"]))

        @Airlock(policy=policy, config=QUIET)
        def mobile_open_url(urls: list[str]) -> str:
            return "opened"

        assert mobile_open_url(urls=["intent:#Intent;end"]) != "opened"

    def test_duplicate_yaml_entry_ids(self, tmp_path: Path) -> None:
        from agent_airlock.preset_loader import PresetParseError, load_yaml_preset

        path = tmp_path / "p.yaml"
        path.write_text(
            "schema_version: 1\npreset_id: p\nprimary_source: https://x.example\n"
            'disclosed_at: "2026-04"\npresets:\n'
            "  - id: a\n    factory: ssrf_egress_guard_defaults\n    primary_source: https://x.example\n"
            "  - id: a\n    factory: tool_arg_sink_defaults\n    primary_source: https://x.example\n",
            encoding="utf-8",
        )
        with pytest.raises(PresetParseError, match="repeat"):
            load_yaml_preset(path)

    def test_an_unknown_pack_key(self, tmp_path: Path) -> None:
        path = tmp_path / "manifest.yaml"
        path.write_text(
            "pack_id: p\nversion: 1\nprimary_source: https://example.com\npresets:\n"
            "  - factory: ssrf_egress_guard_defaults\n    agrs: x\n",
            encoding="utf-8",
        )
        with pytest.raises(PackManifestError, match="unknown field"):
            load_manifest(path)

    def test_attach_tools_on_a_field_preset(self) -> None:
        from agent_airlock.policy_presets import shell_command_defaults

        with pytest.raises(ValueError, match="apply to every tool"):
            shell_command_defaults().attach(SecurityPolicy(), tools=["bash"])

    def test_warn_mode_guards_record_shadow_refusals(self, tmp_path: Path) -> None:
        import json

        from agent_airlock.sequence_guard import ENTRY_SENTINEL, SequenceGuard

        audit = tmp_path / "audit.jsonl"
        guard = SequenceGuard(mode="declared", action="warn", dag={ENTRY_SENTINEL: {"other"}})

        @Airlock(
            policy=SecurityPolicy(allowed_tools=["*"], sequence_guard=guard),
            config=AirlockConfig(audit_log_path=audit),
        )
        def tool() -> str:
            return "ran"

        with AirlockContext(agent_id="a1"):
            assert tool() == "ran"
        (record,) = [json.loads(x) for x in audit.read_text().splitlines() if x.startswith("{")]
        assert record["shadow_refusals"][0]["layer"] == "2.5:sequence_guard"
