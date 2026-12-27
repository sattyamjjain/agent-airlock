"""A shadow-mode policy's approver is asked about a shell command its rules refuse.

Under ``SecurityPolicy(enforcement="shadow")`` a refusal from step 2 on is recorded and the
call goes on. A shell command the rules answer "ask" reaches the policy's approver, whose
denial is never shadowed; a command they refuse (step 2.77) used to be waived without ever
reaching it. So a reading that turns an ask into a deny ran the call. With an approver, a
2.77 refusal shadow mode would waive is asked about instead, as step 2 asks about an
escalating tool, and what 2.77 found stays on the call's shadow record. With no approver,
and in enforce mode, nothing changes; a door's stand-in approver, which hands an escalation
to its host when the policy names none, is not one the policy names, so a door keeps
recording the refusal and allowing the call.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy, core
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.doors import engine as door_engine
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict
from agent_airlock.shell_command_policy import ShellCommandPolicy

SHELL = ShellCommandPolicy(deny=("rm *",), default="allow")
#: A deny rule's line, and one the shell policy refuses as unanalyzable: both shadowable.
REFUSED = ["rm -rf build", "python3 -c 'print(1)'"]


def _approver(verdict: OversightVerdict, seen: list[OversightRequest]) -> Any:
    def approve(request: OversightRequest) -> OversightResponse:
        seen.append(request)
        return OversightResponse(
            request_id=request.request_id,
            verdict=verdict,
            detail=f"decided {verdict.value}",
            approver="alice@example.com",
            args_digest=request.args_digest,
        )

    return approve


def _shell_tool(policy: SecurityPolicy, audit: Path | None = None) -> Any:
    config = AirlockConfig(audit_log_path=audit) if audit is not None else AirlockConfig()

    @Airlock(policy=policy, config=config)
    def run_shell(command: str) -> str:
        return "ran"

    return run_shell


def _shadow(approver: Any = None) -> SecurityPolicy:
    return SecurityPolicy(
        allowed_tools=["*"], shell_command_policy=SHELL, enforcement="shadow", approver=approver
    )


class TestAShadowPolicysApprover:
    @pytest.mark.parametrize("line", REFUSED)
    def test_its_denial_refuses_the_call(self, line: str) -> None:
        seen: list[OversightRequest] = []
        result = _shell_tool(_shadow(_approver(OversightVerdict.DENY, seen)))(line)
        assert isinstance(result, dict) and result["block_reason"] == "escalation_denied"
        assert len(seen) == 1 and seen[0].tool_name == "run_shell"

    @pytest.mark.parametrize("line", REFUSED)
    def test_its_grant_runs_the_call(self, line: str) -> None:
        seen: list[OversightRequest] = []
        assert _shell_tool(_shadow(_approver(OversightVerdict.GRANT, seen)))(line) == "ran"
        assert len(seen) == 1

    def test_one_that_times_out_refuses_the_call(self) -> None:
        seen: list[OversightRequest] = []
        result = _shell_tool(_shadow(_approver(OversightVerdict.TIMEOUT, seen)))(REFUSED[0])
        assert isinstance(result, dict) and result["block_reason"] == "escalation_timeout"

    def test_one_that_raises_refuses_the_call(self) -> None:
        def exploding(request: OversightRequest) -> OversightResponse:
            raise RuntimeError("the approval channel is down")

        result = _shell_tool(_shadow(exploding))(REFUSED[0])
        assert isinstance(result, dict) and result["success"] is False
        assert result["block_reason"] == "policy_indeterminate"

    def test_a_refusal_shadow_mode_never_waives_is_refused_unasked(self) -> None:
        # a URL host no reading decides is enforced under shadow mode: nobody is asked
        seen: list[OversightRequest] = []
        result = _shell_tool(_shadow(_approver(OversightVerdict.GRANT, seen)))(
            "curl http://[::1]x/"
        )
        assert isinstance(result, dict) and result["block_reason"] == "policy_violation"
        assert seen == []

    def test_what_2_77_found_stays_on_the_shadow_record(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        seen: list[OversightRequest] = []
        tool = _shell_tool(_shadow(_approver(OversightVerdict.GRANT, seen)), audit)
        assert tool(REFUSED[0]) == "ran"
        [record] = [r for r in iter_audit_records(audit) if r.get("tool_name") == "run_shell"]
        layers = [entry["layer"] for entry in record.get("shadow_refusals", [])]
        assert layers == ["2.77:shell_command"]
        assert [approval["verdict"] for approval in record.get("approvals", [])] == ["grant"]

    @pytest.mark.parametrize("line", REFUSED)
    def test_its_denial_leaves_no_shadow_entry(self, tmp_path: Path, line: str) -> None:
        # (round 1) the call does not go on, so 2.77's refusal is no shadowed one: it is not
        # on the shadow record, and its `on_blocked` call is not marked shadowed
        audit = tmp_path / "audit.jsonl"
        blocked: list[dict[str, Any]] = []
        policy = _shadow(_approver(OversightVerdict.DENY, []))

        @Airlock(
            policy=policy,
            config=AirlockConfig(
                audit_log_path=audit, on_blocked=lambda _t, _r, info: blocked.append(dict(info))
            ),
        )
        def run_shell(command: str) -> str:
            return "ran"

        assert isinstance(run_shell(line), dict)
        [record] = [r for r in iter_audit_records(audit) if r.get("tool_name") == "run_shell"]
        assert not record.get("shadow_refusals")
        assert blocked and not any(info.get("shadow") for info in blocked)

    @pytest.mark.parametrize("line", REFUSED)
    def test_its_grant_marks_the_refusal_shadowed(self, tmp_path: Path, line: str) -> None:
        audit = tmp_path / "audit.jsonl"
        blocked: list[dict[str, Any]] = []

        @Airlock(
            policy=_shadow(_approver(OversightVerdict.GRANT, [])),
            config=AirlockConfig(
                audit_log_path=audit, on_blocked=lambda _t, _r, info: blocked.append(dict(info))
            ),
        )
        def run_shell(command: str) -> str:
            return "ran"

        assert run_shell(line) == "ran"
        [record] = [r for r in iter_audit_records(audit) if r.get("tool_name") == "run_shell"]
        assert [e["layer"] for e in record["shadow_refusals"]] == ["2.77:shell_command"]
        assert [info.get("shadow") for info in blocked] == [True]

    def test_a_command_the_rules_allow_never_asks(self) -> None:
        seen: list[OversightRequest] = []
        assert _shell_tool(_shadow(_approver(OversightVerdict.DENY, seen)))("ls -la") == "ran"
        assert seen == []


class TestWithoutAnApprover:
    @pytest.mark.parametrize("line", REFUSED)
    def test_shadow_mode_lets_the_refused_command_run_as_before(
        self, line: str, tmp_path: Path
    ) -> None:
        audit = tmp_path / "audit.jsonl"
        assert _shell_tool(_shadow(), audit)(line) == "ran"
        [record] = [r for r in iter_audit_records(audit) if r.get("tool_name") == "run_shell"]
        entries = record.get("shadow_refusals", [])
        assert [(e["layer"], e["block_reason"]) for e in entries] == [
            ("2.77:shell_command", "policy_violation")
        ]  # one entry, 2.77's own: nothing was asked
        assert not record.get("approvals")


class TestEnforceMode:
    @pytest.mark.parametrize("line", REFUSED)
    def test_a_refused_command_is_refused_without_asking(self, line: str) -> None:
        seen: list[OversightRequest] = []
        policy = SecurityPolicy(
            allowed_tools=["*"],
            shell_command_policy=SHELL,
            approver=_approver(OversightVerdict.GRANT, seen),
        )
        result = _shell_tool(policy)(line)
        assert isinstance(result, dict) and result["block_reason"] == "policy_violation"
        assert seen == []


def _door(tmp_path: Path, policy: SecurityPolicy, command: str) -> dict[str, Any]:
    """``airlock check``'s verdict (a ``DecisionEngine``, ``defer_to_host`` as default) on a
    ``run_shell`` call, as a dict."""
    state = Path(tempfile.mkdtemp(prefix="door-", dir=tmp_path))
    engine = DecisionEngine(
        policy, config=AirlockConfig(audit_log_path=state / "audit.jsonl"), state_dir=state / "s"
    )
    request = {
        "schema": "airlock.check/v1",
        "tool": {
            "name": "run_shell",
            "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}},
        },
        "arguments": {"command": command},
    }
    verdict: dict[str, Any] = json.loads(engine.check(request).to_json())
    return verdict


class TestADoor:
    @pytest.mark.parametrize("line", REFUSED)
    def test_with_no_approver_it_records_the_refusal_and_allows(
        self, tmp_path: Path, line: str
    ) -> None:
        """The door's stand-in approver is not asked: the verdict is 1.3.10's."""
        verdict = _door(tmp_path, _shadow(), line)
        assert verdict["decision"] == "allow"
        layers = [entry["layer"] for entry in verdict["shadow_refusals"]]
        assert layers == ["2.77:shell_command"]

    @pytest.mark.parametrize("line", REFUSED)
    def test_the_policys_own_approver_is_asked(self, tmp_path: Path, line: str) -> None:
        seen: list[OversightRequest] = []
        denied = _door(tmp_path, _shadow(_approver(OversightVerdict.DENY, seen)), line)
        assert denied["decision"] == "deny" and len(seen) == 1
        granted = _door(tmp_path, _shadow(_approver(OversightVerdict.GRANT, seen)), line)
        assert granted["decision"] == "allow" and len(seen) == 2

    def test_a_command_the_rules_ask_about_still_asks_the_host(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            shell_command_policy=ShellCommandPolicy(ask=("rm *",), default="allow"),
            enforcement="shadow",
        )
        assert _door(tmp_path, policy, "rm -rf build")["decision"] == "ask"

    def test_only_the_stand_in_it_installs_is_not_the_policys_own(self) -> None:
        # (round 1) the exact object a door installs, not its class: a `_DeferToHost` given
        # as a policy's own approver, a subclass of it, or one marked by an attribute or a
        # metaclass is an approver the policy names
        installed = core._stand_in(door_engine._DeferToHost())
        assert not core._names_approver(SecurityPolicy(approver=installed))

        class Sub(door_engine._DeferToHost):
            pass

        class Meta(type):
            __airlock_stand_in_approver__ = True

        class ByMeta(metaclass=Meta):
            def __call__(self, request: OversightRequest) -> None:
                return None

        marked = _approver(OversightVerdict.DENY, [])
        marked.__airlock_stand_in_approver__ = True
        for named in (door_engine._DeferToHost(), Sub(), ByMeta(), marked):
            assert core._names_approver(SecurityPolicy(approver=named))

    def test_the_door_installs_a_recorded_stand_in(self, tmp_path: Path) -> None:
        engine = DecisionEngine(
            _shadow(), config=AirlockConfig(enable_audit_log=False), state_dir=tmp_path / "s"
        )
        derived, _digest = engine._deferred(_shadow())
        assert isinstance(derived.approver, door_engine._DeferToHost)
        assert not core._names_approver(derived)

    @pytest.mark.parametrize("line", REFUSED)
    def test_a_subclass_given_as_the_policys_approver_is_asked(
        self, tmp_path: Path, line: str
    ) -> None:
        seen: list[OversightRequest] = []

        class Refusing(door_engine._DeferToHost):
            def __call__(self, request: OversightRequest) -> OversightResponse:
                result: OversightResponse = _approver(OversightVerdict.DENY, seen)(request)
                return result

        result = _shell_tool(_shadow(Refusing()))(line)
        assert isinstance(result, dict) and result["block_reason"] == "escalation_denied"
        assert len(seen) == 1
        assert _door(tmp_path, _shadow(Refusing()), line)["decision"] == "deny"
