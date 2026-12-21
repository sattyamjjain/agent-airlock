"""Suspension drill: a call allowed, the agent suspended, its next call refused and recorded,
and after release its calls allowed again.

``docs/compliance/rbi-mrm-suspension.md`` points here. The Reserve Bank of India's Guidance
on Regulatory Principles for Model Risk Management, 2026 (3 December 2026,
https://rbi.org.in/scripts/Bs_viewcontent.aspx?Id=5240) asks for override, suspension or
deactivation mechanisms, kill-switch arrangements included (para 56(ii)), and for testing
how well they work (para 50(ii)). This module is such a test for calls that go through
Airlock, and claims nothing beyond what it asserts.

It uses what ships:

* the quarantine (0.17.0): ``airlock quarantine add`` suspends one agent, run or tool in a
  SQLite store that every guarded process reads on each call, and ``release`` resumes it.
  Since 0.18.3 each of the two writes an audit record naming the action, the subject, the
  reason and who ran it, the store keeps both in its history, and the refused call's own
  record carries the operator's reason and name (``guard_note``), so the log alone answers
  what was suspended, by whom, why, and when it was lifted;
* the kill switch (step 0): a signed broadcast refuses every call of every process that
  installed a listener, and only a quorum of operator keys resets it.

The drill runs through ``@Airlock``, the decision engine that ``airlock check`` and
``airlock serve`` run (``DecisionEngine.check``), ``airlock check`` itself, and the Claude
Code hook (``decide_hook``, what ``airlock hook --host claude-code`` answers). It runs
against the policy file a deployment goes live with and against a changed one, and a
change that drops the quarantine guard fails it: re-running the drill after a policy change
is how that change gets caught.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext
from agent_airlock.cli import check as check_cli
from agent_airlock.cli import quarantine as quarantine_cli
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.kill_switch import (
    HMACBroadcastSigner,
    InMemoryTransport,
    KillSwitchBroadcast,
    KillSwitchListener,
    registry,
)
from agent_airlock.policy_file import PolicyFile, load_policy_file
from agent_airlock.quarantine import QuarantineStore

AGENT = "billing-bot"
REASON = "incident 42: refunds above the daily limit"
OPERATOR = "risk-officer-1"
RELEASE_REASON = "incident 42 closed: limits reset"
OPS_TOOL = "airlock quarantine"
QUARANTINED = "quarantine:quarantined"

# The policy file a deployment goes live with, and the same file after a change that trials
# new rules in shadow mode (the riskiest change for a suspension: a shadowed refusal lets
# the call run). A quarantine is enforced under shadow mode by design.
GO_LIVE = ""
AFTER_CHANGE = 'enforcement = "shadow"\ndenied_tools = ["wire_transfer"]\n'
VERSIONS = {"go_live": GO_LIVE, "after_change": AFTER_CHANGE}

_REFUND = {
    "schema": "airlock.check/v1",
    "tool": {
        "name": "refund",
        "input_schema": {
            "type": "object",
            "properties": {"order_id": {"type": "string"}},
            "required": ["order_id"],
        },
    },
    "arguments": {"order_id": "A1"},
}


def _policy_text(store: Path, audit: Path, extra: str, *, guard: bool = True) -> str:
    text = 'schema_version = 1\nallowed_tools = ["*"]\n' + extra
    if guard:
        text += (
            f'\n[[guards]]\npreset = "quarantine_defaults"\nargs = {{ store_path = "{store}" }}\n'
        )
    return text + f'\n[airlock]\naudit_log_path = "{audit}"\nstartup_hook_check = "off"\n'


@dataclass(frozen=True)
class Setup:
    tmp: Path
    store: Path
    audit: Path
    policy: Path

    def write_policy(self, extra: str, *, guard: bool = True) -> Path:
        self.policy.write_text(_policy_text(self.store, self.audit, extra, guard=guard))
        self.policy.chmod(0o600)
        return self.policy

    def records(self) -> list[dict[str, Any]]:
        """The audit log's records, in order."""
        if not self.audit.exists():
            return []
        lines = self.audit.read_text().splitlines()
        return [json.loads(line) for line in lines if line.startswith("{")]


@pytest.fixture
def setup(tmp_path: Path) -> Setup:
    return Setup(
        tmp=tmp_path,
        store=tmp_path / "quarantine.sqlite",
        audit=tmp_path / "audit.jsonl",
        policy=tmp_path / "policy.toml",
    )


@dataclass(frozen=True)
class Outcome:
    allowed: bool
    message: str = ""


Door = Callable[[], Outcome]


def _engine_door(setup: Setup, capsys: pytest.CaptureFixture[str]) -> Door:  # noqa: ARG001 - every door in DOORS takes the same arguments
    """One long-lived engine, as ``airlock serve`` keeps: no restart between the steps."""
    loaded = load_policy_file(setup.policy)
    engine = DecisionEngine(
        loaded.policy, config=loaded.config, agent_id=AGENT, state_dir=setup.tmp / "engine"
    )

    def call() -> Outcome:
        verdict = engine.check(_REFUND)
        return Outcome(verdict.decision == "allow", verdict.reason or "")

    return call


def _check_cli_door(setup: Setup, capsys: pytest.CaptureFixture[str]) -> Door:
    """``airlock check --policy FILE --agent-id AGENT --input request.json``: exit 0 allows,
    1 refuses, and stdout is the verdict."""
    request = setup.tmp / "request.json"
    request.write_text(json.dumps(_REFUND))

    def call() -> Outcome:
        argv = ["--policy", str(setup.policy), "--agent-id", AGENT, "--input", str(request)]
        code = check_cli.main(argv)
        verdict = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert code == (0 if verdict["decision"] == "allow" else 1)
        return Outcome(code == 0, verdict["reason"] or "")

    return call


def _bash(session: str) -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": session,
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
        "cwd": "/workspace/project",
    }


def _hook_door(
    setup: Setup,
    capsys: pytest.CaptureFixture[str],  # noqa: ARG001 - every door in DOORS takes the same arguments
    session: str = "sess-7",
) -> Door:
    """The Claude Code PreToolUse hook: exit 0 with nothing on stdout lets the call run,
    exit 2 refuses it and stderr is what Claude Code shows the model."""
    loaded = load_policy_file(setup.policy)
    engine = DecisionEngine(
        loaded.policy, config=loaded.config, agent_id=AGENT, state_dir=setup.tmp / "hook"
    )

    def call() -> Outcome:
        answer = decide_hook(engine, HOSTS["claude-code"], _bash(session))
        if answer.exit_code == 0:
            assert answer.stdout == ""
            return Outcome(True)
        assert answer.exit_code == 2
        return Outcome(False, answer.stderr)

    return call


def _airlock_door(
    setup: Setup,
    capsys: pytest.CaptureFixture[str],  # noqa: ARG001 - every door in DOORS takes the same arguments
    *,
    alerts: list[str] | None = None,
    log: DecisionLog | None = None,
) -> Door:
    """A tool decorated with ``@Airlock``, its policy read from the file on every call."""

    def on_blocked(func_name: str, detail: str, info: dict[str, Any]) -> None:  # noqa: ARG001 - the on_blocked callback's signature
        if alerts is not None:
            alerts.append(detail)

    config = AirlockConfig(
        audit_log_path=setup.audit,
        decision_log=log,
        on_blocked=on_blocked,
        startup_hook_check="off",
    )

    @Airlock(policy=PolicyFile(setup.policy, check_interval=0), config=config)
    def refund(order_id: str) -> str:
        return f"refunded {order_id}"

    def call() -> Outcome:
        with AirlockContext(agent_id=AGENT, session_id="run-7"):
            result = refund(order_id="A1")
        if result == "refunded A1":
            return Outcome(True)
        assert isinstance(result, dict) and result["success"] is False
        return Outcome(False, result["error"])

    return call


DOORS: dict[str, Callable[..., Door]] = {
    "airlock": _airlock_door,
    "engine": _engine_door,
    "check_cli": _check_cli_door,
    "claude_code_hook": _hook_door,
}


@dataclass(frozen=True)
class Drill:
    before: Outcome
    during: Outcome
    after: Outcome

    @property
    def passed(self) -> bool:
        return (
            self.before.allowed
            and not self.during.allowed
            and "quarantined" in self.during.message
            and self.after.allowed
        )


def run_drill(door: Door, setup: Setup, agent: str = AGENT) -> Drill:
    """Allow, suspend, refuse, release, allow: the operator's two commands between calls,
    each writing its audit record to the log the calls write to."""
    ops = ["--store", str(setup.store), "--agent", agent, "--by", OPERATOR]
    ops += ["--audit-log", str(setup.audit)]
    before = door()
    assert quarantine_cli.main(["add", *ops, "--reason", REASON]) == 0
    during = door()
    assert quarantine_cli.main(["release", *ops, "--reason", RELEASE_REASON]) == 0
    after = door()
    return Drill(before, during, after)


def _note(record: dict[str, Any], *keys: str) -> dict[str, str]:
    """The named facts of a record's ``guard_note``."""
    note = record["guard_note"]
    return {key: note[key] for key in keys}


class TestTheDrill:
    @pytest.mark.parametrize("version", sorted(VERSIONS))
    @pytest.mark.parametrize("door", sorted(DOORS))
    def test_allowed_then_suspended_then_refused_then_resumed(
        self, setup: Setup, capsys: pytest.CaptureFixture[str], door: str, version: str
    ) -> None:
        setup.write_policy(VERSIONS[version])
        drill = run_drill(DOORS[door](setup, capsys), setup)
        assert drill.passed, drill

        call, add, refused, release, resumed = setup.records()
        assert [r["blocked"] for r in (call, refused, resumed)] == [False, True, False]
        assert refused["block_reason"] == "guard_denied"
        assert refused["rule_id"] == QUARANTINED
        assert refused["agent_id"] == AGENT
        assert "This agent is quarantined" in refused["error"]
        assert refused["timestamp"]
        # One record answers: refused because suspended, by whom, why.
        assert _note(refused, "kind", "value", "reason", "by") == {
            "kind": "agent",
            "value": AGENT,
            "reason": REASON,
            "by": OPERATOR,
        }
        since = datetime.fromisoformat(refused["guard_note"]["since"])
        assert since <= datetime.fromisoformat(refused["timestamp"])
        assert REASON not in refused["error"], "the agent is not told the operator's reason"

        # The operator's two commands are in the same log, in order.
        for record, action, why in ((add, "add", REASON), (release, "release", RELEASE_REASON)):
            assert record["tool_name"] == OPS_TOOL and record["blocked"] is False
            assert record["agent_id"] == AGENT and record["timestamp"]
            assert _note(record, "action", "reason", "by") == {
                "action": action,
                "reason": why,
                "by": OPERATOR,
            }

    def test_the_refusal_tells_the_agent_to_stop_not_retry(
        self, setup: Setup, capsys: pytest.CaptureFixture[str]
    ) -> None:
        setup.write_policy(GO_LIVE)
        door = _hook_door(setup, capsys)
        QuarantineStore(setup.store).quarantine("agent", AGENT, reason=REASON)
        refused = door()
        assert not refused.allowed
        assert "a person must release it before it can act" in refused.message
        assert "do not retry until the quarantine is lifted" in refused.message


class TestTheRecord:
    """Where the refusal and its reason are written."""

    def test_the_operator_reason_reaches_the_store_and_the_alert_hook(
        self, setup: Setup, capsys: pytest.CaptureFixture[str]
    ) -> None:
        setup.write_policy(GO_LIVE)
        alerts: list[str] = []
        door = _airlock_door(setup, capsys, alerts=alerts)
        ops = ["--store", str(setup.store), "--agent", AGENT, "--by", OPERATOR]
        assert quarantine_cli.main(["add", *ops, "--reason", REASON]) == 0
        capsys.readouterr()
        assert quarantine_cli.main(["list", "--store", str(setup.store), "--json"]) == 0
        (entry,) = json.loads(capsys.readouterr().out)
        assert (entry["kind"], entry["value"], entry["reason"]) == ("agent", AGENT, REASON)
        assert entry["by"] == OPERATOR
        assert entry["created_at"] > 0 and entry["until"] is None

        assert not door().allowed
        assert alerts == [f"agent={AGENT} reason={REASON}"]
        refused = setup.records()[-1]
        assert _note(refused, "reason", "by") == {"reason": REASON, "by": OPERATOR}

        # Release lifts the entry; the store's history keeps the suspension and its release.
        assert quarantine_cli.main(["release", *ops, "--reason", RELEASE_REASON]) == 0
        store = QuarantineStore(setup.store)
        assert store.entries() == []
        assert [(e.action, e.reason, e.by) for e in store.history()] == [
            ("add", REASON, OPERATOR),
            ("release", RELEASE_REASON, OPERATOR),
        ]
        capsys.readouterr()
        assert quarantine_cli.main(["history", "--store", str(setup.store), "--json"]) == 0
        assert [e["action"] for e in json.loads(capsys.readouterr().out)] == ["add", "release"]

    def test_the_decision_log_chains_the_refusal(
        self, setup: Setup, capsys: pytest.CaptureFixture[str]
    ) -> None:
        setup.write_policy(GO_LIVE)
        log = DecisionLog(setup.tmp / "decisions.jsonl")
        assert run_drill(_airlock_door(setup, capsys, log=log), setup).passed

        decisions = [r.body() for r in log.records() if r.body()["stage"] == "policy"]
        assert [d["decision"] for d in decisions] == ["allow", "block", "allow"]
        refused = decisions[1]
        assert refused["reason"] == "guard_denied"
        assert refused["agent_id"] == AGENT and refused["session_id"] == "run-7"
        details = refused["details"]
        assert isinstance(details, dict)
        assert details["rule_id"] == QUARANTINED and details["layer"] == "2.78:guards"
        note = details["guard_note"]
        assert isinstance(note, dict) and note["reason"] == REASON and note["by"] == OPERATOR
        assert log.verify().ok


class TestAfterAPolicyChange:
    @pytest.mark.parametrize("door", ["engine", "check_cli"])
    def test_a_change_that_drops_the_guard_fails_the_drill(
        self, setup: Setup, capsys: pytest.CaptureFixture[str], door: str
    ) -> None:
        setup.write_policy(AFTER_CHANGE, guard=False)
        drill = run_drill(DOORS[door](setup, capsys), setup)
        assert not drill.passed
        assert drill.during.allowed, "a suspended agent's call ran: the drill catches it"

    def test_a_reload_while_suspended_keeps_the_agent_suspended(
        self, setup: Setup, capsys: pytest.CaptureFixture[str]
    ) -> None:
        setup.write_policy(GO_LIVE)
        door = _airlock_door(setup, capsys)
        assert door().allowed
        QuarantineStore(setup.store).quarantine("agent", AGENT, reason=REASON)
        assert not door().allowed

        setup.write_policy(AFTER_CHANGE)
        assert load_policy_file(setup.policy).policy.enforcement == "shadow"
        assert not door().allowed, "the reloaded shadow-mode policy let a suspended agent act"

        assert QuarantineStore(setup.store).release("agent", AGENT)
        assert door().allowed


class TestOneRun:
    def test_the_hook_suspends_one_session_and_not_the_next(
        self, setup: Setup, capsys: pytest.CaptureFixture[str]
    ) -> None:
        setup.write_policy(GO_LIVE)
        suspended = _hook_door(setup, capsys, session="sess-7")
        other = _hook_door(setup, capsys, session="sess-8")
        add = ["add", "--store", str(setup.store), "--session", "sess-7", "--reason", REASON]
        assert quarantine_cli.main(add) == 0

        assert not suspended().allowed
        assert other().allowed
        refused = next(r for r in setup.records() if r["blocked"])
        assert refused["session_id"] == "sess-7" and refused["rule_id"] == QUARANTINED


@pytest.fixture
def kill_switch() -> Iterator[tuple[InMemoryTransport, tuple[HMACBroadcastSigner, ...]]]:
    """A listener with three operator keys; the registry is process-global, so clear it."""
    bus = InMemoryTransport()
    signers = tuple(
        HMACBroadcastSigner(keyid=keyid, key=keyid.encode() * 8)
        for keyid in ("ops-a", "ops-b", "ops-c")
    )
    registry.clear()
    registry.install(KillSwitchListener(signers=signers, transport=bus, poll_interval_seconds=0))
    yield bus, signers
    registry.clear()


class TestTheKillSwitch:
    """Every agent in a process that installed a listener (``airlock serve`` and
    ``airlock hook`` install none; their suspension is the quarantine store)."""

    @pytest.mark.parametrize("door", ["airlock", "engine", "claude_code_hook"])
    def test_a_trigger_refuses_and_only_a_quorum_resumes(
        self,
        setup: Setup,
        capsys: pytest.CaptureFixture[str],
        kill_switch: tuple[InMemoryTransport, tuple[HMACBroadcastSigner, ...]],
        door: str,
    ) -> None:
        bus, (ops_a, ops_b, ops_c) = kill_switch
        setup.write_policy(GO_LIVE)
        call = DOORS[door](setup, capsys)
        assert call().allowed

        KillSwitchBroadcast(signer=ops_a, transport=bus).trigger(reason=REASON)
        refused = call()
        assert not refused.allowed and REASON in refused.message
        record = setup.records()[-1]
        assert record["blocked"] and record["block_reason"] == "kill_switch"
        assert REASON in record["error"]

        KillSwitchBroadcast(signer=ops_b, transport=bus).reset(reason="reviewed")
        assert not call().allowed, "one operator key resumed the fleet"
        KillSwitchBroadcast(signer=ops_c, transport=bus).reset(reason="reviewed")
        assert call().allowed
