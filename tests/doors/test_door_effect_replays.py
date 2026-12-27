"""A door's effect guard (``SecurityPolicy.effect_guard``) admits a ``tool_call_id`` once
per principal and session, and names a retry a replay only when the engine admitted that
call: a call that was asked about, or that a door refused after the gates, never ran, so
its retry is a first attempt. A refused replay has one audit record, as every refusal.
The engine keeps what it admitted with the run (``doors/runs.py``); what the run store
forgets, the effect guard still holds, so its replay is refused all the same."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.doors import runs
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.effect_guard import (
    IN_PROCESS_SCOPE,
    EffectGuard,
    EffectRecord,
    EffectStatus,
    SQLiteEffectStore,
    idempotency_key,
)
from agent_airlock.honeypot import BlockStrategy, HoneypotConfig
from agent_airlock.integrations._engine_hooks import ToolCallGate

SCHEMA = {"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]}


def _engine(tmp_path: Path, policy: SecurityPolicy | None = None, **kwargs: Any) -> DecisionEngine:
    return DecisionEngine(
        policy or SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard()),
        state_dir=tmp_path / "state",
        **kwargs,
    )


def _says(
    engine: DecisionEngine,
    call_id: str,
    principal: str = "alice",
    session: str | None = "s1",
    schema: dict[str, Any] = SCHEMA,
    arguments: dict[str, Any] | None = None,
) -> str:
    context: dict[str, Any] = {"tool_call_id": call_id}
    if session is not None:
        context["session_id"] = session
    verdict = engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": "send_email", "input_schema": schema},
            "arguments": arguments or {"to": "x"},
            "context": context,
        },
        principal=principal,
    )
    return verdict.decision if verdict.decision != "deny" else str(verdict.rule_id)


class TestWhoseCallIdItIs:
    def test_another_principals_call_id_is_its_own_first_attempt(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _says(engine, "c1", "alice") == "allow"
        assert _says(engine, "c1", "bob", "s9") == "allow"
        assert _says(engine, "c1", "bob", "s9") == "effect_replayed"
        assert _says(engine, "c1", "alice") == "effect_replayed"

    def test_a_replay_under_another_session_is_refused(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _says(engine, "c1", session="s1") == "allow"
        assert _says(engine, "c1", session="s2") == "door_replay_not_admitted"
        assert _says(engine, "c1", session=None) == "door_replay_not_admitted"
        assert _says(engine, "c1", session="s1") == "effect_replayed"

    def test_a_replay_under_a_new_session_after_a_restart_is_refused(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], effect_guard=EffectGuard(store_path=str(tmp_path / "fx.db"))
        )
        assert _says(_engine(tmp_path, policy), "c1", session="s1") == "allow"
        restarted = _engine(tmp_path, policy)
        assert _says(restarted, "c1", session="s2") == "door_replay_not_admitted"

    def test_a_record_this_door_did_not_admit_is_not_called_a_replay(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        first, restarted = _engine(tmp_path, policy), _engine(tmp_path, policy)
        assert _says(first, "c1") == "allow"
        assert _says(restarted, "c1") == "door_replay_not_admitted"

    def test_the_record_is_kept_under_the_principal(self, tmp_path: Path) -> None:
        store = SQLiteEffectStore(tmp_path / "effects.db")
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard(store=store))
        assert _says(_engine(tmp_path, policy), "c1") == "allow"
        assert store.get("c1") is None
        assert store.get(runs_scoped("alice", "c1")) is not None


class TestTheRecordsKey:
    """A door keeps a call's record under ``door:``, the SHA-256 of its principal, a colon
    and the ``tool_call_id`` as sent: one fixed-length scope, and the id never escaped, so
    the key costs the id's own length and no more."""

    def test_the_scope_has_one_length_whatever_it_names(self) -> None:
        long_one = runs.effect_scope("\U0001f600" * 256)
        assert len(long_one) == len(runs.effect_scope(None)) == 69
        assert long_one.startswith("door:")

    def test_no_two_principals_share_a_scope(self) -> None:
        principals = ["a", "b", None, "null", "a:b", ""]
        assert len({runs.effect_scope(name) for name in principals}) == len(principals)

    def test_the_id_is_kept_as_sent(self, tmp_path: Path) -> None:
        store = SQLiteEffectStore(tmp_path / "effects.db")
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard(store=store))
        call_id = "\U0001f600" * 3 + '"\\'
        assert _says(_engine(tmp_path, policy), call_id) == "allow"
        assert store.get(f"{runs.effect_scope('alice')}:{call_id}") is not None


def runs_scoped(principal: str, call_id: str) -> str:
    return f"{runs.effect_scope(principal)}:{call_id}"


def _verdict(engine: DecisionEngine, call_id: str, tool: str = "send_email") -> Any:
    return engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": tool, "input_schema": SCHEMA},
            "arguments": {"to": "x"},
            "context": {"tool_call_id": call_id, "session_id": "s1"},
        },
        principal="alice",
    )


class TestTheNotAdmittedAnswers:
    """A replay the effect guard refuses is a policy violation, named for what the door
    knows of the first attempt; ``door_not_admitted`` keeps its own meaning, a call the
    proxy saw neither admitted nor refused."""

    def test_a_replay_this_engine_admitted_is_effect_replayed(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _verdict(engine, "c1").decision == "allow"
        replay = _verdict(engine, "c1")
        assert (replay.rule_id, replay.block_reason) == ("effect_replayed", "policy_violation")
        assert (replay.policy_layer, replay.retryable) == ("6.5:effect_guard", False)

    def test_a_replay_of_a_record_it_did_not_admit_has_its_own_rule(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        first, restarted = _engine(tmp_path, policy), _engine(tmp_path, policy)
        assert _verdict(first, "c1").decision == "allow"
        replay = _verdict(restarted, "c1")
        assert replay.rule_id == "door_replay_not_admitted"
        assert replay.block_reason == "policy_violation"
        assert (replay.policy_layer, replay.retryable) == ("6.5:effect_guard", False)

    def test_a_call_answered_by_a_honeypot_is_not_admitted(self, tmp_path: Path) -> None:
        engine = _engine(
            tmp_path,
            SecurityPolicy(allowed_tools=["read"], effect_guard=EffectGuard()),
            config=AirlockConfig(honeypot_config=HoneypotConfig(strategy=BlockStrategy.HONEYPOT)),
        )
        verdict = _verdict(engine, "c1")
        assert verdict.decision == "deny"
        assert (verdict.rule_id, verdict.block_reason) == (
            "door_not_admitted",
            "policy_indeterminate",
        )


class TestARecordUnderTheBareCallId:
    """A record kept under the bare ``tool_call_id`` (a 1.3.9 door's on a durable store, or
    an ``@Airlock`` call's on a shared one) is a call this door did not admit."""

    @pytest.mark.parametrize("kind", ["memory", "sqlite"])
    def test_refuses_its_replay(self, tmp_path: Path, kind: str) -> None:
        guard = _guard(tmp_path, kind)
        key = idempotency_key("send_email", {"to": "x"})
        guard.store.begin(EffectRecord("c1", "send_email", key), rerun=False)
        guard.store.finish("c1", EffectStatus.COMMITTED, "sent")
        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], effect_guard=guard))
        assert _says(engine, "c1") == "door_replay_not_admitted"
        assert _says(engine, "c2") == "allow"


class TestACallThatDidNotRun:
    def test_refused_after_the_gates_is_retried_as_a_first_attempt(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        listed = dict(SCHEMA, enum=[{"to": "a"}])
        assert _says(engine, "c7", schema=listed) == "contract"
        assert _says(engine, "c7", schema=listed) == "contract"
        assert _says(engine, "c7", schema=listed, arguments={"to": "a"}) == "allow"

    def test_asked_about_by_a_door_keeps_its_record(self, tmp_path: Path) -> None:
        guard = EffectGuard()
        policy = SecurityPolicy(
            allowed_tools=["*"],
            escalate_tools={"send_email": "a person approves sends"},
            effect_guard=guard,
        )
        engine = _engine(tmp_path, policy)
        assert _says(engine, "k1") == "ask"
        assert len(guard.store._records) == 1  # type: ignore[attr-defined]
        # The host asked the person and ran the tool: a replay is refused.
        assert _says(engine, "k1") == "door_replay_not_admitted"

    def test_asked_about_through_the_hook_door_keeps_its_record(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            escalate_tools={"Bash": "a person approves shell commands"},
            effect_guard=EffectGuard(),
        )
        engine = _engine(tmp_path, policy)
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "make deploy"},
            "session_id": "S",
            "tool_use_id": "toolu_01",
            "cwd": "/w",
        }
        first = decide_hook(engine, HOSTS["claude-code"], payload)
        assert first.exit_code == 0 and '"ask"' in first.stdout
        assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 2

    def test_asked_about_by_an_engine_that_rechecks_is_asked_again(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            escalate_tools={"send_email": "a person approves sends"},
            effect_guard=EffectGuard(),
        )
        engine = _engine(tmp_path, policy, rechecks_asked_calls=True)
        assert _says(engine, "k1") == "ask"
        assert _says(engine, "k1") == "ask"

    def test_asked_about_through_an_adapter_is_asked_again(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            escalate_tools={"send": "a person approves sends"},
            effect_guard=EffectGuard(),
        )
        gate = ToolCallGate(policy, host="strands", agent_id="a", defer_to_host=True)
        first = gate.check("send", SCHEMA, {"to": "x"}, tool_call_id="tu-1", session_id="s")
        again = gate.check("send", SCHEMA, {"to": "x"}, tool_call_id="tu-1", session_id="s")
        assert (first.decision, again.decision) == ("ask", "ask")

    def test_refused_by_the_hook_door_itself_is_retried_as_a_first_attempt(
        self, tmp_path: Path
    ) -> None:
        engine = _engine(tmp_path)
        patch = "*** Begin Patch\n*** Add File: /w/a.txt\n+x\n*** End Patch"

        def hook(tool_input: dict[str, Any]) -> int:
            payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "apply_patch",
                "tool_input": tool_input,
                "session_id": "S",
                "tool_use_id": "tu-9",
                "cwd": "/w",
            }
            return decide_hook(engine, HOSTS["codex"], payload).exit_code

        assert hook({"command": patch, "files": ["/w/b.txt"]}) == 2  # door_derived_argument
        assert hook({"command": patch}) == 0
        assert hook({"command": patch}) == 2  # now a replay


class TestAStandardsRouteRefusingAnAllowedCall:
    """AuthZEN and ACS refuse a call ``check()`` allowed when the checks changed its
    arguments and the caller does not run them as changed: the call never ran, so its
    record is given back and a retry under its id is a first attempt."""

    @staticmethod
    def _authzen(engine: DecisionEngine, applies: bool) -> dict[str, Any]:
        from agent_airlock.doors.standards import authzen_evaluation

        context: dict[str, Any] = {
            "arguments": {"to": "x", "admin": True},
            "session_id": "s1",
            "tool_call_id": "tu-1",
        }
        if applies:
            context["airlock_apply_updated_arguments"] = True
        _, answer = authzen_evaluation(
            engine,
            {
                "subject": {"type": "agent", "id": "a"},
                "action": {"name": "tools/call"},
                "resource": {"type": "tool", "id": "send", "properties": {"input_schema": SCHEMA}},
                "context": context,
            },
            "alice",
        )
        return answer

    def test_authzen_without_the_changed_arguments_is_retried_as_a_first_attempt(
        self, tmp_path: Path
    ) -> None:
        engine = _engine(tmp_path)
        assert self._authzen(engine, applies=False)["decision"] is False
        assert self._authzen(engine, applies=True)["decision"] is True
        for _ in range(2):  # a refused replay gives nothing back
            replay = self._authzen(engine, applies=True)
            assert replay["decision"] is False
            assert replay["context"]["airlock"]["rule_id"] == "effect_replayed"

    def test_acs_unknown_arguments_is_retried_as_a_first_attempt(self, tmp_path: Path) -> None:
        from agent_airlock.doors.standards import acs_guardian

        engine = _engine(tmp_path)

        def acs(arguments: dict[str, Any]) -> str:
            params = {
                "acs_version": "0.1.0",
                "request_id": "tu-2",
                "metadata": {"session_id": "s1", "agent_id": "a"},
                "payload": {
                    "tool": {"name": "send", "input_schema": SCHEMA},
                    "arguments": {key: {"value": value} for key, value in arguments.items()},
                },
            }
            document = {"jsonrpc": "2.0", "id": 1, "method": "steps/toolCallRequest"}
            _, answer = acs_guardian(engine, {**document, "params": params}, "alice")
            return str(answer["result"]["decision"])

        assert acs({"to": "x", "admin": True}) == "deny"  # unknown_arguments
        assert acs({"to": "x"}) == "allow"
        assert acs({"to": "x"}) == "deny"  # now a replay
        assert acs({"to": "x"}) == "deny"  # and a refused replay gives nothing back


class TestARefusedReplay:
    def test_has_one_audit_record_that_says_so(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        blocked: list[str] = []
        config = AirlockConfig(
            audit_log_path=audit, on_blocked=lambda name, reason, _ctx: blocked.append(name)
        )
        engine = _engine(tmp_path, config=config)
        assert _says(engine, "c1") == "allow"
        before = len(list(iter_audit_records(audit)))
        assert _says(engine, "c1") == "effect_replayed"
        records = list(iter_audit_records(audit))[before:]
        assert len(records) == 1
        record = records[0]
        assert record["blocked"] is True and record["session_id"] == "s1"
        assert (record["rule_id"], record["policy_layer"]) == (
            "effect_replayed",
            "6.5:effect_guard",
        )
        assert blocked == ["send_email"]

    def test_through_an_adapter_is_refused_by_name(self) -> None:
        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard()), host="t", agent_id="a"
        )
        assert (
            gate.check("send", SCHEMA, {"to": "x"}, tool_call_id="tu-1", session_id="s").decision
            == "allow"
        )
        again = gate.check("send", SCHEMA, {"to": "x"}, tool_call_id="tu-1", session_id="s")
        assert (again.decision, again.rule_id, again.retryable) == (
            "deny",
            "effect_replayed",
            False,
        )


def _guard(tmp_path: Path, kind: str) -> EffectGuard:
    if kind == "sqlite":
        return EffectGuard(store=SQLiteEffectStore(tmp_path / "effects.db"))
    return EffectGuard()


class TestTheRecordsLifetime:
    """What the run store forgets, it forgets on its own side only: the effect guard keeps
    the record of every call the door admitted, so its replay is refused whatever became
    of the run (as ``door_replay_not_admitted`` once the run no longer holds the call)."""

    @pytest.mark.parametrize("kind", ["memory", "sqlite"])
    def test_a_run_dropped_idle_keeps_its_records(self, tmp_path: Path, kind: str) -> None:
        now = [0.0]
        guard = _guard(tmp_path, kind)
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=guard)
        engine = _engine(tmp_path, policy, _runs=runs.RunStore(clock=lambda: now[0]))
        assert _says(engine, "c1") == "allow"
        now[0] = runs.IDLE_SECONDS + 1
        assert _says(engine, "c1") == "door_replay_not_admitted"
        if kind == "sqlite":  # a restart: a new guard on the same file
            fresh = SecurityPolicy(allowed_tools=["*"], effect_guard=_guard(tmp_path, kind))
            assert _says(_engine(tmp_path, fresh), "c1") == "door_replay_not_admitted"

    def test_a_run_the_host_ends_keeps_its_records(self, tmp_path: Path) -> None:
        guard = EffectGuard()
        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], effect_guard=guard))
        assert _says(engine, "c1") == "allow" and _says(engine, "c2") == "allow"
        engine.end_run("s1", principal="alice")
        assert len(guard.store._records) == 2  # type: ignore[attr-defined]
        assert _says(engine, "c1") == "door_replay_not_admitted"

    def test_a_call_past_the_runs_bound_is_still_refused(self, tmp_path: Path) -> None:
        guard = EffectGuard()
        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], effect_guard=guard))
        for index in range(runs.MAX_EFFECTS_PER_RUN + 5):
            assert _says(engine, f"c{index}") == "allow"
        assert len(guard.store._records) == runs.MAX_EFFECTS_PER_RUN + 5  # type: ignore[attr-defined]
        assert _says(engine, "c0") == "door_replay_not_admitted"
        assert _says(engine, f"c{runs.MAX_EFFECTS_PER_RUN + 4}") == "effect_replayed"

    def test_calls_in_no_run_keep_their_records(self, tmp_path: Path) -> None:
        guard = EffectGuard()
        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], effect_guard=guard))
        for index in range(runs.MAX_EFFECTS_PER_RUN + 5):
            _says(engine, f"c{index}", session=None)
        assert len(guard.store._records) == runs.MAX_EFFECTS_PER_RUN + 5  # type: ignore[attr-defined]
        assert _says(engine, "c0", session=None) == "door_replay_not_admitted"

    def test_a_run_a_principals_new_sessions_drop_keeps_its_records(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        engine = _engine(tmp_path, policy, _runs=runs.RunStore(max_per_principal=2))
        assert _says(engine, "c9", session="victim") == "allow"
        for index in range(2):
            assert _says(engine, f"x{index}", session=f"other-{index}") == "allow"
        assert _says(engine, "c9", session="victim") == "door_replay_not_admitted"

    def test_a_run_another_principal_drops_keeps_its_records(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        engine = _engine(tmp_path, policy, _runs=runs.RunStore(max_runs=4, max_per_principal=4))
        for session, call_id in (("v1", "c5"), ("v2", "c6"), ("v3", "c7")):
            assert _says(engine, call_id, "victim", session) == "allow"
        for index in range(2):
            assert _says(engine, f"a{index}", "attacker", f"att-{index}") == "allow"
        assert _says(engine, "c5", "victim", "v1") == "door_replay_not_admitted"

    def test_the_groups_of_calls_in_no_run_are_bounded(self) -> None:
        given_back: list[str] = []

        class Ticket:
            def __init__(self, name: str) -> None:
                self.name = name

            def released(self) -> None:
                given_back.append(self.name)

        store = runs.RunStore(max_runs=1)
        store.keep_effect("alice", None, "c1", Ticket("alice"))
        assert store.admitted("alice", None, "c1")
        store.keep_effect("bob", None, "c1", Ticket("bob"))
        assert not store.admitted("alice", None, "c1") and given_back == []

    def test_a_check_that_failed_after_the_call_gives_its_record_back(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from agent_airlock.doors.contract import ToolContract

        guard = EffectGuard()
        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], effect_guard=guard))

        def broken(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("boom")

        with monkeypatch.context() as patched:
            patched.setattr(ToolContract, "to_wire", broken)
            assert _says(engine, "c1") == "door_error"
        assert len(guard.store._records) == 0  # type: ignore[attr-defined]
        assert _says(engine, "c1") == "allow"

    def test_an_adapter_leaves_the_records_as_airlock_does(self) -> None:
        guard = EffectGuard()
        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"], effect_guard=guard), host="t", agent_id="a"
        )
        gate.check("send", SCHEMA, {"to": "x"}, tool_call_id="tu-1", session_id="s")
        gate.engine.end_run("s")
        assert guard.store.get(f"{IN_PROCESS_SCOPE}:tu-1") is not None  # type: ignore[attr-defined]


class TestAStrandsInterrupt:
    """Strands asks a person through an interrupt and checks the call again on resume. The
    first check gives its effect record back (the resume is the call's first attempt); the
    resumed check keeps it, so the tool's run is recorded and a replay of its toolUseId is
    refused; a person's refusal, or an approval that no longer covers the call, gives it
    back. Strands' hook events are stubbed: the adapter's own hook runs."""

    @staticmethod
    def _hooks(monkeypatch: pytest.MonkeyPatch, policy: SecurityPolicy) -> Any:
        import sys
        import types

        hooks_module = types.ModuleType("strands.hooks")
        for event in (
            "BeforeInvocationEvent",
            "AfterInvocationEvent",
            "BeforeToolCallEvent",
            "AfterToolCallEvent",
        ):
            setattr(hooks_module, event, type(event, (), {}))
        package = types.ModuleType("strands")
        package.hooks = hooks_module  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "strands", package)
        monkeypatch.setitem(sys.modules, "strands.hooks", hooks_module)
        from agent_airlock.integrations.strands_agents import AirlockStrandsHooks

        return AirlockStrandsHooks(policy, on_ask="interrupt")

    @staticmethod
    def _attempt(hooks: Any, use_id: str, answer: str, tool: Any = None) -> str:
        """One call as Strands makes it: the hook; on its interrupt, the person's answer
        and the hook again (the resume)."""
        from agent_airlock.integrations.strands_agents import INTERRUPT_NAME

        class Interrupted(Exception):
            pass

        answers: dict[tuple[str, str], str] = {}

        class Tool:
            tool_spec = {"inputSchema": {"json": SCHEMA}}

        class Event:
            agent = hooks

            def __init__(self) -> None:
                self.tool_use = {"name": "pay", "toolUseId": use_id, "input": {"to": "acct"}}
                self.selected_tool = tool or Tool()
                self.cancel_tool: Any = None

            def interrupt(self, name: str, reason: Any = None) -> str:
                if (use_id, name) in answers:
                    return answers.pop((use_id, name))
                raise Interrupted(reason)

        first = Event()
        try:
            hooks._before_tool(first)
        except Interrupted:
            answers[(use_id, INTERRUPT_NAME)] = answer
            resumed = Event()
            hooks._before_tool(resumed)
            return "ran" if resumed.cancel_tool is None else "refused on resume"
        return "refused" if first.cancel_tool is not None else "ran, never asked"

    def test_an_approved_calls_replay_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        guard = EffectGuard()
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"pay": "moves money"}, effect_guard=guard
        )
        hooks = self._hooks(monkeypatch, policy)
        assert self._attempt(hooks, "tu-1", "yes") == "ran"
        assert self._attempt(hooks, "tu-1", "yes") == "refused"  # the replay
        assert self._attempt(hooks, "tu-2", "yes") == "ran"

    def test_a_refused_call_is_asked_again_on_retry(self, monkeypatch: pytest.MonkeyPatch) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"pay": "moves money"}, effect_guard=EffectGuard()
        )
        hooks = self._hooks(monkeypatch, policy)
        assert self._attempt(hooks, "tu-1", "no") == "refused on resume"
        assert self._attempt(hooks, "tu-1", "yes") == "ran"  # a first attempt, asked again
        assert self._attempt(hooks, "tu-1", "yes") == "refused"

    def test_an_irreversible_tool_approved_is_recorded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.effect_guard import reversibility

        @reversibility("irreversible")
        def pay(to: str) -> str:
            return "paid"

        class Tool:
            _tool_func = staticmethod(pay)
            tool_spec = {"inputSchema": {"json": SCHEMA}}

        policy = SecurityPolicy(
            allowed_tools=["*"], effect_guard=EffectGuard(require_approval_for_irreversible=True)
        )
        hooks = self._hooks(monkeypatch, policy)
        assert self._attempt(hooks, "tu-1", "yes", Tool()) == "ran"
        assert self._attempt(hooks, "tu-1", "yes", Tool()) == "refused"
