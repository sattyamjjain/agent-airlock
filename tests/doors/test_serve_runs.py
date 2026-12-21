"""``airlock serve`` keeps a run per principal and session (``doors/runs.py``).

Each call that names a session joins the run its principal and ``context.session_id``
name, so the settings that count across a run's calls apply through a long-lived door as
they do under ``@Airlock`` inside one ``AirlockContext``: ``run_guard`` loops and its halt
latch, ``reauth_on_untrusted_reinvocation``, the data-flow taint, and the sequence guard's
trace, kept per principal and session. A call that names no session belongs to no run. A
retried ``tool_call_id`` the effect guard admitted is refused by name.
"""

from __future__ import annotations

import http.client
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockContext, DataFlowPolicy, SecurityPolicy
from agent_airlock.data_flow import sink, source
from agent_airlock.doors import runs
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOOK_HANDLERS
from agent_airlock.doors.runs import RunStore, guard_key, holds_refusals
from agent_airlock.doors.server import DoorServer, ServeOptions
from agent_airlock.effect_guard import EffectGuard
from agent_airlock.run_guard import RunGuard
from agent_airlock.sequence_guard import SequenceGuard

ALICE = "a" * 40
BOB = "b" * 40
SCHEMA = {"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]}


@pytest.fixture
def serve(tmp_path: Path) -> Iterator[Any]:
    doors: list[DoorServer] = []

    def make(policy: SecurityPolicy) -> DoorServer:
        engine = DecisionEngine(policy, agent_id="serve-agent", state_dir=tmp_path)
        options = ServeOptions(port=0, tokens={ALICE: "alice", BOB: "bob"})
        door = DoorServer(engine, options, hooks=HOOK_HANDLERS)
        threading.Thread(target=door.serve_forever, daemon=True).start()
        doors.append(door)
        return door

    yield make
    for door in doors:
        door.shutdown()


def _post(door: DoorServer, path: str, body: dict[str, Any], token: str = ALICE) -> Any:
    port = int(door.server.server_address[1])  # type: ignore[index]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    data = json.dumps(body).encode()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    connection.request("POST", path, body=data, headers=headers)
    response = connection.getresponse()
    status, payload = response.status, json.loads(response.read())
    connection.close()
    assert status == 200, payload
    return payload


def _check(
    door: DoorServer,
    tool: str = "send_email",
    session: str | None = "s1",
    *,
    token: str = ALICE,
    call_id: str | None = None,
) -> str:
    context: dict[str, Any] = {}
    if session is not None:
        context["session_id"] = session
    if call_id is not None:
        context["tool_call_id"] = call_id
    request = {
        "schema": "airlock.check/v1",
        "tool": {"name": tool, "input_schema": SCHEMA},
        "arguments": {"to": "x"},
        "context": context,
    }
    verdict = _post(door, "/v1/check", request, token)
    if verdict["decision"] == "allow":
        return "allow"
    return str(verdict.get("rule_id") or verdict.get("block_reason"))


def _hook(door: DoorServer, tool: str, session: str, tool_input: dict[str, Any]) -> bool:
    """Whether Claude Code's hook route lets the call run."""
    payload = {
        "hook_event_name": "PreToolUse",
        "session_id": session,
        "tool_name": tool,
        "tool_input": tool_input,
        "tool_use_id": f"toolu-{tool}-{session}",
    }
    return bool(_post(door, "/v1/hooks/claude-code", payload)["exit_code"] == 0)


class TestTheRunGuard:
    def test_a_loop_in_a_session_is_refused_and_halts_it(self, serve: Any) -> None:
        door = serve(SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3)))
        said = [_check(door) for _ in range(5)]
        assert said[:2] == ["allow", "allow"]
        assert said[2] != "allow" and said[3:] == ["run_halted", "run_halted"]
        assert _check(door, session="s2") == "allow"

    def test_a_refusal_halts_the_session_for_every_tool(self, serve: Any) -> None:
        policy = SecurityPolicy(
            allowed_tools=["lookup", "send_email"],
            run_guard=RunGuard(irreversible_tools=["delete_*"]),
        )
        door = serve(policy)
        assert _check(door, "delete_all") not in ("allow", "run_halted")
        assert _check(door, "lookup") == "run_halted"
        assert _check(door, "lookup", session="s2") == "allow"

    def test_a_loop_through_a_hook_route_is_refused(self, serve: Any) -> None:
        door = serve(SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3)))
        ran = [_hook(door, "Bash", "cc-1", {"command": "ls"}) for _ in range(4)]
        assert ran == [True, True, False, False]

    def test_a_call_naming_no_session_belongs_to_no_run(self, tmp_path: Path) -> None:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard()), state_dir=tmp_path
        )
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "send_email", "input_schema": SCHEMA},
            "arguments": {"to": "x"},
        }
        verdict = engine.check(request)
        assert verdict.decision == "deny" and "no run" in str(verdict.reason)
        assert len(engine._runs) == 0


class TestDoorsWhoseCallsNameNoSession:
    """Docker MCP Gateway, agentgateway and a ``claude -p`` permission prompt name no
    session, so their calls belong to no run."""

    POLICY = {"allowed_tools": ["*"], "run_guard": RunGuard()}

    def test_docker_mcp_gateway(self, serve: Any) -> None:
        from agent_airlock.doors.pins import PinStore

        door = serve(SecurityPolicy(**self.POLICY))
        PinStore(door.engine.state_dir).approve("docker-mcp:lookup", SCHEMA)
        payload = {"Session": {}, "Params": {"name": "lookup", "arguments": {"to": "x"}}}
        answer = _post(door, "/v1/hooks/docker-mcp", payload)
        assert json.loads(answer["stdout"])["isError"] is True
        assert "no run" in answer["stdout"]

    def test_agentgateway(self, tmp_path: Path) -> None:
        from agent_airlock.doors.ext_mcp import ExtMcpPolicy

        engine = DecisionEngine(SecurityPolicy(**self.POLICY), state_dir=tmp_path)
        checker = ExtMcpPolicy(engine)
        checker._schemas[("", "lookup")] = SCHEMA
        _, verdict = checker._decide([], {"name": "lookup", "arguments": {"to": "x"}})
        assert not isinstance(verdict, str)
        assert verdict.decision == "deny" and "no run" in str(verdict.reason)

    def test_a_permission_prompt(self, tmp_path: Path) -> None:
        import asyncio

        from agent_airlock.mcp.permission_prompt import decide

        policy = SecurityPolicy(**self.POLICY)
        engine = DecisionEngine(policy, state_dir=tmp_path)
        answer = asyncio.run(decide(policy, "Read", {"file_path": "x"}, "t1", engine=engine))
        assert answer["behavior"] == "deny" and "no run" in answer["message"]


class TestReauthorisation:
    POLICY = {"reauth_on_untrusted_reinvocation": True, "untrusted_reinvocation_threshold": 1}

    def test_the_count_is_the_sessions(self, serve: Any) -> None:
        door = serve(SecurityPolicy(allowed_tools=["*"], **self.POLICY))
        assert [_check(door), _check(door)] == ["allow", "reauth_required"]
        assert _check(door, session="s2") == "allow"

    def test_a_call_naming_no_session_is_refused(self, serve: Any) -> None:
        door = serve(SecurityPolicy(allowed_tools=["*"], **self.POLICY))
        assert _check(door, session=None) != "allow"


class TestTheSequenceGuard:
    @pytest.mark.parametrize("kind", ["agent_id", "session_id"])
    def test_each_session_has_its_own_trace(self, serve: Any, kind: str) -> None:
        guard = SequenceGuard(
            mode="declared", dag={"__entry__": ["Read"], "Read": ["Bash"]}, session_key_kind=kind
        )
        door = serve(SecurityPolicy(allowed_tools=["*"], sequence_guard=guard))
        assert _hook(door, "Read", "cc-A", {"file_path": "/tmp/x"})
        assert not _hook(door, "Bash", "cc-B", {"command": "ls"})
        assert _hook(door, "Bash", "cc-A", {"command": "ls"})

    def test_two_principals_naming_one_session_have_two_traces(self, serve: Any) -> None:
        guard = SequenceGuard(mode="declared", dag={"__entry__": ["Read"], "Read": ["Bash"]})
        door = serve(SecurityPolicy(allowed_tools=["*"], sequence_guard=guard))
        assert _check(door, "Read") == "allow"
        assert _check(door, "Bash", token=BOB) != "allow"
        assert _check(door, "Bash") == "allow"


class TestSessions:
    def test_two_principals_naming_one_session_do_not_share_a_run(self, serve: Any) -> None:
        door = serve(SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3)))
        assert [_check(door) for _ in range(4)][-1] == "run_halted"
        assert _check(door, token=BOB) == "allow"

    def test_the_standards_routes_join_the_same_run(self, serve: Any) -> None:
        policy = SecurityPolicy(
            allowed_tools=["lookup"], run_guard=RunGuard(irreversible_tools=["delete_*"])
        )
        door = serve(policy)
        assert _check(door, "delete_all") != "allow"
        evaluation = {
            "subject": {"type": "identity", "id": "someone"},
            "action": {"name": "tools/call"},
            "resource": {"type": "tool", "id": "lookup", "properties": {"input_schema": SCHEMA}},
            "context": {"arguments": {"to": "x"}, "session_id": "s1"},
        }
        answer = _post(door, "/access/v1/evaluation", evaluation)
        assert answer["decision"] is False
        assert answer["context"]["airlock"]["block_reason"] == "run_halted"


class TestTheEffectGuard:
    def test_a_retried_tool_call_id_is_refused_by_name(self, serve: Any) -> None:
        door = serve(SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard()))
        assert _check(door, call_id="c1") == "allow"
        assert _check(door, call_id="c1") == "effect_replayed"
        assert _check(door, call_id="c2") == "allow"

    def test_the_refusal_says_what_happened(self, tmp_path: Path) -> None:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard()), state_dir=tmp_path
        )
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "send_email", "input_schema": SCHEMA},
            "arguments": {"to": "x"},
            "context": {"session_id": "s1", "tool_call_id": "c1"},
        }
        assert engine.check(request).decision == "allow"
        verdict = engine.check(request)
        assert verdict.decision == "deny" and verdict.retryable is False
        assert "already admitted once under this tool_call_id" in str(verdict.reason)
        assert verdict.policy_layer == "6.5:effect_guard" and verdict.fix_hints


class TestDataFlow:
    """A request carries no ``@source`` / ``@sink``: data flow applies where an in-process
    adapter hands the engine the tool's declarations (``check(tags=)``)."""

    def test_a_sink_after_an_untrusted_source_in_the_session_is_refused(
        self, tmp_path: Path
    ) -> None:
        @source(trust="untrusted")
        def fetch(to: str) -> str:
            return to

        @sink
        def send(to: str) -> str:
            return to

        from agent_airlock._tool_tags import tool_tags

        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy()),
            state_dir=tmp_path,
            tags_unseen=False,  # as an in-process adapter's engine (ToolCallGate)
        )

        def check(name: str, function: Any, session: str | None) -> str:
            request = {
                "schema": "airlock.check/v1",
                "tool": {"name": name, "input_schema": SCHEMA},
                "arguments": {"to": "x"},
                "context": {"session_id": session} if session else {},
            }
            return engine.check(request, tags=tool_tags(function)).decision

        assert check("fetch", fetch, "s1") == "allow"
        assert check("send", send, "s1") == "deny"
        assert check("send", send, "s2") == "allow"
        assert check("send", send, None) == "deny"


class TestTheStore:
    @staticmethod
    def _store(**bounds: Any) -> tuple[RunStore, list[float]]:
        now = [0.0]
        return RunStore(clock=lambda: now[0], **bounds), now

    def test_a_session_is_one_run(self) -> None:
        store, _ = self._store()
        assert store.run("p", "s") is store.run("p", "s")
        assert store.run("p", "s") is not store.run("p", "t")
        assert store.run("p", "s") is not store.run("q", "s")

    def test_a_principal_past_its_bound_drops_its_own_oldest_run(self) -> None:
        store, _ = self._store(max_per_principal=2)
        first = store.run("p", "1")
        store.run("q", "1")
        store.run("p", "2")
        store.run("p", "3")
        assert store.run("p", "1") is not first
        assert len(store) == 3

    def test_past_the_bound_the_principal_holding_most_loses_its_oldest(self) -> None:
        store, _ = self._store(max_runs=3)
        quiet = store.run("q", "1")
        store.run("p", "1")
        store.run("p", "2")
        store.run("r", "1")
        assert store.run("q", "1") is quiet
        assert len(store) == 3

    def test_an_idle_run_is_dropped(self) -> None:
        store, now = self._store()
        run = store.run("p", "s")
        now[0] = runs.IDLE_SECONDS - 1
        assert store.run("p", "s") is run
        now[0] += runs.IDLE_SECONDS
        assert store.run("p", "s") is not run

    def test_a_run_is_checked_for_idleness_when_a_call_names_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(runs, "_SWEEP_SECONDS", float("inf"))
        store, now = self._store()
        run = store.run("p", "s")
        now[0] = runs.IDLE_SECONDS
        assert store.run("p", "s") is not run

    @pytest.mark.parametrize(
        ("state", "lasts"),
        [
            ("halted", runs.KEPT_SECONDS),
            ("tainted", runs.KEPT_SECONDS),
            ("reauth_refused", runs.IDLE_SECONDS),
        ],
    )
    def test_an_idle_runs_refusing_state_is_held_for_its_time(
        self, state: str, lasts: float
    ) -> None:
        store, now = self._store()
        run = store.run("p", "s")
        if state == "halted":
            run.halt("stop")
        elif state == "tainted":
            run._flow._taint.append(object())  # type: ignore[arg-type]
        else:
            run.untrusted_reinvocation_count["send"] = 2
            run._run_state.mark_reauth_refused()
        assert holds_refusals(run)
        now[0] = lasts - 1
        back = store.run("p", "s")
        assert holds_refusals(back)  # a new run once idle past the hour, its state restored
        now[0] += lasts + 1
        assert not holds_refusals(store.run("p", "s"))

    def test_an_idle_run_holding_only_reauth_counts_is_dropped_after_an_hour(self) -> None:
        store, now = self._store()
        run = store.run("p", "s")
        run.untrusted_reinvocation_count["send"] = 1
        assert not holds_refusals(run)
        now[0] = runs.IDLE_SECONDS
        assert store.run("p", "s") is not run

    def test_a_sweep_frees_idle_runs_no_call_names(self) -> None:
        store, now = self._store()
        store.run("p", "old")
        store.run("p", "halted").halt("stop")
        now[0] = runs.IDLE_SECONDS + 1
        store.run("p", "new")
        assert set(store._order) == {("p", "new")}  # every idle run's memory freed
        assert store.held() == 1 and store.run("p", "halted").halted  # the halt held

    def test_an_ended_run_starts_again(self) -> None:
        store, _ = self._store()
        run = store.run("p", "s")
        store.end("p", "s")
        store.end("p", "never")
        assert store.run("p", "s") is not run

    def test_the_guard_key_is_the_principal_and_the_session(self) -> None:
        store, _ = self._store()
        assert store.run("p", "s")._door_session_key == guard_key("p", "s")
        assert guard_key("p", 's", "x') != guard_key('p", "s', "x")
        unkeyed, _ = self._store(guard_keys=False)
        assert unkeyed.run("p", "s")._door_session_key is None

    def test_bounds_below_one_are_refused(self) -> None:
        with pytest.raises(ValueError):
            RunStore(max_runs=0)

    def test_an_engine_drops_a_run_the_host_ended(self, tmp_path: Path) -> None:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3)),
            agent_id="a",
            state_dir=tmp_path,
        )
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "send_email", "input_schema": SCHEMA},
            "arguments": {"to": "x"},
            "context": {"session_id": "s1"},
        }
        assert [engine.check(request).block_reason for _ in range(4)][-1] == "run_halted"
        engine.end_run("s1")
        assert engine.check(request).decision == "allow"


class TestInProcess:
    def test_the_hosts_context_is_still_the_run(self, tmp_path: Path) -> None:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3)),
            state_dir=tmp_path,
        )
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "send_email", "input_schema": SCHEMA},
            "arguments": {"to": "x"},
            "context": {"session_id": "s1"},
        }
        with AirlockContext(agent_id="a") as run:
            run.halt("host stop")
            assert engine.check(request, ambient=run).block_reason == "run_halted"
        assert engine.check(request, principal="a").decision == "allow"
        assert len(engine._runs) == 1
