"""What the effect guard does with a call whose arguments it cannot read in full (1.3.14).

A database session passed as an argument is in the idempotency key by its type alone. The
key is still the same for the same readable input, so a retry is told what became of the
first attempt and a backend can drop a duplicate; only a stored result is held back, since
nothing shows it belongs to this call.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import re
import sqlite3
import threading
import zoneinfo
from collections import deque
from collections.abc import Callable
from fractions import Fraction
from pathlib import Path, PurePosixPath
from typing import Any

import pytest
from pydantic import HttpUrl, NameEmail, SecretStr

from agent_airlock import Airlock, AirlockContext, SecurityPolicy
from agent_airlock.approvals import args_digest, digest_before_1_3_14
from agent_airlock.context import get_current_context
from agent_airlock.effect_guard import (
    EffectGuard,
    EffectRecord,
    EffectStatus,
    InMemoryEffectStore,
    SQLiteEffectStore,
    idempotency_key,
    reversibility,
)
from agent_airlock.integrations._engine_hooks import ToolCallGate

URL = "https://ok.example/"


class Session:
    """A host object with no value to read."""


def _key(tool: str, canonical: str) -> str:
    """The key 1.3.13 writes for ``tool`` called with ``canonical`` arguments."""
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    return hashlib.sha256(f"{tool}\n{digest}".encode()).hexdigest()


CHARGE_KEY = _key("charge", '{"amount":100,"db":{"__unserializable__":"Session"}}')
FETCH_KEY = _key("fetch", '{"url":{"__unserializable__":"HttpUrl"}}')


class PlainStore:
    """An ``EffectStore`` written to the protocol alone, keeping the fields it knows."""

    def __init__(self) -> None:
        self.rows: dict[str, tuple[str, str, EffectStatus, Any]] = {}

    def begin(self, record: EffectRecord, *, rerun: bool) -> EffectRecord | None:
        row = self.rows.get(record.tool_call_id)
        if row is None or (
            rerun and row[2] is not EffectStatus.COMMITTED and row[1] == record.idempotency_key
        ):
            self.rows[record.tool_call_id] = (
                record.tool_name,
                record.idempotency_key,
                record.status,
                None,
            )
            return None
        return EffectRecord(record.tool_call_id, *row)

    def finish(self, tool_call_id: str, status: EffectStatus, result: Any = None) -> None:
        tool, key, _, _ = self.rows[tool_call_id]
        self.rows[tool_call_id] = (tool, key, status, result)

    def release(self, tool_call_id: str) -> None:
        self.rows.pop(tool_call_id, None)


@pytest.fixture(params=["memory", "sqlite", "plain"])
def guard(request: pytest.FixtureRequest, tmp_path: Path) -> EffectGuard:
    stores: dict[str, Callable[[], Any]] = {
        "memory": InMemoryEffectStore,
        "sqlite": lambda: SQLiteEffectStore(tmp_path / "e.db"),
        "plain": PlainStore,
    }
    return EffectGuard(store=stores[request.param]())


def _call(tool: Callable[..., Any], call_id: str, **arguments: Any) -> Any:
    with AirlockContext(agent_id="a", session_id="s", metadata={"tool_call_id": call_id}):
        return tool(**arguments)


def _charge(guard: EffectGuard, keys: list[str | None], *, lost: int = 0) -> Any:
    """A tool whose first ``lost`` attempts take effect and lose their response."""

    @Airlock(policy=SecurityPolicy(allowed_tools=["*"], effect_guard=guard))
    def charge(db: Any, amount: int) -> str:
        context = get_current_context()
        keys.append(context.idempotency_key if context is not None else None)
        if len(keys) <= lost:
            raise TimeoutError("the response was lost")
        return f"charged {amount}"

    return charge


class TestALostResponse:
    def test_the_retry_is_told_the_outcome_is_unknown(self, guard: EffectGuard) -> None:
        keys: list[str | None] = []
        charge = _charge(guard, keys, lost=1)
        _call(charge, "c1", db=Session(), amount=100)
        retry = _call(charge, "c1", db=Session(), amount=100)
        assert retry["block_reason"] == "effect_status_unknown"
        assert CHARGE_KEY in " ".join(retry["fix_hints"])
        assert keys == [CHARGE_KEY]

    def test_a_new_call_id_carries_the_same_key(self, guard: EffectGuard) -> None:
        keys: list[str | None] = []
        charge = _charge(guard, keys, lost=1)
        _call(charge, "c1", db=Session(), amount=100)
        assert _call(charge, "c2", db=Session(), amount=100) == "charged 100"
        assert _call(charge, "c3", db=Session(), amount=5) == "charged 5"
        assert keys[:2] == [CHARGE_KEY, CHARGE_KEY]
        assert keys[2] != CHARGE_KEY

    def test_the_host_can_work_the_key_out(self) -> None:
        assert idempotency_key("charge", {"db": Session(), "amount": 100}) == CHARGE_KEY

    def test_a_reversible_tool_runs_again_for_the_same_readable_part(
        self, guard: EffectGuard
    ) -> None:
        ran: list[str] = []

        @reversibility("reversible")
        @Airlock(policy=SecurityPolicy(allowed_tools=["*"], effect_guard=guard))
        def lookup(db: Any, q: str) -> str:
            ran.append(q)
            if len(ran) == 1:
                raise TimeoutError("slow")
            return "row"

        _call(lookup, "r1", db=Session(), q="x")
        assert _call(lookup, "r1", db=Session(), q="y")["block_reason"] == "policy_violation"
        assert _call(lookup, "r1", db=Session(), q="x") == "row"
        assert ran == ["x", "x"]


class TestAStoredResult:
    def test_is_withheld_and_the_refusal_says_the_call_ran(self, guard: EffectGuard) -> None:
        keys: list[str | None] = []
        charge = _charge(guard, keys)
        assert _call(charge, "c1", db=Session(), amount=100) == "charged 100"
        again = _call(charge, "c1", db=Session(), amount=100)
        assert again["block_reason"] == "policy_violation"
        assert "already ran" in again["error"] and "'db'" in again["error"]
        assert "other arguments" not in again["error"]
        assert len(keys) == 1

    def test_is_withheld_from_a_reversible_tool_too(self, guard: EffectGuard) -> None:
        kwargs = {"tool_name": "t", "arguments": {"s": Session()}, "kind": "reversible"}
        guard.admit(tool_call_id="1", **kwargs).committed("one")
        ticket = guard.admit(tool_call_id="1", **kwargs)
        assert ticket.refusal == "result_withheld" and ticket.replay is None

    def test_other_readable_arguments_are_still_named_as_such(self, guard: EffectGuard) -> None:
        charge = _charge(guard, [])
        _call(charge, "c1", db=Session(), amount=100)
        other = _call(charge, "c1", db=Session(), amount=5)
        assert "other arguments" in other["error"]

    def test_a_readable_call_replays(self, guard: EffectGuard) -> None:
        keys: list[str | None] = []
        charge = _charge(guard, keys)
        assert _call(charge, "c1", db="main", amount=100) == "charged 100"
        assert _call(charge, "c1", db="main", amount=100) == "charged 100"
        assert len(keys) == 1


def _written_by_1_3_13(
    path: Path, tool: str, key: str, status: str, result: str | None
) -> EffectGuard:
    """A store file as 1.3.13 left it, holding one call."""
    db = sqlite3.connect(path)
    with db:
        db.execute(
            "CREATE TABLE effects (tool_call_id TEXT PRIMARY KEY, tool_name TEXT, "
            "idempotency_key TEXT, status TEXT, result TEXT, updated_at REAL)"
        )
        db.execute(
            "INSERT INTO effects VALUES ('c1', ?, ?, ?, ?, 1.0)", (tool, key, status, result)
        )
    db.close()
    return EffectGuard(store=SQLiteEffectStore(path))


class TestAStoreFileFromAnEarlierRelease:
    @pytest.mark.parametrize("status", ["pending", "unknown"])
    def test_an_object_argument(self, tmp_path: Path, status: str) -> None:
        guard = _written_by_1_3_13(tmp_path / "e.db", "charge", CHARGE_KEY, status, None)
        keys: list[str | None] = []
        retry = _call(_charge(guard, keys), "c1", db=Session(), amount=100)
        assert retry["block_reason"] == "effect_status_unknown"
        assert keys == []

    def test_a_result_for_an_object_argument_is_withheld(self, tmp_path: Path) -> None:
        guard = _written_by_1_3_13(tmp_path / "e.db", "charge", CHARGE_KEY, "committed", '"one"')
        again = _call(_charge(guard, []), "c1", db=Session(), amount=100)
        assert "already ran" in again["error"]

    @staticmethod
    def _fetch(guard: EffectGuard, ran: list[Any]) -> Any:
        @Airlock(policy=SecurityPolicy(allowed_tools=["*"], effect_guard=guard))
        def fetch(url: Any) -> str:
            ran.append(url)
            return "fetched"

        return fetch

    @pytest.mark.parametrize("status", ["pending", "unknown"])
    def test_an_argument_since_read_by_value(self, tmp_path: Path, status: str) -> None:
        """1.3.13 keyed the call by the URL's type, so its key is not the one worked out now."""
        guard = _written_by_1_3_13(tmp_path / "e.db", "fetch", FETCH_KEY, status, None)
        ran: list[Any] = []
        retry = _call(self._fetch(guard, ran), "c1", url=HttpUrl(URL))
        assert retry["block_reason"] == "effect_status_unknown"
        # the earlier attempt sent its own key, so that is the one to ask the backend about
        assert FETCH_KEY in " ".join(retry["fix_hints"])
        assert ran == []

    def test_a_result_for_an_argument_since_read_by_value(self, tmp_path: Path) -> None:
        guard = _written_by_1_3_13(tmp_path / "e.db", "fetch", FETCH_KEY, "committed", '"one"')
        ran: list[Any] = []
        again = _call(self._fetch(guard, ran), "c1", url=HttpUrl(URL))
        assert again["success"] is False and "already ran" in again["error"]
        assert "other arguments" not in again["error"]
        assert "earlier release" in again["error"] and "upgrade" in again["fix_hints"][1]
        assert ran == []

    def test_a_reversible_tool_runs_again_under_the_key_it_had(self, tmp_path: Path) -> None:
        guard = _written_by_1_3_13(tmp_path / "e.db", "fetch", FETCH_KEY, "unknown", None)
        kwargs = {"tool_name": "fetch", "tool_call_id": "c1", "kind": "reversible"}
        ticket = guard.admit(arguments={"url": HttpUrl(URL)}, **kwargs)
        assert ticket.recorded and ticket.idempotency_key == FETCH_KEY
        ticket.committed("again")
        assert guard.admit(arguments={"url": HttpUrl(URL)}, **kwargs).replay is None

    def test_other_arguments_are_still_told_apart(self, tmp_path: Path) -> None:
        guard = _written_by_1_3_13(tmp_path / "e.db", "fetch", FETCH_KEY, "unknown", None)
        other = _call(self._fetch(guard, []), "c1", url=URL)
        assert "other arguments" in other["error"]


IP = ipaddress.ip_address("10.0.0.1")

#: Digests 1.3.13 wrote for ``{"x": value}``; a string stands for what it hashed.
EARLIER: list[tuple[Any, str]] = [
    (HttpUrl(URL), '{"__unserializable__":"HttpUrl"}'),
    (SecretStr("x"), '{"__unserializable__":"SecretStr"}'),
    (dt.timedelta(1), '{"__unserializable__":"timedelta"}'),
    (zoneinfo.ZoneInfo("UTC"), '{"__unserializable__":"ZoneInfo"}'),
    (deque([1]), '{"__unserializable__":"deque"}'),
    (re.compile("a"), '{"__unserializable__":"Pattern"}'),
    (Fraction(1, 3), '{"__unserializable__":"Fraction"}'),
    (range(3), '{"__unserializable__":"range"}'),
    (NameEmail(name="a", email="a@b.co"), '{"__unserializable__":"NameEmail"}'),
    (dt.UTC, '{"__unserializable__":"timezone"}'),
    ({"a": [1, IP]}, '{"a":[1,{"__unserializable__":"IPv4Address"}]}'),
    # sorted as that release sorted them, by the text it wrote
    ({IP, PurePosixPath("/a")}, "c7acbd584214e110d11733d57217d889bdac82a051660c2e45129c7ad8cb5db8"),
    (
        {IP: 1, PurePosixPath("/a"): 2},
        "2315da8fee332a11dd11b72473978257d89c545610bad044befaacac83da0290",
    ),
]


@pytest.mark.parametrize(("value", "written"), EARLIER, ids=lambda v: type(v).__name__)
def test_the_digest_an_earlier_release_wrote(value: Any, written: str) -> None:
    if written.startswith("{"):
        written = hashlib.sha256(f'{{"x":{written}}}'.encode()).hexdigest()
    assert digest_before_1_3_14({"x": value}) == written


def test_the_earlier_digest_of_what_was_always_read_is_the_digest() -> None:
    call = {"x": {4: b"x", "a": [1, {2, 3}]}, "s": Session()}
    assert digest_before_1_3_14(call) == args_digest(call)


def test_two_attempts_at_once_run_the_tool_once(guard: EffectGuard) -> None:
    if isinstance(guard.store, PlainStore):
        pytest.skip("a store without a lock promises nothing here")
    ran: list[str | None] = []
    charge = _charge(guard, ran)
    results: list[Any] = []
    gate = threading.Barrier(4)

    def attempt() -> None:
        gate.wait()
        results.append(_call(charge, "c1", db=Session(), amount=1))

    threads = [threading.Thread(target=attempt) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(ran) == 1 and results.count("charged 1") == 1


def test_a_gates_second_check_is_named_a_replay() -> None:
    policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
    gate = ToolCallGate(policy, host="strands")
    schema = {"type": "object", "properties": {"s": {}}}
    first, second = (gate.check("w", schema, {"s": Session()}, tool_call_id="c1") for _ in range(2))
    assert first.decision == "allow"
    assert second.decision == "deny" and "already admitted" in str(second.reason)
