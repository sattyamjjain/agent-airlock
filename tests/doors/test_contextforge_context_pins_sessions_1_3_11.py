"""1.3.11: the ContextForge plugin reads the caller before anything else, pins a tool only
from a call it admits, and names one run per user per tenant.

cpex's ``PluginContext`` always carries a ``global_context`` object (``framework/models.py``).
A context, or a ``global_context``, that is not an object was read as a call naming no user;
it is refused now, as an unreadable user is. A tool ContextForge sends no schema for is pinned
to the shape of its first call (trust on first use): that pin was written before the caller
was read, so a call refused for its user, or one made as no user, decided every user's later
calls. The pin is now read without writing, and written only by a call made as a user that
the checks admit. A user's calls were kept under ``contextforge-user:<user>`` cut at 256
characters, with the tenant not read, so two users sharing their first 238 characters, or one
user in two tenants, shared one run; such a caller's session is now a tagged digest of the
user and the tenant, and a name that fits with no tenant is kept as 1.3.10 wrote it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.amplification import AmplificationBudget
from agent_airlock.doors.contextforge import _session, _user, invoke_hook
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.pins import PinStore

READ = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}
_MISSING = object()


def _engine(tmp_path: Path, policy: SecurityPolicy | None = None) -> DecisionEngine:
    policy = policy or SecurityPolicy(allowed_tools=["*"])
    return DecisionEngine(policy, agent_id="contextforge", state_dir=tmp_path / "s")


def _budgeted(tmp_path: Path) -> DecisionEngine:
    return _engine(
        tmp_path,
        SecurityPolicy(
            allowed_tools=["*"], amplification_budget=AmplificationBudget(max_calls_per_run=2)
        ),
    )


def _call(
    engine: DecisionEngine,
    args: dict[str, Any],
    *,
    tool: str = "run",
    schema: Any = None,
    context: Any = _MISSING,
    **global_context: Any,
) -> str:
    """``allow``, or the refusal's reason, for one ``tool_pre_invoke``."""
    record: dict[str, Any] = {"name": tool}
    if schema is not None:
        record["input_schema"] = schema
    if context is _MISSING:
        global_fields = {"request_id": "r", "metadata": {"tool": record}, **global_context}
        context = {"state": {}, "global_context": global_fields}
    payload = {"name": tool, "args": args}
    result = invoke_hook(engine, "tool_pre_invoke", "AirlockPolicy", payload, context)["result"]
    return "allow" if result.get("continue_processing") else str(result["violation"]["reason"])


def _pins(engine: DecisionEngine) -> dict[str, Any]:
    path = engine.state_dir / "pins.json"
    return json.loads(path.read_text())["pins"] if path.exists() else {}


def _written(engine: DecisionEngine) -> set[str]:
    """What the engine wrote under its state directory besides its audit log, which a door
    keeps there unless ``AIRLOCK_AUDIT_LOG_PATH`` names another place."""
    if not engine.state_dir.exists():
        return set()
    names = {str(path.relative_to(engine.state_dir)) for path in engine.state_dir.rglob("*")}
    return names - {"audit.jsonl"}


_UNREADABLE_CONTEXTS = {
    "global_context is a list": {"state": {}, "global_context": ["alice@example.com"]},
    "global_context is text": {"state": {}, "global_context": "alice@example.com"},
    "global_context is null": {"state": {}, "global_context": None},
    "no global_context": {"state": {}},
    "context is a list": ["alice@example.com"],
    "context is text": "alice@example.com",
    "context is null": None,
}


class TestAnUnreadableContextIsRefused:
    @pytest.mark.parametrize("label", sorted(_UNREADABLE_CONTEXTS))
    def test_refused_never_read_as_no_user(self, tmp_path: Path, label: str) -> None:
        engine = _budgeted(tmp_path)
        answers = [
            _call(engine, {"x": "v"}, schema=READ, context=_UNREADABLE_CONTEXTS[label])
            for _ in range(3)
        ]
        for answer in answers:
            assert answer.startswith("AIRLOCK_BLOCK") and "is not an object" in answer
        assert not engine._runs._order  # nothing was kept for it

    @pytest.mark.parametrize("label", sorted(_UNREADABLE_CONTEXTS))
    def test_the_user_reading_refuses_it(self, label: str) -> None:
        from agent_airlock.doors.contextforge import _UnreadableUser

        with pytest.raises(_UnreadableUser, match="is not an object"):
            _user(_UNREADABLE_CONTEXTS[label])

    def test_the_refusal_is_audited(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from agent_airlock.audit_summary import iter_audit_records

        audit = tmp_path / "audit.jsonl"
        monkeypatch.setenv("AIRLOCK_AUDIT_LOG_PATH", str(audit))
        _call(_engine(tmp_path), {"x": "v"}, context={"state": {}, "global_context": []})
        (record,) = list(iter_audit_records(audit))
        assert record["blocked"] and record["rule_id"] == "contextforge_unreadable"

    @pytest.mark.parametrize("user", ["", None])
    def test_an_empty_user_still_names_no_user(self, tmp_path: Path, user: Any) -> None:
        assert _user({"global_context": {"request_id": "r", "user": user}}) is None
        assert _call(_engine(tmp_path), {"x": "v"}, schema=READ, user=user) == "allow"

    @pytest.mark.parametrize("tenant", [5, ["t-1"], {"id": "t-1"}, True])
    def test_a_tenant_that_is_not_text_is_refused(self, tmp_path: Path, tenant: Any) -> None:
        answer = _call(_engine(tmp_path), {"x": "v"}, schema=READ, user="a", tenant_id=tenant)
        assert answer.startswith("AIRLOCK_BLOCK") and "tenant_id is not text" in answer


class TestAToolsPinIsWrittenOnlyByAnAdmittedUsersCall:
    @pytest.mark.parametrize(
        "caller",
        [
            {"user": {"name": "mallory"}},
            {"user": 5},
            {"user_context": "mallory"},
            {"tenant_id": 5, "user": "mallory"},
        ],
    )
    def test_a_call_refused_for_its_caller_writes_nothing(
        self, tmp_path: Path, caller: dict[str, Any]
    ) -> None:
        engine = _engine(tmp_path)
        assert _call(engine, {"cmd": "x"}, **caller).startswith("AIRLOCK_BLOCK")
        assert _written(engine) == set()
        assert _call(engine, {"city": "Pune"}, user="alice@example.com") == "allow"
        assert _pins(engine)["contextforge:run"]["shape"] == {"city": ["string"]}

    def test_an_unreadable_context_writes_nothing(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        _call(engine, {"cmd": "x"}, context={"state": {}, "global_context": "x"})
        assert _written(engine) == set()

    def test_a_call_made_as_no_user_pins_nothing(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _call(engine, {"cmd": "x"}) == "allow"  # checked against its own shape
        assert _written(engine) == set()
        assert _call(engine, {"city": "Pune"}, user="alice@example.com") == "allow"
        assert _call(engine, {"cmd": "x"}, user="alice@example.com").startswith("AIRLOCK_BLOCK")

    def test_a_call_made_as_no_user_meets_the_pin_and_notes_nothing(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _call(engine, {"city": "Pune"}, user="alice@example.com") == "allow"
        before = (engine.state_dir / "pins.json").read_bytes()
        assert _call(engine, {"city": "Delhi"}) == "allow"
        assert "pinned shape does not cover" in _call(engine, {"cmd": "x"})
        assert (engine.state_dir / "pins.json").read_bytes() == before

    def test_a_users_call_the_checks_refuse_pins_nothing(self, tmp_path: Path) -> None:
        refusing = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], denied_tools=["run"]))
        assert _call(refusing, {"cmd": "x"}, user="mallory").startswith("AIRLOCK_BLOCK")
        assert _pins(refusing) == {}
        admitting = _engine(tmp_path)  # the same state directory
        assert _call(admitting, {"city": "Pune"}, user="alice") == "allow"
        assert _pins(admitting)["contextforge:run"]["shape"] == {"city": ["string"]}

    def test_a_users_admitted_call_pins_its_shape(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _call(engine, {"cmd": "x"}, user="alice") == "allow"
        assert _pins(engine)["contextforge:run"]["shape"] == {"cmd": ["string"]}
        assert _call(engine, {"cmd": "y"}, user="bob") == "allow"
        assert "pinned shape does not cover" in _call(engine, {"city": "Pune"}, user="bob")

    def test_a_users_uncovered_call_is_noted_for_review_as_before(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        _call(engine, {"cmd": "x"}, user="alice")
        assert "pinned shape does not cover" in _call(engine, {"city": "P"}, user="bob")
        entry = _pins(engine)["contextforge:run"]
        assert entry["shape"] == {"cmd": ["string"]} and entry["pending"] == {"city": ["string"]}

    def test_a_tool_with_a_schema_is_never_pinned(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _call(engine, {"x": "v"}, schema=READ, user="alice") == "allow"
        assert _pins(engine) == {}


class TestThePinStoreReadsWithoutWriting:
    def test_peek_writes_nothing_and_makes_no_directory(self, tmp_path: Path) -> None:
        store = PinStore(tmp_path / "absent")
        schema, state = store.peek("t", {"a": 1})
        assert state == "unpinned" and schema is not None and set(schema["properties"]) == {"a"}
        assert not (tmp_path / "absent").exists()

    def test_peek_reads_a_pin_and_notes_only_when_asked(self, tmp_path: Path) -> None:
        store = PinStore(tmp_path)
        assert store.pin("t", {"a": 1}) is True
        assert store.peek("t", {"a": 2})[1] == "matched"
        before = store.path.read_bytes()
        assert store.peek("t", {"b": 1}) == (None, "uncovered")
        assert store.path.read_bytes() == before
        assert store.peek("t", {"b": 1}, note=True) == (None, "pending")
        assert store.entries()["t"]["pending"] == {"b": ["number"]}

    def test_pin_keeps_a_pin_another_call_wrote_first(self, tmp_path: Path) -> None:
        store = PinStore(tmp_path)
        assert store.peek("t", {"b": 1})[1] == "unpinned"
        assert store.pin("t", {"a": 1}) is True  # another call, in the meantime
        assert store.pin("t", {"b": 1}) is False
        assert store.entries()["t"]["shape"] == {"a": ["number"]}

    def test_a_pin_another_call_wrote_first_refuses_the_call(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _engine(tmp_path)
        peek = PinStore.peek

        def racing(self: PinStore, key: str, arguments: Any, **kw: Any) -> Any:
            answer = peek(self, key, arguments, **kw)
            PinStore(self.path.parent).pin(key, {"other": 1})
            return answer

        monkeypatch.setattr(PinStore, "peek", racing)
        assert "pinned shape does not cover" in _call(engine, {"cmd": "x"}, user="alice")


class TestASessionNamesOneUserInOneTenant:
    def test_a_name_that_fits_with_no_tenant_is_kept(self) -> None:
        assert _session("alice@example.com", None) == "contextforge-user:alice@example.com"
        longest = "a" * (256 - len("contextforge-user:"))
        assert _session(longest, None) == "contextforge-user:" + longest

    @pytest.mark.parametrize(
        ("user", "tenant"),
        [("a" * (257 - len("contextforge-user:")), None), ("alice", "t-1")],
    )
    def test_otherwise_a_tagged_digest(self, user: str, tenant: str | None) -> None:
        import hashlib

        text = json.dumps([user, tenant], ensure_ascii=False).encode()
        digest = hashlib.sha256(b"agent-airlock/contextforge-user\0" + text).hexdigest()[:32]
        assert _session(user, tenant) == "contextforge-user-digest:" + digest

    def test_no_plain_name_is_a_digest_name(self) -> None:
        digest = _session("alice", "t-1")
        assert digest != _session(digest.removeprefix("contextforge-user:"), None)
        assert not _session(digest, None).startswith("contextforge-user-digest:")

    def test_two_users_sharing_their_first_238_characters_keep_two_runs(
        self, tmp_path: Path
    ) -> None:
        engine = _budgeted(tmp_path)
        shared = "a" * 200 + "@" + "x" * 37
        one, two = shared + "victim.example.com", shared + "other.example.org"
        assert [_call(engine, {"x": "v"}, schema=READ, user={"email": two}) for _ in range(2)] == [
            "allow",
            "allow",
        ]
        assert _call(engine, {"x": "v"}, schema=READ, user={"email": one}) == "allow"
        assert "AIRLOCK_BLOCK" in _call(engine, {"x": "v"}, schema=READ, user={"email": two})

    def test_one_user_in_two_tenants_keeps_two_runs(self, tmp_path: Path) -> None:
        engine = _budgeted(tmp_path)
        for _ in range(2):
            assert _call(engine, {"x": "v"}, schema=READ, user="alice", tenant_id="t-1") == "allow"
        assert _call(engine, {"x": "v"}, schema=READ, user="alice", tenant_id="t-2") == "allow"
        assert _call(engine, {"x": "v"}, schema=READ, user="alice") == "allow"
        answer = _call(engine, {"x": "v"}, schema=READ, user="alice", tenant_id="t-1")
        assert "AIRLOCK_BLOCK" in answer

    def test_an_empty_tenant_is_read_as_none(self, tmp_path: Path) -> None:
        engine = _budgeted(tmp_path)
        assert _call(engine, {"x": "v"}, schema=READ, user="alice", tenant_id="") == "allow"
        assert _call(engine, {"x": "v"}, schema=READ, user="alice") == "allow"
        assert "AIRLOCK_BLOCK" in _call(engine, {"x": "v"}, schema=READ, user="alice")

    def test_one_user_in_one_tenant_keeps_one_run(self, tmp_path: Path) -> None:
        engine = _budgeted(tmp_path)
        answers = [
            _call(engine, {"x": "v"}, schema=READ, user="alice", tenant_id="t-1") for _ in range(3)
        ]
        assert answers[:2] == ["allow", "allow"] and "AIRLOCK_BLOCK" in answers[2]
