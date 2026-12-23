"""1.3.11: the ContextForge plugin reads the call's user as cpex reads it.

cpex types ``global_context.user`` as a string or a dict and carries a structured
``user_context`` beside it; its own ``_resolve_user_identifier`` takes a string user, else
the dict's ``email``, ``user_id``, ``username`` or ``sub``, else ``user_context``'s ``email``
or ``user_id``. Until now only a string user named the session, so a dict user or one in
``user_context`` alone was decided as a call naming no user, and its per-user limits did not
count. A user or user context that is there and names no user Airlock can read is refused.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.amplification import AmplificationBudget
from agent_airlock.doors.contextforge import _user, invoke_hook
from agent_airlock.doors.engine import DecisionEngine

READ = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}
_MISSING = object()


def _context(user: Any = _MISSING, user_context: Any = _MISSING) -> dict[str, Any]:
    global_context: dict[str, Any] = {
        "request_id": "r",
        "metadata": {"tool": {"name": "read", "input_schema": READ}},
    }
    if user is not _MISSING:
        global_context["user"] = user
    if user_context is not _MISSING:
        global_context["user_context"] = user_context
    return {"state": {}, "global_context": global_context}


def _invoke(engine: DecisionEngine, context: dict[str, Any]) -> str:
    payload = {"name": "read", "args": {"x": "v"}}
    result = invoke_hook(engine, "tool_pre_invoke", "AirlockPolicy", payload, context)["result"]
    return "allow" if result.get("continue_processing") else str(result["violation"]["reason"])


def _budgeted(tmp_path: Path) -> DecisionEngine:
    policy = SecurityPolicy(
        allowed_tools=["*"], amplification_budget=AmplificationBudget(max_calls_per_run=2)
    )
    return DecisionEngine(policy, agent_id="contextforge", state_dir=tmp_path / "s")


class TestTheUserIsReadAsCpexReadsIt:
    @pytest.mark.parametrize(
        ("user", "user_context", "named"),
        [
            ("alice", _MISSING, "alice"),
            ({"email": "a@x", "user_id": "u-1"}, _MISSING, "a@x"),
            ({"user_id": "u-1", "username": "al"}, _MISSING, "u-1"),
            ({"username": "al", "sub": "s-1"}, _MISSING, "al"),
            ({"sub": "s-1"}, _MISSING, "s-1"),
            ({"email": "", "user_id": 5, "sub": "s-1"}, _MISSING, "s-1"),
            (_MISSING, {"user_id": "u-1", "email": "a@x"}, "a@x"),
            (_MISSING, {"user_id": "u-1"}, "u-1"),
            ("alice", {"user_id": "u-1"}, "alice"),
            ({"name": "no id"}, {"user_id": "u-1"}, "u-1"),
            ("", {"user_id": "u-1"}, "u-1"),
            (None, None, None),
            ("", _MISSING, None),
            (_MISSING, _MISSING, None),
        ],
    )
    def test_the_first_name_cpex_reads(self, user: Any, user_context: Any, named: Any) -> None:
        assert _user(_context(user, user_context)) == named

    @pytest.mark.parametrize(
        "build",
        [
            lambda: {"user": {"email": "alice@example.com"}},
            lambda: {"user_context": {"user_id": "alice@example.com", "email": None}},
        ],
        ids=["dict_user", "user_context_only"],
    )
    def test_its_calls_count_in_its_own_run(self, tmp_path: Path, build: Any) -> None:
        engine = _budgeted(tmp_path)
        calls = [_invoke(engine, _context(**build())) for _ in range(3)]
        assert calls[:2] == ["allow", "allow"] and "AIRLOCK_BLOCK" in calls[2]
        # another user's calls count in a run of their own
        assert _invoke(engine, _context(user={"email": "bob@example.com"})) == "allow"


class TestAnUnreadableUserIsRefused:
    @pytest.mark.parametrize(
        ("user", "user_context"),
        [
            ({"name": "alice"}, _MISSING),
            ({"email": 5, "user_id": None}, _MISSING),
            ({}, _MISSING),
            (5, _MISSING),
            (["alice"], _MISSING),
            (True, _MISSING),
            (_MISSING, {"email": None}),
            (_MISSING, {"user_id": ""}),
            (_MISSING, "alice"),
            (_MISSING, ["alice"]),
            ("alice", "u-1"),
        ],
    )
    def test_refused_never_read_as_no_user(
        self, tmp_path: Path, user: Any, user_context: Any
    ) -> None:
        reason = _invoke(_budgeted(tmp_path), _context(user, user_context))
        assert reason.startswith("AIRLOCK_BLOCK") and "user" in reason

    def test_the_refusal_is_audited(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from agent_airlock.audit_summary import iter_audit_records

        audit = tmp_path / "audit.jsonl"
        monkeypatch.setenv("AIRLOCK_AUDIT_LOG_PATH", str(audit))
        _invoke(_budgeted(tmp_path), _context(user={"name": "alice"}))
        (record,) = list(iter_audit_records(audit))
        assert record["blocked"] and record["rule_id"] == "contextforge_unreadable"
