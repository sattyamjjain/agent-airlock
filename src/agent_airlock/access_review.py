"""Periodic access review: what each agent was granted against what it used (0.18.3).

:func:`build_access_review` reads an ``@Airlock`` audit log over a window and, per agent,
puts what the active policy grants beside what the agent did: the tools it called and how
often, the calls refused (by rule), the calls that went to an approver or were pre-approved,
the grants it never used in the window (the least-privilege signal) and when a person last
reviewed it. :func:`record_review` writes that a person reviewed an agent: an audit record
(tool ``airlock access-review``) and, given a decision log, a hash-chained ``review``
entry, so the next report finds the date and the review is itself on record.
``airlock access-review`` runs both (:mod:`agent_airlock.cli.access_review`).

The report covers calls that went through Airlock. A tool called outside it leaves no
record and is not seen. Grants are the policy file's; capabilities are reported as granted
only, since an audit record does not say which capability a call used.

Stdlib only at import; the policy file loader is imported when a policy is read.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ._owner_only import owner_only
from .audit_summary import NONE_KEY, ReadCounts, iter_audit_records, parse_timestamp
from .delegation import _admits_every_tool

if TYPE_CHECKING:
    from .conformance.decision_log import DecisionLog
    from .policy import SecurityPolicy

__all__ = [
    "OPERATOR_TOOLS",
    "REVIEW_TOOL",
    "SCHEMA",
    "SCHEMA_VERSION",
    "SCOPE_NOTE",
    "Review",
    "build_access_review",
    "file_sha256",
    "granted_by",
    "record_review",
    "render_markdown",
]

#: The report's ``schema`` value.
SCHEMA = "airlock-access-review"
#: The report's ``schema_version``; a change to its keys or their meaning moves it.
SCHEMA_VERSION = 1
#: The ``tool_name`` of the audit record and decision entry :func:`record_review` writes.
REVIEW_TOOL = "airlock access-review"
#: Audit records an operator's command writes about an agent rather than a call the agent
#: made; they never count as use or refusal.
OPERATOR_TOOLS = frozenset({REVIEW_TOOL, "airlock quarantine"})
#: What the report cannot see, stated in every report.
SCOPE_NOTE = (
    "Covers tool calls that went through Airlock and were written to this audit log. "
    "Tools called outside Airlock are not seen. Granted is what the policy file says now; "
    "capabilities are granted only, since a record does not say which one a call used."
)
#: The longest note a review keeps, in characters.
_NOTE_CHARS = 1000


@dataclass(frozen=True)
class Review:
    """One person's review of one agent's access.

    Attributes:
        agent_id: The agent reviewed.
        at: When, as an aware UTC datetime.
        by: Who reviewed it, as given; Airlock records the name and does not authenticate it.
        note: What the reviewer wrote, cut to 1,000 characters; empty when none.
        report_sha256: The SHA-256 of the report file reviewed, when one was named.
    """

    agent_id: str
    at: datetime
    by: str
    note: str = ""
    report_sha256: str | None = None

    def fields(self) -> dict[str, str]:
        """The review as the str pairs an audit record's ``guard_note`` carries."""
        out = {"action": "review", "agent": self.agent_id, "at": self.at.isoformat()}
        out["by"] = self.by
        if self.note:
            out["note"] = self.note
        if self.report_sha256:
            out["report_sha256"] = self.report_sha256
        return out


def _capabilities(flag: Any) -> list[str]:
    """The single capabilities a ``Capability`` flag holds, by name."""
    from .capabilities import Capability

    return sorted(m.name for m in Capability if m.name and m in flag)


def granted_by(policy: SecurityPolicy) -> dict[str, Any]:
    """What ``policy`` grants and limits, as plain JSON values.

    ``every_tool_allowed`` is True when the policy admits every tool by a catch-all: an
    empty allowlist with ``default_deny`` off, or a bare ``"*"`` on it (0.20.0, as
    delegation reads it); there is then no list of grants to compare use with.
    """
    capability = policy.capability_policy
    return {
        "tools_allowed": sorted(policy.allowed_tools),
        "every_tool_allowed": _admits_every_tool(policy),
        "tools_denied": sorted(policy.denied_tools),
        "default_deny": policy.default_deny,
        "approval_required": dict(sorted(policy.escalate_tools.items())),
        "roles_required": sorted(policy.allowed_roles),
        "capabilities_granted": _capabilities(capability.granted) if capability else [],
        "capabilities_denied": _capabilities(capability.denied) if capability else [],
        "rate_limits": dict(sorted(policy.rate_limits.items())),
        "time_restrictions": dict(sorted(policy.time_restrictions.items())),
        "standing_grants": sorted(
            ({"tool": g.tool, "grant_id": g.grant_id} for g in policy.standing_grants),
            key=lambda g: (g["tool"], g["grant_id"]),
        ),
        "guards": [binding.id for binding in policy.guards],
        "enforcement": policy.enforcement,
    }


class _Agent:
    """What the window's records say about one agent."""

    def __init__(self) -> None:
        self.calls = 0
        self.first: datetime | None = None
        self.last: datetime | None = None
        self.used: Counter[str] = Counter()
        self.refused: Counter[tuple[str | None, str]] = Counter()
        self.asked: Counter[str] = Counter()
        self.approvers: Counter[str] = Counter()
        self.pre_approved: Counter[str] = Counter()
        self.shadow = 0

    def add(self, record: Mapping[str, Any], when: datetime) -> None:
        self.calls += 1
        self.first = when if self.first is None else min(self.first, when)
        self.last = when if self.last is None else max(self.last, when)
        if record["blocked"] is True:
            rule = record.get("rule_id")
            reason = record.get("block_reason")
            self.refused[(rule if isinstance(rule, str) and rule else None, _text(reason))] += 1
        else:
            self.used[record["tool_name"]] += 1
        shadow = record.get("shadow_refusals")
        if isinstance(shadow, list) and shadow:
            self.shadow += 1
        approvals = record.get("approvals")
        for entry in approvals if isinstance(approvals, list) else []:
            if not isinstance(entry, Mapping):
                continue
            if entry.get("via") == "approver":
                self.asked[_text(entry.get("verdict"))] += 1
                self.approvers[_text(entry.get("approver"))] += 1
            elif entry.get("via") in ("ledger", "standing_grant"):
                self.pre_approved[str(entry["via"])] += 1

    def entry(
        self, agent_id: str, granted: Mapping[str, Any] | None, review: Review | None
    ) -> dict[str, Any]:
        unused: list[str] | None = None
        outside: list[str] | None = None
        if granted is not None and not granted["every_tool_allowed"]:
            allowed = granted["tools_allowed"]
            unused = [p for p in allowed if not any(fnmatch.fnmatch(t, p) for t in self.used)]
            denied = granted["tools_denied"]
            outside = sorted(
                tool
                for tool in self.used
                if not any(fnmatch.fnmatch(tool, p) for p in allowed)
                or any(fnmatch.fnmatch(tool, p) for p in denied)
            )
        return {
            "agent_id": agent_id,
            "calls": self.calls,
            "first_call": self.first.isoformat() if self.first else None,
            "last_call": self.last.isoformat() if self.last else None,
            "used": dict(sorted(self.used.items())),
            "refused": [
                {"rule": rule, "block_reason": reason, "count": count}
                for (rule, reason), count in sorted(
                    self.refused.items(), key=lambda i: (-i[1], i[0][0] or "", i[0][1])
                )
            ],
            "approvals": {
                "asked": sum(self.asked.values()),
                "by_verdict": dict(sorted(self.asked.items())),
                "by_approver": dict(sorted(self.approvers.items())),
                "pre_approved": dict(sorted(self.pre_approved.items())),
            },
            "shadow_refused_calls": self.shadow,
            "unused_grants": unused,
            "used_not_granted": outside,
            "last_review": _review_json(review),
        }


def _text(value: Any) -> str:
    return value if isinstance(value, str) and value else NONE_KEY


def _review_json(review: Review | None) -> dict[str, Any] | None:
    if review is None:
        return None
    return {
        "at": review.at.isoformat(),
        "by": review.by,
        "note": review.note,
        "report_sha256": review.report_sha256,
    }


def _review_from_note(note: Any, agent_id: str, fallback: datetime) -> Review | None:
    """A review an audit record's ``guard_note`` holds, or None when it holds none."""
    if not isinstance(note, Mapping) or note.get("action") != "review":
        return None
    at = parse_timestamp(note.get("at")) or fallback
    by = note.get("by")
    text = note.get("note")
    digest = note.get("report_sha256")
    return Review(
        agent_id=agent_id,
        at=at,
        by=by if isinstance(by, str) else NONE_KEY,
        note=text if isinstance(text, str) else "",
        report_sha256=digest if isinstance(digest, str) else None,
    )


def _decision_reviews(log: DecisionLog) -> Iterable[Review]:
    """The ``review`` entries of a decision log."""
    for record in log.records():
        details = record.details or {}
        if record.tool_name != REVIEW_TOOL or details.get("entry") != "access_review":
            continue
        at = parse_timestamp(record.ts)
        if at is None or not record.agent_id:
            continue
        by, note, digest = details.get("by"), details.get("note"), details.get("report_sha256")
        yield Review(
            agent_id=record.agent_id,
            at=at,
            by=by if isinstance(by, str) else NONE_KEY,
            note=note if isinstance(note, str) else "",
            report_sha256=digest if isinstance(digest, str) else None,
        )


def _later(current: Review | None, candidate: Review) -> Review:
    return candidate if current is None or candidate.at >= current.at else current


def _utc(moment: datetime | None) -> datetime | None:
    if moment is None:
        return None
    aware = moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
    return aware.astimezone(UTC)


def build_access_review(
    audit_log: str | Path,
    *,
    policy: SecurityPolicy | None = None,
    policy_source: Mapping[str, Any] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    agents: Iterable[str] | None = None,
    decision_log: DecisionLog | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """The access review of every agent the audit log names, or of ``agents``.

    A call counts in the window when its timestamp is at or after ``since`` and before
    ``until``. Reviews count whatever the window: the last one is the latest in the audit
    log (and in ``decision_log``, when given), before ``now``. Records an operator's
    command wrote (:data:`OPERATOR_TOOLS`) are never use or refusal. A call that names no
    agent counts under ``"(none)"``. Without ``agents``, the report lists every agent with
    a call in the window and every agent with a recorded review, idle or not.

    Per agent: ``calls``, ``first_call`` and ``last_call``; ``used`` (allowed calls by
    tool); ``refused`` (``rule``, ``block_reason`` and ``count``, most first); ``approvals``
    (``asked``: answers an approver gave, ``by_verdict``, ``by_approver``, and
    ``pre_approved`` by ledger claim or standing grant); ``shadow_refused_calls``;
    ``unused_grants`` (allowlist patterns no allowed call matched); ``used_not_granted``
    (tools called and allowed that the policy's allowlist does not admit or its denylist
    refuses, which says the calls ran under another policy); ``last_review``. The two grant
    lists are None without a policy, or when the policy admits every tool.

    Args:
        audit_log: The ``@Airlock`` audit log.
        policy: The policy whose grants the report compares use with.
        policy_source: Where the policy came from (``path``, ``sha256``), for the report.
        since: Count calls at or after this moment; a naive datetime is UTC.
        until: Count calls before this moment; a naive datetime is UTC.
        agents: Report these agents only, each even with no call in the window.
        decision_log: Also read reviews from this decision log.
        now: The report's ``generated_at``; the current time when None.

    Raises:
        OSError: The audit log cannot be opened or read.
    """
    since, until = _utc(since), _utc(until)
    generated = _utc(now) or datetime.now(UTC)
    wanted = None if agents is None else set(agents)
    counts = ReadCounts()
    tally: dict[str, _Agent] = {name: _Agent() for name in wanted or ()}
    reviews: dict[str, Review] = {}
    first: datetime | None = None
    last: datetime | None = None
    for record in iter_audit_records(audit_log, counts=counts):
        when = parse_timestamp(record["timestamp"])
        if when is None:  # pragma: no cover - iter_audit_records yields parseable ones only
            continue
        agent = _text(record.get("agent_id"))
        if record["tool_name"] in OPERATOR_TOOLS:
            review = _review_from_note(record.get("guard_note"), agent, when)
            if review is not None and review.at <= generated:
                reviews[agent] = _later(reviews.get(agent), review)
            continue
        if (since is not None and when < since) or (until is not None and when >= until):
            continue
        if wanted is not None and agent not in wanted:
            continue
        first = when if first is None else min(first, when)
        last = when if last is None else max(last, when)
        tally.setdefault(agent, _Agent()).add(record, when)
    if decision_log is not None:
        for review in _decision_reviews(decision_log):
            if review.at <= generated:
                reviews[review.agent_id] = _later(reviews.get(review.agent_id), review)
    if wanted is None:
        # A reviewed agent with no call in the window is still reported: every grant unused.
        for name in reviews:
            tally.setdefault(name, _Agent())
    granted = granted_by(policy) if policy is not None else None
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated.isoformat(),
        "scope_note": SCOPE_NOTE,
        "audit_log": str(audit_log),
        "malformed_lines": counts.malformed_lines,
        "window": {
            "since": since.isoformat() if since else None,
            "until": until.isoformat() if until else None,
            "first_ts": first.isoformat() if first else None,
            "last_ts": last.isoformat() if last else None,
        },
        "policy": (
            None
            if granted is None
            else {**dict(sorted((policy_source or {}).items())), "granted": granted}
        ),
        "agents": [tally[name].entry(name, granted, reviews.get(name)) for name in sorted(tally)],
    }


def record_review(
    review: Review,
    *,
    audit_log: str | Path | None = None,
    decision_log: DecisionLog | None = None,
) -> None:
    """Record ``review``: a ``review`` entry in ``decision_log``, then an audit record in
    ``audit_log``, each when given. The audit record is written by hand rather than
    through ``AuditLogger.log``, which logs a failed write and carries on. When the second
    write fails, the first stays: the caller says so.

    Raises:
        ValueError: Neither log is given, or the review names no agent or reviewer.
        OSError: The audit log cannot be appended to.
        DecisionLogError: The decision log does not verify.
    """
    if audit_log is None and decision_log is None:
        raise ValueError("a review needs an audit log or a decision log to be recorded in")
    if not review.agent_id or not review.by:
        raise ValueError("a review names the agent and who reviewed it")
    review = Review(
        agent_id=review.agent_id,
        at=_utc(review.at) or datetime.now(UTC),
        by=review.by,
        note=review.note[:_NOTE_CHARS],
        report_sha256=review.report_sha256,
    )
    if decision_log is not None:
        details: dict[str, object] = {"entry": "access_review", "by": review.by}
        if review.note:
            details["note"] = review.note
        if review.report_sha256:
            details["report_sha256"] = review.report_sha256
        decision_log.append(
            stage="policy",
            tool_name=REVIEW_TOOL,
            decision="review",
            reason="access_review",
            agent_id=review.agent_id,
            ts=review.at.isoformat(),
            details=details,
        )
    if audit_log is not None:
        from .audit import AuditLogger, AuditRecord

        AuditLogger(str(audit_log))  # creates the log with its header, or reports it cannot
        record = AuditRecord(
            timestamp=review.at.isoformat(),
            tool_name=REVIEW_TOOL,
            blocked=False,
            agent_id=review.agent_id,
            result_type="None",
            guard_note=review.fields(),
        )
        with open(audit_log, "a", encoding="utf-8", opener=owner_only) as log:
            log.write(record.to_json() + "\n")


def file_sha256(path: str | Path) -> str:
    """The SHA-256 of a file's bytes, hex.

    Raises:
        OSError: The file cannot be read.
    """
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _cell(value: Any) -> str:
    """``value`` for a markdown table cell: pipes escaped, line breaks flattened."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


#: Markdown and HTML that free text (a reviewer's name or note) must not turn into links,
#: emphasis, headings or tags.
_MARKDOWN = str.maketrans(
    {c: "\\" + c for c in "\\`*_[]#!~"}
    | {"<": "&lt;", ">": "&gt;", "&": "&amp;", "|": "\\|", "\r": " ", "\n": " "}
)


def _plain(value: Any) -> str:
    """Free text for a markdown table cell: shown as written, never as markup."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return text.translate(_MARKDOWN)


def _name(value: Any) -> str:
    """A tool, rule, role or agent name as a code span, so ``drop_*`` is not emphasis."""
    return "`" + _cell(value).replace("`", "'") + "`"


def _names(values: Iterable[Any]) -> str:
    return ", ".join(_name(v) for v in values) or "none"


def _counts(mapping: Mapping[str, Any]) -> str:
    return ", ".join(f"{_name(k)} ({_cell(v)})" for k, v in mapping.items()) or "none"


def _granted_lines(granted: Mapping[str, Any]) -> list[str]:
    tools = (
        "every tool (allowed_tools is ['*'], or empty with default_deny off)"
        if granted["every_tool_allowed"]
        else _names(granted["tools_allowed"])
    )
    rows = [
        ("Tools allowed", tools),
        ("Tools denied", _names(granted["tools_denied"])),
        ("Approval required", _names(granted["approval_required"])),
        ("Roles required", _names(granted["roles_required"])),
        ("Capabilities granted", _names(granted["capabilities_granted"])),
        ("Capabilities denied", _names(granted["capabilities_denied"])),
        ("Rate limits", _counts(granted["rate_limits"])),
        ("Time windows", _counts(granted["time_restrictions"])),
        (
            "Standing grants",
            _names(g["tool"] for g in granted["standing_grants"]),
        ),
        ("Guards", _names(granted["guards"])),
        ("Enforcement", granted["enforcement"]),
    ]
    return ["| Granted | |", "| --- | --- |"] + [f"| {k} | {v} |" for k, v in rows]


def _agent_lines(agent: Mapping[str, Any]) -> list[str]:
    review = agent["last_review"]
    if review is None:
        last = "never recorded"
    else:
        last = f"{_plain(review['at'])} by {_plain(review['by'])}"
        if review["note"]:
            last += f": {_plain(review['note'])}"
    refused = ", ".join(
        f"{_name(r['rule'] or r['block_reason'])} ({r['count']})" for r in agent["refused"]
    )
    approvals = agent["approvals"]
    asked = f"{approvals['asked']}"
    if approvals["by_verdict"]:
        asked += f": {_counts(approvals['by_verdict'])}"

    def listed(values: list[str] | None) -> str:
        if values is None:
            return "not computed (no policy, or it allows every tool)"
        return _names(values)

    rows = [
        ("Calls in window", f"{agent['calls']}"),
        ("Used", _counts(agent["used"])),
        ("Refused", refused or "none"),
        ("Sent to an approver", asked),
        ("Pre-approved", _counts(approvals["pre_approved"])),
        ("Unused grants", listed(agent["unused_grants"])),
        ("Used but not granted", listed(agent["used_not_granted"])),
        ("Last review", last),
    ]
    return [f"## Agent {_name(agent['agent_id'])}", "", "| | |", "| --- | --- |"] + [
        f"| {k} | {v} |" for k, v in rows
    ]


def render_markdown(report: Mapping[str, Any]) -> str:
    """The report as markdown for a person to read and sign off."""
    window = report["window"]
    span = f"{window['since'] or 'the start of the log'} to {window['until'] or report['generated_at']}"
    blocks: list[list[str]] = [
        [
            "# Agent access review",
            "",
            f"Audit log: {_name(report['audit_log'])}. Window: {_plain(span)}. "
            f"Generated {report['generated_at']}. Malformed lines skipped: "
            f"{report['malformed_lines']}.",
            "",
            report["scope_note"],
        ]
    ]
    policy = report["policy"]
    if policy is None:
        blocks.append(["No policy file was given, so grants are not listed or compared."])
    else:
        source = f"Policy: {_name(policy['path'])}" if policy.get("path") else "Policy"
        if policy.get("sha256"):
            source += f" (sha256 {_name(policy['sha256'])})"
        blocks.append([source + ". The same grants apply to every agent below.", ""])
        blocks[-1].extend(_granted_lines(policy["granted"]))
    decision = report.get("decision_log")
    if decision is not None:
        state = (
            f"chain verified, {decision['record_count']} entries"
            if decision["ok"]
            else f"chain FAILS at seq {decision['first_bad_seq']}: {_plain(decision['detail'])}"
        )
        blocks.append([f"Decision log: {_name(decision['path'])}: {state}."])
    if not report["agents"]:
        blocks.append(["No agent made a call in the window."])
    blocks.extend(_agent_lines(agent) for agent in report["agents"])
    return "\n\n".join("\n".join(block) for block in blocks) + "\n"
