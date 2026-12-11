"""Summarize an ``@Airlock`` audit log for periodic review (V0.12.0).

The audit log (:mod:`agent_airlock.audit`) is JSON Lines: a ``#`` header, then one record
per call. :func:`summarize_audit_log` counts what it holds: calls allowed and blocked, by
tool, agent, block reason, rule and call-path layer; approval facts by verdict, route and
approver; tool origins; delegated, honeypot and replayed calls. It counts; it does not
judge whether any decision was right. ``airlock audit summarize`` prints it
(:mod:`agent_airlock.cli.audit`).

Stdlib only, like the rest of the installed core's readers.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = [
    "NONE_KEY",
    "SCHEMA",
    "SCHEMA_VERSION",
    "ReadCounts",
    "iter_audit_records",
    "parse_timestamp",
    "summarize_audit_log",
]

#: The summary's ``schema`` value.
SCHEMA = "airlock-audit-summary"
#: The summary's ``schema_version``; a change to its keys or their meaning moves it.
SCHEMA_VERSION = 1
#: The key a count goes under when the record names nothing there (no agent id, an
#: approver answer naming no approver, a refusal with no block reason).
NONE_KEY = "(none)"


@dataclass
class ReadCounts:
    """What :func:`iter_audit_records` read, filled in as it goes.

    Attributes:
        records: Records yielded.
        malformed_lines: Lines that are not a record: not UTF-8, not JSON, not a JSON
            object, or an object without a string ``tool_name``, a bool ``blocked`` and a
            ``timestamp`` :func:`parse_timestamp` reads.
        skipped_lines: ``#`` header lines and blank lines.
    """

    records: int = 0
    malformed_lines: int = 0
    skipped_lines: int = 0


def parse_timestamp(value: Any) -> datetime | None:
    """An audit timestamp as an aware UTC datetime, or None when it is not one.

    The log writes ``datetime.isoformat()`` with ``+00:00``. A trailing ``Z`` is read as
    UTC, and so is a timestamp with no offset.
    """
    if not isinstance(value, str) or not value:
        return None
    text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    try:
        return parsed.astimezone(UTC)
    except OverflowError:  # 0001-01-01T00:00:00+05:00 is before year 1 in UTC
        return None


def _record(line: bytes) -> dict[str, Any] | None:
    """The record a line holds, or None when it is malformed (see :class:`ReadCounts`)."""
    try:
        value = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(value, dict):
        return None
    if not isinstance(value.get("tool_name"), str) or not isinstance(value.get("blocked"), bool):
        return None
    if parse_timestamp(value.get("timestamp")) is None:
        return None
    return value


def iter_audit_records(
    path: str | Path, *, counts: ReadCounts | None = None
) -> Iterator[dict[str, Any]]:
    """Yield each record of the audit log at ``path``, in file order.

    ``#`` header lines and blank lines are skipped; a malformed line (see
    :class:`ReadCounts`) is counted in ``counts`` and skipped, never raised. Records any
    writer of the log produces are read alike, the zero-click config guard's
    (``tool_name="mcp_server:<name>"``) included.

    Args:
        path: The audit log.
        counts: Filled in as lines are read, when given.

    Raises:
        OSError: The file cannot be opened or read.
    """
    tally = counts if counts is not None else ReadCounts()
    with Path(path).open("rb") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith(b"#"):
                tally.skipped_lines += 1
                continue
            record = _record(line)
            if record is None:
                tally.malformed_lines += 1
                continue
            tally.records += 1
            yield record


def _text(value: Any) -> str:
    """``value`` as a count key: a non-empty string as it is, anything else ``NONE_KEY``."""
    return value if isinstance(value, str) and value else NONE_KEY


def _sorted(value: Any) -> Any:
    """``value`` with every mapping's keys in sorted order, at any depth."""
    if isinstance(value, Mapping):
        return {key: _sorted(value[key]) for key in sorted(value)}
    return value


class _Tally:
    """The counts :func:`summarize_audit_log` builds, one record at a time."""

    def __init__(self) -> None:
        self.first: datetime | None = None
        self.last: datetime | None = None
        self.allowed = 0
        self.blocked = 0
        self.by_tool: dict[str, Counter[str]] = {}
        self.by_agent: dict[str, Counter[str]] = {}
        self.by_block_reason: Counter[str] = Counter()
        self.by_rule: Counter[str] = Counter()
        self.by_layer: Counter[str] = Counter()
        self.by_verdict: Counter[str] = Counter()
        self.by_via: Counter[str] = Counter()
        self.by_approver: Counter[str] = Counter()
        self.tool_origins: Counter[str] = Counter()
        self.delegated = 0
        self.honeypot = 0
        self.replayed = 0
        self.shadowed = 0
        self.shadow_by_reason: Counter[str] = Counter()
        self.shadow_by_rule: Counter[str] = Counter()
        self.shadow_by_layer: Counter[str] = Counter()

    def add(self, record: Mapping[str, Any], when: datetime) -> None:
        self.first = when if self.first is None else min(self.first, when)
        self.last = when if self.last is None else max(self.last, when)
        blocked = record["blocked"] is True
        outcome = "blocked" if blocked else "allowed"
        if blocked:
            self.blocked += 1
            self.by_block_reason[_text(record.get("block_reason"))] += 1
            if isinstance(record.get("rule_id"), str):
                self.by_rule[record["rule_id"]] += 1
            if isinstance(record.get("policy_layer"), str):
                self.by_layer[record["policy_layer"]] += 1
        else:
            self.allowed += 1
        self.by_tool.setdefault(record["tool_name"], Counter())[outcome] += 1
        self.by_agent.setdefault(_text(record.get("agent_id")), Counter())[outcome] += 1
        self._add_approvals(record.get("approvals"))
        if isinstance(record.get("tool_origin"), str):
            self.tool_origins[record["tool_origin"]] += 1
        chain = record.get("delegation_chain")
        if isinstance(chain, list) and chain:
            self.delegated += 1
        if record.get("honeypot") is True:
            self.honeypot += 1
        if record.get("effect") == "replayed":
            self.replayed += 1
        self._add_shadow(record.get("shadow_refusals"))

    def _add_shadow(self, entries: Any) -> None:
        """Count a record's shadow refusals (0.13.0): what its gates let through."""
        if not isinstance(entries, list) or not entries:
            return
        self.shadowed += 1
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            self.shadow_by_reason[_text(entry.get("block_reason"))] += 1
            if isinstance(entry.get("rule_id"), str):
                self.shadow_by_rule[entry["rule_id"]] += 1
            if isinstance(entry.get("layer"), str):
                self.shadow_by_layer[entry["layer"]] += 1

    def _add_approvals(self, approvals: Any) -> None:
        if not isinstance(approvals, list):
            return
        for entry in approvals:
            if not isinstance(entry, Mapping):
                continue
            via = _text(entry.get("via"))
            self.by_via[via] += 1
            if via == "approver":
                self.by_verdict[_text(entry.get("verdict"))] += 1
                self.by_approver[_text(entry.get("approver"))] += 1

    def summary(self, path: str | Path, since: datetime | None, counts: ReadCounts) -> Any:
        def outcomes(table: dict[str, Counter[str]]) -> dict[str, dict[str, int]]:
            return {
                key: {"allowed": c["allowed"], "blocked": c["blocked"]} for key, c in table.items()
            }

        return {
            "schema": SCHEMA,
            "schema_version": SCHEMA_VERSION,
            "path": str(path),
            "window": {
                "first_ts": self.first.isoformat() if self.first else None,
                "last_ts": self.last.isoformat() if self.last else None,
                "since": since.isoformat() if since else None,
                "before_since": counts.records - (self.allowed + self.blocked),
            },
            "records": self.allowed + self.blocked,
            "malformed_lines": counts.malformed_lines,
            "allowed": self.allowed,
            "blocked": self.blocked,
            "by_tool": outcomes(self.by_tool),
            "by_agent": outcomes(self.by_agent),
            "by_block_reason": dict(self.by_block_reason),
            "by_rule": dict(self.by_rule),
            "by_layer": dict(self.by_layer),
            "approvals": {
                "by_verdict": dict(self.by_verdict),
                "by_via": dict(self.by_via),
                "by_approver": dict(self.by_approver),
            },
            "tool_origins": dict(self.tool_origins),
            "delegated_calls": self.delegated,
            "honeypot": self.honeypot,
            "replayed": self.replayed,
            "shadow": {
                "calls": self.shadowed,
                "by_block_reason": dict(self.shadow_by_reason),
                "by_rule": dict(self.shadow_by_rule),
                "by_layer": dict(self.shadow_by_layer),
            },
        }


def summarize_audit_log(path: str | Path, *, since: datetime | None = None) -> dict[str, Any]:
    """Count what the audit log at ``path`` records.

    The summary is JSON-serializable and deterministic: the same log and ``since`` give
    the same summary, every mapping's keys sorted. Its keys:

    - ``schema`` (``"airlock-audit-summary"``), ``schema_version`` (1), ``path``.
    - ``window``: ``first_ts`` and ``last_ts``, the earliest and latest timestamp counted
      (UTC ISO 8601; None when nothing was), ``since`` as given, and ``before_since``, the
      records left out for being older than it.
    - ``records``: records counted; ``allowed`` + ``blocked``.
    - ``malformed_lines``: lines that are not a record (:class:`ReadCounts`), counted
      whatever ``since`` is, since a line with no readable timestamp has no place in time.
    - ``by_tool`` and ``by_agent``: ``{name: {"allowed": n, "blocked": n}}``; a record
      with no agent id counts under :data:`NONE_KEY`.
    - ``by_block_reason``, ``by_rule``, ``by_layer``: counts over blocked records of
      ``block_reason`` (:data:`NONE_KEY` when absent), ``rule_id`` and ``policy_layer``
      (only records that name one).
    - ``approvals``: over every record's ``approvals`` entries, ``by_via`` (approver,
      ledger, standing_grant), and over the approver's answers, ``by_verdict`` and
      ``by_approver`` (:data:`NONE_KEY` for an answer that names no approver).
    - ``tool_origins``: records by ``tool_origin``.
    - ``delegated_calls``, ``honeypot``, ``replayed``: records with a delegation chain,
      answered with honeypot data, and answered with a replayed result.
    - ``shadow`` (0.13.0): ``calls``, the records whose gates let a refusal through and only
      recorded it (shadow mode, a shadow guard binding, a warn-mode guard), and over their
      ``shadow_refusals`` entries ``by_block_reason``, ``by_rule`` and ``by_layer`` (the
      call-path step, ``"2.78:guards"``). Those calls ran, so they count as allowed.

    Args:
        path: The audit log.
        since: Count only records at or after this moment; a naive datetime is UTC.

    Returns:
        The summary.

    Raises:
        OSError: The log cannot be opened or read.
    """
    if since is not None:
        aware = since if since.tzinfo is not None else since.replace(tzinfo=UTC)
        since = aware.astimezone(UTC)
    counts = ReadCounts()
    tally = _Tally()
    for record in iter_audit_records(path, counts=counts):
        when = parse_timestamp(record["timestamp"])
        if when is None or (since is not None and when < since):
            continue
        tally.add(record, when)
    result: dict[str, Any] = _sorted(tally.summary(path, since, counts))
    return result
