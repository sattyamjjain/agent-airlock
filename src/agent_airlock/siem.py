"""Audit records as SIEM events: OCSF and Microsoft Sentinel ASIM (0.15.0).

``airlock audit export --format ocsf|asim`` writes one event per audit record (JSON
Lines), for a SIEM to ingest as it is or through an OpenTelemetry Collector or Fluent Bit
pipeline (``docs/observability/``).

**OCSF 1.10.0**, class API Activity (``class_uid`` 6003, category Application Activity),
with the Security Control profile (the decision: ``action_id`` 1 Allowed / 2 Denied,
``disposition_id`` 1 Allowed / 2 Blocked) and, when the record names a span, the Trace
profile (``trace.uid``, ``trace.span``). OCSF has no tool-execution activity, so the
event is ``activity_id`` 99 (Other) with ``activity_name`` "Tool Execution", as the class
requires; the agent is ``actor.user`` with ``type_id`` 99 and ``type`` "AI Agent", as the
OWASP Agent Observability Standard maps it. What OCSF has no field for (the rule and the
layer that refused, the shadow refusals, the honeypot) is under ``unmapped.airlock``.

**ASIM AgentEvent 1.0.0** (``EventSchema`` "AgentEvent"): the common fields
(``EventResult`` Success / Failure, ``EventSeverity``, ``EventResultDetails``) plus the
agent fields (``SrcAgentId``, ``ToolName``, ``EventSessionId``); the decision's detail is
in ``AdditionalFields``. ``EventVendor`` / ``EventProduct`` are agent-airlock's own names:
ASIM allocates vendor names, and Airlock has none.

Neither carries the record's argument or result previews (masked as they are, they are
left out). The error text (``message``, ``EventErrorDetails``) is the refusal message as the
audit record holds it, which can name the path or host a call was refused for.
"""

from __future__ import annotations

import hashlib
import json
import math
import socket
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

__all__ = ["ASIM_FIELDS", "OCSF_FIELDS", "OCSF_VERSION", "to_asim", "to_ocsf"]

OCSF_VERSION = "1.10.0"
ASIM_SCHEMA_VERSION = "1.0.0"

#: Top-level OCSF attributes the mapper can emit (``docs/observability/ocsf.md`` lists them).
OCSF_FIELDS: tuple[str, ...] = (
    "activity_id",
    "activity_name",
    "category_uid",
    "class_uid",
    "type_uid",
    "time",
    "severity_id",
    "status_id",
    "status",
    "status_detail",
    "action_id",
    "action",
    "disposition_id",
    "disposition",
    "is_alert",
    "actor",
    "api",
    "src_endpoint",
    "metadata",
    "trace",
    "message",
    "unmapped",
)

#: ASIM fields the mapper can emit (``docs/observability/sentinel-asim.md`` lists them).
ASIM_FIELDS: tuple[str, ...] = (
    "EventCount",
    "EventStartTime",
    "EventEndTime",
    "EventType",
    "EventResult",
    "EventResultDetails",
    "EventSeverity",
    "EventProduct",
    "EventVendor",
    "EventProductVersion",
    "EventSchema",
    "EventSchemaVersion",
    "EventUid",
    "EventSessionId",
    "SrcAgentId",
    "SrcAgentName",
    "ToolName",
    "DvcHostname",
    "EventErrorDetails",
    "AdditionalFields",
)

#: Audit-record keys that become ``unmapped.airlock`` / ``AdditionalFields``.
_DETAIL_KEYS = (
    "block_reason",
    "rule_id",
    "policy_layer",
    "honeypot",
    "shadow_refusals",
    "guard_note",
    "stripped_args",
    "sanitized_count",
    "truncated",
    "effect",
    "standing_grant",
    "tool_origin",
    "tool_definition_digest",
    "delegation_chain",
    "approvals",
    "amplification_verdict",
    "policy_digest",
)


def _duration_ms(record: Mapping[str, Any]) -> float | None:
    """``duration_ms`` when it is a finite, non-negative number (JSON's ``1e999`` reads as
    infinity, Python's reader accepts ``NaN``), else None."""
    value = record.get("duration_ms")
    if isinstance(value, int | float) and not isinstance(value, bool):
        number = float(value)
        if math.isfinite(number) and number >= 0:
            return number
    return None


def _instant(record: Mapping[str, Any]) -> tuple[datetime, datetime]:
    """The call's start and end: the record is written at the end, after ``duration_ms``.

    The timestamp is read as the audit reader reads it (``audit_summary.parse_timestamp``:
    a trailing ``Z`` or ``z``, or no offset, is UTC). A duration that is not usable, or that
    would reach before year 1, is read as zero.

    Raises:
        ValueError: The record has no timestamp that reads as one. An event is never dated
            with the time of the export.
    """
    from .audit_summary import parse_timestamp

    end = parse_timestamp(record.get("timestamp"))
    if end is None:
        raise ValueError("the record has no readable timestamp")
    seconds = (_duration_ms(record) or 0.0) / 1000
    try:
        return end - timedelta(seconds=seconds), end
    except OverflowError:
        return end, end


def _event_uid(record: Mapping[str, Any]) -> str:
    """The same id every time a record is exported: SHA-256 of its canonical JSON."""
    text = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _details(record: Mapping[str, Any]) -> dict[str, Any]:
    return {key: record[key] for key in _DETAIL_KEYS if record.get(key) not in (None, [], {})}


def _ms(moment: datetime) -> int:
    return int(moment.timestamp() * 1000)


def to_ocsf(record: Mapping[str, Any], *, host: str | None = None) -> dict[str, Any]:
    """An audit record as an OCSF 1.10.0 API Activity event.

    Args:
        record: One record as ``audit_summary.iter_audit_records`` yields it.
        host: The host the call ran on (``src_endpoint.hostname``); this one's by default.

    Raises:
        ValueError: The record has no readable timestamp.
    """
    from . import __version__

    blocked = bool(record.get("blocked"))
    start, end = _instant(record)
    agent = record.get("agent_id")
    profiles = ["security_control"]
    event: dict[str, Any] = {
        "activity_id": 99,
        "activity_name": "Tool Execution",
        "category_uid": 6,
        "class_uid": 6003,
        "type_uid": 600399,
        "time": _ms(end),
        "severity_id": 3 if blocked else 1,
        "status_id": 2 if blocked else 1,
        "status": "Failure" if blocked else "Success",
        "action_id": 2 if blocked else 1,
        "action": "Denied" if blocked else "Allowed",
        "disposition_id": 2 if blocked else 1,
        "disposition": "Blocked" if blocked else "Allowed",
        "is_alert": blocked,
        "actor": {
            "user": {
                "uid": str(agent) if agent else "unknown",
                "name": str(agent) if agent else "unknown",
                "type_id": 99,
                "type": "AI Agent",
            }
        },
        "api": {"operation": str(record.get("tool_name", ""))},
        "src_endpoint": {"hostname": host or socket.gethostname()},
        "metadata": {
            "version": OCSF_VERSION,
            "product": {
                "name": "agent-airlock",
                "vendor_name": "agent-airlock",
                "version": str(__version__),
            },
            "log_name": "airlock_audit",
            "uid": _event_uid(record),
            "profiles": profiles,
        },
    }
    if blocked and record.get("block_reason"):
        event["status_detail"] = str(record["block_reason"])
    if record.get("error"):
        event["message"] = str(record["error"])
    session = record.get("session_id")
    if session:
        event["actor"]["session"] = {"uid": str(session)}
        event["metadata"]["correlation_uid"] = str(session)
    if record.get("trace_id"):
        profiles.append("trace")
        trace: dict[str, Any] = {"uid": str(record["trace_id"])}
        if record.get("span_id"):
            trace["span"] = {
                "uid": str(record["span_id"]),
                "start_time": _ms(start),
                "end_time": _ms(end),
            }
        event["trace"] = trace
    details = _details(record)
    duration = _duration_ms(record)
    if duration is not None:
        details["duration_ms"] = duration
    if details:
        event["unmapped"] = {"airlock": details}
    return event


def to_asim(record: Mapping[str, Any], *, host: str | None = None) -> dict[str, Any]:
    """An audit record as a Microsoft Sentinel ASIM AgentEvent 1.0.0 row.

    Args:
        record: One record as ``audit_summary.iter_audit_records`` yields it.
        host: The host the call ran on (``DvcHostname``); this one's by default.

    Raises:
        ValueError: The record has no readable timestamp.
    """
    from . import __version__

    blocked = bool(record.get("blocked"))
    start, end = _instant(record)
    agent = record.get("agent_id")
    row: dict[str, Any] = {
        "EventCount": 1,
        "EventStartTime": start.isoformat(),
        "EventEndTime": end.isoformat(),
        "EventType": "ToolExecution",
        "EventResult": "Failure" if blocked else "Success",
        "EventSeverity": "Medium" if blocked else "Informational",
        "EventProduct": "Airlock",
        "EventVendor": "agent-airlock",
        "EventProductVersion": str(__version__),
        "EventSchema": "AgentEvent",
        "EventSchemaVersion": ASIM_SCHEMA_VERSION,
        "EventUid": _event_uid(record),
        "ToolName": str(record.get("tool_name", "")),
        "DvcHostname": host or socket.gethostname(),
    }
    if agent:
        row["SrcAgentId"] = str(agent)
        row["SrcAgentName"] = str(agent)
    if record.get("session_id"):
        row["EventSessionId"] = str(record["session_id"])
    if blocked and record.get("block_reason"):
        row["EventResultDetails"] = str(record["block_reason"])
    if record.get("error"):
        row["EventErrorDetails"] = str(record["error"])
    additional = _details(record)
    duration = _duration_ms(record)
    if duration is not None:
        additional["duration_ms"] = duration
    for key in ("trace_id", "span_id"):
        if record.get(key) is not None:
            additional[key] = record[key]
    additional["decision"] = "deny" if blocked else "allow"
    row["AdditionalFields"] = additional
    return row
