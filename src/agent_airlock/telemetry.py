"""OpenTelemetry for every guarded call (0.15.0).

With ``AirlockConfig(telemetry="otel")`` each call through ``@Airlock`` is one span,
``execute_tool {tool}`` (kind INTERNAL), following the OpenTelemetry GenAI conventions for
tool execution (``gen_ai.operation.name``, ``gen_ai.tool.name``, ``gen_ai.tool.call.id``,
``gen_ai.conversation.id``, ``gen_ai.agent.id``, ``error.type``; still "development" in
that specification), plus Airlock's decision as ``airlock.*`` attributes, and three
metrics: ``airlock.tool.duration`` (seconds), ``airlock.tool.calls`` and
``airlock.tool.blocks``. The span is current while the call runs, so what the tool does
(an HTTP request it makes) nests under it.

Airlock uses only ``opentelemetry-api`` (the ``[otel]`` extra) and the global tracer and
meter providers: the application sets up the SDK and exporters. It never sets a provider
and never records an argument or a result. Telemetry never decides a call: anything that
goes wrong in it is dropped and the call goes on. The span ends when the wrapper returns;
a deferred result's items (a stream) are not counted, as in the audit record.
"""

from __future__ import annotations

import contextlib
import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "ATTRIBUTES",
    "METRICS",
    "TRACER_NAME",
    "TelemetryUnavailableError",
    "note_call",
    "note_record",
    "require_otel",
    "tool_call",
    "trace_ids",
]

TRACER_NAME = "agent-airlock"

#: Every span attribute this module sets (``docs/observability/semconv.md`` lists them, and
#: a test holds the page to this tuple).
ATTRIBUTES: tuple[str, ...] = (
    "gen_ai.operation.name",
    "gen_ai.tool.name",
    "gen_ai.tool.call.id",
    "gen_ai.conversation.id",
    "gen_ai.agent.id",
    "error.type",
    "airlock.decision",
    "airlock.block_reason",
    "airlock.rule_id",
    "airlock.policy_layer",
    "airlock.policy_digest",
    "airlock.shadow_refusals",
    "airlock.honeypot",
    "airlock.version",
)

#: Every metric this module records, with its instrument kind and unit.
METRICS: tuple[tuple[str, str, str], ...] = (
    ("airlock.tool.duration", "histogram", "s"),
    ("airlock.tool.calls", "counter", "{call}"),
    ("airlock.tool.blocks", "counter", "{call}"),
)


class TelemetryUnavailableError(ImportError):
    """``telemetry="otel"`` without ``opentelemetry-api`` installed."""


def require_otel() -> None:
    """Fail at decoration time, naming the extra, when the API is missing.

    Raises:
        TelemetryUnavailableError: ``opentelemetry-api`` is not installed.
    """
    try:
        import opentelemetry.trace  # noqa: F401
    except ImportError as exc:
        raise TelemetryUnavailableError(
            'AirlockConfig(telemetry="otel") needs opentelemetry-api: '
            'pip install "agent-airlock[otel]"'
        ) from exc


@dataclass
class _Recorder:
    """What the call's audit record and context said, for the span to report."""

    span: Any
    blocked: bool | None = None
    block_reason: str | None = None
    rule_id: str | None = None
    policy_layer: str | None = None
    honeypot: bool = False
    shadow: int = 0
    attributes: dict[str, Any] = field(default_factory=dict)
    done: bool = False


_RECORDER: ContextVar[_Recorder | None] = ContextVar("airlock_telemetry", default=None)
_INSTRUMENTS: dict[str, Any] = {}


def _instruments() -> dict[str, Any]:
    """The metric instruments, created once on the global meter (a proxy until the
    application sets a meter provider, which then takes them over)."""
    if not _INSTRUMENTS:
        from opentelemetry import metrics

        from . import __version__

        meter = metrics.get_meter(TRACER_NAME, str(__version__))
        _INSTRUMENTS["airlock.tool.duration"] = meter.create_histogram(
            "airlock.tool.duration", unit="s", description="Time a guarded tool call took"
        )
        _INSTRUMENTS["airlock.tool.calls"] = meter.create_counter(
            "airlock.tool.calls", unit="{call}", description="Guarded tool calls"
        )
        _INSTRUMENTS["airlock.tool.blocks"] = meter.create_counter(
            "airlock.tool.blocks", unit="{call}", description="Guarded tool calls refused"
        )
    return _INSTRUMENTS


def note_call(context: Any, policy: Any) -> None:
    """Record the call's identity and policy on the current span (after step 2)."""
    recorder = _RECORDER.get()
    if recorder is None or recorder.done:
        return
    try:
        metadata = getattr(context, "metadata", None) or {}
        call_id = metadata.get("tool_call_id") if isinstance(metadata, dict) else None
        for key, value in (
            ("gen_ai.tool.call.id", call_id),
            ("gen_ai.conversation.id", getattr(context, "session_id", None)),
            ("gen_ai.agent.id", getattr(context, "agent_id", None)),
        ):
            if isinstance(value, str) and value:
                recorder.attributes[key] = value
        digest = getattr(policy, "_frozen_digest", None)
        if isinstance(digest, str):
            recorder.attributes["airlock.policy_digest"] = digest
    except Exception:  # noqa: BLE001 - telemetry never decides a call
        return


def note_record(
    *,
    blocked: bool,
    block_reason: str | None,
    rule_id: str | None,
    policy_layer: str | None,
    honeypot: bool,
    shadow_refusals: Any,
) -> dict[str, str] | None:
    """Record the call's outcome from its audit record; returns the span's trace and
    span ids for the record, or None outside a traced call. The first record wins: a
    deferred result audited later never reopens a finished span."""
    recorder = _RECORDER.get()
    if recorder is None or recorder.done:
        return None
    try:
        if recorder.blocked is None:
            recorder.blocked = blocked
            recorder.block_reason = block_reason
            recorder.rule_id = rule_id
            recorder.policy_layer = policy_layer
            recorder.honeypot = honeypot
            recorder.shadow = len(shadow_refusals) if isinstance(shadow_refusals, list) else 0
        return trace_ids(recorder.span)
    except Exception:  # noqa: BLE001 - telemetry never decides a call
        return None


def trace_ids(span: Any) -> dict[str, str] | None:
    """``{"trace_id", "span_id"}`` of a recording span, as hex, or None."""
    context = span.get_span_context()
    if not getattr(context, "is_valid", False):
        return None
    return {"trace_id": f"{context.trace_id:032x}", "span_id": f"{context.span_id:016x}"}


@contextmanager
def tool_call(tool: str) -> Iterator[None]:
    """The span (and metrics) of one guarded call. Never raises on its own account: if
    OpenTelemetry fails, the call runs untraced."""
    try:
        from opentelemetry import trace
        from opentelemetry.trace import SpanKind, Status, StatusCode

        from . import __version__

        tracer = trace.get_tracer(TRACER_NAME, str(__version__))
        manager = tracer.start_as_current_span(
            f"execute_tool {tool}",
            kind=SpanKind.INTERNAL,
            attributes={
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": tool,
                "airlock.version": str(__version__),
            },
            record_exception=False,
            set_status_on_exception=False,
            end_on_exit=True,
        )
        span = manager.__enter__()
    except Exception:  # noqa: BLE001 - untraced rather than refused
        yield
        return
    recorder = _Recorder(span=span)
    token = _RECORDER.set(recorder)
    started = time.perf_counter()
    raised: BaseException | None = None
    try:
        yield
    except BaseException as exc:
        raised = exc
        raise
    finally:
        _RECORDER.reset(token)
        recorder.done = True
        # Telemetry never decides a call: a failure to describe or end the span is dropped.
        with contextlib.suppress(Exception):
            _finish(recorder, raised, time.perf_counter() - started, tool, Status, StatusCode)
        with contextlib.suppress(Exception):
            manager.__exit__(None, None, None)


def _finish(
    recorder: _Recorder,
    raised: BaseException | None,
    seconds: float,
    tool: str,
    status_type: Any,
    code: Any,
) -> None:
    span = recorder.span
    for key, value in recorder.attributes.items():
        span.set_attribute(key, value)
    blocked = bool(recorder.blocked)
    decision = "deny" if blocked else "allow"
    span.set_attribute("airlock.decision", decision)
    if recorder.shadow:
        span.set_attribute("airlock.shadow_refusals", recorder.shadow)
    if recorder.honeypot:
        span.set_attribute("airlock.honeypot", True)
    for key, value in (
        ("airlock.block_reason", recorder.block_reason),
        ("airlock.rule_id", recorder.rule_id),
        ("airlock.policy_layer", recorder.policy_layer),
    ):
        if value:
            span.set_attribute(key, value)
    error_type: str | None = None
    if raised is not None:
        error_type = type(raised).__qualname__
    elif blocked:
        error_type = recorder.block_reason or "blocked"
    if error_type is not None:
        span.set_attribute("error.type", error_type)
        span.set_status(status_type(code.ERROR, error_type))
    instruments = _instruments()
    labels = {"gen_ai.tool.name": tool, "airlock.decision": decision}
    instruments["airlock.tool.duration"].record(seconds, labels)
    instruments["airlock.tool.calls"].add(1, labels)
    if blocked:
        instruments["airlock.tool.blocks"].add(
            1, {"gen_ai.tool.name": tool, "airlock.block_reason": recorder.block_reason or ""}
        )
