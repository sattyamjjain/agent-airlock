"""OpenTelemetry for every guarded call (0.15.0).

With ``AirlockConfig(telemetry="otel")`` each call through ``@Airlock`` is one span,
``execute_tool {tool}`` (kind INTERNAL), following the OpenTelemetry GenAI conventions for
tool execution (``gen_ai.operation.name``, ``gen_ai.tool.name``, ``gen_ai.tool.call.id``,
``gen_ai.conversation.id``, ``gen_ai.agent.id``, ``error.type``; still "development" in
that specification), plus Airlock's decision as ``airlock.*`` attributes, and three
metrics: ``airlock.tool.duration`` (seconds), ``airlock.tool.calls`` and
``airlock.tool.blocks``. ``airlock.decision`` is ``allow`` or ``deny`` from the call's own
audit record, ``error`` for a call that raised before one was written, and ``unknown`` for
one that wrote none. The span is current while the call runs, so what the tool does
(an HTTP request it makes) nests under it.

Airlock uses only ``opentelemetry-api`` (the ``[otel]`` extra) and the global tracer and
meter providers: the application sets up the SDK and exporters. It never sets a provider
and never records an argument or a result. Telemetry never decides a call: anything that
goes wrong in it is dropped and the call goes on, and the first such failure in a process
is logged at warning (``telemetry_failed``), so a setting that emits nothing says so. The span ends when the wrapper returns;
a deferred result's items (a stream) are not counted, as in the audit record.
"""

from __future__ import annotations

import threading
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
    "active",
    "note_call",
    "note_record",
    "current_trace_ids",
    "require_otel",
    "shielded",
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
#: Bucket boundaries, in seconds, advised for ``airlock.tool.duration`` (0.18.0).
DURATION_BUCKETS: tuple[float, ...] = (
    0.001,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
)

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
        import opentelemetry.trace  # noqa: F401 - probes the [otel] extra
    except ImportError as exc:
        raise TelemetryUnavailableError(
            'AirlockConfig(telemetry="otel") needs opentelemetry-api: '
            'pip install "agent-airlock[otel]"'
        ) from exc


@dataclass
class _Recorder:
    """What the call's audit record and context said, for the span to report."""

    span: Any
    owner: Any = None
    blocked: bool | None = None
    block_reason: str | None = None
    rule_id: str | None = None
    policy_layer: str | None = None
    honeypot: bool = False
    shadow: int = 0
    attributes: dict[str, Any] = field(default_factory=dict)
    done: bool = False


_RECORDER: ContextVar[_Recorder | None] = ContextVar("airlock_telemetry", default=None)
_FAILED = threading.Event()


def _failed(stage: str, exc: BaseException) -> None:
    """Log the first telemetry failure in the process; later ones are only dropped."""
    if _FAILED.is_set():
        return
    _FAILED.set()
    from ._log import structlog

    structlog.get_logger("agent-airlock.telemetry").warning(
        "telemetry_failed", stage=stage, error_type=type(exc).__name__, error=str(exc)[:200]
    )


_INSTRUMENTS: dict[str, Any] = {}
_INSTRUMENTS_LOCK = threading.Lock()


def _instruments() -> dict[str, Any]:
    """The metric instruments, created once on the global meter (a proxy until the
    application sets a meter provider, which then takes them over). Built whole under a
    lock: a thread that saw a half-filled dict lost its call's metrics to a KeyError."""
    if _INSTRUMENTS:
        return _INSTRUMENTS
    with _INSTRUMENTS_LOCK:
        if not _INSTRUMENTS:
            from opentelemetry import metrics

            from . import __version__

            meter = metrics.get_meter(TRACER_NAME, str(__version__))
            _INSTRUMENTS.update(
                {
                    "airlock.tool.duration": meter.create_histogram(
                        "airlock.tool.duration",
                        unit="s",
                        description="Time a guarded tool call took",
                        # 0.18.0: second-scale buckets. Without the advice the SDK's
                        # default boundaries (0, 5, 10 ... 10000) are sized for
                        # milliseconds, every call under 5 s fell in one bucket, and a
                        # percentile read from them meant nothing. A View still wins.
                        explicit_bucket_boundaries_advisory=DURATION_BUCKETS,
                    ),
                    "airlock.tool.calls": meter.create_counter(
                        "airlock.tool.calls", unit="{call}", description="Guarded tool calls"
                    ),
                    "airlock.tool.blocks": meter.create_counter(
                        "airlock.tool.blocks",
                        unit="{call}",
                        description="Guarded tool calls refused",
                    ),
                }
            )
    return _INSTRUMENTS


def active() -> bool:
    """Whether a traced call is in progress around this point."""
    recorder = _RECORDER.get()
    return recorder is not None and not recorder.done


@contextmanager
def shielded() -> Iterator[None]:
    """Hide the traced call around this one from an untraced guarded call inside it.

    The recorder is a context variable, and the audit logger reports to whichever one is
    current: without this, a tool body that called an untraced ``@Airlock`` tool (or a
    ``DecisionEngine``, whose proxies are guarded calls) wrote that call's refusal into
    the outer span, which then reported a deny for a call that was allowed.
    """
    token = _RECORDER.set(None)
    try:
        yield
    finally:
        _RECORDER.reset(token)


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
    except Exception as exc:  # noqa: BLE001 - telemetry never decides a call
        _failed("note_call", exc)


def note_record(
    source: Any,
    *,
    blocked: bool,
    block_reason: str | None,
    rule_id: str | None,
    policy_layer: str | None,
    honeypot: bool,
    shadow_refusals: Any,
) -> dict[str, str] | None:
    """Record the call's outcome from its audit record; returns the span's trace and
    span ids for the record, or None outside a traced call. Only the audit logger of the
    call that opened the span (``source``) reports to it: another logger written to inside
    the call (a helper's, user code's) is not that call's outcome. The first record wins:
    a deferred result audited later never reopens a finished span."""
    recorder = _RECORDER.get()
    if recorder is None or recorder.done or recorder.owner is not source:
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
    except Exception as exc:  # noqa: BLE001 - telemetry never decides a call
        _failed("note_record", exc)
        return None


def current_trace_ids() -> dict[str, str] | None:
    """The trace and span ids of the traced call in progress, or None outside one (the
    decision log records them, so an entry joins its span)."""
    recorder = _RECORDER.get()
    if recorder is None or recorder.done:
        return None
    try:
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
def tool_call(tool: str, *, owner: Any = None) -> Iterator[None]:
    """The span (and metrics) of one guarded call. Never raises on its own account: if
    OpenTelemetry fails, the call runs untraced.

    Args:
        tool: The tool's name.
        owner: The call's audit logger: only its records report the call's outcome.
    """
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
    except Exception as exc:  # noqa: BLE001 - untraced rather than refused
        _failed("start_span", exc)
        span = None
    if span is None:
        # Outside the except block, so the tool's own exception carries no OTel context.
        yield
        return
    recorder = _Recorder(span=span, owner=owner)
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
        # Telemetry never decides a call: a failure to describe or end the span is dropped
        # (the first one in the process is logged).
        try:
            _finish(recorder, raised, time.perf_counter() - started, tool, Status, StatusCode)
        except Exception as exc:  # noqa: BLE001 - a failing exporter must not fail the tool call
            _failed("finish_span", exc)
        try:
            manager.__exit__(None, None, None)
        except Exception as exc:  # noqa: BLE001 - a failing exporter must not fail the tool call
            _failed("end_span", exc)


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
    if recorder.blocked is not None:
        decision = "deny" if blocked else "allow"
    else:
        decision = "error" if raised is not None else "unknown"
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
