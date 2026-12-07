"""OpenTelemetry for every guarded call (0.15.0).

``AirlockConfig(telemetry="otel")`` turns each call into an ``execute_tool {tool}`` span
with the GenAI tool attributes and Airlock's decision, plus ``airlock.tool.*`` metrics;
the audit record names the span. The SDK runs here with in-memory exporters set as the
global providers once per process, which is all OpenTelemetry allows.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("opentelemetry.sdk.trace")

from opentelemetry import metrics, trace
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind, StatusCode

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock import telemetry as telemetry_module
from agent_airlock.audit_otel import OTelAuditExporter, create_enhanced_record
from agent_airlock.observability import OpenTelemetryProvider

_EXPORTER = InMemorySpanExporter()
_READER = InMemoryMetricReader()
_INSTALLED: list[bool] = []


@pytest.fixture(autouse=True)
def spans() -> Iterator[InMemorySpanExporter]:
    if not _INSTALLED:
        provider = TracerProvider()
        provider.add_span_processor(SimpleSpanProcessor(_EXPORTER))
        trace.set_tracer_provider(provider)
        metrics.set_meter_provider(MeterProvider(metric_readers=[_READER]))
        _INSTALLED.append(True)
    _EXPORTER.clear()
    yield _EXPORTER
    _EXPORTER.clear()


def _metric_points(name: str) -> list[Any]:
    data = _READER.get_metrics_data()
    points: list[Any] = []
    for resource in data.resource_metrics if data else ():
        for scope in resource.scope_metrics:
            for metric in scope.metrics:
                if metric.name == name:
                    points.extend(metric.data.data_points)
    return points


def _traced(tmp_path: Path, **policy: Any) -> AirlockConfig:
    return AirlockConfig(telemetry="otel", audit_log_path=tmp_path / "audit.json")


def _records(tmp_path: Path) -> list[dict[str, Any]]:
    text = (tmp_path / "audit.json").read_text()
    return [json.loads(line) for line in text.splitlines() if line.startswith("{")]


class TestTheSpan:
    def test_an_allowed_call(self, tmp_path: Path, spans: InMemorySpanExporter) -> None:
        @Airlock(config=_traced(tmp_path), policy=SecurityPolicy(allowed_tools=["*"]))
        def lookup(city: str) -> str:
            return city

        with AirlockContext(agent_id="a1", session_id="s1", metadata={"tool_call_id": "call_1"}):
            assert lookup(city="Pune") == "Pune"
        (span,) = spans.get_finished_spans()
        assert span.name == "execute_tool lookup"
        assert span.kind is SpanKind.INTERNAL
        attributes = dict(span.attributes or {})
        assert attributes["gen_ai.operation.name"] == "execute_tool"
        assert attributes["gen_ai.tool.name"] == "lookup"
        assert attributes["gen_ai.tool.call.id"] == "call_1"
        assert attributes["gen_ai.conversation.id"] == "s1"
        assert attributes["gen_ai.agent.id"] == "a1"
        assert attributes["airlock.decision"] == "allow"
        assert "error.type" not in attributes
        assert span.status.status_code is StatusCode.UNSET

    def test_a_refused_call(self, tmp_path: Path, spans: InMemorySpanExporter) -> None:
        policy = SecurityPolicy(allowed_tools=["other"], default_deny=True)

        @Airlock(config=_traced(tmp_path), policy=policy)
        def lookup(city: str) -> str:
            return city

        lookup(city="Pune")
        (span,) = spans.get_finished_spans()
        attributes = dict(span.attributes or {})
        assert attributes["airlock.decision"] == "deny"
        assert attributes["airlock.block_reason"] == "policy_violation"
        assert attributes["airlock.rule_id"] == "tool_not_allowed"
        assert attributes["airlock.policy_layer"] == "policy"
        assert attributes["error.type"] == "policy_violation"
        assert span.status.status_code is StatusCode.ERROR

    def test_an_async_call(self, tmp_path: Path, spans: InMemorySpanExporter) -> None:
        @Airlock(config=_traced(tmp_path), policy=SecurityPolicy(allowed_tools=["*"]))
        async def fetch(n: int) -> int:
            await asyncio.sleep(0)
            return n

        assert asyncio.run(fetch(n=3)) == 3
        assert [s.name for s in spans.get_finished_spans()] == ["execute_tool fetch"]

    def test_what_the_tool_does_nests_under_it(
        self, tmp_path: Path, spans: InMemorySpanExporter
    ) -> None:
        @Airlock(config=_traced(tmp_path), policy=SecurityPolicy(allowed_tools=["*"]))
        def lookup(city: str) -> str:
            with trace.get_tracer("app").start_as_current_span("http GET"):
                return city

        lookup(city="Pune")
        child, parent = spans.get_finished_spans()
        assert child.name == "http GET" and parent.name == "execute_tool lookup"
        assert child.parent is not None and child.parent.span_id == parent.context.span_id

    def test_the_audit_record_names_the_span(
        self, tmp_path: Path, spans: InMemorySpanExporter
    ) -> None:
        @Airlock(config=_traced(tmp_path), policy=SecurityPolicy(allowed_tools=["*"]))
        def lookup(city: str) -> str:
            return city

        lookup(city="Pune")
        (span,) = spans.get_finished_spans()
        (record,) = _records(tmp_path)
        assert record["trace_id"] == f"{span.context.trace_id:032x}"
        assert record["span_id"] == f"{span.context.span_id:016x}"

    def test_a_frozen_policys_digest_is_reported(
        self, tmp_path: Path, spans: InMemorySpanExporter
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["*"]).freeze()

        @Airlock(config=_traced(tmp_path), policy=policy)
        def lookup(city: str) -> str:
            return city

        lookup(city="Pune")
        (span,) = spans.get_finished_spans()
        assert dict(span.attributes or {})["airlock.policy_digest"] == policy._frozen_digest

    def test_shadow_refusals_are_counted(self, tmp_path: Path, spans: InMemorySpanExporter) -> None:
        policy = SecurityPolicy(allowed_tools=["other"], default_deny=True, enforcement="shadow")

        @Airlock(config=_traced(tmp_path), policy=policy)
        def lookup(city: str) -> str:
            return city

        assert lookup(city="Pune") == "Pune"
        (span,) = spans.get_finished_spans()
        attributes = dict(span.attributes or {})
        assert attributes["airlock.decision"] == "allow"
        assert attributes["airlock.shadow_refusals"] == 1


class TestNestedCalls:
    def test_an_untraced_refusal_inside_a_traced_call_is_not_its_outcome(
        self, tmp_path: Path, spans: InMemorySpanExporter
    ) -> None:
        """The 0.15.0 review: the inner call's refusal was written into the outer span,
        which then reported a deny for a call that was allowed."""
        inner_policy = SecurityPolicy(allowed_tools=["other"], default_deny=True)

        @Airlock(config=AirlockConfig(audit_log_path=tmp_path / "inner.json"), policy=inner_policy)
        def inner(x: str) -> str:
            return x

        @Airlock(config=_traced(tmp_path))
        def outer(x: str) -> str:
            inner(x=x)  # refused, untraced
            return x

        assert outer(x="a") == "a"
        (span,) = spans.get_finished_spans()
        attributes = dict(span.attributes or {})
        assert attributes["airlock.decision"] == "allow" and "error.type" not in attributes
        inner_records = [
            json.loads(line)
            for line in (tmp_path / "inner.json").read_text().splitlines()
            if line.startswith("{")
        ]
        assert inner_records and all("trace_id" not in r for r in inner_records)

    def test_a_traced_call_inside_a_traced_call_is_its_own_span(
        self, tmp_path: Path, spans: InMemorySpanExporter
    ) -> None:
        @Airlock(config=_traced(tmp_path), policy=SecurityPolicy(allowed_tools=["outer"]))
        def inner(x: str) -> str:
            return x

        @Airlock(config=_traced(tmp_path), policy=SecurityPolicy(allowed_tools=["outer"]))
        def outer(x: str) -> str:
            inner(x=x)
            return x

        outer(x="a")
        by_name = {s.name: s for s in spans.get_finished_spans()}
        assert dict(by_name["execute_tool inner"].attributes or {})["airlock.decision"] == "deny"
        assert dict(by_name["execute_tool outer"].attributes or {})["airlock.decision"] == "allow"
        assert by_name["execute_tool inner"].parent.span_id == (
            by_name["execute_tool outer"].context.span_id
        )


class TestOwnership:
    def test_another_loggers_record_is_not_the_calls_outcome(
        self, tmp_path: Path, spans: InMemorySpanExporter
    ) -> None:
        """A helper's own audit logger written to inside a traced call took over its span
        (the 0.15.0 silent-failure review)."""
        from agent_airlock.audit import AuditLogger

        other = AuditLogger(tmp_path / "other.json", True)

        @Airlock(config=_traced(tmp_path))
        def lookup(city: str) -> str:
            other.log("helper", blocked=True, block_reason="policy_violation")
            return city

        lookup(city="Pune")
        (span,) = spans.get_finished_spans()
        assert dict(span.attributes or {})["airlock.decision"] == "allow"
        assert "trace_id" not in (tmp_path / "other.json").read_text()

    def test_a_call_that_raised_before_its_record_reports_error(
        self, spans: InMemorySpanExporter
    ) -> None:
        from agent_airlock import telemetry

        with pytest.raises(RuntimeError), telemetry.tool_call("t", owner=object()):
            raise RuntimeError("boom")
        (span,) = spans.get_finished_spans()
        assert dict(span.attributes or {})["airlock.decision"] == "error"

    def test_a_call_with_no_record_reports_unknown(self, spans: InMemorySpanExporter) -> None:
        from agent_airlock import telemetry

        with telemetry.tool_call("t", owner=object()):
            pass
        (span,) = spans.get_finished_spans()
        assert dict(span.attributes or {})["airlock.decision"] == "unknown"

    def test_the_first_failure_is_logged_once(
        self, monkeypatch: pytest.MonkeyPatch, spans: InMemorySpanExporter
    ) -> None:
        from agent_airlock import telemetry

        logged: list[str] = []
        monkeypatch.setattr(telemetry, "_FAILED", __import__("threading").Event())

        def broken(*_args: Any, **_kwargs: Any) -> None:
            raise ValueError("no")

        monkeypatch.setattr(telemetry, "_finish", broken)
        import agent_airlock._log as log

        class _Spy:
            def warning(self, event: str, **_kw: Any) -> None:
                logged.append(event)

        monkeypatch.setattr(log.structlog, "get_logger", lambda *_a, **_k: _Spy())
        for _ in range(3):
            with telemetry.tool_call("t", owner=object()):
                pass
        assert logged == ["telemetry_failed"]


class TestInstruments:
    def test_they_are_built_whole_under_threads(self) -> None:
        import threading

        from agent_airlock import telemetry

        saved = dict(telemetry._INSTRUMENTS)
        telemetry._INSTRUMENTS.clear()
        seen: list[set[str]] = []
        try:
            threads = [
                threading.Thread(target=lambda: seen.append(set(telemetry._instruments())))
                for _ in range(16)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        finally:
            telemetry._INSTRUMENTS.clear()
            telemetry._INSTRUMENTS.update(saved)
        assert all(names == {m[0] for m in telemetry.METRICS} for names in seen)


class TestTheDecisionLog:
    def test_a_decision_entry_names_its_span(
        self, tmp_path: Path, spans: InMemorySpanExporter
    ) -> None:
        from agent_airlock.conformance.decision_log import DecisionLog

        log = DecisionLog(tmp_path / "decisions.jsonl")
        config = AirlockConfig(
            telemetry="otel", audit_log_path=tmp_path / "audit.json", decision_log=log
        )

        @Airlock(config=config)
        def lookup(city: str) -> str:
            return city

        lookup(city="Pune")
        (span,) = spans.get_finished_spans()
        decision = next(
            r.details for r in log.records() if (r.details or {}).get("entry") == "decision"
        )
        assert decision is not None
        assert decision["trace_id"] == f"{span.context.trace_id:032x}"
        assert decision["span_id"] == f"{span.context.span_id:016x}"
        assert log.verify().ok

    def test_an_untraced_entry_has_no_trace_fields(self, tmp_path: Path) -> None:
        from agent_airlock.conformance.decision_log import DecisionLog

        log = DecisionLog(tmp_path / "decisions.jsonl")

        @Airlock(config=AirlockConfig(audit_log_path=tmp_path / "audit.json", decision_log=log))
        def lookup(city: str) -> str:
            return city

        lookup(city="Pune")
        assert all("trace_id" not in (r.details or {}) for r in log.records())


class TestMetrics:
    def test_calls_blocks_and_duration(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["metered_ok"], default_deny=True)

        @Airlock(config=_traced(tmp_path), policy=policy)
        def metered_ok(n: int) -> int:
            return n

        @Airlock(config=_traced(tmp_path), policy=policy)
        def metered_no(n: int) -> int:
            return n

        metered_ok(n=1)
        metered_no(n=1)
        calls = {
            (p.attributes["gen_ai.tool.name"], p.attributes["airlock.decision"]): p.value
            for p in _metric_points("airlock.tool.calls")
        }
        assert calls[("metered_ok", "allow")] >= 1 and calls[("metered_no", "deny")] >= 1
        blocks = {p.attributes["gen_ai.tool.name"] for p in _metric_points("airlock.tool.blocks")}
        assert "metered_no" in blocks and "metered_ok" not in blocks
        durations = {
            p.attributes["gen_ai.tool.name"] for p in _metric_points("airlock.tool.duration")
        }
        assert {"metered_ok", "metered_no"} <= durations

    def test_the_duration_histogram_has_second_scale_buckets(self, tmp_path: Path) -> None:
        """0.18.0: the SDK's default boundaries are millisecond-sized, so every call under
        5 s fell in one bucket; the instrument now advises second-scale ones."""
        from agent_airlock.telemetry import DURATION_BUCKETS

        @Airlock(config=_traced(tmp_path))
        def timed(n: int) -> int:
            return n

        timed(n=1)
        points = [
            p
            for p in _metric_points("airlock.tool.duration")
            if p.attributes.get("gen_ai.tool.name") == "timed"
        ]
        assert points and tuple(points[0].explicit_bounds) == DURATION_BUCKETS


class TestOffAndFailures:
    def test_off_by_default(self, tmp_path: Path, spans: InMemorySpanExporter) -> None:
        @Airlock(
            config=AirlockConfig(audit_log_path=tmp_path / "audit.json"),
            policy=SecurityPolicy(allowed_tools=["*"]),
        )
        def lookup(city: str) -> str:
            return city

        lookup(city="Pune")
        assert spans.get_finished_spans() == ()
        assert "trace_id" not in _records(tmp_path)[0]

    def test_telemetry_never_decides_a_call(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(*_: Any, **__: Any) -> Any:
            raise RuntimeError("exporter down")

        monkeypatch.setattr(trace, "get_tracer", broken)

        @Airlock(config=_traced(tmp_path), policy=SecurityPolicy(allowed_tools=["*"]))
        def lookup(city: str) -> str:
            return city

        assert lookup(city="Pune") == "Pune"

    def test_a_failing_metric_does_not_fail_the_call(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(telemetry_module, "_instruments", lambda: {})

        @Airlock(config=_traced(tmp_path), policy=SecurityPolicy(allowed_tools=["*"]))
        def lookup(city: str) -> str:
            return city

        assert lookup(city="Pune") == "Pune"

    def test_a_missing_api_fails_at_decoration(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import builtins

        real_import = builtins.__import__

        def no_otel(name: str, *args: Any, **kwargs: Any) -> Any:
            if name.startswith("opentelemetry"):
                raise ImportError(name)
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", no_otel)
        with pytest.raises(telemetry_module.TelemetryUnavailableError, match=r"\[otel\]"):
            Airlock(config=AirlockConfig(telemetry="otel"))(lambda: None)

    @pytest.mark.parametrize("value", ["otlp", "on", ""])
    def test_an_unknown_mode_is_refused(self, value: str) -> None:
        with pytest.raises(ValueError, match="telemetry"):
            AirlockConfig(telemetry=value)  # type: ignore[arg-type]

    def test_the_toml_table_sets_it(self, tmp_path: Path) -> None:
        path = tmp_path / "airlock.toml"
        path.write_text('[airlock]\ntelemetry = "OTEL"\n')
        assert AirlockConfig.from_toml(path).telemetry == "otel"


class TestTheOtherSpanSources:
    def test_the_audit_exporter_uses_the_provider_it_is_given(self) -> None:
        exporter = InMemorySpanExporter()
        provider = TracerProvider()
        provider.add_span_processor(SimpleSpanProcessor(exporter))
        global_provider = trace.get_tracer_provider()
        otel = OTelAuditExporter(tracer_provider=provider)
        otel.export(create_enhanced_record("lookup", blocked=False))
        (span,) = exporter.get_finished_spans()
        assert span.name == "airlock.tool_call"
        assert dict(span.attributes or {})["airlock.tool_name"] == "lookup"
        assert trace.get_tracer_provider() is global_provider

    def test_the_sequence_guard_writes_on_the_current_span(
        self, spans: InMemorySpanExporter
    ) -> None:
        from agent_airlock.sequence_guard import SequenceGuard, SequenceViolation

        violation = SequenceViolation(
            "to after from is denied",
            mode="explicit_deny",
            from_tool="from",
            to_tool="to",
            session_key="k",
        )
        with trace.get_tracer("app").start_as_current_span("outer"):
            SequenceGuard._emit_otel(violation)
        (span,) = spans.get_finished_spans()
        assert dict(span.attributes or {})["airlock.sequence_guard.to_tool"] == "to"

    def test_the_observability_provider_creates_each_gauge_once(self) -> None:
        provider = OpenTelemetryProvider(service_name="svc")
        provider.record_metric("queue_depth", 1.0)
        first = provider._gauges["queue_depth"]
        provider.record_metric("queue_depth", 2.0)
        assert provider._gauges["queue_depth"] is first
