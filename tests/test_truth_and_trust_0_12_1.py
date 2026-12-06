"""Regression tests for the 0.12.1 truth-and-trust fixes.

Each class pins one defect found by the December 2026 completeness audit, where
the code did less than its docs or docstrings said.
"""

from __future__ import annotations

import enum
import sys
import types
from typing import Any

import pytest

import agent_airlock
from agent_airlock.audit_otel import EnhancedAuditRecord, OTelAuditExporter
from agent_airlock.observability import OpenTelemetryProvider
from agent_airlock.trace_redaction import ProtectedFieldClass, TraceRedactionPolicy


class _FakeSpan:
    def __init__(self, name: str) -> None:
        self.name = name
        self.attributes: dict[str, Any] = {}
        self.status: tuple[Any, str | None] | None = None

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[key] = value

    def set_status(self, code: Any, description: str | None = None) -> None:
        self.status = (code, description)

    def __enter__(self) -> _FakeSpan:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class _FakeTracer:
    def __init__(self) -> None:
        self.spans: list[_FakeSpan] = []

    def start_span(self, name: str) -> _FakeSpan:
        span = _FakeSpan(name)
        self.spans.append(span)
        return span


@pytest.fixture
def fake_otel_trace(monkeypatch: pytest.MonkeyPatch) -> None:
    """A minimal ``opentelemetry.trace`` so the exporter runs without the SDK."""

    class StatusCode(enum.Enum):
        OK = "ok"
        ERROR = "error"

    trace_mod = types.ModuleType("opentelemetry.trace")
    trace_mod.StatusCode = StatusCode  # type: ignore[attr-defined]
    root = types.ModuleType("opentelemetry")
    root.trace = trace_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "opentelemetry", root)
    monkeypatch.setitem(sys.modules, "opentelemetry.trace", trace_mod)


def _exporter(policy: TraceRedactionPolicy | None) -> tuple[OTelAuditExporter, _FakeTracer]:
    exporter = OTelAuditExporter(redaction_policy=policy)
    tracer = _FakeTracer()
    exporter._tracer = tracer  # type: ignore[assignment]
    exporter._initialized = True
    return exporter, tracer


def _record() -> EnhancedAuditRecord:
    return EnhancedAuditRecord(
        timestamp="2026-12-06T00:00:00+00:00",
        tool_name="fetch",
        blocked=True,
        block_reason="endpoint_blocked",
        error="secret-recipe: threshold 0.73 tuned on customer data",
        egress_domains=["internal.example.net"],
    )


class TestTheExporterSendsWhatRedactionLeft:
    """Until 0.12.1 the redacted record was discarded and raw values exported."""

    def test_a_field_the_policy_protects_is_exported_as_the_placeholder(
        self, fake_otel_trace: None
    ) -> None:
        def classifier(name: str, value: Any) -> ProtectedFieldClass | None:
            if name in {"error", "egress_domains"}:
                return ProtectedFieldClass.GENERIC_PROTECTED
            return None

        policy = TraceRedactionPolicy(enabled=True, tenant_id="t1", classifier=classifier)
        exporter, tracer = _exporter(policy)
        exporter.export(_record())
        attrs = tracer.spans[0].attributes
        assert attrs["airlock.error"] == policy.placeholder
        assert attrs["airlock.egress_domains"] == policy.placeholder
        assert "secret-recipe" not in repr(attrs)
        assert "internal.example.net" not in repr(attrs)
        # Verifier-critical evidence survives.
        assert attrs["airlock.tool_name"] == "fetch"
        assert attrs["airlock.blocked"] is True
        assert attrs["airlock.block_reason"] == "endpoint_blocked"
        assert attrs["airlock.trace_redacted"] is True

    def test_without_a_policy_the_record_is_exported_as_given(
        self, fake_otel_trace: None
    ) -> None:
        exporter, tracer = _exporter(None)
        exporter.export(_record())
        attrs = tracer.spans[0].attributes
        assert attrs["airlock.error"].startswith("secret-recipe")
        assert attrs["airlock.egress_domains"] == "internal.example.net"
        assert "airlock.trace_redacted" not in attrs


class TestTheProviderReportsTheRealVersion:
    """Until 0.12.1 every provider span said ``airlock.version = 0.4.0``."""

    def test_the_span_carries_the_installed_version(self) -> None:
        provider = OpenTelemetryProvider()
        tracer = _FakeTracer()
        provider._tracer = tracer
        provider._initialized = True
        provider.start_span("op", tool_name="t")
        assert tracer.spans[0].attributes["airlock.version"] == agent_airlock.__version__
