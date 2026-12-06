"""OpenTelemetry audit export for Agent-Airlock (V0.4.0).

Exports audit events to OpenTelemetry for enterprise observability.
Integrates with Datadog, Splunk, Grafana, and other OTEL-compatible backends.

Usage: build the exporter and hand it each record yourself; ``@Airlock`` does not export
to it. ``AirlockConfig(audit_otel_enabled=...)`` and ``audit_otel_endpoint`` are never
applied (``config._NOT_APPLIED``: setting either warns), so an example that set them, as
this one did until 0.10.33, exported nothing::

    exporter = OTelAuditExporter(endpoint="http://otel-collector:4317")
    exporter.export(record)  # an EnhancedAuditRecord

The OTel exporter creates spans for each tool call with:
    - Tool name, status, and duration
    - Agent/session identity
    - Block reason (if blocked)
    - Sanitization counts
    - Capability usage (V0.4.0)

This provides forensics-grade audit trails for security teams.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from ._log import structlog

if TYPE_CHECKING:
    from opentelemetry.trace import Tracer

    from .policy import SecurityPolicy
    from .trace_redaction import TraceRedactionPolicy

logger = structlog.get_logger("agent-airlock.audit_otel")


def _hash_args(args: dict[str, Any]) -> str:
    """The canonical digest of a call's arguments, for forensic correlation.

    The same digest an approval and a decision record bind to
    (:func:`agent_airlock.approvals.args_digest`): an object JSON cannot encode is
    marked as such. Until 0.10.29 it was ``json.dumps(default=str)`` cut to 16 hex
    characters, under which an object read as whatever its ``str()`` said.
    """
    from .approvals import args_digest

    try:
        return args_digest(args)
    except ValueError:
        return "unreadable"


@dataclass
class EnhancedAuditRecord:
    """Enhanced audit record with V0.4.0 fields.

    Extends the base AuditRecord with fields for:
    - Args hash for forensic correlation
    - Policy identification
    - Sandbox backend info
    - Capability usage tracking
    - Egress domain tracking
    """

    # Core fields (from base AuditRecord)
    timestamp: str
    tool_name: str
    blocked: bool
    block_reason: str | None = None
    agent_id: str | None = None
    session_id: str | None = None
    duration_ms: float | None = None
    sanitized_count: int = 0
    truncated: bool = False
    args_preview: dict[str, str] = field(default_factory=dict)
    result_type: str = "unknown"
    result_preview: str = ""
    error: str | None = None

    # V0.4.0 enhanced fields
    args_hash: str | None = None
    policy_id: str | None = None
    policy_hash: str | None = None
    redaction_applied: bool = False
    unknown_args_stripped: list[str] = field(default_factory=list)
    unknown_args_mode: str | None = None

    # Sandbox fields
    sandbox_backend: str | None = None
    sandbox_id: str | None = None

    # Capability fields
    capabilities_required: list[str] = field(default_factory=list)
    capabilities_granted: list[str] = field(default_factory=list)
    capabilities_denied: list[str] = field(default_factory=list)

    # Network fields
    egress_domains: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary, excluding None values."""
        result = {}
        for k, v in self.__dict__.items():
            if v is not None and v != [] and v != {}:
                result[k] = v
        return result


class OTelAuditExporter:
    """Export audit events to OpenTelemetry.

    Creates spans for each tool call with rich attributes for
    security monitoring and forensic analysis.

    Attributes:
        endpoint: OTel collector endpoint (e.g., "http://localhost:4317").
        service_name: Name of the service for OTel traces.
        enabled: Whether export is enabled.
        redaction_policy: Optional trace-redaction + watermark policy applied
            because the OTel collector is a non-local sink.
    """

    def __init__(
        self,
        endpoint: str | None = None,
        service_name: str = "agent-airlock",
        enabled: bool = True,
        redaction_policy: TraceRedactionPolicy | None = None,
        policy: SecurityPolicy | None = None,
        tracer_provider: Any | None = None,
    ) -> None:
        """Initialize OTel exporter.

        Args:
            endpoint: OTel collector endpoint. If None, uses OTEL_EXPORTER_OTLP_ENDPOINT env var.
            service_name: Service name for traces.
            enabled: Whether to enable export.
            redaction_policy: Optional :class:`TraceRedactionPolicy`. The OTel
                collector is a NON-LOCAL sink, so when this is set and
                ``enabled`` the record is run through ``trace_redact`` before
                any attribute leaves the process — protected fields are dropped
                (recipe gone), verifier-critical evidence is kept, and the
                per-tenant watermark token is attached. ``None`` (default)
                preserves prior behavior exactly.
            policy: The policy whose ``trace_redaction`` applies when ``redaction_policy``
                is None (v0.10.36; until then nothing read that field).
            tracer_provider: The OpenTelemetry tracer provider to export through (0.15.0).
                Without it, an ``endpoint`` gets a provider of the exporter's own, and
                otherwise the global one is used; the global provider is never set.
        """
        if redaction_policy is None and policy is not None:
            redaction_policy = policy.trace_redaction
        self.endpoint = endpoint
        self.service_name = service_name
        self.enabled = enabled
        self.redaction_policy = redaction_policy
        self._tracer: Tracer | None = None
        self._tracer_provider = tracer_provider
        self._provider: Any | None = None
        self._initialized = False

    def _init_tracer(self) -> None:
        """Lazily pick the tracer: ``tracer_provider``'s if one was given, a private SDK
        provider exporting to ``endpoint`` if one was named, else the global API tracer.

        The global provider is never set (until 0.15.0 this replaced the application's
        own provider, and failed once one was set): the application owns it."""
        if self._initialized or not self.enabled:
            return
        try:
            from opentelemetry import trace
        except ImportError:
            logger.warning(
                "opentelemetry_not_installed",
                hint='Install the OpenTelemetry API: pip install "agent-airlock[otel]"',
            )
            self.enabled = False
            return
        provider = self._tracer_provider
        if provider is None and self.endpoint:
            provider = self._private_provider()
        self._provider = provider
        self._tracer = (
            provider.get_tracer("agent-airlock")
            if provider is not None
            else trace.get_tracer("agent-airlock")
        )
        self._initialized = True
        logger.info(
            "otel_audit_initialized", endpoint=self.endpoint, service_name=self.service_name
        )

    def _private_provider(self) -> Any:
        """An SDK provider of this exporter's own, sending to ``endpoint`` over OTLP gRPC;
        None (the global tracer is used) when the SDK or the exporter is missing."""
        try:
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor
        except ImportError:
            logger.warning(
                "otel_grpc_exporter_not_installed",
                hint="Install opentelemetry-sdk and opentelemetry-exporter-otlp-proto-grpc",
            )
            return None
        provider = TracerProvider(resource=Resource.create({"service.name": self.service_name}))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=self.endpoint)))
        return provider

    def export(self, record: EnhancedAuditRecord) -> None:
        """Export an audit record as an OTel span.

        Args:
            record: The audit record to export.
        """
        if not self.enabled:
            return

        self._init_tracer()
        if self._tracer is None:
            return

        # The OTel collector is a non-local sink: redact + watermark the
        # record before any attribute leaves the process. The redaction
        # operates on the serialized trace dict (what would ship to the sink);
        # verifier-critical evidence — tool_name, blocked, block_reason,
        # policy_id — is in the preserved set and survives. Local JSON-Lines
        # audit (audit.py) is untouched and keeps full fidelity.
        watermark_token = ""  # nosec B105 - empty init, not a secret (name trips B105)
        watermark_tenant_fp = ""
        redacted: dict[str, Any] | None = None
        policy = self.redaction_policy
        if policy is not None and policy.enabled:
            from .trace_redaction import trace_redact

            redacted, report = trace_redact(record.to_dict(), policy)
            watermark_token = report.watermark_token
            watermark_tenant_fp = report.tenant_fp

        def value(name: str, raw: Any) -> Any:
            # Every exported attribute comes from the redacted record when a
            # redaction policy applies (until 0.12.1 the redacted dict was thrown
            # away and only the watermark used, so a field a custom classifier
            # protected still left the process). A redacted field is a stub
            # mapping: export the placeholder, never the stub or the raw value.
            if redacted is None or policy is None:
                return raw
            if name not in redacted:
                # to_dict leaves out only None, [] and {}; anything else missing from the
                # redacted record is exported as the placeholder, never the raw value.
                return raw if raw is None or raw == [] or raw == {} else policy.placeholder
            got = redacted[name]
            if isinstance(got, Mapping):
                return policy.placeholder
            return got

        def joined(name: str, raw: list[str]) -> str:
            got = value(name, raw)
            if isinstance(got, (list, tuple)):
                return ",".join(str(item) for item in got)
            return str(got)

        try:
            from opentelemetry.trace import StatusCode

            # One span name for every record (0.15.0; it was ``airlock.<tool>``, a name per
            # tool, which put the tool's name outside the redacted attributes): the tool is
            # the airlock.tool_name attribute, taken from the redacted record.
            with self._tracer.start_span("airlock.tool_call") as span:
                if watermark_token:
                    span.set_attribute("airlock.trace_redacted", True)
                    span.set_attribute("airlock.watermark.scheme", "redact-hmac-v1")
                    span.set_attribute("airlock.watermark.tenant_fp", watermark_tenant_fp)
                    span.set_attribute("airlock.watermark.token", watermark_token)
                # Core attributes
                span.set_attribute("airlock.tool_name", value("tool_name", record.tool_name))
                span.set_attribute("airlock.blocked", value("blocked", record.blocked))
                span.set_attribute(
                    "airlock.agent_id", value("agent_id", record.agent_id) or "unknown"
                )
                span.set_attribute(
                    "airlock.session_id", value("session_id", record.session_id) or "unknown"
                )
                span.set_attribute(
                    "airlock.duration_ms", value("duration_ms", record.duration_ms) or 0
                )
                span.set_attribute(
                    "airlock.sanitized_count", value("sanitized_count", record.sanitized_count)
                )
                span.set_attribute("airlock.truncated", value("truncated", record.truncated))

                # V0.4.0 attributes
                if record.args_hash:
                    span.set_attribute("airlock.args_hash", value("args_hash", record.args_hash))
                if record.policy_id:
                    span.set_attribute("airlock.policy_id", value("policy_id", record.policy_id))
                if record.policy_hash:
                    span.set_attribute(
                        "airlock.policy_hash", value("policy_hash", record.policy_hash)
                    )
                if record.unknown_args_mode:
                    span.set_attribute(
                        "airlock.unknown_args_mode",
                        value("unknown_args_mode", record.unknown_args_mode),
                    )
                if record.unknown_args_stripped:
                    span.set_attribute(
                        "airlock.unknown_args_stripped",
                        joined("unknown_args_stripped", record.unknown_args_stripped),
                    )

                # Sandbox attributes
                if record.sandbox_backend:
                    span.set_attribute(
                        "airlock.sandbox_backend", value("sandbox_backend", record.sandbox_backend)
                    )
                if record.sandbox_id:
                    span.set_attribute("airlock.sandbox_id", value("sandbox_id", record.sandbox_id))

                # Capability attributes
                if record.capabilities_required:
                    span.set_attribute(
                        "airlock.capabilities_required",
                        joined("capabilities_required", record.capabilities_required),
                    )
                if record.capabilities_granted:
                    span.set_attribute(
                        "airlock.capabilities_granted",
                        joined("capabilities_granted", record.capabilities_granted),
                    )
                if record.capabilities_denied:
                    span.set_attribute(
                        "airlock.capabilities_denied",
                        joined("capabilities_denied", record.capabilities_denied),
                    )

                # Network attributes
                if record.egress_domains:
                    span.set_attribute(
                        "airlock.egress_domains", joined("egress_domains", record.egress_domains)
                    )

                # Status
                if record.blocked:
                    reason = value("block_reason", record.block_reason) or "unknown"
                    span.set_status(StatusCode.ERROR, reason)
                    span.set_attribute("airlock.block_reason", reason)
                else:
                    span.set_status(StatusCode.OK)

                # Error details
                if record.error:
                    span.set_attribute("airlock.error", value("error", record.error))

        except Exception as e:
            logger.warning("otel_export_failed", error=str(e))

    def flush(self) -> None:
        """Flush any buffered spans to the collector."""
        if not self._initialized:
            return

        try:
            from opentelemetry import trace

            provider = self._provider if self._provider is not None else trace.get_tracer_provider()
            if hasattr(provider, "force_flush"):
                provider.force_flush()
        except Exception as e:
            logger.warning("otel_flush_failed", error=str(e))


# Global exporter instance
_global_exporter: OTelAuditExporter | None = None


def get_otel_exporter(
    endpoint: str | None = None,
    enabled: bool = True,
) -> OTelAuditExporter:
    """Get or create the global OTel exporter.

    Args:
        endpoint: OTel collector endpoint.
        enabled: Whether to enable export.

    Returns:
        The global OTelAuditExporter instance.
    """
    global _global_exporter

    if _global_exporter is None:
        _global_exporter = OTelAuditExporter(endpoint=endpoint, enabled=enabled)

    return _global_exporter


def create_enhanced_record(
    tool_name: str,
    blocked: bool,
    args: dict[str, Any] | None = None,
    **kwargs: Any,
) -> EnhancedAuditRecord:
    """Create an enhanced audit record with automatic field population.

    Args:
        tool_name: Name of the tool.
        blocked: Whether the call was blocked.
        args: Arguments passed to the tool (will be hashed).
        **kwargs: Additional fields for the record.

    Returns:
        EnhancedAuditRecord with populated fields.
    """
    record = EnhancedAuditRecord(
        timestamp=datetime.now(UTC).isoformat(),
        tool_name=tool_name,
        blocked=blocked,
        **kwargs,
    )

    if args:
        record.args_hash = _hash_args(args)

    return record
