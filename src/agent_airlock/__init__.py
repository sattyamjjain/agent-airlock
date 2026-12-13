"""Agent-Airlock: a type-checker and contract layer for AI agent tool calls.

The in-process check that runs beneath your MCP gateway. The gateway routes and
authenticates the connection; Airlock validates the actual tool-call payload the
model produced — argument types (strict Pydantic, no coercion), hallucinated /
ghost arguments — and returns a self-healing error the model can retry against.
A ``SecurityPolicy``, capability gates and the other layers are opt-in; since 0.20.0 a
policy's empty allowlist denies every tool (``default_deny=False`` allows them). It also
sandboxes dangerous operations. One decorator, any agent or MCP server; the only core
dependency is Pydantic.

Example:
    from agent_airlock import Airlock, AirlockConfig

    @Airlock()
    def read_file(filename: str) -> str:
        with open(filename) as f:
            return f.read()

    @Airlock(sandbox=True)
    def run_code(code: str) -> str:
        exec(code)
        return "executed"

V0.4.0 "Enterprise" Features:
    - UnknownArgsMode: Explicit BLOCK/STRIP_AND_LOG/STRIP_SILENT modes (replaces strict_mode)
    - SafePath/SafeURL: Built-in safe types with automatic validation
    - Capability Gating: Per-tool capabilities (filesystem.read, network.http, etc.)
    - Pluggable Sandbox Backends: E2B, Docker, or Local (UNSAFE)
    - OpenTelemetry Audit Export: Enterprise observability
    - MCP Proxy Guard: Token passthrough prevention, session binding
    - CLI Tools: airlock doctor, airlock verify

V0.4.1 CVE-2026-26118 Defense Features:
    - Per-tool endpoint policies: URL allowlisting per tool to prevent SSRF attacks
    - Anomaly detection: Real-time monitoring of tool call patterns with auto-blocking
    - Credential scope declarations: Per-tool minimum-privilege enforcement

V0.3.0 "Vaccine" Features:
    - Filesystem path validation (prevent directory traversal)
    - Network egress control (prevent data exfiltration)
    - Honeypot deception (return fake data instead of errors)
    - Framework vaccination (automatic security for LangChain, OpenAI SDK, etc.)

Stability (0.18.0): every name below has a status in ``_api_status.ROOT`` (stable,
provisional or internal), rendered to ``docs/reference/public-api.md``. Internal names are
out of ``__all__``; ``__getattr__`` still resolves them from the root with a
``FutureWarning`` naming the import path to use, until the release in
``_api_status.DEPRECATED``. A name added to ``__all__`` needs a row there too
(``tests/test_public_api_status_0_18_0.py``).
"""

from typing import TYPE_CHECKING

# 0.18.0: the test-isolation helpers are read from agent_airlock.testing, not the root.
# Importing the module keeps `agent_airlock.testing` reachable after `import agent_airlock`.
from . import testing as testing
from .amplification import (
    AmplificationBudget,
    AmplificationDecision,
    AmplificationGuard,
    AmplificationVerdict,
    detour_hijacking_defaults,
)

# V0.4.1 Anomaly detection
from .anomaly import (
    AnomalyDetector,
    AnomalyDetectorConfig,
    AnomalyEvent,
    AnomalySeverity,
    AnomalyType,
)
from .audit import AuditLogger, AuditRecord, get_audit_logger

# V0.4.0 OTel audit
from .audit_otel import (
    EnhancedAuditRecord,
    OTelAuditExporter,
    create_enhanced_record,
    get_otel_exporter,
)

# V0.8.0 — Agent SDK Credit pool budget (Anthropic 2026-06-15 billing split).
from .budget.agent_sdk_credit import (
    AGENT_SDK_TIER_USD,
    AgentSDKCreditBudget,
    AgentSDKCreditDecision,
    AgentSDKCreditVerdict,
    load_anthropic_pricing,
    load_anthropic_pricing_2026_06,
)

# V0.8.6 — camouflage-resistant composition (config + policy bundle).
from .camouflage_resistant import (
    CamouflageResistantBundle,
    apply_camouflage_resistant,
    build_camouflage_resistant_policy,
)

# V0.4.0 Capability gating
from .capabilities import (
    NO_NETWORK_CAPABILITY_POLICY,
    PERMISSIVE_CAPABILITY_POLICY,
    READ_ONLY_CAPABILITY_POLICY,
    STRICT_CAPABILITY_POLICY,
    Capability,
    CapabilityDeniedError,
    CapabilityPolicy,
    ModelCapabilityTier,
    requires,
)
from .capability_caps import (
    Capability as CapabilityCap,
)
from .capability_caps import (
    CapabilityCapEngine,
    CapabilityCapExceeded,
)

# V0.4.0 Circuit Breaker
from .circuit_breaker import (
    AGGRESSIVE_BREAKER,
    CONSERVATIVE_BREAKER,
    DEFAULT_BREAKER,
    CircuitBreaker,
    CircuitBreakerConfig,
    CircuitBreakerError,
    CircuitState,
    CircuitStats,
    get_all_circuit_breakers,
    get_circuit_breaker,
    reset_all_circuit_breakers,
)
from .config import DEFAULT_CONFIG, AirlockConfig
from .context import (
    AirlockContext,
    get_current_context,
)
from .conversation import (
    ConversationConstraints,
    ConversationState,
    ConversationTracker,
    ToolCall,
    get_conversation_tracker,
)
from .core import (
    Airlock,
    OutputUnreadableError,
    SandboxExecutionError,
    SandboxUnavailableError,
    airlock,
)

# V0.4.0 Cost Tracking + V0.8.7 Per-model-tier budgets
from .cost_tracking import (
    AirlockBudgetExceeded,
    BudgetConfig,
    BudgetEstimate,
    BudgetExceededError,
    CostCallback,
    CostContext,
    CostRecord,
    CostSummary,
    CostTracker,
    ModelTierBudget,
    ReconciliationRecord,
    TierBudget,
    TokenUsage,
    UnknownTierError,
    get_global_tracker,
    set_global_tracker,
)
from .data_flow import DataFlowPolicy, sink, source
from .delegation import DelegationLease, DelegationRefused

# V0.8.25 — Fail-closed terminal-claim guard (Goal-Autopilot arXiv:2606.11688).
from .done_receipt_guard import (
    CheckReceipt,
    DoneClaimDecision,
    DoneClaimVerdict,
    DoneReceiptGuard,
    NoFalseSuccessStall,
)

# V0.3.0 Filesystem security
from .filesystem import (
    RESTRICTIVE_FILESYSTEM_POLICY,
    SANDBOX_FILESYSTEM_POLICY,
    FilesystemPolicy,
    PathValidationError,
    open_contained,
    open_contained_file,
    validate_path,
)
from .guards import (
    CallGuard,
    GuardBinding,
    GuardCall,
    GuardResult,
    as_call_guard,
    register_guard_adapter,
)

# V0.8.77 — capability handles in the argument stream (MCP 2026-07-28 / SEP-2567)
from .handles import (
    HandleField,
    HandleLedger,
    HandleRejection,
    HandleRejectionReason,
    IssuedHandle,
    assert_handles_declared,
    current_ledger,
    handle_run,
    issue_handle,
)

# V0.3.0 Honeypot deception
from .honeypot import (
    MONITORING_CONFIG,
    STRICT_HONEYPOT_CONFIG,
    TRANSPARENT_CONFIG,
    BlockStrategy,
    DefaultHoneypotGenerator,
    HoneypotConfig,
    HoneypotDataGenerator,
)

# V0.7.0 — Signed agent identity (#33). The cryptography import is
# lazy inside the module so callers without the [crypto] extra still
# import agent_airlock cleanly.
from .identity import (
    IdentityVerificationError,
    SignedAgentIdentity,
    pubkey_fingerprint,
    sign_identity,
    verify_identity,
)
from .integrations.agent_commerce_caps import (
    AgentCommerceCapExceeded,
    AgentCommerceCaps,
)

# V0.6.1 — Anthropic Claude Agent SDK canonical-leg trio.
from .integrations.anthropic_claude_agent_sdk import (
    AnthropicClaudeAgentSDKAdapter,
    ClaudeAgentSDKMissingError,
)

# V0.5.3 Top-level re-exports of error classes introduced in v0.5.2 so
# users can write `from agent_airlock import OAuthAppBlocked, ...`
# instead of reaching into the submodule path. Canonical definitions
# live in the submodules; these are pure re-exports.
from .integrations.claude_auto_memory import (
    AutoMemoryCrossTenantError,
    AutoMemoryQuotaError,
    AutoMemoryTenantIdError,
    MemoryChainTooDeepError,
    MemoryProvenanceError,
)
from .integrations.claude_managed_agents import (
    ManagedAgentBetaHeaderMissingError,
    ManagedAgentToolBlocked,
    ManagedAgentToolGate,
    ManagedAgentToolsetError,
    RemotePathPolicy,
    ToolUseDecision,
    UnknownToolsetVersionError,
    UnreviewableEventError,
)

# V0.7.2 — CrewAI canonical-leg trio (ADD-1 2026-05-05; closes #5).
from .integrations.crewai import (
    CrewAIAdapter,
    CrewAIMissingError,
)

# V0.9.0 — Google ADK canonical-leg adapter.
from .integrations.google_adk import (
    GoogleADKAdapter,
    GoogleADKMissingError,
)

# V0.7.4 — Managed Agents Outcomes-rubric guard (ADD-1 2026-05-09).
from .integrations.managed_agents_outcomes_guard import (
    MANAGED_AGENTS_OUTCOMES_2026_05_06_DEFAULT_FIELD,
    ManagedAgentsOutcomesGuard,
    OutcomesRubricDecision,
    OutcomesRubricVerdict,
)

# V0.7.1 — PydanticAI canonical-leg trio (ADD-1 2026-05-04).
from .integrations.pydantic_ai import (
    PydanticAIAdapter,
    PydanticAIMissingError,
)

# V0.10.29 — an argument bound to the capability lease its caller holds.
from .lease_scope import lease_scoped

# V0.4.0 MCP Proxy Guard
from .mcp_proxy_guard import (
    DEFAULT_PROXY_CONFIG,
    PERMISSIVE_PROXY_CONFIG,
    STRICT_PROXY_CONFIG,
    CredentialScope,
    MCPProxyConfig,
    MCPProxyGuard,
    MCPSecurityError,
    MCPSession,
)
from .mcp_spec import SPEC_REVISIONS
from .mcp_spec.argv_guard import ArgvStringConcatenationError
from .mcp_spec.bind_address_guard import (
    BindAddressPublicError,
    UnauthenticatedPublicBindError,
)

# V0.10.31 — Code-sandbox host-bridge guard (CVE-2026-120338 anchor).
from .mcp_spec.code_sandbox_bridge_guard import (
    BridgeGroup,
    CodeSandboxBridgeDecision,
    CodeSandboxBridgeGuard,
    CodeSandboxBridgeVerdict,
)

# V0.8.21 — Codegen string-delimiter-injection guard (CVE-2026-11393).
from .mcp_spec.codegen_delimiter_guard import (
    CodegenDelimiterDecision,
    CodegenDelimiterInjectionError,
    CodegenDelimiterInjectionGuard,
    CodegenDelimiterVerdict,
)
from .mcp_spec.config_path_guard import (
    ConfigPathGuard,
    ConfigPathTraversalError,
)

# V0.8.18 — MCP description-vs-manifest consistency guard (DCIChecker, arXiv:2606.04769).
from .mcp_spec.description_manifest_guard import (
    DescriptionManifestDecision,
    DescriptionManifestDivergence,
    DescriptionManifestDivergenceKind,
    DescriptionManifestGuard,
    DescriptionManifestVerdict,
    DescriptionManifestViolation,
    ToolDescription,
    ToolManifest,
    vaccinate_description_manifest,
)
from .mcp_spec.elicitation_guard import (
    ElicitationClass,
    ElicitationGuard,
    ElicitationGuardError,
)

# V0.8.20 — MCP server-config env-interpolation guard (CVE-2026-32625).
from .mcp_spec.env_interpolation_guard import (
    MCPEnvInterpolationDecision,
    MCPEnvInterpolationVerdict,
    MCPServerEnvInterpolationError,
    MCPServerEnvInterpolationGuard,
)

# V0.8.0 — Bare-eval RCE guard (CVE-2026-44717 anchor).
from .mcp_spec.eval_rce_guard import (
    DEFAULT_EVAL_SINKS,
    DEFAULT_VULNERABLE_PACKAGES,
    EvalRCEDecision,
    EvalRCEGuard,
    EvalRCEVerdict,
)

# V0.7.5 — Filter-Eval RCE guard (CVE-2026-25592 + CVE-2026-26030).
from .mcp_spec.filter_eval_rce_guard import (
    DEFAULT_SUSPECT_FIELDS as FILTER_EVAL_RCE_DEFAULT_SUSPECT_FIELDS,
)
from .mcp_spec.filter_eval_rce_guard import (
    FilterEvalRCEDecision,
    FilterEvalRCEGuard,
    FilterEvalRCEVerdict,
)

# V0.8.0 — MCP Inspector exposure guard (CVE-2026-23744 runtime extension).
from .mcp_spec.inspector_exposure_guard import (
    DEFAULT_INSPECTOR_PORTS,
    InspectorExposureDecision,
    InspectorExposureGuard,
    InspectorExposureVerdict,
)
from .mcp_spec.lan_unauth_rce_guard import LANUnauthMCPServerBlocked
from .mcp_spec.loopback_spawn_guard import (
    LoopbackSessionSpawnError,
    LoopbackSessionSpawnGuard,
    LoopbackSpawnDecision,
    LoopbackSpawnVerdict,
)

# V0.10.32 — malware advisories (GitHub, OSV) read offline into the publish-window guard.
from .mcp_spec.malware_advisory_feed import (
    MalwareBlastList,
    load_blast_list_from_advisories,
    load_malware_blast_snapshot,
    rescoped_name_index,
)
from .mcp_spec.manifest_only_mode import (
    ManifestNotRegisteredError,
    ManifestRegistry,
    ManifestRuntimeOverrideAttempted,
    ManifestSignatureError,
    ManifestSigningKeyError,
    StdioManifest,
    launch_from_manifest,
)
from .mcp_spec.mcp_origin_host_guard import (
    McpOriginHostDecision,
    McpOriginHostGuard,
    McpOriginHostRebindingError,
    McpOriginHostVerdict,
)
from .mcp_spec.oauth_audit import (
    OAuthAppBlocked,
    OAuthPolicyViolation,
)
from .mcp_spec.oauth_state_entropy_guard import (
    OAuthStateEntropyGuard,
    OAuthStateInjectionError,
)

# V0.7.6 — OIDC publish-window guard (TanStack postmortem 2026-05-11).
from .mcp_spec.oidc_publish_window_guard import (
    OIDCPublishWindowDecision,
    OIDCPublishWindowGuard,
    OIDCPublishWindowVerdict,
    load_blast_list_from_2026_05_11,
)

# V0.8.1 — OpenAPI Drift Guard (Hermes 2026-05-13 paper anchor).
from .mcp_spec.openapi_drift_guard import (
    OpenAPIDivergence,
    OpenAPIDivergenceKind,
    OpenAPIDriftDecision,
    OpenAPIDriftGuard,
    OpenAPIDriftVerdict,
    OpenAPIDriftViolation,
    vaccinate_openapi,
)
from .mcp_spec.pr_metadata_guard import (
    PRMetadataGuard,
    PRMetadataInjectionRejected,
)

# V0.10.34 — Read-only SQL guard for tool args (CVE-2026-125322 + CVE-2026-61789).
from .mcp_spec.readonly_sql_guard import (
    ReadOnlySQLDecision,
    ReadOnlySQLGuard,
    ReadOnlySQLVerdict,
)
from .mcp_spec.reasoning_replay_guard import (
    ReasoningReplayDecision,
    ReasoningReplayError,
    ReasoningReplayGuard,
    ReasoningReplayVerdict,
)
from .mcp_spec.sampling_guard import (
    SamplingConsentMissingError,
    SamplingInstructionPersistenceError,
    SamplingQuotaExceeded,
)
from .mcp_spec.session_guard import SnapshotIntegrityError

# V0.7.6 — MCP STDIO command-injection guard (HelpNetSecurity 2026-05-05).
from .mcp_spec.stdio_command_injection_guard import (
    DEFAULT_SHELL_METACHARS,
    StdioCommandInjectionDecision,
    StdioCommandInjectionGuard,
    StdioCommandInjectionVerdict,
)
from .mcp_spec.stdio_meta_guard import (
    StdioMetaGuard,
    StdioMetaGuardError,
)

# V0.8.22 — MCP-bridge subprocess-arg injection guard (CVE-2026-42271, CISA KEV).
from .mcp_spec.subprocess_arg_guard import (
    McpSubprocessArgDecision,
    McpSubprocessArgInjectionError,
    McpSubprocessArgInjectionGuard,
    McpSubprocessArgVerdict,
)
from .mcp_spec.ws_origin_guard import (
    WebSocketOriginDecision,
    WebSocketOriginGuard,
    WebSocketOriginHijackError,
    WebSocketOriginVerdict,
)
from .mcp_spec.zero_click_config_guard import (
    MCPCommandMutationDetected,
    McpConfigPinSet,
    McpConfigPinViolation,
    MCPConfigUnreadable,
    McpServerPin,
    UnsignedMCPServerAdded,
    fingerprint_mcp_server,
)
from .nested_runs import RunBudgetExhausted, nested_run, run_budget, spend_turn

# V0.3.0 Network egress control
from .network import (
    HTTPS_ONLY_POLICY,
    INTERNAL_ONLY_POLICY,
    NO_NETWORK_POLICY,
    EndpointPolicy,
    NetworkBlockedError,
    NetworkPolicy,
    network_airgap,
    validate_endpoint,
)

# V0.4.0 Observability (OTEL)
from .observability import (
    NoOpProvider,
    ObservabilityProvider,
    OpenTelemetryProvider,
    SpanContext,
    end_span,
    get_provider,
    observe,
    record_metric,
    start_span,
    track_event,
)
from .observability import (
    configure as configure_observability,
)

# V0.8.4 — Human-oversight decorator (Code-as-Harness arXiv:2605.18747 anchor).
from .oversight import (
    Approver,
    InProcessRecordedApprover,
    OversightDeniedError,
    OversightRequest,
    OversightResponse,
    OversightTimeoutError,
    OversightVerdict,
    requires_human_oversight,
)

# V0.7.1 — close the parse_lock re-export gap (carried forward
# from v0.6.0/v0.6.1/v0.7.0). Round-trip surface for policy_bundle.lock
# now reachable directly off the top-level package.
from .pack import (
    LockEntry,
    LockfileDriftError,
    LockfileFormatError,
    PolicyBundleLock,
    build_lock,
    parse_lock,
    read_lock,
    write_lock,
)
from .policy import (
    BUSINESS_HOURS_POLICY,
    CAMOUFLAGE_RESISTANT_POLICY,
    PERMISSIVE_POLICY,
    READ_ONLY_POLICY,
    STRICT_POLICY,
    AgentIdentity,
    PolicyEscalation,
    PolicyMutationError,
    PolicyViolation,
    RateLimit,
    SecurityPolicy,
    StdioGuardConfig,
    TimeWindow,
    ViolationType,
)
from .policy_file import (
    LoadedPolicy,
    PolicyFile,
    PolicyFileError,
    check_policy_file,
    load_policy_file,
)

# V0.5.0 2026 policy presets + V0.5.1 Ox STDIO sanitizer preset
from .policy_presets import (
    CAPSULE_INDIRECT_INJECTION_CVE_2026_21520_DEFAULTS,
    EU_AI_ACT_ARTICLE_15,
    GTG_1002_DEFENSE,
    INDIA_DPDP_2023,
    LEROBOT_CVE_2026_25874_DEFAULTS,
    MCP_ELICITATION_PROVENANCE_2026_07,
    MCP_META_TRUST_2026_07,
    MCP_SCHEMA_2020_12_CONTRACT,
    MCP_STEP_UP_SCOPE_2026_07,
    MCP_TASKS_2026_07_28,
    MCP_TASKS_LIFECYCLE_2026_07,
    MEX_GOV_2026,
    MOBILE_MCP_INTENT_GUARD_2026_05_DEFAULTS,
    OWASP_MCP_TOP_10_2026,
    STDIO_GUARD_OX_DEFAULTS,
    STRICT_MODEL_TIER_BUDGET,
    ArchivedMcpServerBlocked,
    GitPilotRepoPathInjection,
    HighValueActionBlocked,
    IndiaDPDP2023Bundle,
    MobileMcpIntentBlocked,
    apply_india_dpdp_2023,
    capsule_indirect_injection_cve_2026_21520_defaults,
    cline_cve_2026_44211_defaults,
    codegen_delimiter_injection_guard_defaults,
    dns_rebinding_safe_url_defaults,
    eu_ai_act_article_15_policy,
    gtg_1002_defense_policy,
    india_dpdp_2023_policy,
    lerobot_cve_2026_25874_defaults,
    mcp_config_pin,
    mcp_elicitation_provenance_2026_07_defaults,
    mcp_meta_trust_2026_07_defaults,
    mcp_origin_host_guard_defaults,
    mcp_schema_2020_12_contract_defaults,
    mcp_server_env_interpolation_guard_defaults,
    mcp_spec_2026_07_28_handle_trust_defaults,
    mcp_spec_2026_07_defaults,
    mcp_spec_2026_07_header_integrity_defaults,
    mcp_stateless_conformance_2026_07_defaults,
    mcp_step_up_scope_2026_07_defaults,
    mcp_subprocess_arg_injection_guard_defaults,
    mcp_tasks_2026_07_28_defaults,
    mcp_tasks_lifecycle_2026_07_defaults,
    mex_gov_2026_policy,
    mobile_mcp_intent_guard_2026_05,
    no_false_success_defaults,
    openclaw_cve_2026_53820_defaults,
    owasp_mcp_top_10_2026_policy,
    ssrf_egress_guard_defaults,
    stdio_guard_ox_defaults,
    strict_tier_budget_policy,
    untrusted_tool_output_defaults,
)

# V0.7.0 — Redis-backed distributed rate limiter (#1).
from .redis_rate_limit import (
    RedisRateLimit,
    RedisRateLimitUnavailable,
)

# V0.8.2 — Metis-inspired exploit-shape corpus block-rate regression.
# V0.8.3 — CategoryCount added (HarnessAudit-Bench taxonomy adoption).
from .regression_corpus import (
    CategoryCount,
    CorpusEntry,
    CorpusPromptOutcome,
    MetisInspiredCorpusBlockRateDecision,
    MetisInspiredCorpusBlockRateGuard,
    MetisInspiredCorpusBlockRateVerdict,
)

# V0.4.0 Retry Policies
from .retry import (
    AGGRESSIVE_RETRY,
    FAST_RETRY,
    NETWORK_EXCEPTIONS,
    NO_RETRY,
    PATIENT_RETRY,
    STANDARD_RETRY,
    RetryConfig,
    RetryExhaustedError,
    RetryPolicy,
    RetryState,
    retry,
)
from .roles import ArgumentRole, argument_roles
from .run_guard import RunGuard

# V0.6.1 — runtime manifest-only allowlist primitives.
from .runtime.manifest_only_allowlist import (
    AllowlistVerdict,
    AllowlistVerdictReason,
    enforce_allowlist,
)

# V0.4.0 Safe types
from .safe_types import (
    AGENT_CONFIG_DENY_PATTERNS,
    DEFAULT_DESERIALIZATION_MARKERS,
    DEFAULT_PATH_DENY_PATTERNS,
    PERSISTENCE_DENY_PATTERNS,
    SafePath,
    SafePathInTmp,
    SafePathStrict,
    SafePathValidationError,
    SafePathValidator,
    SafeURL,
    SafeURLAllowHttp,
    SafeURLValidationError,
    SafeURLValidator,
    UnsafeDeserializationDecision,
    UnsafeDeserializationGuard,
    UnsafeDeserializationVerdict,
    create_safe_path_type,
    create_safe_url_type,
    metadata_ip_candidates,
    validate_safe_url_dns_rebinding_safe,
)

# V0.4.0 Sandbox backends (V0.5.0 adds ManagedSandboxBackend stub)
from .sandbox_backend import (
    DockerBackend,
    E2BBackend,
    LocalBackend,
    ManagedSandboxBackend,
    SandboxBackend,
    SandboxResult,
    get_default_backend,
)
from .sanitizer import (
    MaskingStrategy,
    SanitizationConfig,
    SanitizationResult,
    SensitiveDataType,
    WorkspacePIIConfig,
    detect_sensitive_data,
    mask_sensitive_data,
    sanitize_output,
    sanitize_with_workspace_config,
)

# V0.8.3 — Stainless SDK provenance classifier (Anthropic acquisition 2026-05-13).
from .sdk_provenance import (
    DEFAULT_STAINLESS_BODY_MARKERS,
    DEFAULT_STAINLESS_UA_PATTERNS,
    SDKLineage,
    SDKLineageMatch,
    classify_sdk_lineage,
)
from .self_heal import AirlockResponse, BlockReason, is_refusal, refusal_text
from .shell_command_policy import ShellCommandPolicy
from .ssrf_egress_guard import (
    SSRFEgressBlocked,
    SSRFEgressDecision,
    SSRFEgressGuard,
    SSRFEgressVerdict,
)
from .streaming import (
    StreamingAirlock,
    create_streaming_wrapper,
)

# V0.10.28 — Shell syntax and package specs in string tool arguments (step 2.75).
from .tool_arg_sink_guard import (
    ToolArgSinkDecision,
    ToolArgSinkGuard,
    ToolArgSinkVerdict,
)
from .tool_output_trust_guard import (
    ToolOutputTrustDecision,
    ToolOutputTrustError,
    ToolOutputTrustGuard,
    ToolOutputTrustSignal,
    ToolOutputTrustVerdict,
)

# V0.8.24 — Skill-resistant trace redaction + per-tenant watermark (RedAct-style).
from .trace_redaction import (
    ProtectedFieldClass,
    RedactionReport,
    TraceRedactionPolicy,
    WatermarkVerdict,
    trace_redact,
    verify_watermark,
)

# V0.4.0 Unknown args handling
from .unknown_args import (
    DEVELOPMENT_MODE,
    PRODUCTION_MODE,
    STAGING_MODE,
    UnknownArgsMode,
    get_recommended_mode,
)

# V0.3.0 Framework vaccination
from .vaccine import (
    VaccinationResult,
    get_supported_frameworks,
    get_vaccinated_tools,
    is_vaccinated,
    unvaccinate,
    vaccinate,
)
from .validator import GhostArgumentError

__version__ = "0.21.1"

__all__ = [
    # Core
    "Airlock",
    "airlock",
    "OutputUnreadableError",
    # Config
    "AirlockConfig",
    "DEFAULT_CONFIG",
    # Policy
    "SecurityPolicy",
    # 0.13.0 call guards (step 2.78)
    "CallGuard",
    "GuardBinding",
    "GuardCall",
    "GuardResult",
    "as_call_guard",
    "register_guard_adapter",
    # 0.14.0 argument roles
    "ArgumentRole",
    "argument_roles",
    # 0.13.0 declarative policy file
    "LoadedPolicy",
    "PolicyFile",
    "PolicyFileError",
    "check_policy_file",
    "load_policy_file",
    "AmplificationBudget",
    "AmplificationDecision",
    "AmplificationGuard",
    "AmplificationVerdict",
    "detour_hijacking_defaults",
    "PolicyEscalation",
    "PolicyMutationError",
    "PolicyViolation",
    "ViolationType",
    "AgentIdentity",
    "TimeWindow",
    "RateLimit",
    # Predefined policies
    "PERMISSIVE_POLICY",
    "STRICT_POLICY",
    "READ_ONLY_POLICY",
    "BUSINESS_HOURS_POLICY",
    # V0.8.6 camouflage-resistant preset
    "CAMOUFLAGE_RESISTANT_POLICY",
    "CamouflageResistantBundle",
    "apply_camouflage_resistant",
    "build_camouflage_resistant_policy",
    # V0.5.0 2026 policy presets
    "GTG_1002_DEFENSE",
    "MEX_GOV_2026",
    "OWASP_MCP_TOP_10_2026",
    "EU_AI_ACT_ARTICLE_15",
    "INDIA_DPDP_2023",
    "IndiaDPDP2023Bundle",
    "apply_india_dpdp_2023",
    "gtg_1002_defense_policy",
    "mex_gov_2026_policy",
    "owasp_mcp_top_10_2026_policy",
    "eu_ai_act_article_15_policy",
    "india_dpdp_2023_policy",
    # V0.5.1 Ox MCP STDIO sanitizer
    "StdioGuardConfig",
    "STDIO_GUARD_OX_DEFAULTS",
    "stdio_guard_ox_defaults",
    # V0.8.8 CVE-2026-35394 Mobile MCP intent guard
    "mobile_mcp_intent_guard_2026_05",
    "MOBILE_MCP_INTENT_GUARD_2026_05_DEFAULTS",
    "MobileMcpIntentBlocked",
    # V0.8.14 CVE-2026-21520 (Capsule ShareLeak / PipeLeak) indirect injection
    "capsule_indirect_injection_cve_2026_21520_defaults",
    "lerobot_cve_2026_25874_defaults",
    "LEROBOT_CVE_2026_25874_DEFAULTS",
    "mcp_server_env_interpolation_guard_defaults",
    "codegen_delimiter_injection_guard_defaults",
    "cline_cve_2026_44211_defaults",
    "ssrf_egress_guard_defaults",
    "dns_rebinding_safe_url_defaults",
    "validate_safe_url_dns_rebinding_safe",
    "mcp_origin_host_guard_defaults",
    "openclaw_cve_2026_53820_defaults",
    "untrusted_tool_output_defaults",
    "SPEC_REVISIONS",
    "mcp_spec_2026_07_defaults",
    "mcp_spec_2026_07_28_handle_trust_defaults",
    "mcp_spec_2026_07_header_integrity_defaults",
    "mcp_stateless_conformance_2026_07_defaults",
    "mcp_schema_2020_12_contract_defaults",
    "MCP_SCHEMA_2020_12_CONTRACT",
    "mcp_meta_trust_2026_07_defaults",
    "MCP_META_TRUST_2026_07",
    "mcp_step_up_scope_2026_07_defaults",
    "MCP_STEP_UP_SCOPE_2026_07",
    "mcp_tasks_lifecycle_2026_07_defaults",
    "MCP_TASKS_LIFECYCLE_2026_07",
    "mcp_tasks_2026_07_28_defaults",
    "MCP_TASKS_2026_07_28",
    "mcp_elicitation_provenance_2026_07_defaults",
    "MCP_ELICITATION_PROVENANCE_2026_07",
    "mcp_subprocess_arg_injection_guard_defaults",
    "no_false_success_defaults",
    "CAPSULE_INDIRECT_INJECTION_CVE_2026_21520_DEFAULTS",
    # V0.5.3 top-level error re-exports (canonical defs in submodules)
    "AgentCommerceCapExceeded",
    "AgentCommerceCaps",
    "ArchivedMcpServerBlocked",
    "ArgvStringConcatenationError",
    "AutoMemoryCrossTenantError",
    "GitPilotRepoPathInjection",
    "BindAddressPublicError",
    "ManagedAgentBetaHeaderMissingError",
    "ManagedAgentToolBlocked",
    "ManifestNotRegisteredError",
    "ManifestRegistry",
    "ManifestRuntimeOverrideAttempted",
    "ManifestSignatureError",
    "ManifestSigningKeyError",
    "StdioManifest",
    "launch_from_manifest",
    "UnauthenticatedPublicBindError",
    "UnknownToolsetVersionError",
    "UnsignedMCPServerAdded",
    # V0.10.25 — Claude Managed Agents approval gate (agent_toolset_20260401)
    "ManagedAgentToolGate",
    "ManagedAgentToolsetError",
    "RemotePathPolicy",
    "ToolUseDecision",
    "UnreviewableEventError",
    # V0.6.1 — Anthropic Claude Agent SDK canonical-leg trio
    "AnthropicClaudeAgentSDKAdapter",
    "ClaudeAgentSDKMissingError",
    # V0.6.1 — runtime manifest-only allowlist
    "AllowlistVerdict",
    "AllowlistVerdictReason",
    "enforce_allowlist",
    # V0.7.1 — top-level pack/lock primitives (closes the carry-forward gap)
    "LockEntry",
    "LockfileDriftError",
    "LockfileFormatError",
    "PolicyBundleLock",
    "build_lock",
    "parse_lock",
    "read_lock",
    "write_lock",
    # V0.7.1 — PydanticAI canonical-leg trio (ADD-1)
    "PydanticAIAdapter",
    "PydanticAIMissingError",
    # V0.7.2 — CrewAI canonical-leg trio (ADD-1; closes #5)
    "CrewAIAdapter",
    "CrewAIMissingError",
    # V0.9.0 — Google ADK canonical-leg adapter
    "GoogleADKAdapter",
    "GoogleADKMissingError",
    # V0.7.4 — Managed Agents Outcomes-rubric guard (ADD-1 2026-05-09)
    "MANAGED_AGENTS_OUTCOMES_2026_05_06_DEFAULT_FIELD",
    "ManagedAgentsOutcomesGuard",
    "OutcomesRubricDecision",
    "OutcomesRubricVerdict",
    # V0.7.5 — Filter-Eval RCE guard (CVE-2026-25592 + CVE-2026-26030)
    "FILTER_EVAL_RCE_DEFAULT_SUSPECT_FIELDS",
    "FilterEvalRCEDecision",
    "FilterEvalRCEGuard",
    "FilterEvalRCEVerdict",
    # V0.10.34 — Read-only SQL guard for tool args (CVE-2026-125322 + CVE-2026-61789)
    "ReadOnlySQLDecision",
    "ReadOnlySQLGuard",
    "ReadOnlySQLVerdict",
    # V0.7.6 — OIDC publish-window guard (TanStack postmortem 2026-05-11)
    "OIDCPublishWindowDecision",
    "OIDCPublishWindowGuard",
    "OIDCPublishWindowVerdict",
    "load_blast_list_from_2026_05_11",
    # V0.10.32 — malware advisories read offline into the publish-window guard
    "MalwareBlastList",
    "load_blast_list_from_advisories",
    "load_malware_blast_snapshot",
    "rescoped_name_index",
    # V0.7.6 — MCP STDIO command-injection guard (HelpNetSecurity 2026-05-05)
    "DEFAULT_SHELL_METACHARS",
    "StdioCommandInjectionDecision",
    "StdioCommandInjectionGuard",
    "StdioCommandInjectionVerdict",
    # V0.8.0 — Bare-eval RCE guard (CVE-2026-44717 anchor)
    "DEFAULT_EVAL_SINKS",
    "DEFAULT_VULNERABLE_PACKAGES",
    "EvalRCEDecision",
    "EvalRCEGuard",
    "EvalRCEVerdict",
    "BridgeGroup",
    "CodeSandboxBridgeDecision",
    "CodeSandboxBridgeGuard",
    "CodeSandboxBridgeVerdict",
    # V0.8.0 — MCP Inspector exposure guard (CVE-2026-23744 runtime extension)
    "DEFAULT_INSPECTOR_PORTS",
    "InspectorExposureDecision",
    "InspectorExposureGuard",
    "InspectorExposureVerdict",
    # V0.8.1 — OpenAPI Drift Guard (Hermes 2026-05-13 paper anchor)
    "OpenAPIDivergence",
    "OpenAPIDivergenceKind",
    "OpenAPIDriftDecision",
    "OpenAPIDriftGuard",
    "OpenAPIDriftVerdict",
    "OpenAPIDriftViolation",
    "vaccinate_openapi",
    # V0.8.18 — MCP description-vs-manifest consistency guard (DCIChecker, arXiv:2606.04769)
    "DescriptionManifestDecision",
    "DescriptionManifestDivergence",
    "DescriptionManifestDivergenceKind",
    "DescriptionManifestGuard",
    "DescriptionManifestVerdict",
    "DescriptionManifestViolation",
    "ToolDescription",
    "ToolManifest",
    "vaccinate_description_manifest",
    # V0.8.20 — MCP server-config env-interpolation guard (CVE-2026-32625)
    "MCPEnvInterpolationDecision",
    "MCPEnvInterpolationVerdict",
    "MCPServerEnvInterpolationError",
    "MCPServerEnvInterpolationGuard",
    # V0.8.21 — Codegen string-delimiter-injection guard (CVE-2026-11393)
    "CodegenDelimiterDecision",
    "CodegenDelimiterInjectionError",
    "CodegenDelimiterInjectionGuard",
    "CodegenDelimiterVerdict",
    # V0.8.27 — Cross-origin WebSocket-hijack guard (CVE-2026-44211)
    "WebSocketOriginDecision",
    "WebSocketOriginGuard",
    "WebSocketOriginHijackError",
    "WebSocketOriginVerdict",
    # V0.8.29 — SSRF egress guard (CVE-2026-47390 / CWE-918)
    "SSRFEgressBlocked",
    "SSRFEgressDecision",
    "SSRFEgressGuard",
    "SSRFEgressVerdict",
    # V0.8.30 — MCP Origin/Host DNS-rebinding guard (CVE-2026-11624 / CWE-346)
    "McpOriginHostDecision",
    "McpOriginHostGuard",
    "McpOriginHostRebindingError",
    "McpOriginHostVerdict",
    # V0.8.31 — MCP loopback session-spawn exec-resolution guard (CVE-2026-53820 / CWE-693)
    "LoopbackSessionSpawnError",
    "LoopbackSessionSpawnGuard",
    "LoopbackSpawnDecision",
    "LoopbackSpawnVerdict",
    "ReasoningReplayDecision",
    "ReasoningReplayError",
    "ReasoningReplayGuard",
    "ReasoningReplayVerdict",
    # V0.8.33 — tool-OUTPUT trust-boundary guard (Agentjacking / CVE-2026-42824)
    "ToolOutputTrustDecision",
    "ToolOutputTrustError",
    "ToolOutputTrustGuard",
    "ToolOutputTrustSignal",
    "ToolOutputTrustVerdict",
    # V0.8.22 — MCP-bridge subprocess-arg injection guard (CVE-2026-42271, CISA KEV)
    "McpSubprocessArgDecision",
    "McpSubprocessArgInjectionError",
    "McpSubprocessArgInjectionGuard",
    "McpSubprocessArgVerdict",
    # V0.8.2 — Metis-inspired exploit-shape corpus block-rate regression
    "CorpusEntry",
    "CorpusPromptOutcome",
    "MetisInspiredCorpusBlockRateDecision",
    "MetisInspiredCorpusBlockRateGuard",
    "MetisInspiredCorpusBlockRateVerdict",
    # V0.8.3 — HarnessAudit-Bench taxonomy adoption + Stainless SDK provenance
    "CategoryCount",
    "DEFAULT_STAINLESS_BODY_MARKERS",
    "DEFAULT_STAINLESS_UA_PATTERNS",
    "SDKLineage",
    "SDKLineageMatch",
    "classify_sdk_lineage",
    # V0.8.4 — Human-oversight decorator (Code-as-Harness arXiv:2605.18747)
    "Approver",
    "InProcessRecordedApprover",
    "OversightDeniedError",
    "OversightRequest",
    "OversightResponse",
    "OversightTimeoutError",
    "OversightVerdict",
    "requires_human_oversight",
    # V0.8.0 — Agent SDK Credit pool budget (Anthropic 2026-06-15)
    "AGENT_SDK_TIER_USD",
    "AgentSDKCreditBudget",
    "AgentSDKCreditDecision",
    "AgentSDKCreditVerdict",
    "load_anthropic_pricing",
    "load_anthropic_pricing_2026_06",
    # V0.7.0 — Redis-backed distributed rate limiter (#1)
    "RedisRateLimit",
    "RedisRateLimitUnavailable",
    # V0.7.0 — Signed agent identity (#33)
    "IdentityVerificationError",
    "SignedAgentIdentity",
    "pubkey_fingerprint",
    "sign_identity",
    "verify_identity",
    "AutoMemoryQuotaError",
    "AutoMemoryTenantIdError",
    "HighValueActionBlocked",
    "LANUnauthMCPServerBlocked",
    "MCPCommandMutationDetected",
    "MCPConfigUnreadable",
    # V0.8.23 — CVE-2026-30615 spawn-time MCP config pin
    "McpConfigPinSet",
    "McpConfigPinViolation",
    "McpServerPin",
    "fingerprint_mcp_server",
    "mcp_config_pin",
    "MemoryChainTooDeepError",
    "PRMetadataGuard",
    "StdioMetaGuard",
    "StdioMetaGuardError",
    "ElicitationClass",
    "ElicitationGuard",
    "ElicitationGuardError",
    "ConfigPathGuard",
    "ConfigPathTraversalError",
    "OAuthStateEntropyGuard",
    "OAuthStateInjectionError",
    "CapabilityCap",
    "CapabilityCapEngine",
    "CapabilityCapExceeded",
    "PRMetadataInjectionRejected",
    "MemoryProvenanceError",
    "OAuthAppBlocked",
    "OAuthPolicyViolation",
    "SamplingConsentMissingError",
    "SamplingInstructionPersistenceError",
    "SamplingQuotaExceeded",
    "SnapshotIntegrityError",
    # Sanitization
    "sanitize_output",
    "sanitize_with_workspace_config",
    "detect_sensitive_data",
    "mask_sensitive_data",
    "SanitizationResult",
    "SanitizationConfig",
    "SensitiveDataType",
    "MaskingStrategy",
    "WorkspacePIIConfig",
    # Response types
    "AirlockResponse",
    "BlockReason",
    # V0.10.25 — one rendering of a refusal for every adapter that returns one to a model
    "is_refusal",
    "refusal_text",
    # V0.8.25 — Fail-closed terminal-claim guard (Goal-Autopilot arXiv:2606.11688)
    "DoneReceiptGuard",
    "DoneClaimDecision",
    "DoneClaimVerdict",
    "CheckReceipt",
    "NoFalseSuccessStall",
    # V0.8.24 — Trace redaction + per-tenant watermark (RedAct-style)
    "TraceRedactionPolicy",
    "RedactionReport",
    "WatermarkVerdict",
    "ProtectedFieldClass",
    "trace_redact",
    "verify_watermark",
    # Exceptions
    "GhostArgumentError",
    "SandboxExecutionError",
    "SandboxUnavailableError",
    # Audit
    "AuditLogger",
    "AuditRecord",
    "get_audit_logger",
    # Context
    "AirlockContext",
    "get_current_context",
    # Streaming
    "StreamingAirlock",
    "create_streaming_wrapper",
    # Conversation
    "ConversationTracker",
    "ConversationState",
    "ConversationConstraints",
    "ToolCall",
    "get_conversation_tracker",
    # V0.3.0 Filesystem
    "FilesystemPolicy",
    "PathValidationError",
    "validate_path",
    "open_contained",
    "open_contained_file",
    "RESTRICTIVE_FILESYSTEM_POLICY",
    "SANDBOX_FILESYSTEM_POLICY",
    # V0.3.0 Network
    "NetworkPolicy",
    "NetworkBlockedError",
    "network_airgap",
    "NO_NETWORK_POLICY",
    "INTERNAL_ONLY_POLICY",
    "HTTPS_ONLY_POLICY",
    # V0.4.1 Endpoint Policies
    "EndpointPolicy",
    "validate_endpoint",
    # V0.4.1 Anomaly Detection
    "AnomalyDetector",
    "AnomalyDetectorConfig",
    "AnomalyEvent",
    "AnomalyType",
    "AnomalySeverity",
    # V0.4.1 Credential Scope
    "CredentialScope",
    # V0.3.0 Honeypot
    "BlockStrategy",
    "HoneypotConfig",
    "HoneypotDataGenerator",
    "DefaultHoneypotGenerator",
    "STRICT_HONEYPOT_CONFIG",
    "MONITORING_CONFIG",
    "TRANSPARENT_CONFIG",
    # V0.3.0 Vaccine
    "vaccinate",
    "unvaccinate",
    "VaccinationResult",
    "get_supported_frameworks",
    "get_vaccinated_tools",
    "is_vaccinated",
    # V0.4.0 Unknown Args
    "UnknownArgsMode",
    "get_recommended_mode",
    "PRODUCTION_MODE",
    "STAGING_MODE",
    "DEVELOPMENT_MODE",
    # V0.8.77 Capability handles (MCP 2026-07-28 / SEP-2567)
    "HandleField",
    "HandleLedger",
    "HandleRejection",
    "HandleRejectionReason",
    "IssuedHandle",
    "assert_handles_declared",
    "current_ledger",
    "handle_run",
    "issue_handle",
    # V0.4.0 Safe Types
    "SafePath",
    "SafePathStrict",
    "SafePathInTmp",
    "SafeURL",
    "SafeURLAllowHttp",
    "SafePathValidator",
    "SafeURLValidator",
    "SafePathValidationError",
    "SafeURLValidationError",
    "metadata_ip_candidates",
    "create_safe_path_type",
    "create_safe_url_type",
    "DEFAULT_PATH_DENY_PATTERNS",
    "PERSISTENCE_DENY_PATTERNS",  # V0.10.30
    "AGENT_CONFIG_DENY_PATTERNS",  # V0.10.30
    # V0.8.19 — Unsafe-deserialization guard (CVE-2026-25874 anchor)
    "UnsafeDeserializationGuard",
    "UnsafeDeserializationDecision",
    "UnsafeDeserializationVerdict",
    "DEFAULT_DESERIALIZATION_MARKERS",
    # V0.10.28 — Shell syntax and package specs in string tool arguments
    "ToolArgSinkGuard",
    "ToolArgSinkDecision",
    "ToolArgSinkVerdict",
    # V0.4.0 Capabilities
    "Capability",
    "CapabilityPolicy",
    "CapabilityDeniedError",
    "ModelCapabilityTier",
    "requires",
    # V0.10.29 run guard
    "RunGuard",
    # V0.10.29 delegation, argument leases and the nested-run budget
    "DelegationLease",
    "DelegationRefused",
    "lease_scoped",
    "RunBudgetExhausted",
    "nested_run",
    "run_budget",
    "spend_turn",
    # V0.10.29 shell commands
    "ShellCommandPolicy",
    # V0.10.29 source-to-sink gate
    "DataFlowPolicy",
    "source",
    "sink",
    "PERMISSIVE_CAPABILITY_POLICY",
    "STRICT_CAPABILITY_POLICY",
    "READ_ONLY_CAPABILITY_POLICY",
    "NO_NETWORK_CAPABILITY_POLICY",
    # V0.4.0 Sandbox Backends
    "SandboxBackend",
    "SandboxResult",
    "E2BBackend",
    "DockerBackend",
    "LocalBackend",
    "ManagedSandboxBackend",
    "get_default_backend",
    # V0.4.0 OTel Audit
    "OTelAuditExporter",
    "EnhancedAuditRecord",
    "get_otel_exporter",
    "create_enhanced_record",
    # V0.4.0 MCP Proxy Guard
    "MCPProxyGuard",
    "MCPProxyConfig",
    "MCPSession",
    "MCPSecurityError",
    "DEFAULT_PROXY_CONFIG",
    "STRICT_PROXY_CONFIG",
    "PERMISSIVE_PROXY_CONFIG",
    # V0.4.0 Circuit Breaker
    "CircuitBreaker",
    "CircuitBreakerConfig",
    "CircuitBreakerError",
    "CircuitState",
    "CircuitStats",
    "get_circuit_breaker",
    "get_all_circuit_breakers",
    "reset_all_circuit_breakers",
    "AGGRESSIVE_BREAKER",
    "CONSERVATIVE_BREAKER",
    "DEFAULT_BREAKER",
    # V0.4.0 Cost Tracking
    "CostTracker",
    "CostRecord",
    "CostSummary",
    "CostContext",
    "CostCallback",
    "TokenUsage",
    "BudgetConfig",
    "BudgetExceededError",
    "get_global_tracker",
    "set_global_tracker",
    # V0.8.7 Per-model-tier cost budgets
    "ModelTierBudget",
    "TierBudget",
    "BudgetEstimate",
    "ReconciliationRecord",
    "AirlockBudgetExceeded",
    "UnknownTierError",
    "STRICT_MODEL_TIER_BUDGET",
    "strict_tier_budget_policy",
    # V0.4.0 Retry Policies
    "RetryPolicy",
    "RetryConfig",
    "RetryState",
    "RetryExhaustedError",
    "retry",
    "NO_RETRY",
    "FAST_RETRY",
    "STANDARD_RETRY",
    "AGGRESSIVE_RETRY",
    "PATIENT_RETRY",
    "NETWORK_EXCEPTIONS",
    # V0.4.0 Observability (OTEL)
    "ObservabilityProvider",
    "NoOpProvider",
    "OpenTelemetryProvider",
    "SpanContext",
    "configure_observability",
    "get_provider",
    "start_span",
    "end_span",
    "record_metric",
    "track_event",
    "observe",
    # Version
    "__version__",
]


def get_sandbox_pool(config: AirlockConfig | None = None) -> "SandboxPool":
    """Get the E2B sandbox pool for a config.

    Configs with the same E2B API key, sandbox timeout and pool size share a pool.

    Requires: pip install agent-airlock[sandbox]
    """
    from .sandbox import SandboxPool  # noqa: F401
    from .sandbox import get_sandbox_pool as _get_pool

    return _get_pool(config)


def get_mcp_airlock() -> type:
    """Get the MCPAirlock class for FastMCP integration.

    Requires: pip install agent-airlock[mcp]

    Returns:
        MCPAirlock class.
    """
    from .mcp import MCPAirlock

    return MCPAirlock


def get_secure_tool() -> "Callable[..., object]":
    """Get the secure_tool decorator for FastMCP integration.

    Requires: pip install agent-airlock[mcp]

    Returns:
        secure_tool decorator function.
    """
    from .mcp import secure_tool

    return secure_tool


def create_secure_mcp_server(
    name: str,
    *,
    config: AirlockConfig | None = None,
    default_policy: SecurityPolicy | None = None,
    pin_guard: "ToolDefinitionPinGuard | None" = None,
) -> tuple[object, "Callable[..., object]"]:
    """Create a FastMCP server with pre-configured Airlock security.

    Requires: pip install agent-airlock[mcp]

    Args:
        name: Name of the MCP server.
        config: Default Airlock configuration.
        default_policy: Default security policy for all tools.
        pin_guard: V0.10.29. Pins the server's own tools are checked against at startup
            and on every ``tools/list`` and ``tools/call``.

    Returns:
        Tuple of (FastMCP instance, secure_tool decorator).
    """
    from .mcp import create_secure_mcp_server as _create

    return _create(name, config=config, default_policy=default_policy, pin_guard=pin_guard)


if TYPE_CHECKING:
    from collections.abc import Callable

    # 0.18.0: the internal names the root no longer exports (`_api_status.DEPRECATED`).
    # At run time `__getattr__` resolves each with a FutureWarning; a type checker sees
    # them here with their real types until they leave the root.
    from .capabilities import capabilities_to_list as capabilities_to_list
    from .capabilities import get_required_capabilities as get_required_capabilities
    from .context import ContextExtractor as ContextExtractor
    from .context import create_context_from_args as create_context_from_args
    from .context import reset_context as reset_context
    from .context import set_current_context as set_current_context
    from .conversation import reset_conversation_tracker as reset_conversation_tracker
    from .filesystem import is_path_within_roots as is_path_within_roots
    from .handles import bind_ledger as bind_ledger
    from .handles import reset_ledger as reset_ledger
    from .honeypot import create_honeypot_response as create_honeypot_response
    from .honeypot import create_honeypot_response_async as create_honeypot_response_async
    from .honeypot import should_soft_block as should_soft_block
    from .honeypot import should_use_honeypot as should_use_honeypot
    from .mcp_spec.tool_definition_pin_guard import ToolDefinitionPinGuard
    from .sandbox import SandboxPool
    from .streaming import StreamingState as StreamingState
    from .streaming import is_async_generator_function as is_async_generator_function
    from .streaming import is_generator_function as is_generator_function
    from .testing import reset_all as reset_all
    from .testing import reset_audit_logger as reset_audit_logger
    from .testing import reset_circuit_breakers as reset_circuit_breakers
    from .testing import reset_cost_tracker as reset_cost_tracker
    from .testing import reset_network_interceptors as reset_network_interceptors
    from .testing import reset_observability as reset_observability
    from .testing import reset_sandbox_pool as reset_sandbox_pool
    from .unknown_args import mode_from_strict_bool as mode_from_strict_bool
    from .vaccine import FRAMEWORK_DECORATORS as FRAMEWORK_DECORATORS
else:

    def __getattr__(name: str) -> object:
        """Resolve an internal name the root no longer exports, with a FutureWarning.

        Only names in ``_api_status.DEPRECATED`` resolve; any other missing name raises
        ``AttributeError``, so ``from agent_airlock import <submodule>`` still imports it.
        Hidden from type checkers, which would otherwise accept any name from the root.
        """
        if name.startswith("__"):
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
        from ._api_status import resolve_deprecated

        return resolve_deprecated(name)
