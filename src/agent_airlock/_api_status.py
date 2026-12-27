"""The stability status of every name the package root exports (0.18.0).

Each name in ``agent_airlock.__all__`` has a row here: the module that defines it, its
status, and the first release whose package-root ``__all__`` listed it (read from the
tagged releases when this file was written; a name added later gets the release that adds
it). ``docs/reference/public-api.md`` is rendered from this module by
``scripts/gen_public_api.py``, and ``tests/test_public_api_status_0_18_0.py`` fails when
a root name has no row, when a name marked internal is still in ``__all__``, or when the
page no longer matches.

The three statuses:

* ``stable``: the decorator and what configures it (``AirlockConfig``, ``SecurityPolicy``
  and the policy types their fields take, the policy file loader, call guards, argument
  roles), the types tool arguments are annotated with, what a call returns or raises, the
  context API, output masking and the audit record. From 1.0.0 these change only in a
  major release (``RELEASES.md``).
* ``provisional``: public, but its shape may still change in a minor release, after the
  deprecation period: guards and presets tied to one CVE, advisory or dated spec draft,
  framework adapters, helpers outside the call path, and newer surfaces.
* ``internal``: an implementation detail that leaked into the root. It is out of
  ``__all__``; reading it from the root still works but warns (``FutureWarning``, through
  the package's ``__getattr__``) and names the import path to use, which is where it is
  defined. It leaves the root no earlier than ``Deprecation.removed_in``.

1.0.0 removed the 26 internal names 0.18.0 deprecated (:data:`REMOVED`): none resolves from
the root now, and :data:`DEPRECATED` is empty until another name is deprecated there.

A field of a stable class whose type is provisional (``SecurityPolicy.trace_redaction``,
``AirlockConfig.credential_scopes``) is provisional with its type.

This module imports nothing outside the standard library: the package's ``__getattr__``
imports it only when a name is missing from the root.
"""

from __future__ import annotations

import importlib
import warnings
from dataclasses import dataclass
from typing import Final, Literal

Status = Literal["stable", "provisional", "internal"]

#: The release that deprecated the internal root names in :data:`REMOVED`, and the one
#: that removed them (moved from 0.20.0 on 2026-12-13, so 0.20.0's default change shipped
#: alone).
DEPRECATED_IN: Final = "0.18.0"
REMOVED_IN: Final = "1.0.0"


@dataclass(frozen=True)
class Row:
    """One package-root name.

    Attributes:
        module: The module that defines it, relative to ``agent_airlock`` (``""`` for a
            name the package root defines itself).
        status: ``stable``, ``provisional`` or ``internal``.
        since: The first release whose package-root ``__all__`` listed it.
        attribute: Its name in ``module`` when the root exports it under another name.
    """

    module: str
    status: Status
    since: str
    attribute: str = ""

    def path(self, name: str) -> str:
        """The import path of the object, for example ``agent_airlock.testing.reset_all``."""
        module = f"agent_airlock.{self.module}" if self.module else "agent_airlock"
        return f"{module}.{self.attribute or name}"


@dataclass(frozen=True)
class Deprecation:
    """Why an internal name leaves the package root, and when.

    Attributes:
        why: What the name is, in a few words.
        deprecated_in: The release whose root stopped exporting it.
        removed_in: The earliest release that may remove it from the root.
    """

    why: str
    deprecated_in: str
    removed_in: str


@dataclass(frozen=True)
class Removal:
    """A name the package root no longer resolves, and where it lives now.

    Attributes:
        module: The module to import it from, relative to ``agent_airlock``, or ``""``
            when the release removed the name from the package altogether.
        why: What the name is, in a few words.
        deprecated_in: The release whose root stopped exporting it.
        removed_in: The release whose root stopped resolving it.
    """

    module: str
    why: str
    deprecated_in: str = DEPRECATED_IN
    removed_in: str = REMOVED_IN

    def import_line(self, name: str) -> str:
        """The import to use instead, or ``""`` when the name is gone from the package."""
        return f"from agent_airlock.{self.module} import {name}" if self.module else ""


@dataclass(frozen=True)
class Submodule:
    """A submodule the documentation or examples import from.

    Attributes:
        status: ``stable`` or ``provisional``.
        note: What the module is, in a few words.
        names: For a stable module, the names its promise covers beyond the stable
            package-root names it defines (which it always covers).
    """

    status: Status
    note: str
    names: tuple[str, ...] = ()


#: Every package-root name: those in ``__all__``, the internal ones it no longer lists,
#: and the four functions the root defines without listing them (``NOT_IN_ALL``).
ROOT: Final[dict[str, Row]] = {
    # agent_airlock
    "__version__": Row("", "stable", "0.1.0"),
    "create_secure_mcp_server": Row("", "provisional", "0.1.0"),
    "get_mcp_airlock": Row("", "provisional", "0.1.0"),
    "get_sandbox_pool": Row("", "provisional", "0.1.0"),
    "get_secure_tool": Row("", "provisional", "0.1.0"),
    # agent_airlock.amplification
    "AmplificationBudget": Row("amplification", "stable", "0.8.74"),
    "AmplificationDecision": Row("amplification", "stable", "0.8.74"),
    "AmplificationGuard": Row("amplification", "stable", "0.8.74"),
    "AmplificationVerdict": Row("amplification", "stable", "0.8.74"),
    "detour_hijacking_defaults": Row("amplification", "provisional", "0.8.74"),
    # agent_airlock.anomaly
    "AnomalyDetector": Row("anomaly", "provisional", "0.4.1"),
    "AnomalyDetectorConfig": Row("anomaly", "provisional", "0.4.1"),
    "AnomalyEvent": Row("anomaly", "provisional", "0.4.1"),
    "AnomalySeverity": Row("anomaly", "provisional", "0.4.1"),
    "AnomalyType": Row("anomaly", "provisional", "0.4.1"),
    # agent_airlock.audit
    "AuditLogger": Row("audit", "provisional", "0.1.5"),
    "AuditRecord": Row("audit", "stable", "0.1.5"),
    "get_audit_logger": Row("audit", "provisional", "0.1.5"),
    # agent_airlock.audit_otel
    "create_enhanced_record": Row("audit_otel", "provisional", "0.4.0"),
    "EnhancedAuditRecord": Row("audit_otel", "provisional", "0.4.0"),
    "get_otel_exporter": Row("audit_otel", "provisional", "0.4.0"),
    "OTelAuditExporter": Row("audit_otel", "provisional", "0.4.0"),
    # agent_airlock.budget.agent_sdk_credit
    "AGENT_SDK_TIER_USD": Row("budget.agent_sdk_credit", "provisional", "0.8.0"),
    "AgentSDKCreditBudget": Row("budget.agent_sdk_credit", "provisional", "0.8.0"),
    "AgentSDKCreditDecision": Row("budget.agent_sdk_credit", "provisional", "0.8.0"),
    "AgentSDKCreditVerdict": Row("budget.agent_sdk_credit", "provisional", "0.8.0"),
    "load_anthropic_pricing": Row("budget.agent_sdk_credit", "provisional", "0.10.0"),
    "load_anthropic_pricing_2026_06": Row("budget.agent_sdk_credit", "provisional", "0.8.0"),
    # agent_airlock.camouflage_resistant
    "apply_camouflage_resistant": Row("camouflage_resistant", "provisional", "0.8.6"),
    "build_camouflage_resistant_policy": Row("camouflage_resistant", "provisional", "0.8.6"),
    "CamouflageResistantBundle": Row("camouflage_resistant", "provisional", "0.8.6"),
    # agent_airlock.capabilities
    "Capability": Row("capabilities", "stable", "0.4.0"),
    "CapabilityDeniedError": Row("capabilities", "stable", "0.4.0"),
    "CapabilityPolicy": Row("capabilities", "stable", "0.4.0"),
    "ModelCapabilityTier": Row("capabilities", "provisional", "0.5.5"),
    "NO_NETWORK_CAPABILITY_POLICY": Row("capabilities", "stable", "0.4.0"),
    "PERMISSIVE_CAPABILITY_POLICY": Row("capabilities", "stable", "0.4.0"),
    "READ_ONLY_CAPABILITY_POLICY": Row("capabilities", "stable", "0.4.0"),
    "requires": Row("capabilities", "stable", "0.4.0"),
    "STRICT_CAPABILITY_POLICY": Row("capabilities", "stable", "0.4.0"),
    # agent_airlock.capability_caps
    "CapabilityCap": Row("capability_caps", "provisional", "0.5.9", "Capability"),
    "CapabilityCapEngine": Row("capability_caps", "provisional", "0.5.9"),
    "CapabilityCapExceeded": Row("capability_caps", "provisional", "0.5.9"),
    # agent_airlock.circuit_breaker
    "AGGRESSIVE_BREAKER": Row("circuit_breaker", "provisional", "0.4.0"),
    "CircuitBreaker": Row("circuit_breaker", "provisional", "0.4.0"),
    "CircuitBreakerConfig": Row("circuit_breaker", "provisional", "0.4.0"),
    "CircuitBreakerError": Row("circuit_breaker", "provisional", "0.4.0"),
    "CircuitState": Row("circuit_breaker", "provisional", "0.4.0"),
    "CircuitStats": Row("circuit_breaker", "provisional", "0.4.0"),
    "CONSERVATIVE_BREAKER": Row("circuit_breaker", "provisional", "0.4.0"),
    "DEFAULT_BREAKER": Row("circuit_breaker", "provisional", "0.4.0"),
    "get_all_circuit_breakers": Row("circuit_breaker", "provisional", "0.4.0"),
    "get_circuit_breaker": Row("circuit_breaker", "provisional", "0.4.0"),
    "reset_all_circuit_breakers": Row("circuit_breaker", "provisional", "0.4.0"),
    # agent_airlock.config
    "AirlockConfig": Row("config", "stable", "0.1.0"),
    "DEFAULT_CONFIG": Row("config", "stable", "0.1.0"),
    # agent_airlock.context
    "AirlockContext": Row("context", "stable", "0.1.5"),
    "get_current_context": Row("context", "stable", "0.1.5"),
    # agent_airlock.conversation
    "ConversationConstraints": Row("conversation", "provisional", "0.1.5"),
    "ConversationState": Row("conversation", "provisional", "0.1.5"),
    "ConversationTracker": Row("conversation", "provisional", "0.1.5"),
    "get_conversation_tracker": Row("conversation", "provisional", "0.1.5"),
    "ToolCall": Row("conversation", "provisional", "0.1.5"),
    # agent_airlock.core
    "Airlock": Row("core", "stable", "0.1.0"),
    "airlock": Row("core", "stable", "0.1.0"),
    "ArgumentsChangedError": Row("core", "stable", "1.3.14"),
    "OutputUnreadableError": Row("core", "stable", "0.10.28"),
    "SandboxExecutionError": Row("core", "stable", "0.1.0"),
    "SandboxUnavailableError": Row("core", "stable", "0.1.2"),
    # agent_airlock.cost_tracking
    "AirlockBudgetExceeded": Row("cost_tracking", "stable", "0.8.7"),
    "BudgetConfig": Row("cost_tracking", "provisional", "0.4.0"),
    "BudgetEstimate": Row("cost_tracking", "provisional", "0.8.7"),
    "BudgetExceededError": Row("cost_tracking", "provisional", "0.4.0"),
    "CostCallback": Row("cost_tracking", "provisional", "0.4.0"),
    "CostContext": Row("cost_tracking", "provisional", "0.4.0"),
    "CostRecord": Row("cost_tracking", "provisional", "0.4.0"),
    "CostSummary": Row("cost_tracking", "provisional", "0.4.0"),
    "CostTracker": Row("cost_tracking", "provisional", "0.4.0"),
    "get_global_tracker": Row("cost_tracking", "provisional", "0.4.0"),
    "ModelTierBudget": Row("cost_tracking", "stable", "0.8.7"),
    "ReconciliationRecord": Row("cost_tracking", "provisional", "0.8.7"),
    "set_global_tracker": Row("cost_tracking", "provisional", "0.4.0"),
    "TierBudget": Row("cost_tracking", "stable", "0.8.7"),
    "TokenUsage": Row("cost_tracking", "provisional", "0.4.0"),
    "UnknownTierError": Row("cost_tracking", "stable", "0.8.7"),
    # agent_airlock.data_flow
    "DataFlowPolicy": Row("data_flow", "stable", "0.10.29"),
    "sink": Row("data_flow", "stable", "0.10.29"),
    "source": Row("data_flow", "stable", "0.10.29"),
    # agent_airlock.delegation
    "DelegationLease": Row("delegation", "stable", "0.10.29"),
    "DelegationRefused": Row("delegation", "stable", "0.10.29"),
    # agent_airlock.done_receipt_guard
    "CheckReceipt": Row("done_receipt_guard", "provisional", "0.8.25"),
    "DoneClaimDecision": Row("done_receipt_guard", "provisional", "0.8.25"),
    "DoneClaimVerdict": Row("done_receipt_guard", "provisional", "0.8.25"),
    "DoneReceiptGuard": Row("done_receipt_guard", "provisional", "0.8.25"),
    "NoFalseSuccessStall": Row("done_receipt_guard", "provisional", "0.8.25"),
    # agent_airlock.filesystem
    "FilesystemPolicy": Row("filesystem", "stable", "0.4.0"),
    "open_contained": Row("filesystem", "stable", "0.10.29"),
    "open_contained_file": Row("filesystem", "stable", "0.10.29"),
    "PathValidationError": Row("filesystem", "stable", "0.4.0"),
    "RESTRICTIVE_FILESYSTEM_POLICY": Row("filesystem", "stable", "0.4.0"),
    "SANDBOX_FILESYSTEM_POLICY": Row("filesystem", "stable", "0.4.0"),
    "validate_path": Row("filesystem", "stable", "0.4.0"),
    # agent_airlock.guards
    "as_call_guard": Row("guards", "stable", "0.13.0"),
    "CallGuard": Row("guards", "stable", "0.13.0"),
    "GuardBinding": Row("guards", "stable", "0.13.0"),
    "GuardCall": Row("guards", "stable", "0.13.0"),
    "GuardResult": Row("guards", "stable", "0.13.0"),
    "register_guard_adapter": Row("guards", "stable", "0.13.0"),
    # agent_airlock.handles
    "assert_handles_declared": Row("handles", "provisional", "0.8.77"),
    "current_ledger": Row("handles", "provisional", "0.8.77"),
    "handle_run": Row("handles", "provisional", "0.8.77"),
    "HandleField": Row("handles", "provisional", "0.8.77"),
    "HandleLedger": Row("handles", "provisional", "0.8.77"),
    "HandleRejection": Row("handles", "provisional", "0.8.77"),
    "HandleRejectionReason": Row("handles", "provisional", "0.8.77"),
    "issue_handle": Row("handles", "provisional", "0.8.77"),
    "IssuedHandle": Row("handles", "provisional", "0.8.77"),
    # agent_airlock.honeypot
    "BlockStrategy": Row("honeypot", "stable", "0.4.0"),
    "DefaultHoneypotGenerator": Row("honeypot", "provisional", "0.4.0"),
    "HoneypotConfig": Row("honeypot", "stable", "0.4.0"),
    "HoneypotDataGenerator": Row("honeypot", "stable", "0.4.0"),
    "MONITORING_CONFIG": Row("honeypot", "stable", "0.4.0"),
    "STRICT_HONEYPOT_CONFIG": Row("honeypot", "stable", "0.4.0"),
    "TRANSPARENT_CONFIG": Row("honeypot", "stable", "0.4.0"),
    # agent_airlock.identity
    "IdentityVerificationError": Row("identity", "provisional", "0.7.0"),
    "pubkey_fingerprint": Row("identity", "provisional", "0.7.0"),
    "sign_identity": Row("identity", "provisional", "0.7.0"),
    "SignedAgentIdentity": Row("identity", "provisional", "0.7.0"),
    "verify_identity": Row("identity", "provisional", "0.7.0"),
    # agent_airlock.integrations.agent_commerce_caps
    "AgentCommerceCapExceeded": Row("integrations.agent_commerce_caps", "provisional", "0.5.8"),
    "AgentCommerceCaps": Row("integrations.agent_commerce_caps", "provisional", "0.5.8"),
    # agent_airlock.integrations.anthropic_claude_agent_sdk
    "AnthropicClaudeAgentSDKAdapter": Row(
        "integrations.anthropic_claude_agent_sdk", "provisional", "0.6.1"
    ),
    "ClaudeAgentSDKMissingError": Row(
        "integrations.anthropic_claude_agent_sdk", "provisional", "0.6.1"
    ),
    # agent_airlock.integrations.claude_auto_memory
    "AutoMemoryCrossTenantError": Row("integrations.claude_auto_memory", "provisional", "0.5.3"),
    "AutoMemoryQuotaError": Row("integrations.claude_auto_memory", "provisional", "0.5.3"),
    "AutoMemoryTenantIdError": Row("integrations.claude_auto_memory", "provisional", "0.10.32"),
    "MemoryChainTooDeepError": Row("integrations.claude_auto_memory", "provisional", "0.5.3"),
    "MemoryProvenanceError": Row("integrations.claude_auto_memory", "provisional", "0.5.3"),
    # agent_airlock.integrations.claude_managed_agents
    "ManagedAgentBetaHeaderMissingError": Row(
        "integrations.claude_managed_agents", "provisional", "0.5.6"
    ),
    "ManagedAgentToolBlocked": Row("integrations.claude_managed_agents", "provisional", "0.5.6"),
    "ManagedAgentToolGate": Row("integrations.claude_managed_agents", "provisional", "0.10.25"),
    "ManagedAgentToolsetError": Row("integrations.claude_managed_agents", "provisional", "0.10.25"),
    "RemotePathPolicy": Row("integrations.claude_managed_agents", "provisional", "0.10.25"),
    "ToolUseDecision": Row("integrations.claude_managed_agents", "provisional", "0.10.25"),
    "UnknownToolsetVersionError": Row("integrations.claude_managed_agents", "provisional", "0.5.6"),
    "UnreviewableEventError": Row("integrations.claude_managed_agents", "provisional", "0.10.25"),
    # agent_airlock.integrations.crewai
    "CrewAIAdapter": Row("integrations.crewai", "provisional", "0.7.2"),
    "CrewAIMissingError": Row("integrations.crewai", "provisional", "0.7.2"),
    # agent_airlock.integrations.google_adk
    "GoogleADKAdapter": Row("integrations.google_adk", "provisional", "0.9.0"),
    "GoogleADKMissingError": Row("integrations.google_adk", "provisional", "0.9.0"),
    # agent_airlock.integrations.managed_agents_outcomes_guard
    "MANAGED_AGENTS_OUTCOMES_2026_05_06_DEFAULT_FIELD": Row(
        "integrations.managed_agents_outcomes_guard", "provisional", "0.7.4"
    ),
    "ManagedAgentsOutcomesGuard": Row(
        "integrations.managed_agents_outcomes_guard", "provisional", "0.7.4"
    ),
    "OutcomesRubricDecision": Row(
        "integrations.managed_agents_outcomes_guard", "provisional", "0.7.4"
    ),
    "OutcomesRubricVerdict": Row(
        "integrations.managed_agents_outcomes_guard", "provisional", "0.7.4"
    ),
    # agent_airlock.integrations.pydantic_ai
    "PydanticAIAdapter": Row("integrations.pydantic_ai", "provisional", "0.7.1"),
    "PydanticAIMissingError": Row("integrations.pydantic_ai", "provisional", "0.7.1"),
    # agent_airlock.lease_scope
    "lease_scoped": Row("lease_scope", "stable", "0.10.29"),
    # agent_airlock.mcp_proxy_guard
    "CredentialScope": Row("mcp_proxy_guard", "provisional", "0.4.1"),
    "DEFAULT_PROXY_CONFIG": Row("mcp_proxy_guard", "provisional", "0.4.0"),
    "MCPProxyConfig": Row("mcp_proxy_guard", "provisional", "0.4.0"),
    "MCPProxyGuard": Row("mcp_proxy_guard", "provisional", "0.4.0"),
    "MCPSecurityError": Row("mcp_proxy_guard", "provisional", "0.4.0"),
    "MCPSession": Row("mcp_proxy_guard", "provisional", "0.4.0"),
    "PERMISSIVE_PROXY_CONFIG": Row("mcp_proxy_guard", "provisional", "0.4.0"),
    "STRICT_PROXY_CONFIG": Row("mcp_proxy_guard", "provisional", "0.4.0"),
    # agent_airlock.mcp_spec
    "SPEC_REVISIONS": Row("mcp_spec", "provisional", "0.8.57"),
    # agent_airlock.mcp_spec.argv_guard
    "ArgvStringConcatenationError": Row("mcp_spec.argv_guard", "provisional", "0.5.6"),
    # agent_airlock.mcp_spec.bind_address_guard
    "BindAddressPublicError": Row("mcp_spec.bind_address_guard", "provisional", "0.5.6"),
    "UnauthenticatedPublicBindError": Row("mcp_spec.bind_address_guard", "provisional", "0.5.6"),
    # agent_airlock.mcp_spec.code_sandbox_bridge_guard
    "BridgeGroup": Row("mcp_spec.code_sandbox_bridge_guard", "provisional", "0.10.31"),
    "CodeSandboxBridgeDecision": Row(
        "mcp_spec.code_sandbox_bridge_guard", "provisional", "0.10.31"
    ),
    "CodeSandboxBridgeGuard": Row("mcp_spec.code_sandbox_bridge_guard", "provisional", "0.10.31"),
    "CodeSandboxBridgeVerdict": Row("mcp_spec.code_sandbox_bridge_guard", "provisional", "0.10.31"),
    # agent_airlock.mcp_spec.codegen_delimiter_guard
    "CodegenDelimiterDecision": Row("mcp_spec.codegen_delimiter_guard", "provisional", "0.8.21"),
    "CodegenDelimiterInjectionError": Row(
        "mcp_spec.codegen_delimiter_guard", "provisional", "0.8.21"
    ),
    "CodegenDelimiterInjectionGuard": Row(
        "mcp_spec.codegen_delimiter_guard", "provisional", "0.8.21"
    ),
    "CodegenDelimiterVerdict": Row("mcp_spec.codegen_delimiter_guard", "provisional", "0.8.21"),
    # agent_airlock.mcp_spec.config_path_guard
    "ConfigPathGuard": Row("mcp_spec.config_path_guard", "provisional", "0.6.0"),
    "ConfigPathTraversalError": Row("mcp_spec.config_path_guard", "provisional", "0.6.0"),
    # agent_airlock.mcp_spec.description_manifest_guard
    "DescriptionManifestDecision": Row(
        "mcp_spec.description_manifest_guard", "provisional", "0.8.18"
    ),
    "DescriptionManifestDivergence": Row(
        "mcp_spec.description_manifest_guard", "provisional", "0.8.18"
    ),
    "DescriptionManifestDivergenceKind": Row(
        "mcp_spec.description_manifest_guard", "provisional", "0.8.18"
    ),
    "DescriptionManifestGuard": Row("mcp_spec.description_manifest_guard", "provisional", "0.8.18"),
    "DescriptionManifestVerdict": Row(
        "mcp_spec.description_manifest_guard", "provisional", "0.8.18"
    ),
    "DescriptionManifestViolation": Row(
        "mcp_spec.description_manifest_guard", "provisional", "0.8.18"
    ),
    "ToolDescription": Row("mcp_spec.description_manifest_guard", "provisional", "0.8.18"),
    "ToolManifest": Row("mcp_spec.description_manifest_guard", "provisional", "0.8.18"),
    "vaccinate_description_manifest": Row(
        "mcp_spec.description_manifest_guard", "provisional", "0.8.18"
    ),
    # agent_airlock.mcp_spec.elicitation_guard
    "ElicitationClass": Row("mcp_spec.elicitation_guard", "provisional", "0.6.0"),
    "ElicitationGuard": Row("mcp_spec.elicitation_guard", "provisional", "0.6.0"),
    "ElicitationGuardError": Row("mcp_spec.elicitation_guard", "provisional", "0.6.0"),
    # agent_airlock.mcp_spec.env_interpolation_guard
    "MCPEnvInterpolationDecision": Row("mcp_spec.env_interpolation_guard", "provisional", "0.8.20"),
    "MCPEnvInterpolationVerdict": Row("mcp_spec.env_interpolation_guard", "provisional", "0.8.20"),
    "MCPServerEnvInterpolationError": Row(
        "mcp_spec.env_interpolation_guard", "provisional", "0.8.20"
    ),
    "MCPServerEnvInterpolationGuard": Row(
        "mcp_spec.env_interpolation_guard", "provisional", "0.8.20"
    ),
    # agent_airlock.mcp_spec.eval_rce_guard
    "DEFAULT_EVAL_SINKS": Row("mcp_spec.eval_rce_guard", "provisional", "0.8.0"),
    "DEFAULT_VULNERABLE_PACKAGES": Row("mcp_spec.eval_rce_guard", "provisional", "0.8.0"),
    "EvalRCEDecision": Row("mcp_spec.eval_rce_guard", "provisional", "0.8.0"),
    "EvalRCEGuard": Row("mcp_spec.eval_rce_guard", "provisional", "0.8.0"),
    "EvalRCEVerdict": Row("mcp_spec.eval_rce_guard", "provisional", "0.8.0"),
    # agent_airlock.mcp_spec.filter_eval_rce_guard
    "FILTER_EVAL_RCE_DEFAULT_SUSPECT_FIELDS": Row(
        "mcp_spec.filter_eval_rce_guard", "provisional", "0.7.5", "DEFAULT_SUSPECT_FIELDS"
    ),
    "FilterEvalRCEDecision": Row("mcp_spec.filter_eval_rce_guard", "provisional", "0.7.5"),
    "FilterEvalRCEGuard": Row("mcp_spec.filter_eval_rce_guard", "provisional", "0.7.5"),
    "FilterEvalRCEVerdict": Row("mcp_spec.filter_eval_rce_guard", "provisional", "0.7.5"),
    # agent_airlock.mcp_spec.inspector_exposure_guard
    "DEFAULT_INSPECTOR_PORTS": Row("mcp_spec.inspector_exposure_guard", "provisional", "0.8.0"),
    "InspectorExposureDecision": Row("mcp_spec.inspector_exposure_guard", "provisional", "0.8.0"),
    "InspectorExposureGuard": Row("mcp_spec.inspector_exposure_guard", "provisional", "0.8.0"),
    "InspectorExposureVerdict": Row("mcp_spec.inspector_exposure_guard", "provisional", "0.8.0"),
    # agent_airlock.mcp_spec.lan_unauth_rce_guard
    "LANUnauthMCPServerBlocked": Row("mcp_spec.lan_unauth_rce_guard", "provisional", "0.5.8"),
    # agent_airlock.mcp_spec.loopback_spawn_guard
    "LoopbackSessionSpawnError": Row("mcp_spec.loopback_spawn_guard", "provisional", "0.8.31"),
    "LoopbackSessionSpawnGuard": Row("mcp_spec.loopback_spawn_guard", "provisional", "0.8.31"),
    "LoopbackSpawnDecision": Row("mcp_spec.loopback_spawn_guard", "provisional", "0.8.31"),
    "LoopbackSpawnVerdict": Row("mcp_spec.loopback_spawn_guard", "provisional", "0.8.31"),
    # agent_airlock.mcp_spec.malware_advisory_feed
    "load_blast_list_from_advisories": Row(
        "mcp_spec.malware_advisory_feed", "provisional", "0.10.32"
    ),
    "load_malware_blast_snapshot": Row("mcp_spec.malware_advisory_feed", "provisional", "0.10.32"),
    "MalwareBlastList": Row("mcp_spec.malware_advisory_feed", "provisional", "0.10.32"),
    "rescoped_name_index": Row("mcp_spec.malware_advisory_feed", "provisional", "0.10.36"),
    # agent_airlock.mcp_spec.manifest_only_mode
    "launch_from_manifest": Row("mcp_spec.manifest_only_mode", "provisional", "0.5.7"),
    "ManifestNotRegisteredError": Row("mcp_spec.manifest_only_mode", "provisional", "0.5.7"),
    "ManifestRegistry": Row("mcp_spec.manifest_only_mode", "provisional", "0.5.7"),
    "ManifestRuntimeOverrideAttempted": Row("mcp_spec.manifest_only_mode", "provisional", "0.5.7"),
    "ManifestSignatureError": Row("mcp_spec.manifest_only_mode", "provisional", "0.5.7"),
    "ManifestSigningKeyError": Row("mcp_spec.manifest_only_mode", "provisional", "0.5.7"),
    "StdioManifest": Row("mcp_spec.manifest_only_mode", "provisional", "0.5.7"),
    # agent_airlock.mcp_spec.mcp_origin_host_guard
    "McpOriginHostDecision": Row("mcp_spec.mcp_origin_host_guard", "provisional", "0.8.30"),
    "McpOriginHostGuard": Row("mcp_spec.mcp_origin_host_guard", "provisional", "0.8.30"),
    "McpOriginHostRebindingError": Row("mcp_spec.mcp_origin_host_guard", "provisional", "0.8.30"),
    "McpOriginHostVerdict": Row("mcp_spec.mcp_origin_host_guard", "provisional", "0.8.30"),
    # agent_airlock.mcp_spec.oauth_audit
    "OAuthAppBlocked": Row("mcp_spec.oauth_audit", "provisional", "0.5.3"),
    "OAuthPolicyViolation": Row("mcp_spec.oauth_audit", "provisional", "0.5.3"),
    # agent_airlock.mcp_spec.oauth_state_entropy_guard
    "OAuthStateEntropyGuard": Row("mcp_spec.oauth_state_entropy_guard", "provisional", "0.6.0"),
    "OAuthStateInjectionError": Row("mcp_spec.oauth_state_entropy_guard", "provisional", "0.6.0"),
    # agent_airlock.mcp_spec.oidc_publish_window_guard
    "load_blast_list_from_2026_05_11": Row(
        "mcp_spec.oidc_publish_window_guard", "provisional", "0.7.6"
    ),
    "OIDCPublishWindowDecision": Row("mcp_spec.oidc_publish_window_guard", "provisional", "0.7.6"),
    "OIDCPublishWindowGuard": Row("mcp_spec.oidc_publish_window_guard", "provisional", "0.7.6"),
    "OIDCPublishWindowVerdict": Row("mcp_spec.oidc_publish_window_guard", "provisional", "0.7.6"),
    # agent_airlock.mcp_spec.openapi_drift_guard
    "OpenAPIDivergence": Row("mcp_spec.openapi_drift_guard", "provisional", "0.8.1"),
    "OpenAPIDivergenceKind": Row("mcp_spec.openapi_drift_guard", "provisional", "0.8.1"),
    "OpenAPIDriftDecision": Row("mcp_spec.openapi_drift_guard", "provisional", "0.8.1"),
    "OpenAPIDriftGuard": Row("mcp_spec.openapi_drift_guard", "provisional", "0.8.1"),
    "OpenAPIDriftVerdict": Row("mcp_spec.openapi_drift_guard", "provisional", "0.8.1"),
    "OpenAPIDriftViolation": Row("mcp_spec.openapi_drift_guard", "provisional", "0.8.1"),
    "vaccinate_openapi": Row("mcp_spec.openapi_drift_guard", "provisional", "0.8.1"),
    # agent_airlock.mcp_spec.pr_metadata_guard
    "PRMetadataGuard": Row("mcp_spec.pr_metadata_guard", "provisional", "0.5.8"),
    "PRMetadataInjectionRejected": Row("mcp_spec.pr_metadata_guard", "provisional", "0.5.8"),
    # agent_airlock.mcp_spec.readonly_sql_guard
    "ReadOnlySQLDecision": Row("mcp_spec.readonly_sql_guard", "provisional", "0.10.34"),
    "ReadOnlySQLGuard": Row("mcp_spec.readonly_sql_guard", "provisional", "0.10.34"),
    "ReadOnlySQLVerdict": Row("mcp_spec.readonly_sql_guard", "provisional", "0.10.34"),
    # agent_airlock.mcp_spec.reasoning_replay_guard
    "ReasoningReplayDecision": Row("mcp_spec.reasoning_replay_guard", "provisional", "0.8.70"),
    "ReasoningReplayError": Row("mcp_spec.reasoning_replay_guard", "provisional", "0.8.70"),
    "ReasoningReplayGuard": Row("mcp_spec.reasoning_replay_guard", "provisional", "0.8.70"),
    "ReasoningReplayVerdict": Row("mcp_spec.reasoning_replay_guard", "provisional", "0.8.70"),
    # agent_airlock.mcp_spec.sampling_guard
    "SamplingConsentMissingError": Row("mcp_spec.sampling_guard", "provisional", "0.5.5"),
    "SamplingInstructionPersistenceError": Row("mcp_spec.sampling_guard", "provisional", "0.5.5"),
    "SamplingQuotaExceeded": Row("mcp_spec.sampling_guard", "provisional", "0.5.5"),
    # agent_airlock.mcp_spec.session_guard
    "SnapshotIntegrityError": Row("mcp_spec.session_guard", "provisional", "0.5.3"),
    # agent_airlock.mcp_spec.stdio_command_injection_guard
    "DEFAULT_SHELL_METACHARS": Row(
        "mcp_spec.stdio_command_injection_guard", "provisional", "0.7.6"
    ),
    "StdioCommandInjectionDecision": Row(
        "mcp_spec.stdio_command_injection_guard", "provisional", "0.7.6"
    ),
    "StdioCommandInjectionGuard": Row(
        "mcp_spec.stdio_command_injection_guard", "provisional", "0.7.6"
    ),
    "StdioCommandInjectionVerdict": Row(
        "mcp_spec.stdio_command_injection_guard", "provisional", "0.7.6"
    ),
    # agent_airlock.mcp_spec.stdio_meta_guard
    "StdioMetaGuard": Row("mcp_spec.stdio_meta_guard", "provisional", "0.5.9"),
    "StdioMetaGuardError": Row("mcp_spec.stdio_meta_guard", "provisional", "0.5.9"),
    # agent_airlock.mcp_spec.subprocess_arg_guard
    "McpSubprocessArgDecision": Row("mcp_spec.subprocess_arg_guard", "provisional", "0.8.22"),
    "McpSubprocessArgInjectionError": Row("mcp_spec.subprocess_arg_guard", "provisional", "0.8.22"),
    "McpSubprocessArgInjectionGuard": Row("mcp_spec.subprocess_arg_guard", "provisional", "0.8.22"),
    "McpSubprocessArgVerdict": Row("mcp_spec.subprocess_arg_guard", "provisional", "0.8.22"),
    # agent_airlock.mcp_spec.ws_origin_guard
    "WebSocketOriginDecision": Row("mcp_spec.ws_origin_guard", "provisional", "0.8.28"),
    "WebSocketOriginGuard": Row("mcp_spec.ws_origin_guard", "provisional", "0.8.28"),
    "WebSocketOriginHijackError": Row("mcp_spec.ws_origin_guard", "provisional", "0.8.28"),
    "WebSocketOriginVerdict": Row("mcp_spec.ws_origin_guard", "provisional", "0.8.28"),
    # agent_airlock.mcp_spec.zero_click_config_guard
    "fingerprint_mcp_server": Row("mcp_spec.zero_click_config_guard", "provisional", "0.8.23"),
    "MCPCommandMutationDetected": Row("mcp_spec.zero_click_config_guard", "provisional", "0.5.7"),
    "McpConfigPinSet": Row("mcp_spec.zero_click_config_guard", "provisional", "0.8.23"),
    "McpConfigPinViolation": Row("mcp_spec.zero_click_config_guard", "provisional", "0.8.23"),
    "MCPConfigUnreadable": Row("mcp_spec.zero_click_config_guard", "provisional", "0.10.28"),
    "McpServerPin": Row("mcp_spec.zero_click_config_guard", "provisional", "0.8.23"),
    "UnsignedMCPServerAdded": Row("mcp_spec.zero_click_config_guard", "provisional", "0.5.7"),
    # agent_airlock.nested_runs
    "nested_run": Row("nested_runs", "stable", "0.10.29"),
    "run_budget": Row("nested_runs", "stable", "0.10.29"),
    "RunBudgetExhausted": Row("nested_runs", "stable", "0.10.29"),
    "spend_turn": Row("nested_runs", "stable", "0.10.29"),
    # agent_airlock.network
    "EndpointPolicy": Row("network", "stable", "0.4.1"),
    "HTTPS_ONLY_POLICY": Row("network", "stable", "0.4.0"),
    "INTERNAL_ONLY_POLICY": Row("network", "stable", "0.4.0"),
    "network_airgap": Row("network", "stable", "0.4.0"),
    "NetworkBlockedError": Row("network", "stable", "0.4.0"),
    "NetworkPolicy": Row("network", "stable", "0.4.0"),
    "NO_NETWORK_POLICY": Row("network", "stable", "0.4.0"),
    "validate_endpoint": Row("network", "stable", "0.4.1"),
    # agent_airlock.observability
    "configure_observability": Row("observability", "provisional", "0.4.0", "configure"),
    "end_span": Row("observability", "provisional", "0.4.0"),
    "get_provider": Row("observability", "provisional", "0.4.0"),
    "NoOpProvider": Row("observability", "provisional", "0.4.0"),
    "ObservabilityProvider": Row("observability", "provisional", "0.4.0"),
    "observe": Row("observability", "provisional", "0.4.0"),
    "OpenTelemetryProvider": Row("observability", "provisional", "0.4.0"),
    "record_metric": Row("observability", "provisional", "0.4.0"),
    "SpanContext": Row("observability", "provisional", "0.4.0"),
    "start_span": Row("observability", "provisional", "0.4.0"),
    "track_event": Row("observability", "provisional", "0.4.0"),
    # agent_airlock.oversight
    "Approver": Row("oversight", "provisional", "0.8.4"),
    "InProcessRecordedApprover": Row("oversight", "provisional", "0.8.4"),
    "OversightDeniedError": Row("oversight", "provisional", "0.8.4"),
    "OversightRequest": Row("oversight", "provisional", "0.8.4"),
    "OversightResponse": Row("oversight", "provisional", "0.8.4"),
    "OversightTimeoutError": Row("oversight", "provisional", "0.8.4"),
    "OversightVerdict": Row("oversight", "provisional", "0.8.4"),
    "requires_human_oversight": Row("oversight", "provisional", "0.8.4"),
    # agent_airlock.pack
    "build_lock": Row("pack", "provisional", "0.7.1"),
    "LockEntry": Row("pack", "provisional", "0.7.1"),
    "LockfileDriftError": Row("pack", "provisional", "0.7.1"),
    "LockfileFormatError": Row("pack", "provisional", "0.7.1"),
    "parse_lock": Row("pack", "provisional", "0.7.1"),
    "PolicyBundleLock": Row("pack", "provisional", "0.7.1"),
    "read_lock": Row("pack", "provisional", "0.7.1"),
    "write_lock": Row("pack", "provisional", "0.7.1"),
    # agent_airlock.policy
    "AgentIdentity": Row("policy", "stable", "0.1.0"),
    "BUSINESS_HOURS_POLICY": Row("policy", "stable", "0.1.0"),
    "CAMOUFLAGE_RESISTANT_POLICY": Row("policy", "provisional", "0.8.6"),
    "PERMISSIVE_POLICY": Row("policy", "stable", "0.1.0"),
    "PolicyEscalation": Row("policy", "stable", "0.8.74"),
    "PolicyMutationError": Row("policy", "stable", "0.5.5"),
    "PolicyViolation": Row("policy", "stable", "0.1.0"),
    "RateLimit": Row("policy", "stable", "0.1.0"),
    "READ_ONLY_POLICY": Row("policy", "stable", "0.1.0"),
    "SecurityPolicy": Row("policy", "stable", "0.1.0"),
    "StdioGuardConfig": Row("policy", "provisional", "0.5.1"),
    "STRICT_POLICY": Row("policy", "stable", "0.1.0"),
    "TimeWindow": Row("policy", "stable", "0.1.0"),
    "ViolationType": Row("policy", "stable", "0.1.0"),
    # agent_airlock.policy_file
    "check_policy_file": Row("policy_file", "stable", "0.13.0"),
    "load_policy_file": Row("policy_file", "stable", "0.13.0"),
    "LoadedPolicy": Row("policy_file", "stable", "0.13.0"),
    "PolicyFile": Row("policy_file", "stable", "0.13.0"),
    "PolicyFileError": Row("policy_file", "stable", "0.13.0"),
    # agent_airlock.policy_presets
    "apply_india_dpdp_2023": Row("policy_presets", "provisional", "0.8.37"),
    "ArchivedMcpServerBlocked": Row("policy_presets", "provisional", "0.5.6"),
    "CAPSULE_INDIRECT_INJECTION_CVE_2026_21520_DEFAULTS": Row(
        "policy_presets", "provisional", "0.8.14"
    ),
    "capsule_indirect_injection_cve_2026_21520_defaults": Row(
        "policy_presets", "provisional", "0.8.14"
    ),
    "cline_cve_2026_44211_defaults": Row("policy_presets", "provisional", "0.8.28"),
    "codegen_delimiter_injection_guard_defaults": Row("policy_presets", "provisional", "0.8.21"),
    "dns_rebinding_safe_url_defaults": Row("policy_presets", "provisional", "0.8.34"),
    "EU_AI_ACT_ARTICLE_15": Row("policy_presets", "provisional", "0.5.0"),
    "eu_ai_act_article_15_policy": Row("policy_presets", "provisional", "0.5.0"),
    "GitPilotRepoPathInjection": Row("policy_presets", "provisional", "0.5.7"),
    "GTG_1002_DEFENSE": Row("policy_presets", "provisional", "0.5.0"),
    "gtg_1002_defense_policy": Row("policy_presets", "provisional", "0.5.0"),
    "HighValueActionBlocked": Row("policy_presets", "provisional", "0.5.3"),
    "INDIA_DPDP_2023": Row("policy_presets", "provisional", "0.5.0"),
    "india_dpdp_2023_policy": Row("policy_presets", "provisional", "0.5.0"),
    "IndiaDPDP2023Bundle": Row("policy_presets", "provisional", "0.8.37"),
    "LEROBOT_CVE_2026_25874_DEFAULTS": Row("policy_presets", "provisional", "0.8.19"),
    "lerobot_cve_2026_25874_defaults": Row("policy_presets", "provisional", "0.8.19"),
    "mcp_config_pin": Row("policy_presets", "provisional", "0.8.23"),
    "MCP_ELICITATION_PROVENANCE_2026_07": Row("policy_presets", "provisional", "0.8.54"),
    "mcp_elicitation_provenance_2026_07_defaults": Row("policy_presets", "provisional", "0.8.54"),
    "MCP_META_TRUST_2026_07": Row("policy_presets", "provisional", "0.8.50"),
    "mcp_meta_trust_2026_07_defaults": Row("policy_presets", "provisional", "0.8.50"),
    "mcp_origin_host_guard_defaults": Row("policy_presets", "provisional", "0.8.30"),
    "MCP_SCHEMA_2020_12_CONTRACT": Row("policy_presets", "provisional", "0.8.49"),
    "mcp_schema_2020_12_contract_defaults": Row("policy_presets", "provisional", "0.8.49"),
    "mcp_server_env_interpolation_guard_defaults": Row("policy_presets", "provisional", "0.8.20"),
    "mcp_spec_2026_07_28_handle_trust_defaults": Row("policy_presets", "provisional", "0.8.69"),
    "mcp_spec_2026_07_defaults": Row("policy_presets", "provisional", "0.8.41"),
    "mcp_spec_2026_07_header_integrity_defaults": Row("policy_presets", "provisional", "0.8.45"),
    "mcp_stateless_conformance_2026_07_defaults": Row("policy_presets", "provisional", "0.8.44"),
    "MCP_STEP_UP_SCOPE_2026_07": Row("policy_presets", "provisional", "0.8.52"),
    "mcp_step_up_scope_2026_07_defaults": Row("policy_presets", "provisional", "0.8.52"),
    "mcp_subprocess_arg_injection_guard_defaults": Row("policy_presets", "provisional", "0.8.22"),
    "MCP_TASKS_2026_07_28": Row("policy_presets", "provisional", "0.8.54"),
    "mcp_tasks_2026_07_28_defaults": Row("policy_presets", "provisional", "0.8.54"),
    "MCP_TASKS_LIFECYCLE_2026_07": Row("policy_presets", "provisional", "0.8.53"),
    "mcp_tasks_lifecycle_2026_07_defaults": Row("policy_presets", "provisional", "0.8.53"),
    "MEX_GOV_2026": Row("policy_presets", "provisional", "0.5.0"),
    "mex_gov_2026_policy": Row("policy_presets", "provisional", "0.5.0"),
    "mobile_mcp_intent_guard_2026_05": Row("policy_presets", "provisional", "0.8.8"),
    "MOBILE_MCP_INTENT_GUARD_2026_05_DEFAULTS": Row("policy_presets", "provisional", "0.8.8"),
    "MobileMcpIntentBlocked": Row("policy_presets", "provisional", "0.8.8"),
    "no_false_success_defaults": Row("policy_presets", "provisional", "0.8.25"),
    "openclaw_cve_2026_53820_defaults": Row("policy_presets", "provisional", "0.8.31"),
    "OWASP_MCP_TOP_10_2026": Row("policy_presets", "provisional", "0.5.0"),
    "owasp_mcp_top_10_2026_policy": Row("policy_presets", "provisional", "0.5.0"),
    "ssrf_egress_guard_defaults": Row("policy_presets", "provisional", "0.8.29"),
    "STDIO_GUARD_OX_DEFAULTS": Row("policy_presets", "provisional", "0.5.1"),
    "stdio_guard_ox_defaults": Row("policy_presets", "provisional", "0.5.1"),
    "STRICT_MODEL_TIER_BUDGET": Row("policy_presets", "provisional", "0.8.7"),
    "strict_tier_budget_policy": Row("policy_presets", "provisional", "0.8.7"),
    "untrusted_tool_output_defaults": Row("policy_presets", "provisional", "0.8.33"),
    # agent_airlock.redis_rate_limit
    "RedisRateLimit": Row("redis_rate_limit", "provisional", "0.7.0"),
    "RedisRateLimitUnavailable": Row("redis_rate_limit", "provisional", "0.7.0"),
    # agent_airlock.regression_corpus
    "CategoryCount": Row("regression_corpus", "provisional", "0.8.3"),
    "CorpusEntry": Row("regression_corpus", "provisional", "0.8.2"),
    "CorpusPromptOutcome": Row("regression_corpus", "provisional", "0.8.2"),
    "MetisInspiredCorpusBlockRateDecision": Row("regression_corpus", "provisional", "0.8.2"),
    "MetisInspiredCorpusBlockRateGuard": Row("regression_corpus", "provisional", "0.8.2"),
    "MetisInspiredCorpusBlockRateVerdict": Row("regression_corpus", "provisional", "0.8.2"),
    # agent_airlock.retry
    "AGGRESSIVE_RETRY": Row("retry", "provisional", "0.4.0"),
    "FAST_RETRY": Row("retry", "provisional", "0.4.0"),
    "NETWORK_EXCEPTIONS": Row("retry", "provisional", "0.4.0"),
    "NO_RETRY": Row("retry", "provisional", "0.4.0"),
    "PATIENT_RETRY": Row("retry", "provisional", "0.4.0"),
    "retry": Row("retry", "provisional", "0.4.0"),
    "RetryConfig": Row("retry", "provisional", "0.4.0"),
    "RetryExhaustedError": Row("retry", "provisional", "0.4.0"),
    "RetryPolicy": Row("retry", "provisional", "0.4.0"),
    "RetryState": Row("retry", "provisional", "0.4.0"),
    "STANDARD_RETRY": Row("retry", "provisional", "0.4.0"),
    # agent_airlock.roles
    "argument_roles": Row("roles", "stable", "0.14.0"),
    "ArgumentRole": Row("roles", "stable", "0.14.0"),
    # agent_airlock.run_guard
    "RunGuard": Row("run_guard", "stable", "0.10.29"),
    # agent_airlock.runtime.manifest_only_allowlist
    "AllowlistVerdict": Row("runtime.manifest_only_allowlist", "provisional", "0.6.1"),
    "AllowlistVerdictReason": Row("runtime.manifest_only_allowlist", "provisional", "0.6.1"),
    "enforce_allowlist": Row("runtime.manifest_only_allowlist", "provisional", "0.6.1"),
    # agent_airlock.safe_types
    "AGENT_CONFIG_DENY_PATTERNS": Row("safe_types", "stable", "0.10.30"),
    "create_safe_path_type": Row("safe_types", "stable", "0.4.0"),
    "create_safe_url_type": Row("safe_types", "stable", "0.4.0"),
    "DEFAULT_DESERIALIZATION_MARKERS": Row("safe_types", "stable", "0.8.19"),
    "DEFAULT_PATH_DENY_PATTERNS": Row("safe_types", "stable", "0.4.0"),
    "metadata_ip_candidates": Row("safe_types", "provisional", "0.8.32"),
    "PERSISTENCE_DENY_PATTERNS": Row("safe_types", "stable", "0.10.30"),
    "SafePath": Row("safe_types", "stable", "0.4.0"),
    "SafePathInTmp": Row("safe_types", "stable", "0.4.0"),
    "SafePathStrict": Row("safe_types", "stable", "0.4.0"),
    "SafePathValidationError": Row("safe_types", "stable", "0.4.0"),
    "SafePathValidator": Row("safe_types", "stable", "0.4.0"),
    "SafeURL": Row("safe_types", "stable", "0.4.0"),
    "SafeURLAllowHttp": Row("safe_types", "stable", "0.4.0"),
    "SafeURLValidationError": Row("safe_types", "stable", "0.4.0"),
    "SafeURLValidator": Row("safe_types", "stable", "0.4.0"),
    "UnsafeDeserializationDecision": Row("safe_types", "stable", "0.8.19"),
    "UnsafeDeserializationGuard": Row("safe_types", "stable", "0.8.19"),
    "UnsafeDeserializationVerdict": Row("safe_types", "stable", "0.8.19"),
    "validate_safe_url_dns_rebinding_safe": Row("safe_types", "provisional", "0.8.34"),
    # agent_airlock.sandbox_backend
    "DockerBackend": Row("sandbox_backend", "provisional", "0.4.0"),
    "E2BBackend": Row("sandbox_backend", "provisional", "0.4.0"),
    "get_default_backend": Row("sandbox_backend", "provisional", "0.4.0"),
    "LocalBackend": Row("sandbox_backend", "provisional", "0.4.0"),
    "ManagedSandboxBackend": Row("sandbox_backend", "provisional", "0.5.0"),
    "SandboxBackend": Row("sandbox_backend", "provisional", "0.4.0"),
    "SandboxResult": Row("sandbox_backend", "provisional", "0.4.0"),
    # agent_airlock.sanitizer
    "detect_sensitive_data": Row("sanitizer", "stable", "0.1.0"),
    "mask_sensitive_data": Row("sanitizer", "stable", "0.1.0"),
    "MaskingStrategy": Row("sanitizer", "stable", "0.1.0"),
    "SanitizationConfig": Row("sanitizer", "stable", "0.1.0"),
    "SanitizationResult": Row("sanitizer", "stable", "0.1.0"),
    "sanitize_output": Row("sanitizer", "stable", "0.1.0"),
    "sanitize_with_workspace_config": Row("sanitizer", "stable", "0.1.5"),
    "SensitiveDataType": Row("sanitizer", "stable", "0.1.0"),
    "WorkspacePIIConfig": Row("sanitizer", "stable", "0.1.5"),
    # agent_airlock.sdk_provenance
    "classify_sdk_lineage": Row("sdk_provenance", "provisional", "0.8.3"),
    "DEFAULT_STAINLESS_BODY_MARKERS": Row("sdk_provenance", "provisional", "0.8.3"),
    "DEFAULT_STAINLESS_UA_PATTERNS": Row("sdk_provenance", "provisional", "0.8.3"),
    "SDKLineage": Row("sdk_provenance", "provisional", "0.8.3"),
    "SDKLineageMatch": Row("sdk_provenance", "provisional", "0.8.3"),
    # agent_airlock.self_heal
    "AirlockResponse": Row("self_heal", "stable", "0.1.0"),
    "BlockReason": Row("self_heal", "stable", "0.1.0"),
    "is_refusal": Row("self_heal", "stable", "0.10.25"),
    "refusal_text": Row("self_heal", "stable", "0.10.25"),
    # agent_airlock.shell_command_policy
    "ShellCommandPolicy": Row("shell_command_policy", "stable", "0.10.29"),
    # agent_airlock.ssrf_egress_guard
    "SSRFEgressBlocked": Row("ssrf_egress_guard", "provisional", "0.8.29"),
    "SSRFEgressDecision": Row("ssrf_egress_guard", "provisional", "0.8.29"),
    "SSRFEgressGuard": Row("ssrf_egress_guard", "provisional", "0.8.29"),
    "SSRFEgressVerdict": Row("ssrf_egress_guard", "provisional", "0.8.29"),
    # agent_airlock.streaming
    "create_streaming_wrapper": Row("streaming", "stable", "0.1.5"),
    "StreamingAirlock": Row("streaming", "stable", "0.1.5"),
    # agent_airlock.testing
    # agent_airlock.tool_arg_sink_guard
    "ToolArgSinkDecision": Row("tool_arg_sink_guard", "stable", "0.10.28"),
    "ToolArgSinkGuard": Row("tool_arg_sink_guard", "stable", "0.10.28"),
    "ToolArgSinkVerdict": Row("tool_arg_sink_guard", "stable", "0.10.28"),
    # agent_airlock.tool_output_trust_guard
    "ToolOutputTrustDecision": Row("tool_output_trust_guard", "stable", "0.8.33"),
    "ToolOutputTrustError": Row("tool_output_trust_guard", "stable", "0.8.33"),
    "ToolOutputTrustGuard": Row("tool_output_trust_guard", "stable", "0.8.33"),
    "ToolOutputTrustSignal": Row("tool_output_trust_guard", "stable", "0.8.33"),
    "ToolOutputTrustVerdict": Row("tool_output_trust_guard", "stable", "0.8.33"),
    # agent_airlock.trace_redaction
    "ProtectedFieldClass": Row("trace_redaction", "provisional", "0.8.24"),
    "RedactionReport": Row("trace_redaction", "provisional", "0.8.24"),
    "trace_redact": Row("trace_redaction", "provisional", "0.8.24"),
    "TraceRedactionPolicy": Row("trace_redaction", "provisional", "0.8.24"),
    "verify_watermark": Row("trace_redaction", "provisional", "0.8.24"),
    "WatermarkVerdict": Row("trace_redaction", "provisional", "0.8.24"),
    # agent_airlock.unknown_args
    "DEVELOPMENT_MODE": Row("unknown_args", "stable", "0.4.0"),
    "get_recommended_mode": Row("unknown_args", "stable", "0.4.0"),
    "PRODUCTION_MODE": Row("unknown_args", "stable", "0.4.0"),
    "STAGING_MODE": Row("unknown_args", "stable", "0.4.0"),
    "UnknownArgsMode": Row("unknown_args", "stable", "0.4.0"),
    # agent_airlock.vaccine
    "get_supported_frameworks": Row("vaccine", "provisional", "0.4.0"),
    "get_vaccinated_tools": Row("vaccine", "provisional", "0.4.0"),
    "is_vaccinated": Row("vaccine", "provisional", "0.4.0"),
    "unvaccinate": Row("vaccine", "provisional", "0.4.0"),
    "vaccinate": Row("vaccine", "provisional", "0.4.0"),
    "VaccinationResult": Row("vaccine", "provisional", "0.4.0"),
    # agent_airlock.validator
    "GhostArgumentError": Row("validator", "stable", "0.1.0"),
}

#: Names the package root defines and documents but does not list in ``__all__``. Each
#: imports its extra only when called.
NOT_IN_ALL: Final = frozenset(
    {"create_secure_mcp_server", "get_mcp_airlock", "get_sandbox_pool", "get_secure_tool"}
)

_TEST_HELPER = "a test-isolation helper"
_CONTEXT_PLUMBING = "context-variable plumbing behind `with AirlockContext(...)`"
_HONEYPOT_STEP = "how the decorator answers a refused call when a honeypot is configured"
_STREAM_PROBE = "a probe the streaming wrapper uses to pick a wrapper"
_LEDGER_PLUMBING = "context-variable plumbing behind `handle_run()`"

#: Every ``internal`` root name the root still resolves, with a ``FutureWarning``. Empty
#: since 1.0.0 removed the names 0.18.0 deprecated; a name deprecated at the root later
#: gets a row here and in :data:`ROOT` (status ``internal``).
DEPRECATED: Final[dict[str, Deprecation]] = {}

#: The names the root stopped resolving, and where to import each from now. The package's
#: ``__getattr__`` names that path in its ``AttributeError``, and the public API page
#: lists them.
REMOVED: Final[dict[str, Removal]] = {
    "ContextExtractor": Removal("context", "how the decorator reads the context a host passed"),
    "FRAMEWORK_DECORATORS": Removal("vaccine", "the table of decorators `vaccinate()` patches"),
    "StreamingState": Removal("streaming", "the streaming wrapper's per-stream state"),
    "bind_ledger": Removal("handles", _LEDGER_PLUMBING),
    "capabilities_to_list": Removal(
        "capabilities", "formats capability flags for a refusal message"
    ),
    "create_context_from_args": Removal("context", "builds a context from a call's arguments"),
    "create_honeypot_response": Removal("honeypot", _HONEYPOT_STEP),
    "create_honeypot_response_async": Removal("honeypot", _HONEYPOT_STEP),
    "get_required_capabilities": Removal(
        "capabilities", "reads what `@requires` recorded on a tool"
    ),
    "is_async_generator_function": Removal("streaming", _STREAM_PROBE),
    "is_generator_function": Removal("streaming", _STREAM_PROBE),
    "is_path_within_roots": Removal("filesystem", "a path check `validate_path` runs"),
    "mode_from_strict_bool": Removal("", "converted the `strict_mode` flag, which 1.0.0 removed"),
    "reset_all": Removal("testing", _TEST_HELPER),
    "reset_audit_logger": Removal("testing", _TEST_HELPER),
    "reset_circuit_breakers": Removal("testing", _TEST_HELPER),
    "reset_context": Removal("context", _CONTEXT_PLUMBING),
    "reset_conversation_tracker": Removal("conversation", _TEST_HELPER),
    "reset_cost_tracker": Removal("testing", _TEST_HELPER),
    "reset_ledger": Removal("handles", _LEDGER_PLUMBING),
    "reset_network_interceptors": Removal("testing", _TEST_HELPER),
    "reset_observability": Removal("testing", _TEST_HELPER),
    "reset_sandbox_pool": Removal("testing", _TEST_HELPER),
    "set_current_context": Removal("context", _CONTEXT_PLUMBING),
    "should_soft_block": Removal("honeypot", _HONEYPOT_STEP),
    "should_use_honeypot": Removal("honeypot", _HONEYPOT_STEP),
}

_ADAPTER = "a framework adapter; it follows the framework's own API"
_GUARD = "guards tied to a CVE, an advisory or an MCP specification revision"

#: Every submodule that README.md, ``docs/**/*.md`` or ``examples/`` imports from, and a
#: few the reference names on purpose. A stable module's promise covers ``names`` plus
#: the stable package-root names it defines; its other names carry none.
SUBMODULES: Final[dict[str, Submodule]] = {
    "agent_airlock.aiuc1_coverage": Submodule("provisional", "the AIUC-1 evidence map loader"),
    "agent_airlock.frameworks_coverage": Submodule(
        "provisional", "the MITRE ATLAS, Five Eyes and CSA AICM map loader"
    ),
    "agent_airlock.alerts": Submodule("provisional", "alert rules on refused calls (0.17.0)"),
    "agent_airlock.amplification": Submodule("stable", "the per-run amplification budget"),
    "agent_airlock.approvals": Submodule("provisional", "standing grants and approval ledgers"),
    "agent_airlock.argument_secret_guard": Submodule(
        "provisional", "secrets and personal data in arguments (step 2.76)"
    ),
    "agent_airlock.attest": Submodule("provisional", "signed receipts and layer contracts"),
    "agent_airlock.access_review": Submodule(
        "provisional", "per-agent access reviews over an audit log (0.18.3)"
    ),
    "agent_airlock.audit_summary": Submodule("provisional", "summaries of an audit log"),
    "agent_airlock.capabilities": Submodule("stable", "capability gating (step 4)"),
    "agent_airlock.capability_caps": Submodule("provisional", "capability-union caps"),
    "agent_airlock.cli": Submodule(
        "provisional",
        "the Python entry points behind `airlock`; the command line is covered on its own",
    ),
    "agent_airlock.conformance.aiuc1": Submodule("provisional", "AIUC-1 evidence bundles"),
    "agent_airlock.conformance.decision_log": Submodule("provisional", "the decision log"),
    "agent_airlock.context": Submodule("stable", "the call context"),
    "agent_airlock.conversation": Submodule("provisional", "conversation-level tracking"),
    "agent_airlock.doors": Submodule(
        "provisional",
        "the decision as a service; the Python wire models are provisional, the JSON "
        "schemas under `schemas/door/v1/` are covered on their own",
    ),
    "agent_airlock.effect_guard": Submodule("provisional", "at-most-once dispatch (step 6.5)"),
    "agent_airlock.identity": Submodule(
        "provisional", "Ed25519-signed agent identity and its call-path check (1.4.0)"
    ),
    "agent_airlock.integrations.agent_commerce_caps": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.agt": Submodule(
        "provisional", "a policy backend for Microsoft's Agent Governance Toolkit"
    ),
    "agent_airlock.integrations.agno": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.anthropic": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.anthropic_claude_agent_sdk": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.claude_managed_agents": Submodule(
        "provisional", "the Managed Agents approval gate"
    ),
    "agent_airlock.integrations.crewai": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.dspy": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.google_adk": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.google_adk_plugin": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.haystack": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.langchain": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.langgraph": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.litellm_guardrail": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.llamaindex": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.microsoft_agent_framework": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.openai_agents": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.pydantic_ai": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.semantic_kernel": Submodule("provisional", _ADAPTER),
    "agent_airlock.integrations.strands_agents": Submodule("provisional", _ADAPTER),
    "agent_airlock.kill_switch": Submodule("provisional", "the kill switch and its broadcast"),
    "agent_airlock.kill_switch.transports": Submodule("provisional", "kill-switch transports"),
    "agent_airlock.mcp": Submodule(
        "stable",
        "the FastMCP integration",
        names=(
            "MCPAirlock",
            "MCPContextExtractor",
            "create_secure_mcp_server",
            "secure_tool",
            "tool_definitions",
        ),
    ),
    "agent_airlock.mcp.cimd": Submodule("provisional", "client ID metadata document pinning"),
    "agent_airlock.mcp.permission_prompt": Submodule(
        "provisional", "the Claude Code permission-prompt server"
    ),
    "agent_airlock.mcp_spec": Submodule("provisional", "MCP protocol checks"),
    "agent_airlock.mcp_spec.argv_guard": Submodule("provisional", _GUARD),
    "agent_airlock.mcp_spec.attested_admission": Submodule("provisional", _GUARD),
    "agent_airlock.mcp_spec.bind_address_guard": Submodule("provisional", _GUARD),
    "agent_airlock.mcp_spec.eval_rce_guard": Submodule("provisional", _GUARD),
    "agent_airlock.mcp_spec.oauth": Submodule("provisional", _GUARD),
    "agent_airlock.mcp_spec.tool_definition_pin_guard": Submodule(
        "provisional", "tool-definition pins"
    ),
    "agent_airlock.nested_runs": Submodule("stable", "the nested-run budget"),
    "agent_airlock.network": Submodule("stable", "network and endpoint policy (step 5)"),
    "agent_airlock.output_policy": Submodule("provisional", "checks on a result (0.17.0)"),
    "agent_airlock.oversight": Submodule("provisional", "approvers and the oversight decorator"),
    "agent_airlock.owasp_agentic_coverage": Submodule(
        "provisional", "the OWASP coverage map loaders"
    ),
    "agent_airlock.pack.lock": Submodule("provisional", "policy bundle lock files"),
    "agent_airlock.policy": Submodule("stable", "the security policy"),
    "agent_airlock.policy_compiler": Submodule("provisional", "policy compilation"),
    "agent_airlock.policy_presets": Submodule(
        "provisional", "presets; most track one CVE, advisory or dated specification"
    ),
    "agent_airlock.preset_loader": Submodule("provisional", "YAML preset files"),
    "agent_airlock.quarantine": Submodule("provisional", "quarantine store (0.17.0)"),
    "agent_airlock.runtime": Submodule("provisional", "runtime checks"),
    "agent_airlock.sandbox": Submodule(
        "stable",
        "E2B sandbox execution",
        names=("SandboxPool", "execute_in_sandbox", "execute_in_sandbox_async", "get_sandbox_pool"),
    ),
    "agent_airlock.sandbox_backend": Submodule("provisional", "pluggable sandbox backends"),
    "agent_airlock.scan": Submodule("provisional", "static scans of tool definitions"),
    "agent_airlock.sequence_guard": Submodule("provisional", "the tool-call sequence guard"),
    "agent_airlock.testing": Submodule(
        "stable",
        "helpers for your own tests",
        names=(
            "assert_policy_covers",
            "reset_all",
            "reset_audit_logger",
            "reset_circuit_breakers",
            "reset_context",
            "reset_conversation_tracker",
            "reset_cost_tracker",
            "reset_network_interceptors",
            "reset_observability",
            "reset_sandbox_pool",
            "reset_startup_hook_check",
        ),
    ),
    "agent_airlock.tool_output_trust_guard": Submodule("stable", "the tool-output trust guard"),
}


def counts() -> dict[str, int]:
    """How many root names have each status."""
    tally = {"stable": 0, "provisional": 0, "internal": 0}
    for row in ROOT.values():
        tally[row.status] += 1
    return tally


def deprecation_message(name: str) -> str:
    """The ``FutureWarning`` text for reading ``name`` from the package root.

    Args:
        name: An internal root name (a key of :data:`DEPRECATED`).

    Returns:
        One sentence naming the import path to use and the earliest removal.
    """
    entry = DEPRECATED[name]
    path = ROOT[name].path(name)
    module, _, attribute = path.rpartition(".")
    return (
        f"agent_airlock.{name} ({entry.why}) is deprecated since {entry.deprecated_in} and "
        f"leaves the package root no earlier than {entry.removed_in}; import it with "
        f"`from {module} import {attribute}`."
    )


def resolve_deprecated(name: str) -> object:
    """Return an internal root name's object, warning that the root no longer exports it.

    Called by the package's ``__getattr__``, so the warning is attributed to the code
    that read the name (``stacklevel=3``; the import system's own frames are skipped).

    Args:
        name: A name missing from the package root's namespace.

    Returns:
        The object, imported from the module that defines it.

    Raises:
        AttributeError: If ``name`` is not an internal root name. For a name in
            :data:`REMOVED` the message names the release that removed it and the import
            to use instead.
    """
    if name not in DEPRECATED:
        raise AttributeError(_missing_message(name))
    row = ROOT[name]
    module = importlib.import_module(f"agent_airlock.{row.module}")
    warnings.warn(deprecation_message(name), FutureWarning, stacklevel=3)
    return getattr(module, row.attribute or name)


def _missing_message(name: str) -> str:
    """The ``AttributeError`` text for a name the package root does not have."""
    message = f"module 'agent_airlock' has no attribute {name!r}"
    removal = REMOVED.get(name)
    if removal is None:
        return message
    instead = removal.import_line(name)
    where = f"; import it with `{instead}`" if instead else ""
    return f"{message}: {removal.removed_in} removed it from the package root{where}"
