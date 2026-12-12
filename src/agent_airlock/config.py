"""Configuration management for Agent-Airlock.

Supports configuration from:
1. Environment variables: ``AIRLOCK_UNKNOWN_ARGS``, the deprecated ``AIRLOCK_STRICT_MODE``
   and the deprecated ``AIRLOCK_MAX_OUTPUT_TOKENS`` override the constructor;
   ``E2B_API_KEY`` and ``AIRLOCK_AUDIT_LOG_PATH`` are used only when no value is given
2. Constructor arguments
3. TOML config files, read only by ``AirlockConfig.from_toml()``

A security setting given a value it cannot apply (a check mode that is not ``off`` /
``warn`` / ``deny``, an audience that is not a URI, an allowlist digest that is not a
SHA-256) raises ``ValueError`` at construction; it is never read as its default.
"""

from __future__ import annotations

import math
import os
import warnings
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from ._log import structlog

if TYPE_CHECKING:
    from pydantic import ValidationError

    from .anomaly import AnomalyDetectorConfig
    from .capabilities import CapabilityPolicy
    from .conformance.decision_log import DecisionLog
    from .filesystem import FilesystemPolicy
    from .honeypot import HoneypotConfig
    from .mcp_proxy_guard import CredentialScope
    from .network import EndpointPolicy, NetworkPolicy
    from .output_policy import OutputPolicy
    from .tool_output_trust_guard import ToolOutputTrustGuard

import tomllib

from .unknown_args import UnknownArgsMode, mode_from_strict_bool

logger = structlog.get_logger("agent-airlock.config")


#: How a call-time check acts on what it finds: ``off`` skips it, ``warn`` logs and runs
#: the call, ``deny`` refuses the call.
CheckMode = Literal["off", "warn", "deny"]
_CHECK_MODES: tuple[str, ...] = ("off", "warn", "deny")

# The default audit log location. The field's default is this very object, which is how
# __post_init__ tells "not given" (AIRLOCK_AUDIT_LOG_PATH may replace it) from a path that
# happens to be equal.
_DEFAULT_AUDIT_LOG_PATH = Path("airlock_audit.json")


@dataclass
class AirlockConfig:
    """Configuration for Airlock decorator behavior.

    Attributes:
        unknown_args: How to handle unknown/hallucinated arguments (V0.4.0+).
            - BLOCK: Reject the call with an error (production recommended)
            - STRIP_AND_LOG: Strip unknown args and emit audit event
            - STRIP_SILENT: Strip silently (dangerous, dev only)
        strict_mode: DEPRECATED (will be removed in v1.0.0). Use unknown_args instead.
            If True, maps to BLOCK. If False, maps to STRIP_AND_LOG.
        max_output_tokens: Deprecated, removal in v1.0.0: never applied, since nothing
            counts tokens in tool output, and setting it warns. Use max_output_chars.
        max_output_chars: Maximum characters in a string result before truncation. A dict,
            list, tuple or set result is masked but not truncated. 0 = unlimited.
        mask_pii: Auto-detect and mask PII (SSN, credit cards, emails) in output.
        mask_secrets: Auto-detect and mask API keys, passwords in output.
        sanitize_output: If True, apply output sanitization (PII masking, truncation).
        enable_audit_log: Write all tool calls to audit log file.
        audit_log_path: Path to audit log file. Defaults to ``airlock_audit.json`` in the
            working directory, or to ``AIRLOCK_AUDIT_LOG_PATH`` when that is set.
        audit_otel_enabled: Deprecated, removal in v1.0.0: never applied, since nothing
            exports audit events from it, and setting it warns. Build an
            ``OTelAuditExporter`` (``audit_otel``) instead.
        audit_otel_endpoint: Deprecated, like audit_otel_enabled.
        audit_include_args_hash: Deprecated, like audit_otel_enabled.
        e2b_api_key: API key for E2B sandbox. Falls back to E2B_API_KEY env var.
        sandbox_timeout: Timeout in seconds for sandbox execution.
        sandbox_pool_size: Number of warm sandboxes to keep ready.
        on_validation_error: Callback invoked when Pydantic validation fails.
            Signature: (tool_name: str, error: ValidationError) -> None
        on_blocked: Callback invoked when a tool call is blocked by policy.
            Signature: (tool_name: str, reason: str, context: dict) -> None
        on_rate_limit: Callback invoked when rate limit is exceeded.
            Signature: (tool_name: str, retry_after_seconds: int) -> None
        filesystem_policy: Filesystem security policy for path validation.
            Validates paths against allowed roots, deny patterns, and symlink rules.
        network_policy: Network egress policy for blocking data exfiltration.
            Controls which hosts/ports can be accessed during tool execution. Applied
            to every guarded call when set, a host/port allowlist and ``block_dns`` on a
            policy that allows egress included (until 0.10.28 only
            ``allow_egress=False`` was applied).
        honeypot_config: Honeypot configuration for deception-based security.
            Returns fake data instead of errors to prevent agent exploitation.
        capability_policy: Capability gating policy for per-tool permissions (V0.4.0+).
        expected_token_audience: The canonical resource URI of this server (V0.10.27).
            When set, every call this config guards checks the ``aud`` claim of the OAuth access
            token the host verified and put on the call's ``AirlockContext`` metadata
            under ``access_token_claims`` (CVE-2026-115413). None (the default) checks
            nothing.
        token_audience_mode: ``warn`` (default) logs a wrong or missing audience and runs
            the call, ``deny`` refuses it, ``off`` skips the check.
        startup_hook_check: ``warn`` (default since V0.10.36; ``off`` before), ``deny`` or
            ``off`` (V0.10.27). When on, the first guarded call walks the interpreter's
            executable ``.pth`` lines and ``sitecustomize`` / ``usercustomize`` once per
            process. Hooks every install has (setuptools, virtualenv, an editable install,
            the interpreter's own customize module) are recognised and pass; ``warn`` logs
            each other hook and issues one ``RuntimeWarning`` per process, and ``deny``
            refuses every call this config guards while one is not allowlisted. A tool
            guarded by a config set to ``off`` still runs in the same process. It cannot
            stop a hook that has already run.
        startup_hook_allowlist: ``{file name: sha256}`` of the startup hooks you know. A
            ``.pth`` file's digest covers that file only, not the modules it imports.
        known_secrets: Values the host already holds (V0.10.38): an environment variable it
            handed a tool, a vault read. With ``mask_secrets`` on, each is masked wherever it
            appears in a result, exactly, URL-encoded or base64-encoded, whatever it looks
            like. Since 0.20.0 each is also masked, whatever ``mask_secrets`` says, in the
            call's audit record (previews and ``error``) and in the log lines that quote an
            argument through ``audit.masked_for_log``. Values shorter than 8 characters are ignored with a warning. Left out
            of the repr, and never logged.
        known_secret_env: Names of environment variables whose current values join
            ``known_secrets`` at each call (V0.10.38), read with ``os.environ.get``; a name
            that is not set is skipped.
        telemetry: ``"off"`` (default) or ``"otel"`` (0.15.0): every guarded call becomes an
            OpenTelemetry ``execute_tool`` span with ``airlock.tool.*`` metrics, through the
            global providers the application configures (``agent_airlock.telemetry``;
            needs the ``[otel]`` extra, and raises at decoration time without it).
    """

    # V0.4.0: New explicit unknown args handling
    unknown_args: UnknownArgsMode = UnknownArgsMode.STRIP_AND_LOG

    # DEPRECATED: Use unknown_args instead. Will be removed in v1.0.0
    strict_mode: bool = False
    _strict_mode_explicitly_set: bool = field(default=False, repr=False)

    max_output_tokens: int = 5000
    max_output_chars: int = 20000
    mask_pii: bool = True
    mask_secrets: bool = True
    sanitize_output: bool = True
    enable_audit_log: bool = True
    audit_log_path: Path = field(default_factory=lambda: _DEFAULT_AUDIT_LOG_PATH)
    audit_otel_enabled: bool = False
    audit_otel_endpoint: str | None = None
    audit_include_args_hash: bool = True
    e2b_api_key: str | None = None
    sandbox_timeout: int = 60
    sandbox_pool_size: int = 2

    # Error recovery hooks - callbacks invoked on specific events
    on_validation_error: Callable[[str, ValidationError], None] | None = None
    on_blocked: Callable[[str, str, dict[str, Any]], None] | None = None
    on_rate_limit: Callable[[str, int], None] | None = None

    # V0.3.0 Security Policies
    filesystem_policy: FilesystemPolicy | None = None
    network_policy: NetworkPolicy | None = None
    honeypot_config: HoneypotConfig | None = None

    # V0.4.0 Capability Policy
    capability_policy: CapabilityPolicy | None = None

    # V0.4.1 Per-tool endpoint policies
    endpoint_policies: dict[str, EndpointPolicy] = field(default_factory=dict)

    # V0.4.1 Anomaly detection. Deprecated, removal in v1.0.0: never applied, since
    # @Airlock runs no anomaly detection, and setting it warns. Pass it to an
    # AnomalyDetector (anomaly.py) yourself.
    anomaly_config: AnomalyDetectorConfig | None = None

    # V0.8.9 — opt-in locale tags for region-specific PII detection.
    # An empty list (default) keeps the historical PII surface unchanged
    # (US-shape email/phone/SSN/CC/IP). ``["in"]`` adds Aadhaar / PAN /
    # UPI / IFSC / Devanagari name detection AND gates Aadhaar matches
    # through a Verhoeff checksum (cuts false positives on random
    # 12-digit numbers). Locale codes are lowercase ISO-3166-1 alpha-2.
    pii_locales: list[str] = field(default_factory=list)

    # V0.10.29 — the hash-chained decision log each call's decision is written to before
    # the tool runs (verdict, rule, layer, and digests of the policy, the arguments and
    # the decision context), and its outcome after, naming the decision's record_hash.
    # Both writes complete before the call goes on, and a decision that cannot be written
    # refuses the call. See :class:`agent_airlock.conformance.decision_log.DecisionLog`.
    decision_log: DecisionLog | None = None

    # V0.10.29 — the tool-output trust guard, run on every result after masking (step 8),
    # streamed values included. A flagged output gets what the guard's on_flag says:
    # returned enveloped, refused with fix_hints (output_untrusted), or refused with the
    # run halted (run_halted); none is replaced by a placeholder. See
    # :class:`agent_airlock.tool_output_trust_guard.ToolOutputTrustGuard`.
    output_trust_guard: ToolOutputTrustGuard | None = None
    # 0.17.0 — checks on a masked result before it is returned: a size cap for structured
    # results, the tool's return type, confidentiality markers. A result it refuses is
    # withheld (block_reason output_refused). See :mod:`agent_airlock.output_policy`.
    output_policy: OutputPolicy | None = None
    # 0.17.0 (AIUC-1 E015.3) — rotate the audit log at audit_max_bytes into
    # <log>.1 .. <log>.<audit_backup_count>, and delete rotated files older than
    # audit_retention_days. Unset, the log grows and nothing expires (as before).
    audit_max_bytes: int | None = None
    audit_backup_count: int = 5
    audit_retention_days: float | None = None
    # V0.10.29 — remove the HTML elements a person cannot see (inline-styled out of view,
    # the ``hidden`` attribute, comments) from a string result before it is masked, so
    # instructions hidden in a fetched page do not reach the model. Applied with
    # sanitize_output. See :mod:`agent_airlock.hidden_html`.
    strip_hidden_html: bool = False

    # V0.8.25: meant to switch on the fail-closed terminal-claim guard (Goal-Autopilot,
    # arXiv:2606.11688), but nothing reads it: @Airlock checks no terminal claims.
    # Deprecated, removal in v1.0.0, and setting it warns. Until 0.10.19 this comment said
    # setting it made the guard admit a "done" claim only after its check passed. Use
    # DoneReceiptGuard, or the ``no_false_success_defaults`` preset, where the agent makes
    # its terminal claim.
    require_done_receipt: bool = False

    # V0.10.29: with sanitize_output on, refuse (as ``output_unreadable``) a result in
    # which a secret or PII is detected that cannot be masked in place: an object other
    # than a str, a container, or an MCP tool result (a model, a dataclass), top level or
    # nested. Off by default, when such a result is returned with a "not masked" warning.
    withhold_unmaskable_output: bool = False

    # V0.4.1 per-tool credential scopes from ``[airlock.credentials]``. Not applied by
    # @Airlock: pass them to ``MCPProxyConfig(tool_scopes=config.credential_scopes)``.
    # Until 0.10.19 ``from_toml`` passed them to the constructor under a name it does
    # not take, so any file with that section failed to load.
    credential_scopes: dict[str, CredentialScope] = field(default_factory=dict)

    # V0.10.27 the OAuth token audience, checked on the call path (CVE-2026-115413). The
    # claims are the host's, read from AirlockContext metadata, never a tool argument.
    expected_token_audience: str | None = None
    token_audience_mode: CheckMode = "warn"

    # V0.10.27 the startup-hook self-check (runtime/startup_hooks.py); warn by default
    # since V0.10.36 (off before).
    startup_hook_check: CheckMode = "warn"
    startup_hook_allowlist: dict[str, str] = field(default_factory=dict)

    # V0.10.38 values the host already holds, masked in every result wherever they appear
    # (exactly, URL-encoded or base64-encoded), and environment variables whose values join
    # them at each call. Applied by sanitize_output with mask_secrets; never in the repr.
    known_secrets: tuple[str, ...] = field(default=(), repr=False)
    known_secret_env: tuple[str, ...] = ()

    # 0.15.0 OpenTelemetry for every guarded call (agent_airlock.telemetry): "off" by
    # default, "otel" emits an execute_tool span and airlock.tool.* metrics through the
    # global providers the application configures (needs the [otel] extra).
    telemetry: Literal["off", "otel"] = "off"

    def __post_init__(self) -> None:
        """Apply environment variable overrides after initialization."""
        # E2B API key: a key given to the constructor (or from_toml) wins; E2B_API_KEY is
        # used only when none was given.
        if self.e2b_api_key is None:
            self.e2b_api_key = os.environ.get("E2B_API_KEY")

        # V0.4.0: Handle strict_mode deprecation
        # If strict_mode was explicitly set (not default), emit warning and convert
        if self._strict_mode_explicitly_set or self.strict_mode:
            warnings.warn(
                "strict_mode is deprecated and will be removed in v1.0.0. "
                "Use unknown_args=UnknownArgsMode.BLOCK instead. "
                "Migration: strict_mode=True -> unknown_args=UnknownArgsMode.BLOCK, "
                "strict_mode=False -> unknown_args=UnknownArgsMode.STRIP_AND_LOG",
                DeprecationWarning,
                stacklevel=2,
            )
            # Convert to new mode if still at default
            if self.unknown_args == UnknownArgsMode.STRIP_AND_LOG:
                self.unknown_args = mode_from_strict_bool(self.strict_mode)

        # Allow env var overrides for common settings
        if os.environ.get("AIRLOCK_UNKNOWN_ARGS"):
            env_mode = os.environ["AIRLOCK_UNKNOWN_ARGS"].lower()
            try:
                self.unknown_args = UnknownArgsMode(env_mode)
            except ValueError:
                # Until 0.12.1 a typo (``blok``) logged a warning and kept the default,
                # which strips ghost arguments instead of blocking them.
                raise ValueError(
                    f"AIRLOCK_UNKNOWN_ARGS={env_mode!r} is not one of "
                    f"{[m.value for m in UnknownArgsMode]}"
                ) from None

        # Legacy: AIRLOCK_STRICT_MODE still works but is deprecated. AIRLOCK_UNKNOWN_ARGS wins
        # when both are set: until 0.10.16 the legacy variable was applied second, so
        # AIRLOCK_STRICT_MODE=false silently turned AIRLOCK_UNKNOWN_ARGS=block into stripping.
        if os.environ.get("AIRLOCK_STRICT_MODE"):
            warnings.warn(
                "AIRLOCK_STRICT_MODE environment variable is deprecated and will be removed "
                "in v1.0.0. Use AIRLOCK_UNKNOWN_ARGS=block instead.",
                DeprecationWarning,
                stacklevel=2,
            )
            if os.environ.get("AIRLOCK_UNKNOWN_ARGS"):
                logger.warning(
                    "strict_mode_env_ignored",
                    reason="AIRLOCK_UNKNOWN_ARGS is set and takes precedence",
                    unknown_args=self.unknown_args.value,
                )
            else:
                self.strict_mode = os.environ["AIRLOCK_STRICT_MODE"].lower() in (
                    "true",
                    "1",
                    "yes",
                )
                self.unknown_args = mode_from_strict_bool(self.strict_mode)

        if os.environ.get("AIRLOCK_MAX_OUTPUT_TOKENS"):
            self.max_output_tokens = int(os.environ["AIRLOCK_MAX_OUTPUT_TOKENS"])

        # Moves the default audit log without a code change; a path given in code or TOML
        # wins, as a key given to the constructor wins over E2B_API_KEY.
        if os.environ.get("AIRLOCK_AUDIT_LOG_PATH") and (
            self.audit_log_path is _DEFAULT_AUDIT_LOG_PATH
        ):
            self.audit_log_path = Path(os.environ["AIRLOCK_AUDIT_LOG_PATH"])

        self._validate_call_time_checks()
        self._validate_output_trust_guard()
        if self.audit_backup_count != 5 and self.audit_max_bytes is None:
            # 0.17.0: a backup count rotates nothing on its own; say so rather than ignore it.
            warnings.warn(
                "audit_backup_count is applied only with audit_max_bytes; set both to rotate "
                "the audit log",
                UserWarning,
                stacklevel=2,
            )
        self.known_secrets = _str_tuple("known_secrets", self.known_secrets)
        self.known_secret_env = _str_tuple("known_secret_env", self.known_secret_env)
        self._warn_on_settings_not_applied()

    def _validate_output_trust_guard(self) -> None:
        """Refuse an ``output_trust_guard`` that is not one, rather than run no guard."""
        if self.output_trust_guard is None:
            return
        from .tool_output_trust_guard import ToolOutputTrustGuard

        if not isinstance(self.output_trust_guard, ToolOutputTrustGuard):
            raise TypeError(
                "AirlockConfig.output_trust_guard must be a ToolOutputTrustGuard; got a "
                f"{type(self.output_trust_guard).__name__}"
            )

    def _validate_call_time_checks(self) -> None:
        """Refuse a token-audience or startup-hook setting that could not apply as written.

        A typo must not weaken a check without a word: ``token_audience_mode="dney"`` is a
        ValueError, not the default ``warn``, and so is an expected audience that is not a
        resource URI (no token could ever match it) or an allowlist entry no hook could
        ever match.
        """
        for name in ("token_audience_mode", "startup_hook_check"):
            value = getattr(self, name)
            if value not in _CHECK_MODES:
                raise ValueError(
                    f"AirlockConfig.{name} must be one of {', '.join(_CHECK_MODES)}; got {value!r}"
                )
        if self.telemetry not in ("off", "otel"):
            raise ValueError(
                f"AirlockConfig.telemetry must be 'off' or 'otel'; got {self.telemetry!r}"
            )
        if self.expected_token_audience is not None:
            from .mcp_spec.oauth import ResourceURIError, canonicalize_resource_uri

            if not isinstance(self.expected_token_audience, str):
                raise ValueError(
                    "AirlockConfig.expected_token_audience must be a resource URI string; "
                    f"got a {type(self.expected_token_audience).__name__}"
                )
            try:
                canonicalize_resource_uri(self.expected_token_audience)
            except ResourceURIError as exc:
                raise ValueError(
                    f"AirlockConfig.expected_token_audience is not a resource URI: {exc}"
                ) from exc
        if self.startup_hook_allowlist:
            from .runtime.startup_hooks import normalize_allowlist

            self.startup_hook_allowlist = normalize_allowlist(self.startup_hook_allowlist)

    def _warn_on_settings_not_applied(self) -> None:
        """Warn about each deprecated setting that nothing has ever applied.

        Setting ``require_done_receipt=True`` used to switch nothing on without a word;
        a deployment could believe a guard was active that never ran. FutureWarning, not
        DeprecationWarning: Python hides DeprecationWarning outside ``__main__`` by
        default, and whoever set one of these needs to see that it does nothing.
        """
        defaults = {name: f.default for name, f in self.__dataclass_fields__.items()}
        for name, instead in _NOT_APPLIED.items():
            if getattr(self, name) != defaults[name]:
                warnings.warn(
                    f"AirlockConfig.{name} is deprecated and will be removed in v1.0.0. "
                    f"Nothing has ever applied it: {instead}.",
                    FutureWarning,
                    stacklevel=4,
                )

    @classmethod
    def from_toml(cls, path: Path | str = "airlock.toml") -> AirlockConfig:
        """Load configuration from a TOML file.

        Args:
            path: Path to the TOML configuration file.

        Returns:
            AirlockConfig instance with values from the file.

        Raises:
            FileNotFoundError: If the config file doesn't exist.
        """
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Configuration file not found: {path}")

        with open(path, "rb") as f:
            data = tomllib.load(f)

        airlock_config = data.get("airlock", {})
        return cls(**cls._parse_config(airlock_config))

    @classmethod
    def from_toml_if_exists(cls, path: Path | str = "airlock.toml") -> AirlockConfig:
        """Load configuration from TOML file if it exists, otherwise use defaults.

        Args:
            path: Path to the TOML configuration file.

        Returns:
            AirlockConfig instance.
        """
        path = Path(path)
        if path.exists():
            return cls.from_toml(path)
        return cls()

    @staticmethod
    def _parse_config(data: dict[str, Any]) -> dict[str, Any]:
        """Parse and validate config data from TOML."""
        result: dict[str, Any] = {}

        # Known configuration keys
        known_keys = {
            "strict_mode",  # DEPRECATED
            "unknown_args",  # V0.4.0
            "mask_pii",
            "mask_secrets",
            "sanitize_output",
            "enable_audit_log",
            "max_output_tokens",
            "max_output_chars",
            "sandbox_timeout",
            "sandbox_pool_size",
            "e2b_api_key",
            "audit_log_path",
            "audit_otel_enabled",  # V0.4.0
            "audit_otel_endpoint",  # V0.4.0
            "audit_include_args_hash",  # V0.4.0
            # V0.3.0 nested config sections
            "filesystem",
            "output_policy",  # 0.17.0
            "audit_max_bytes",  # 0.17.0
            "audit_backup_count",  # 0.17.0
            "audit_retention_days",  # 0.17.0
            "network",
            "honeypot",
            # V0.4.0 nested config sections
            "capabilities",
            # V0.4.1 nested config sections
            "endpoints",
            "anomaly",
            "credentials",
            # V0.8.9 opt-in locale tags for region-specific PII
            "pii_locales",
            # V0.10.29 hidden HTML in string results
            "strip_hidden_html",
            # V0.8.25 opt-in fail-closed terminal-claim guard
            "require_done_receipt",
            # V0.10.27 token audience and startup-hook checks
            "expected_token_audience",
            "token_audience_mode",
            "startup_hook_check",
            "startup_hook_allowlist",
            # V0.10.29
            "withhold_unmaskable_output",
            # 0.15.0
            "telemetry",
        }

        # An unknown key is refused (0.12.1): it is a typo or a setting this version does not
        # have, and until then it was logged and ignored, so ``mask_secret = true`` or a
        # setting from a newer release read as protection that did not exist.
        _reject_unknown_keys("[airlock]", data, known_keys)

        # Boolean fields
        for key in (
            "strict_mode",  # DEPRECATED
            "mask_pii",
            "mask_secrets",
            "sanitize_output",
            "enable_audit_log",
            "audit_otel_enabled",  # V0.4.0
            "audit_include_args_hash",  # V0.4.0
            "require_done_receipt",  # V0.8.25
            "strip_hidden_html",  # V0.10.29
            "withhold_unmaskable_output",  # V0.10.29
        ):
            if key in data:
                result[key] = _toml_bool(key, data[key])

        # V0.4.0: Parse unknown_args mode
        if "unknown_args" in data:
            raw_mode = data["unknown_args"]
            try:
                if not isinstance(raw_mode, str):
                    raise ValueError(raw_mode)
                result["unknown_args"] = UnknownArgsMode(raw_mode.lower())
            except ValueError:
                # Until 0.12.1 a bad value logged a warning and fell back to strip_and_log.
                raise ValueError(
                    f"airlock.toml: unknown_args must be one of "
                    f"{[m.value for m in UnknownArgsMode]}, not {raw_mode!r}"
                ) from None

        # Integer fields
        for key in (
            "max_output_tokens",
            "max_output_chars",
            "sandbox_timeout",
            "sandbox_pool_size",
            "audit_max_bytes",
            "audit_backup_count",
        ):
            if key in data:
                result[key] = _toml_int(key, data[key])
        if "audit_retention_days" in data:
            days = data["audit_retention_days"]
            if isinstance(days, bool) or not isinstance(days, int | float) or days <= 0:
                raise ValueError("airlock.toml: audit_retention_days must be a positive number")
            result["audit_retention_days"] = float(days)

        # String fields
        if "e2b_api_key" in data:
            result["e2b_api_key"] = str(data["e2b_api_key"])
        if "audit_otel_endpoint" in data:
            result["audit_otel_endpoint"] = str(data["audit_otel_endpoint"])

        # Path fields
        if "audit_log_path" in data:
            result["audit_log_path"] = Path(data["audit_log_path"])

        # V0.8.9 List-of-strings: opt-in PII locale tags.
        if "pii_locales" in data:
            raw_locales = data["pii_locales"]
            if isinstance(raw_locales, str):
                # Permit a comma-separated string for convenience.
                result["pii_locales"] = [s.strip() for s in raw_locales.split(",") if s.strip()]
            else:
                # A list of strings, or a ValueError naming the key (until 0.12.1 another
                # type was logged and dropped, and non-string items were str()-ed).
                result["pii_locales"] = _toml_list("pii_locales", raw_locales)

        # V0.10.27 token audience and startup-hook checks. A mode is lowercased here and
        # validated by __post_init__, so a typo raises instead of falling back to a default.
        for key in ("token_audience_mode", "startup_hook_check"):
            if key in data:
                result[key] = str(data[key]).lower()
        if "telemetry" in data:
            if not isinstance(data["telemetry"], str):
                raise ValueError("[airlock] telemetry must be the string 'off' or 'otel'")
            result["telemetry"] = data["telemetry"].lower()
        if "expected_token_audience" in data:
            audience = data["expected_token_audience"]
            if not isinstance(audience, str):
                raise ValueError(
                    "expected_token_audience must be a string, the resource URI of this server"
                )
            result["expected_token_audience"] = audience
        if "startup_hook_allowlist" in data:
            allowlist = data["startup_hook_allowlist"]
            if not isinstance(allowlist, dict):
                raise ValueError(
                    "[airlock.startup_hook_allowlist] must be a table of "
                    '"file name" = "sha256" entries'
                )
            result["startup_hook_allowlist"] = dict(allowlist)

        # V0.3.0 nested config sections
        if "filesystem" in data:
            result["filesystem_policy"] = _parse_filesystem_policy(data["filesystem"])

        if "network" in data:
            result["network_policy"] = _parse_network_policy(data["network"])

        if "output_policy" in data:
            result["output_policy"] = _parse_output_policy(data["output_policy"])

        if "honeypot" in data:
            result["honeypot_config"] = _parse_honeypot_config(data["honeypot"])

        # V0.4.0 nested config sections
        if "capabilities" in data:
            result["capability_policy"] = _parse_capability_policy(data["capabilities"])

        # V0.4.1 Per-tool endpoint policies
        if "endpoints" in data:
            result["endpoint_policies"] = _parse_endpoint_policies(data["endpoints"])

        # V0.4.1 Anomaly detection
        if "anomaly" in data:
            result["anomaly_config"] = _parse_anomaly_config(data["anomaly"])

        # V0.4.1 Per-tool credential scopes, for MCPProxyConfig(tool_scopes=...)
        if "credentials" in data:
            result["credential_scopes"] = _parse_credential_scopes(data["credentials"])

        return result


def _reject_unknown_keys(section: str, data: Mapping[str, Any], known: set[str]) -> None:
    """Refuse keys a section does not define (0.12.1).

    Until then a typo in a nested table was ignored without a word:
    ``[airlock.network] allow_egres = false`` left egress allowed.
    """
    if not isinstance(data, Mapping):
        raise ValueError(f"airlock.toml: {section} must be a table, not {type(data).__name__}")
    unknown = sorted(set(data) - known)
    if unknown:
        raise ValueError(f"airlock.toml: unknown key(s) in {section}: {unknown}")


def _toml_bool(key: str, value: Any) -> bool:
    """A TOML boolean, or a ValueError naming the key.

    Until 0.12.1 every boolean was read with ``bool()``, so ``mask_pii = "false"`` (a
    quoted string) read as True and turned masking on, and ``"no"`` likewise.
    """
    if isinstance(value, bool):
        return value
    raise ValueError(f"airlock.toml: {key} must be true or false, not {type(value).__name__}")


def _toml_int(key: str, value: Any) -> int:
    """A TOML integer, or a ValueError naming the key (a bool is not an integer here).

    A float with no fractional part (``sandbox_timeout = 30.0``) is accepted, as ``int()``
    accepted it before 0.12.1; a fractional one, which ``int()`` silently truncated, raises.
    """
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    raise ValueError(f"airlock.toml: {key} must be an integer, not {value!r}")


def _toml_float(key: str, value: Any) -> float:
    """A finite TOML number, or a ValueError naming the key (TOML allows nan and inf)."""
    if isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value):
        return float(value)
    raise ValueError(f"airlock.toml: {key} must be a number, not {type(value).__name__}")


def _toml_list(key: str, value: Any, item: type = str) -> list[Any]:
    """A TOML array of ``item`` values, or a ValueError naming the key.

    Until 0.12.1 a nested list setting went through ``list(...)``, so
    ``allowed_hosts = "a.com"`` became ``["a", ".", "c", "o", "m"]``.
    """
    if isinstance(value, str | bytes) or not isinstance(value, list | tuple):
        raise ValueError(f"airlock.toml: {key} must be an array, not {type(value).__name__}")
    out = list(value)
    for entry in out:
        if not isinstance(entry, item) or (item is int and isinstance(entry, bool)):
            raise ValueError(
                f"airlock.toml: {key} entries must be {item.__name__}, not {type(entry).__name__}"
            )
    return out


# Settings AirlockConfig stores but that nothing has ever applied, and what to use instead.
# Deprecated for removal in v1.0.0; each warns when set to anything but its default (see
# _warn_on_settings_not_applied).
def _str_tuple(name: str, value: object) -> tuple[str, ...]:
    """``value`` as a tuple of str, or a TypeError naming the field (never a value)."""
    if isinstance(value, str | bytes) or not isinstance(value, list | tuple | frozenset | set):
        raise TypeError(
            f"AirlockConfig.{name} must be a tuple or list of str; got {type(value).__name__}"
        )
    items = tuple(value)
    for item in items:
        if not isinstance(item, str):
            raise TypeError(f"AirlockConfig.{name} items must be str; got {type(item).__name__}")
    return items


_NOT_APPLIED: dict[str, str] = {
    "max_output_tokens": "nothing counts tokens in tool output; use max_output_chars",
    "audit_otel_enabled": "nothing exports audit events from it; build an OTelAuditExporter",
    "audit_otel_endpoint": "nothing exports audit events from it; build an OTelAuditExporter",
    "audit_include_args_hash": "nothing exports audit events from it; build an OTelAuditExporter",
    "anomaly_config": "@Airlock runs no anomaly detection; pass it to an AnomalyDetector",
    "require_done_receipt": (
        "@Airlock checks no terminal claims; use DoneReceiptGuard, or the "
        "no_false_success_defaults preset, where the agent claims it is done"
    ),
}


def _parse_filesystem_policy(data: dict[str, Any]) -> FilesystemPolicy:
    """Parse filesystem policy from TOML data."""
    from .filesystem import FilesystemPolicy

    _reject_unknown_keys(
        "[airlock.filesystem]",
        data,
        {
            "allowed_roots",
            "allow_symlinks",
            "deny_patterns",
            "max_path_depth",
            "bind_resolved_paths",
        },
    )

    return FilesystemPolicy(
        allowed_roots=[
            Path(p) for p in _toml_list("filesystem.allowed_roots", data.get("allowed_roots", []))
        ],
        allow_symlinks=_toml_bool("filesystem.allow_symlinks", data.get("allow_symlinks", False)),
        deny_patterns=_toml_list("filesystem.deny_patterns", data.get("deny_patterns", [])),
        max_path_depth=_toml_int("filesystem.max_path_depth", data.get("max_path_depth", 20)),
        bind_resolved_paths=_toml_bool(
            "filesystem.bind_resolved_paths", data.get("bind_resolved_paths", False)
        ),
    )


def _parse_output_policy(data: dict[str, Any]) -> OutputPolicy:
    """Parse ``[airlock.output_policy]`` (0.17.0)."""
    from .output_policy import OutputPolicy

    if not isinstance(data, dict):
        raise ValueError("[airlock.output_policy] must be a table")
    _reject_unknown_keys(
        "[airlock.output_policy]",
        data,
        {"max_structured_chars", "check_return_type", "confidential_markers"},
    )
    markers = data.get("confidential_markers", [])
    if not isinstance(markers, list) or not all(isinstance(m, str) for m in markers):
        raise ValueError("[airlock.output_policy] confidential_markers must be a list of strings")
    check = data.get("check_return_type", False)
    if not isinstance(check, bool):
        raise ValueError("[airlock.output_policy] check_return_type must be true or false")
    return OutputPolicy(
        max_structured_chars=data.get("max_structured_chars"),
        check_return_type=check,
        confidential_markers=tuple(markers),
    )


def _parse_network_policy(data: dict[str, Any]) -> NetworkPolicy:
    """Parse network policy from TOML data."""
    from .network import NetworkPolicy

    _reject_unknown_keys(
        "[airlock.network]",
        data,
        {
            "allow_egress",
            "allowed_hosts",
            "allowed_ports",
            "block_dns",
            "block_private_ips",
            "allowed_private_ips",
        },
    )

    return NetworkPolicy(
        allow_egress=_toml_bool("network.allow_egress", data.get("allow_egress", True)),
        allowed_hosts=_toml_list("network.allowed_hosts", data.get("allowed_hosts", [])),
        allowed_ports=_toml_list("network.allowed_ports", data.get("allowed_ports", []), int),
        block_dns=_toml_bool("network.block_dns", data.get("block_dns", False)),
        block_private_ips=_toml_bool(
            "network.block_private_ips", data.get("block_private_ips", False)
        ),
        allowed_private_ips=_toml_list(
            "network.allowed_private_ips", data.get("allowed_private_ips", [])
        ),
    )


def _parse_honeypot_config(data: dict[str, Any]) -> HoneypotConfig:
    """Parse honeypot config from TOML data."""
    from .honeypot import BlockStrategy, HoneypotConfig

    _reject_unknown_keys(
        "[airlock.honeypot]",
        data,
        {"strategy", "fake_delay_ms", "log_honeypot_hits", "include_tracking_id"},
    )

    strategy_str = data.get("strategy", "hard_block")
    strategy = BlockStrategy(strategy_str)

    return HoneypotConfig(
        strategy=strategy,
        fake_delay_ms=_toml_int("honeypot.fake_delay_ms", data.get("fake_delay_ms", 0)),
        log_honeypot_hits=_toml_bool(
            "honeypot.log_honeypot_hits", data.get("log_honeypot_hits", True)
        ),
        include_tracking_id=_toml_bool(
            "honeypot.include_tracking_id", data.get("include_tracking_id", False)
        ),
    )


def _parse_capability_policy(data: dict[str, Any]) -> CapabilityPolicy:
    """Parse capability policy from TOML data (V0.4.0)."""
    from .capabilities import Capability, CapabilityPolicy

    def parse_capabilities(caps: list[str]) -> Capability:
        """Parse list of capability strings into Capability flags."""
        result = Capability.NONE
        for cap_str in caps:
            try:
                cap = Capability[cap_str.upper()]
            except KeyError:
                # Until 0.12.1 an unknown name was logged and dropped, so
                # require_sandbox_for = ["DANGERUS"] required the sandbox for nothing.
                raise ValueError(
                    f"airlock.toml: unknown capability {cap_str!r}; known: "
                    f"{sorted(name for name in Capability.__members__)}"
                ) from None
            result |= cap
        return result

    _reject_unknown_keys(
        "[airlock.capabilities]", data, {"granted", "denied", "require_sandbox_for"}
    )
    granted = parse_capabilities(_toml_list("capabilities.granted", data.get("granted", [])))
    denied = parse_capabilities(_toml_list("capabilities.denied", data.get("denied", [])))
    require_sandbox_for = parse_capabilities(
        _toml_list(
            "capabilities.require_sandbox_for", data.get("require_sandbox_for", ["DANGEROUS"])
        )
    )

    return CapabilityPolicy(
        granted=granted,
        denied=denied,
        require_sandbox_for=require_sandbox_for,
    )


def _toml_schemes(raw: Any) -> Any:
    """``allowed_schemes`` from TOML: absent is ``None``, an array a list. A bare string is
    passed through so ``EndpointPolicy`` refuses it, rather than split into letters."""
    if raw is None or isinstance(raw, str):
        return raw
    return list(raw)


def _parse_endpoint_policies(data: dict[str, Any]) -> dict[str, EndpointPolicy]:
    """Parse per-tool endpoint policies from TOML data (V0.4.1)."""
    from .network import EndpointPolicy

    policies: dict[str, EndpointPolicy] = {}
    for tool_name, tool_data in data.items():
        _reject_unknown_keys(
            f"[airlock.endpoints.{tool_name}]",
            tool_data,
            {
                "allowed_endpoints",
                "blocked_patterns",
                "allow_private_ips",
                "allow_metadata_urls",
                "resolve_hostnames",
                "deny_on_resolution_failure",
                "allowed_url_prefixes",
                "allowed_schemes",
            },
        )
        if isinstance(tool_data, dict):
            policies[tool_name] = EndpointPolicy(
                allowed_endpoints=_toml_list(
                    f"endpoints.{tool_name}.allowed_endpoints",
                    tool_data.get("allowed_endpoints", []),
                ),
                blocked_patterns=_toml_list(
                    f"endpoints.{tool_name}.blocked_patterns",
                    tool_data.get("blocked_patterns", []),
                ),
                allow_private_ips=_toml_bool(
                    f"endpoints.{tool_name}.allow_private_ips",
                    tool_data.get("allow_private_ips", False),
                ),
                allow_metadata_urls=_toml_bool(
                    f"endpoints.{tool_name}.allow_metadata_urls",
                    tool_data.get("allow_metadata_urls", False),
                ),
                resolve_hostnames=_toml_bool(
                    f"endpoints.{tool_name}.resolve_hostnames",
                    tool_data.get("resolve_hostnames", True),
                ),
                deny_on_resolution_failure=_toml_bool(
                    f"endpoints.{tool_name}.deny_on_resolution_failure",
                    tool_data.get("deny_on_resolution_failure", True),
                ),
                allowed_url_prefixes=_toml_list(
                    f"endpoints.{tool_name}.allowed_url_prefixes",
                    tool_data.get("allowed_url_prefixes", []),
                ),
                allowed_schemes=_toml_schemes(tool_data.get("allowed_schemes")),
            )
    return policies


def _parse_anomaly_config(data: dict[str, Any]) -> AnomalyDetectorConfig:
    """Parse anomaly detection config from TOML data (V0.4.1)."""
    from .anomaly import AnomalyDetectorConfig

    _reject_unknown_keys(
        "[airlock.anomaly]",
        data,
        {
            "window_seconds",
            "max_calls_per_window",
            "max_unique_endpoints_per_window",
            "max_error_rate",
            "max_consecutive_blocked",
            "auto_block_duration_seconds",
            "enabled",
        },
    )

    return AnomalyDetectorConfig(
        window_seconds=_toml_float("anomaly.window_seconds", data.get("window_seconds", 60.0)),
        max_calls_per_window=_toml_int(
            "anomaly.max_calls_per_window", data.get("max_calls_per_window", 50)
        ),
        max_unique_endpoints_per_window=_toml_int(
            "anomaly.max_unique_endpoints_per_window",
            data.get("max_unique_endpoints_per_window", 10),
        ),
        max_error_rate=_toml_float("anomaly.max_error_rate", data.get("max_error_rate", 0.5)),
        max_consecutive_blocked=_toml_int(
            "anomaly.max_consecutive_blocked", data.get("max_consecutive_blocked", 5)
        ),
        auto_block_duration_seconds=_toml_float(
            "anomaly.auto_block_duration_seconds", data.get("auto_block_duration_seconds", 300.0)
        ),
        enabled=_toml_bool("anomaly.enabled", data.get("enabled", True)),
    )


def _parse_credential_scopes(data: dict[str, Any]) -> dict[str, CredentialScope]:
    """Parse per-tool credential scopes from TOML data (V0.4.1)."""
    from .mcp_proxy_guard import CredentialScope

    scopes: dict[str, CredentialScope] = {}
    for tool_name, tool_data in data.items():
        _reject_unknown_keys(
            f"[airlock.credentials.{tool_name}]",
            tool_data,
            {
                "required_scopes",
                "max_token_age_seconds",
                "require_fresh_token",
                "allowed_audiences",
            },
        )
        if isinstance(tool_data, dict):
            scopes[tool_name] = CredentialScope(
                required_scopes=_toml_list(
                    f"credentials.{tool_name}.required_scopes",
                    tool_data.get("required_scopes", []),
                ),
                max_token_age_seconds=_toml_int(
                    f"credentials.{tool_name}.max_token_age_seconds",
                    tool_data.get("max_token_age_seconds", 3600),
                ),
                require_fresh_token=_toml_bool(
                    f"credentials.{tool_name}.require_fresh_token",
                    tool_data.get("require_fresh_token", False),
                ),
                allowed_audiences=_toml_list(
                    f"credentials.{tool_name}.allowed_audiences",
                    tool_data.get("allowed_audiences", []),
                ),
            )
    return scopes


# Default configuration instance
DEFAULT_CONFIG = AirlockConfig()
