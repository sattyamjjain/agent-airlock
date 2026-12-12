"""MCP-bridge subprocess-arg injection guard (v0.8.22+, CVE-2026-42271 anchor).

CVE-2026-42271 (LiteLLM 1.74.2–1.83.6, CVSS 8.7, CWE-78, **CISA KEV
2026-06-09**, actively exploited): the MCP server *preview* endpoints
``POST /mcp-rest/test/connection`` and ``POST /mcp-rest/test/tools/list``
accepted a full MCP server configuration in the request body — including
the stdio-transport ``command``, ``args`` and ``env`` fields — and spawned
that input as a subprocess on the proxy host, with the proxy's full
privileges and **no validation or sandboxing**. Any authenticated user
with even a low-privilege API key could run arbitrary commands; chained
with the Starlette Host-header bypass (CVE-2026-48710) it becomes
unauthenticated RCE. Fixed in LiteLLM 1.83.7.

The exploit class is **not** LiteLLM-specific: whenever a model- or
request-controlled MCP-bridge configuration carrying spawn-shaped fields
(``command`` / ``cmd`` / ``args`` / ``argv`` / ``env``) reaches a
``subprocess`` / ``Popen`` / ``os.system`` / ``exec`` sink, the host is
one crafted payload away from command execution. This guard is the
reusable, CVE-agnostic primitive.

Threat model + posture
----------------------
The configurations this guard inspects are assumed **untrusted** — they
are the model-/request-controlled MCP-bridge args that the CVE class
splices straight into a spawn. The guard is therefore **deny-by-default**:
a spawn-shaped config is refused unless its resolved program is on an
operator-declared ``allowed_commands`` allowlist of explicitly-safe
*static* commands. An empty allowlist (the default) denies every
spawn-shaped config. A config with **no** spawn-shaped fields (a plain
data argument) is allowed — this guard gates the spawn surface only.

It also refuses an ``env`` mapping that carries a known code-loading
variable (``LD_PRELOAD`` / ``PATH`` / ``PYTHONPATH`` / ...), since those
turn even an allowlisted binary into an execution primitive.

Why structural (no spawn)
-------------------------
The guard never spawns anything — it inspects the proposed spawn config
and refuses. It composes *above* the v0.7.6
:class:`agent_airlock.mcp_spec.stdio_command_injection_guard.StdioCommandInjectionGuard`
(which scans an *allowed* argv for shell metachars): this guard decides
*whether the command is allowed to spawn at all*.

Primary sources (retrieved 2026-06-11):
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-42271
  https://thehackernews.com/2026/06/litellm-flaw-cve-2026-42271-exploited.html
"""

from __future__ import annotations

import enum
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .._log import structlog
from ..exceptions import AirlockError

logger = structlog.get_logger("agent-airlock.mcp_spec.subprocess_arg_guard")


def _logged(value: object) -> str:
    """``value`` for a log line, masked as an audit preview is (0.20.0: the default
    detectors and the call's known secrets; until then it was logged as given)."""
    from ..audit import masked_for_log

    return masked_for_log(value)


# Config keys that indicate the value is spawn-shaped (flows into a
# subprocess command line). ``command`` / ``cmd`` carry the program;
# ``args`` / ``argv`` the argument vector; ``env`` the process environment.
_DEFAULT_SPAWN_KEYS: tuple[str, ...] = ("command", "cmd", "args", "argv", "env")

# Keys the program is read from, in precedence order: ``command`` / ``cmd`` name it
# directly, ``argv`` / ``args`` name it in their first element.
_PROGRAM_KEYS: tuple[str, ...] = ("command", "cmd", "argv", "args")


# Environment variables that turn an otherwise-allowlisted binary into a
# code-execution primitive (preload / search-path / interpreter hooks).
_DEFAULT_DANGEROUS_ENV_VARS: frozenset[str] = frozenset(
    {
        # Dynamic linker / loader (glibc, musl)
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_PROFILE",
        "LD_ORIGIN_PATH",
        "GCONV_PATH",
        # macOS dyld
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "DYLD_FALLBACK_FRAMEWORK_PATH",
        "DYLD_VERSIONED_LIBRARY_PATH",
        "DYLD_VERSIONED_FRAMEWORK_PATH",
        # PATH / shell init
        "PATH",
        "BASH_ENV",
        "ENV",
        "ZDOTDIR",
        "PROMPT_COMMAND",
        # Python
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        # Node
        "NODE_OPTIONS",
        # Perl
        "PERL5LIB",
        "PERLLIB",
        "PERL5OPT",
        "PERL5DB",
        "RUBYOPT",
        # Ruby
        "RUBYLIB",
        # Java / JVM
        "CLASSPATH",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        # Git (spawns helpers)
        "GIT_SSH_COMMAND",
        "GIT_EXTERNAL_DIFF",
    }
)


def _env_var_name(key: object) -> str | None:
    """The variable name a spawner would export for env key ``key``, or ``None``.

    A ``str`` is read as is; ``bytes`` and ``os.PathLike`` keys the way ``subprocess``
    reads them (``os.fsencode``), decoded with ``surrogateescape`` so no byte is lost.
    A spawner that writes ``KEY=VALUE`` strings (Node's ``child_process``, a C
    ``envp``) exports the name only up to the first ``=`` or NUL, so the name is cut
    there: ``"LD_PRELOAD=/tmp/x.so"`` as a key still sets ``LD_PRELOAD``. Any other
    key type cannot be exported by name and returns ``None``.
    """
    if isinstance(key, os.PathLike):
        try:
            key = os.fspath(key)
        except TypeError:
            return None
    if isinstance(key, bytes):
        key = key.decode("utf-8", errors="surrogateescape")
    if not isinstance(key, str):
        return None
    return key.split("=", 1)[0].split("\x00", 1)[0].strip()


class McpSubprocessArgVerdict(str, enum.Enum):
    """Stable reason codes for :class:`McpSubprocessArgDecision`."""

    ALLOW = "allow"
    DENY_UNTRUSTED_COMMAND = "deny_untrusted_command"  # command not on the static allowlist
    DENY_UNTRUSTED_ENV = "deny_untrusted_env"  # env carries a code-loading var
    DENY_UNINSPECTABLE = "deny_uninspectable"  # the config is not a mapping (0.10.26)


@dataclass(frozen=True)
class McpSubprocessArgDecision:
    """Outcome of a single :meth:`McpSubprocessArgInjectionGuard.evaluate` call.

    Mirrors the v0.7.x / v0.8.x guard decision family — every guard
    exposes ``allowed: bool`` so integrators can chain on one
    short-circuit predicate.

    Attributes:
        allowed: True iff the spawn config is safe (no spawn-shaped
            fields, or an allowlisted static command with a clean env).
        verdict: A stable :class:`McpSubprocessArgVerdict` value.
        detail: Free-form human-readable explanation.
        matched_field: The config field that tripped the guard
            (``"command"`` / ``"argv"`` / ``"env.LD_PRELOAD"`` ...), or
            ``None`` when allowed.
        matched_command: The resolved program name that was refused, or
            ``None`` (e.g. for an env-only deny or an allow).
        fix_hints: LLM-actionable remediation hints. Carries the advisory
            / CVE reference when the guard was constructed with one.
    """

    allowed: bool
    verdict: McpSubprocessArgVerdict
    detail: str
    matched_field: str | None = None
    matched_command: str | None = None
    fix_hints: list[str] = field(default_factory=list)


class McpSubprocessArgInjectionError(AirlockError):
    """Raised on a denied spawn config (fail-closed).

    Carries the :class:`McpSubprocessArgDecision` and exposes
    ``fix_hints`` so an upstream airlock layer can route the refusal into
    self-healing retry semantics.

    Attributes:
        decision: The decision that triggered the refusal.
        fix_hints: LLM-actionable remediation hints.
    """

    def __init__(self, decision: McpSubprocessArgDecision) -> None:
        self.decision = decision
        self.fix_hints = decision.fix_hints
        super().__init__(decision.detail)


class McpSubprocessArgInjectionGuard:
    """Deny-by-default gate on untrusted MCP-bridge args reaching a spawn sink.

    Refuses any model-/request-controlled MCP server configuration that
    carries spawn-shaped fields (``command`` / ``cmd`` / ``args`` /
    ``argv`` / ``env``) unless the resolved program is on an
    operator-declared allowlist of explicitly-safe *static* commands.
    Blocks the CVE-2026-42271 class, where a preview/config endpoint
    spawns request-controlled ``command`` + ``args`` + ``env`` with no
    validation.

    Args:
        allowed_commands: Program names (basename or absolute path) that
            may be spawned. ``"uvx"`` matches both ``command="uvx"`` and
            ``command="/usr/bin/uvx"``. Empty (default) denies every
            spawn-shaped config.
        spawn_keys: Config keys treated as spawn-shaped. Defaults to
            :data:`_DEFAULT_SPAWN_KEYS`.
        dangerous_env_vars: Environment variable names that are refused
            in an ``env`` mapping. Defaults to
            :data:`_DEFAULT_DANGEROUS_ENV_VARS`.
        advisory: Optional advisory / CVE id (e.g. ``"CVE-2026-42271"``)
            surfaced in every deny ``fix_hints``.
        advisory_url: Optional primary-source URL surfaced alongside.

    Raises:
        TypeError: ``allowed_commands`` is a bare ``str`` (a footgun that
            would be iterated character-by-character).
    """

    def __init__(
        self,
        *,
        allowed_commands: Iterable[str] | None = None,
        spawn_keys: tuple[str, ...] = _DEFAULT_SPAWN_KEYS,
        dangerous_env_vars: frozenset[str] | None = None,
        advisory: str | None = None,
        advisory_url: str | None = None,
    ) -> None:
        if isinstance(allowed_commands, str):
            raise TypeError(
                f"allowed_commands must be an iterable of str, not a bare str: {allowed_commands!r}"
            )
        self._allowed_commands: frozenset[str] = frozenset(allowed_commands or ())
        self._spawn_keys = spawn_keys
        self._dangerous_env_vars = (
            dangerous_env_vars if dangerous_env_vars is not None else _DEFAULT_DANGEROUS_ENV_VARS
        )
        self._advisory = advisory
        self._advisory_url = advisory_url

    def evaluate(self, config: Mapping[str, Any] | None) -> McpSubprocessArgDecision:
        """Decide whether an MCP-bridge spawn config may be spawned.

        Args:
            config: The proposed MCP server / tool configuration. ``None``
                or a mapping with no spawn-shaped fields = nothing to
                spawn = allow. Anything that is not a mapping (a list, a
                string, a number) is refused as ``DENY_UNINSPECTABLE``:
                until 0.10.26 it was allowed as "no spawn config".

        Returns:
            :class:`McpSubprocessArgDecision`. ``allowed=False`` maps to a
            refusal at the spawn boundary.
        """
        if config is None:
            return self._allow("no spawn config to inspect")
        if not isinstance(config, Mapping):
            return self._deny_uninspectable(config)
        if not config:
            return self._allow("no spawn config to inspect")

        if any(key in config for key in self._spawn_keys):
            return self._evaluate_spawn_mapping(config)

        # No spawn-shaped field at the TOP level — plain data to this guard. It validates a
        # single spawn config by deliberate scope: a nested server map
        # ({"mcpServers": {"x": {"command": "bash", ...}}}) is NOT auto-recursed, because the
        # caller owns iterating its server entries and auto-recursion would read arbitrary
        # nested data as spawn configs. This boundary is pinned by the CVE-2026-42271 and
        # CVE-2026-90898 regression tests; red-team wave 2's "F7" recursion lead was retracted
        # on triage as a design decision, not a fail-open.
        return self._allow("config carries no spawn-shaped fields")

    # -- internal helpers --------------------------------------------------

    def _evaluate_spawn_mapping(self, config: Mapping[str, Any]) -> McpSubprocessArgDecision:
        """Evaluate one spawn-shaped mapping against the allowlist and the env denylist."""
        # 1) Resolve the program: command / cmd, else argv[0] / args[0], each a string
        #    or a sequence of strings. A spawn config whose program cannot be read is
        #    refused (v0.10.21): until then a list ``command`` such as
        #    ``["sh", "-c", "id"]``, a string ``args`` and a config naming no program
        #    at all skipped the allowlist and were allowed.
        program = self._resolve_program(config)
        if program is None:
            return self._deny_unresolved(config)
        field_name, raw = program
        resolved = self._program_name(raw)
        if not self._is_allowed(raw, resolved):
            return self._deny_command(field_name, raw, resolved)

        # 2) Inspect env for code-loading variables (refused regardless of
        #    whether the command was allowlisted — env turns any binary
        #    into an execution primitive). An env that is not a mapping (a JSON
        #    string, a list of pairs) cannot be read, so it is refused rather than
        #    skipped (v0.10.21).
        env = config.get("env")
        if env is not None and not isinstance(env, Mapping):
            return self._deny_env_unreadable(env)
        if isinstance(env, Mapping):
            for var in env:
                # Every key a spawner would export is read (v0.10.28): until then a key
                # that was not a str was skipped, and ``subprocess`` exports a bytes or
                # os.PathLike key (``os.fsencode``) exactly like its str spelling.
                name = _env_var_name(var)
                if name is None:
                    return self._deny_env_key_unreadable(var)
                if name.upper() in self._dangerous_env_vars:
                    return self._deny_env(name)

        return self._allow("allowlisted static command with clean env")

    def _resolve_program(self, config: Mapping[str, Any]) -> tuple[str, str] | None:
        """Return ``(field_name, raw_program_string)``, or None when no program can be read.

        Keys are tried in :data:`_PROGRAM_KEYS` order. A string names the program in its
        first whitespace token, a sequence in its first element. A key that is absent,
        ``None``, blank or an empty sequence is skipped. A key holding anything else (a
        sequence whose first element is not a non-blank string, a mapping, a number)
        makes the program unreadable, and a later key does not rescue it: the spawner
        would read the earlier one.
        """
        for key in _PROGRAM_KEYS:
            value = config.get(key)
            if value is None:
                continue
            if isinstance(value, str):
                if value.strip():
                    return key, value
                continue
            if isinstance(value, (list, tuple)):
                if not value:
                    continue
                first = value[0]
                if isinstance(first, str) and first.strip():
                    return f"{key}[0]", first
            return None
        return None

    @staticmethod
    def _program_name(raw: str) -> str:
        """Resolve the program basename from a raw command string.

        Splits off any inline arguments (``"/bin/sh -c ..."`` → ``"/bin/sh"``)
        and takes the basename (``"/bin/sh"`` → ``"sh"``).
        """
        first_token = raw.strip().split()[0] if raw.strip() else raw
        return os.path.basename(first_token)

    def _is_allowed(self, raw: str, resolved: str) -> bool:
        """True iff the program matches the allowlist by basename or full token."""
        if not self._allowed_commands:
            return False
        first_token = raw.strip().split()[0] if raw.strip() else raw
        return resolved in self._allowed_commands or first_token in self._allowed_commands

    def _allow(self, reason: str) -> McpSubprocessArgDecision:
        return McpSubprocessArgDecision(
            allowed=True,
            verdict=McpSubprocessArgVerdict.ALLOW,
            detail=reason,
        )

    def _deny_command(self, field_name: str, raw: str, resolved: str) -> McpSubprocessArgDecision:
        logger.warning(
            "mcp_subprocess_arg_blocked",
            verdict=McpSubprocessArgVerdict.DENY_UNTRUSTED_COMMAND.value,
            field=field_name,
            command=_logged(resolved),
            advisory=self._advisory,
        )
        prefix = f"({self._advisory}) " if self._advisory else ""
        hints: list[str] = [
            f"{prefix}MCP-bridge config field {field_name!r} would spawn the "
            f"untrusted command {resolved!r}, which is not on the static "
            f"allowlist. Model-/request-controlled command/args/env must never "
            f"be spawned directly.",
            "Pin the spawn to a fixed, vetted command (and fixed args) declared "
            "by the operator, not derived from request input.",
        ]
        if self._allowed_commands:
            hints.append("Allowed static commands: " + ", ".join(sorted(self._allowed_commands)))
        if self._advisory_url:
            hints.append(f"See: {self._advisory_url}")
        return McpSubprocessArgDecision(
            allowed=False,
            verdict=McpSubprocessArgVerdict.DENY_UNTRUSTED_COMMAND,
            detail=(
                f"spawn-shaped field {field_name!r} resolves to non-allowlisted "
                f"command {resolved!r} (raw: {raw!r})"
            ),
            matched_field=field_name,
            matched_command=resolved,
            fix_hints=hints,
        )

    def _deny_unresolved(self, config: Mapping[str, Any]) -> McpSubprocessArgDecision:
        present = [key for key in _PROGRAM_KEYS if config.get(key) is not None]
        field_name = present[0] if present else None
        logger.warning(
            "mcp_subprocess_arg_blocked",
            verdict=McpSubprocessArgVerdict.DENY_UNTRUSTED_COMMAND.value,
            field=field_name,
            reason="no_readable_program",
            advisory=self._advisory,
        )
        prefix = f"({self._advisory}) " if self._advisory else ""
        hints = [
            f"{prefix}This spawn config names no program the guard can check against the "
            "allowlist. `command`, `cmd`, `argv` and `args` must each be a string or a "
            "list of strings whose first element is the program.",
            "Send the whole spawn config, with the program in `command`, so it can be "
            "checked before anything is spawned.",
        ]
        if self._advisory_url:
            hints.append(f"See: {self._advisory_url}")
        return McpSubprocessArgDecision(
            allowed=False,
            verdict=McpSubprocessArgVerdict.DENY_UNTRUSTED_COMMAND,
            detail=(
                "spawn-shaped config names no program that can be checked against the "
                f"allowlist (program field: {field_name!r})"
            ),
            matched_field=field_name,
            matched_command=None,
            fix_hints=hints,
        )

    def _deny_uninspectable(self, config: object) -> McpSubprocessArgDecision:
        kind = type(config).__name__
        logger.warning(
            "mcp_subprocess_arg_blocked",
            verdict=McpSubprocessArgVerdict.DENY_UNINSPECTABLE.value,
            field=None,
            reason="config_not_a_mapping",
            config_type=kind,
            advisory=self._advisory,
        )
        prefix = f"({self._advisory}) " if self._advisory else ""
        hints = [
            f"{prefix}The spawn config is a {kind}, not a mapping, so no program or env "
            "can be read from it; a shape the guard cannot read is refused, not skipped.",
            "Send the spawn config as a mapping with the program in `command` (or `cmd`, "
            "`argv`, `args`) and the environment in `env`.",
        ]
        if self._advisory_url:
            hints.append(f"See: {self._advisory_url}")
        return McpSubprocessArgDecision(
            allowed=False,
            verdict=McpSubprocessArgVerdict.DENY_UNINSPECTABLE,
            detail=f"spawn config is a {kind}, not a mapping, so it cannot be checked",
            matched_field=None,
            matched_command=None,
            fix_hints=hints,
        )

    def _deny_env_unreadable(self, env: object) -> McpSubprocessArgDecision:
        kind = type(env).__name__
        logger.warning(
            "mcp_subprocess_arg_blocked",
            verdict=McpSubprocessArgVerdict.DENY_UNTRUSTED_ENV.value,
            field="env",
            reason="env_not_a_mapping",
            env_type=kind,
            advisory=self._advisory,
        )
        prefix = f"({self._advisory}) " if self._advisory else ""
        hints = [
            f"{prefix}The spawn config's env is a {kind}, not a mapping, so it cannot be "
            "checked for code-loading variables (LD_PRELOAD, NODE_OPTIONS, PYTHONPATH, ...).",
            "Decode env into a mapping of variable names to values before the check, or "
            "pin the process environment to a fixed, vetted set.",
        ]
        if self._advisory_url:
            hints.append(f"See: {self._advisory_url}")
        return McpSubprocessArgDecision(
            allowed=False,
            verdict=McpSubprocessArgVerdict.DENY_UNTRUSTED_ENV,
            detail=f"spawn config's env is a {kind}, not a mapping, so it cannot be checked",
            matched_field="env",
            matched_command=None,
            fix_hints=hints,
        )

    def _deny_env_key_unreadable(self, key: object) -> McpSubprocessArgDecision:
        kind = type(key).__name__
        logger.warning(
            "mcp_subprocess_arg_blocked",
            verdict=McpSubprocessArgVerdict.DENY_UNTRUSTED_ENV.value,
            field="env",
            reason="env_key_unreadable",
            key_type=kind,
            advisory=self._advisory,
        )
        prefix = f"({self._advisory}) " if self._advisory else ""
        hints = [
            f"{prefix}The spawn config's env has a {kind} key, which is not a variable name "
            "the guard can check for code-loading variables (LD_PRELOAD, NODE_OPTIONS, "
            "PYTHONPATH, ...); a key it cannot read is refused, not skipped.",
            "Send env as a mapping from variable-name strings to values.",
        ]
        if self._advisory_url:
            hints.append(f"See: {self._advisory_url}")
        return McpSubprocessArgDecision(
            allowed=False,
            verdict=McpSubprocessArgVerdict.DENY_UNTRUSTED_ENV,
            detail=f"spawn config's env has a {kind} key, which cannot be checked",
            matched_field="env",
            matched_command=None,
            fix_hints=hints,
        )

    def _deny_env(self, var: str) -> McpSubprocessArgDecision:
        logger.warning(
            "mcp_subprocess_arg_blocked",
            verdict=McpSubprocessArgVerdict.DENY_UNTRUSTED_ENV.value,
            field=f"env.{var}",
            advisory=self._advisory,
        )
        prefix = f"({self._advisory}) " if self._advisory else ""
        hints = [
            f"{prefix}MCP-bridge config sets the code-loading environment "
            f"variable {var!r}, which turns the spawned process into an "
            f"execution primitive (preload / search-path / interpreter hook).",
            "Do not pass request-controlled env into a spawn; pin the process "
            "environment to a fixed, vetted set.",
        ]
        if self._advisory_url:
            hints.append(f"See: {self._advisory_url}")
        return McpSubprocessArgDecision(
            allowed=False,
            verdict=McpSubprocessArgVerdict.DENY_UNTRUSTED_ENV,
            detail=f"spawn config sets code-loading env var {var!r}",
            matched_field=f"env.{var}",
            matched_command=None,
            fix_hints=hints,
        )


__all__ = [
    "McpSubprocessArgDecision",
    "McpSubprocessArgInjectionError",
    "McpSubprocessArgInjectionGuard",
    "McpSubprocessArgVerdict",
]
