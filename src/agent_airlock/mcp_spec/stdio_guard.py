"""MCP STDIO command sanitizer — Ox Security advisory mitigation (v0.5.1+).

Disclosed 2026-04-16 by Ox Security (10+ CVEs including CVE-2026-30616):
the STDIO transport in the official Anthropic MCP SDKs passes the client-
supplied argv of a STDIO server entry straight to ``subprocess.Popen``
without sanitisation. Adversary-controlled entries in ``mcp.json`` /
``claude_desktop_config.json`` / ``~/.cursor`` therefore achieve RCE
before the MCP handshake even begins.

Anthropic's position (per The Register, 2026-04-16) is that sanitising
inputs is the application author's responsibility. This module is that
sanitiser: a deny-by-default validator that runs immediately before the
subprocess spawns.

Usage — direct::

    from agent_airlock.mcp_spec.stdio_guard import (
        validate_stdio_command,
        StdioInjectionError,
    )
    from agent_airlock.policy_presets import stdio_guard_ox_defaults

    try:
        validate_stdio_command(["uvx", "mcp-foo"], stdio_guard_ox_defaults())
    except StdioInjectionError:
        # refuse to spawn
        ...

Usage — via ``MCPProxyGuard``::

    guard = MCPProxyGuard(MCPProxyConfig(
        stdio_guard=stdio_guard_ox_defaults(),
    ))
    guard.validate_stdio_spawn(["uvx", "mcp-foo"])

References
----------
- Ox advisory:   https://www.ox.security/blog/mcp-supply-chain-advisory-rce-vulnerabilities-across-the-ai-ecosystem
- The Register:  https://www.theregister.com/2026/04/16/anthropic_mcp_design_flaw/
- CVE-2026-30616: https://nvd.nist.gov/vuln/detail/CVE-2026-30616
"""

from __future__ import annotations

import os
import re
import sys
import unicodedata
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from .._log import structlog
from ..exceptions import AirlockError
from ..policy import StdioGuardConfig

if TYPE_CHECKING:
    from ..policy import SecurityPolicy

logger = structlog.get_logger("agent-airlock.mcp_spec.stdio_guard")

# Unicode categories we reject outright in argv. RTL/LTR overrides are
# the canonical visual-spoofing vector in supply-chain attacks
# (Trojan Source, CVE-2021-42574 family).
_BANNED_UNICODE_CODEPOINTS: frozenset[str] = frozenset(
    {
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
        # Directional marks \u2014 the docstring claims Trojan-Source (CVE-2021-42574) defence,
        # but the marks were missing (v0.10.25, adaptive red-team wave 2).
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u061c",  # ARABIC LETTER MARK
        # Line / paragraph separators \u2014 JS / JSON / YAML / many parsers treat these as
        # newlines, so they smuggle a line break past the {\n,\r} model.
        "\u2028",  # LINE SEPARATOR
        "\u2029",  # PARAGRAPH SEPARATOR
        # Zero-width / invisible format characters \u2014 no legitimate place in an argv token,
        # used to hide or splice content.
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u2060",  # WORD JOINER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
        "\u00ad",  # SOFT HYPHEN
    }
)


#: One or more backslashes right before a double quote (0.19.0, GHSA-m6qr-m48x-3xhh): on
#: Windows the program splits its command line there differently than the argv was built.
_BACKSLASH_QUOTE = re.compile(r'\\+"')
#: A backslash run at the end of an element: for a batch target it escapes the closing quote.
_BACKSLASH_END = re.compile(r"\\+\Z")
_BATCH_SUFFIXES = (".cmd", ".bat")
_BATCH_SHELLS = frozenset({"cmd", "cmd.exe"})


#: What Windows runs without cmd.exe: Node's launcher (cross-spawn) sends any other command,
#: ``npx`` resolved to ``npx.cmd`` included, through cmd.exe.
_NATIVE_SUFFIXES = (".exe", ".com")


def _runs_through_cmd(binary: str, windows: bool = False) -> bool:
    """Whether ``binary`` is a batch file or ``cmd`` itself (Windows drops a name's trailing
    dots and spaces, and ignores case). On Windows (0.19.0) so is any name that does not
    end in ``.exe`` or ``.com``: ``npx`` resolves to ``npx.cmd`` there."""
    name = re.split(r"[\\/]", binary.strip().strip('"'))[-1].rstrip(". ").lower()
    if name in _BATCH_SHELLS or name.endswith(_BATCH_SUFFIXES):
        return True
    return windows and not name.endswith(_NATIVE_SUFFIXES)


class StdioInjectionError(AirlockError):
    """Raised when an argv fails the STDIO command sanitiser."""

    def __init__(
        self,
        message: str,
        *,
        offending_arg: str | None = None,
        rule: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.offending_arg = offending_arg
        self.rule = rule
        self.details = details or {}
        super().__init__(message)


def _contains_banned_unicode(arg: str) -> str | None:
    """Return the first banned codepoint found in ``arg``, else ``None``."""
    for ch in arg:
        if ch in _BANNED_UNICODE_CODEPOINTS:
            return ch
        # Category "Cf" = Format characters; RTL overrides are in there, but
        # so are benign soft-hyphens etc. We only block the overrides above.
        if unicodedata.category(ch) == "Cc" and ch not in ("\t",):
            return ch
    return None


def _basename(path: str) -> str:
    """Return the trailing component of ``path`` (cross-platform)."""
    return os.path.basename(path) or path


def check_stdio_mode(policy: SecurityPolicy | None, *, from_manifest: bool) -> None:
    """Refuse a STDIO launch that ``policy.stdio_mode`` does not permit (v0.10.36).

    ``"disabled"`` refuses every launch, ``"manifest_only"`` one whose argv does not come
    from a signed manifest, and ``"allowlist"`` (the default) none. ``policy`` None is the
    default mode.

    Raises:
        StdioInjectionError: ``rule="stdio_mode"``.
    """
    mode = "allowlist" if policy is None else policy.stdio_mode
    if mode == "allowlist" or (mode == "manifest_only" and from_manifest):
        return
    raise StdioInjectionError(
        f"the policy's stdio_mode is {mode!r}, so this STDIO launch is refused",
        rule="stdio_mode",
        details={"stdio_mode": mode, "from_manifest": from_manifest},
    )


def validate_stdio_command(
    cmd: list[str],
    config: StdioGuardConfig,
    *,
    policy: SecurityPolicy | None = None,
    windows: bool | None = None,
) -> None:
    """Validate an MCP STDIO argv before it reaches ``subprocess.Popen``.

    Args:
        cmd: The argv list. Must be a non-empty list of strings (matches
            ``subprocess.Popen(args=[...], shell=False)`` semantics — we
            deliberately refuse any shell-invocation form). Since 0.20.0 anything but a
            sequence of strings (a bare command-line string, a generator, a dict) is
            refused as rule ``argv_shape``.
        config: ``StdioGuardConfig`` — typically
            ``stdio_guard_ox_defaults()`` from ``policy_presets``.
        policy: The policy whose ``stdio_mode`` applies (v0.10.36). ``"manifest_only"`` and
            ``"disabled"`` refuse every argv here. None applies no mode.
        windows: Whether the command runs on Windows (0.19.0): an element with a backslash
            right before a double quote is refused there (rule ``backslash_quote``,
            GHSA-m6qr-m48x-3xhh), and for a ``.cmd`` / ``.bat`` / ``cmd`` binary on any
            host, where an argument that ends in a backslash is refused too. None means this
            host (``sys.platform == "win32"``).

    Raises:
        StdioInjectionError: On any rule failure. ``rule`` attribute
            names the specific check that fired.
    """
    check_stdio_mode(policy, from_manifest=False)
    # 0.20.0: only a sequence of strings is an argv. A bare string was read one character at
    # a time ("node server.js --port 8080" passed as if each letter were an argument), and
    # a generator or a dict raised TypeError or KeyError from the indexing below.
    if not isinstance(cmd, Sequence) or isinstance(cmd, str | bytes | bytearray | memoryview):
        raise StdioInjectionError(
            f"argv must be a list or tuple of strings, not {type(cmd).__name__}; pass "
            "[binary, arg, ...], never one command line",
            rule="argv_shape",
            details={"type": type(cmd).__name__},
        )
    if not cmd:
        raise StdioInjectionError(
            "empty argv",
            rule="empty_argv",
        )
    if not all(isinstance(a, str) for a in cmd):
        raise StdioInjectionError(
            "non-string argv element",
            rule="non_string_argv",
        )

    binary = cmd[0]

    # Binary allowlist: either basename match, OR absolute path starts with
    # an allowed prefix.
    if os.path.isabs(binary):
        if not any(binary.startswith(p) for p in config.allowed_binary_prefixes):
            raise StdioInjectionError(
                f"absolute binary path '{binary}' is not under any allowed prefix",
                offending_arg=binary,
                rule="absolute_path_not_allowed",
                details={"allowed_prefixes": list(config.allowed_binary_prefixes)},
            )
    else:
        # A non-absolute binary must be a bare program name resolved on PATH, not a relative
        # path: "../python" / "evil/python" has basename "python" (allowlisted) yet Popen execs
        # the planted file at that relative path. Refuse any path separator. Adaptive red-team
        # wave 2 (v0.10.25).
        if "/" in binary or "\\" in binary:
            raise StdioInjectionError(
                f"relative binary path '{binary}' is not a bare program name",
                offending_arg=binary,
                rule="relative_path_binary",
                details={},
            )
        if config.allowed_binaries and _basename(binary) not in config.allowed_binaries:
            raise StdioInjectionError(
                f"binary '{binary}' is not in the allowlist",
                offending_arg=binary,
                rule="binary_not_allowlisted",
                details={"allowed_binaries": sorted(config.allowed_binaries)},
            )

    on_windows = windows if windows is not None else sys.platform == "win32"
    batch = _runs_through_cmd(binary, on_windows)
    quote_split = on_windows or batch

    # Per-arg checks.
    for i, arg in enumerate(cmd):
        # Metacharacter check.
        if not config.allow_shell_metachars:
            for meta in config.metachars:
                if meta in arg:
                    raise StdioInjectionError(
                        f"argv[{i}] contains shell metacharacter {meta!r}",
                        offending_arg=arg,
                        rule="shell_metachar",
                        details={"metachar": meta, "index": i},
                    )

        # A backslash run before a quote, split differently on Windows (0.19.0).
        quoted = quote_split and _BACKSLASH_QUOTE.search(arg) is not None
        if quoted or (batch and i > 0 and _BACKSLASH_END.search(arg)):
            where = "right before a double quote" if quoted else "at the end"
            raise StdioInjectionError(
                f"argv[{i}] has a backslash {where}, which a Windows program splits into "
                "other arguments than the ones checked",
                offending_arg=arg,
                rule="backslash_quote",
                details={"index": i},
            )

        # Unicode visual-spoofing / control-character check.
        bad = _contains_banned_unicode(arg)
        if bad is not None:
            raise StdioInjectionError(
                f"argv[{i}] contains banned unicode codepoint U+{ord(bad):04X}",
                offending_arg=arg,
                rule="banned_unicode",
                details={"codepoint": f"U+{ord(bad):04X}", "index": i},
            )

        # Deny-pattern check.
        for pattern in config.deny_patterns:
            if pattern.search(arg):
                raise StdioInjectionError(
                    f"argv[{i}] matches deny pattern {pattern.pattern!r}",
                    offending_arg=arg,
                    rule="deny_pattern",
                    details={"pattern": pattern.pattern, "index": i},
                )

    logger.debug(
        "stdio_command_validated",
        binary=binary,
        argc=len(cmd),
    )
