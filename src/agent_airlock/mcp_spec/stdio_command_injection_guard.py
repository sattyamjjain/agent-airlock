"""MCP STDIO command-injection guard (v0.7.6+, carried from 2026-05-11 prompt).

Snyk ToxicSkills disclosed via Help Net Security 2026-05-05:
"1 in 4 MCP servers opens AI agent security to code execution risk".
MCP STDIO transport accepts an argv vector that often arrives via
the model's tool-call payload — a shell metachar (``;``, ``&&``,
``||``, ``|``, newline, backtick, ``$(``) in any element opens an
injection path. This guard fails-closed on:

1. A **stop-parsing token** (``--%``) as any whole element of
   ``command`` or ``args`` — see below, OR
2. Shell metachars in any element of ``command`` or ``args``, OR
3. Path traversal (``../`` resolving outside an operator-supplied
   cwd allowlist), OR
4. A ``command`` or ``args`` the guard cannot read: anything but a
   string or a sequence of strings (v0.10.24; such a field used to be
   skipped, so nothing in it was checked), OR
5. A ``%NAME%`` or ``!NAME!`` expansion in an element when the command is
   a Windows batch file (``.cmd`` / ``.bat``) or ``cmd`` itself (v0.10.40,
   below), OR
6. One or more backslashes right before a double quote in an element, when
   the command is a batch file or ``cmd``, or the guard evaluates for
   Windows (0.19.0, below).

The other stdio check (0.20.0)
------------------------------
:func:`agent_airlock.mcp_spec.stdio_guard.validate_stdio_command` keeps its own copy of
each rule. Since 0.20.0 its metacharacter set (``StdioGuardConfig.metachars``) holds every
token in :data:`DEFAULT_SHELL_METACHARS`: it gained a lone ``&``, ``<(`` and ``>(``. It also
refuses a lone ``$``, as it has since v0.5.1, and this guard does not, on purpose: this guard
reads arguments a model wrote, where ``$`` is ordinary text, and the CVE-2026-108953 and
CVE-2026-111451 fixtures pin that a bare ``$VAR`` passes (``SafeURL`` draws the same line).
``validate_stdio_command`` reads a launch argv from configuration.

Backslash before a quote (0.19.0, GHSA-m6qr-m48x-3xhh)
------------------------------------------------------
On Windows a child process gets one command-line string, and the program
splits it into arguments itself. A launcher that quotes each element for
that string has to double every backslash that precedes a ``"``; cross-spawn
before 7.1.0 and 6.0.7 did not (CVE-2026-137198), so an element such as
``--name=a\\" --config=evil.json`` was split into two arguments, and the
second was an option the caller never passed. Whether a launcher between
Airlock and the process gets this right is not something this guard can
see, so for a batch target (always) and for any target when evaluating for
Windows (``windows=True``, or ``None`` on a Windows host) an element with
``\\"`` in it is refused (``DENY_BACKSLASH_QUOTE``). For a batch target an
element that ends in a backslash is refused too: the advisory's
``C:\\some\\dir\\\\`` escaped the closing quote cmd.exe was given and
swallowed the arguments after it. A quote without a backslash, or a
backslash inside an element, passes. The metacharacter check runs first,
so ``a\\" & calc`` still reports ``DENY_SHELL_METACHAR``.

Batch-file expansion (v0.10.40)
-------------------------------
Windows runs a ``.cmd`` or ``.bat`` file through ``cmd.exe``, which expands
``%NAME%`` (and ``!NAME!`` under delayed expansion) in the arguments after
this guard has read them. Substring and substitution forms
(``%PATH:~0,1%``, ``%NAME:a=b%``) can build a metacharacter the metachar
scan never saw, so ``run.cmd`` given ``%COMSPEC%`` or ``%PATH:~0,1%calc``
was allowed. For a batch target such an element is refused
(``DENY_BATCH_EXPANSION``); a lone ``%`` (``100%``, ``50% off``) is not an
expansion. cross-spawn's CVE-2026-137199 (GHSA-ghv9-86vm-4v8m) is Windows
batch-file command injection; its advisory body was not read, so this check
is not claimed to match it. The check keys on the command as given: a bare
``npx`` that Windows resolves to ``npx.cmd`` through ``PATHEXT`` is not
recognised.

Stop-parsing tokens (CVE-2026-19591)
------------------------------------
PowerShell's ``--%`` stops the parser: everything after it is handed to
the native command verbatim, without PowerShell's normal quoting,
variable-expansion or metachar rules. An argv-shaped safety scan
therefore **stops describing what will actually execute** the moment the
token appears, so scanning the remaining elements for metachars answers
a question about a command line that PowerShell will not construct.

That is not a hypothetical. In CVE-2026-19591 (CVSS 8.8, CWE-150) the
OpenAI Codex CLI's command-safety parser lowered PowerShell AST elements
into argv-like words and interpreted ``--%`` differently from PowerShell
itself, so a command it classified *safe* ran without approval — a chain
that ends in a rewritten Codex config launching an attacker-controlled
MCP server. Upstream's fix (openai/codex#22643) does not add ``--%`` to
a metachar list; it treats stop-parsing forms as **unsupported** and
routes them to the conservative path. This guard takes the same
position, which is also its own deny-by-default posture: an argv whose
model has been invalidated is refused, not reasoned about.

Matching is on a **whole argv element**, never a substring, because that
is PowerShell's own rule — ``--%`` is only the stop-parsing token when it
stands alone. Substring matching would deny ordinary arguments that
merely contain the characters (``date +--%Y``,
``curl -w '--%{http_code}'``) while adding no security.

The traversal check is **opt-in** (empty allowlist disables it) so
that operators who route their MCP servers through a fixed cwd can
opt in without forcing the check on callers who don't.

Why structural (no SDK import)
------------------------------
Regex / string-set match over the argv. No ``mcp`` package consumed.
Operators on a non-default metachar vocabulary can extend via
``extra_metachars``.

Honest scope
------------
- The metachar set captures the disclosed exploitation primitives.
  Determined attackers can sometimes shell-quote around individual
  metachars in narrow contexts — operators with a fixed-binary
  policy should ALSO use
  :class:`agent_airlock.runtime.manifest_only_allowlist.AllowlistVerdict`
  as a second layer.

Primary source
--------------
https://www.helpnetsecurity.com/2026/05/05/ai-agent-security-skills-blind-spots/
https://github.com/advisories/GHSA-m6qr-m48x-3xhh (the backslash-quote split)
"""

from __future__ import annotations

import enum
import os
import re
import shlex
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .._base_dir import current_base
from .._log import structlog

logger = structlog.get_logger("agent-airlock.mcp_spec.stdio_command_injection_guard")


# Default shell metachar block-list. Operators can extend via
# ``extra_metachars``. Newline + carriage return cover the multi-line
# injection variant where the attacker hides the second command
# after a newline. Backtick + ``$(`` cover command substitution.
# ``&`` (single) is the async / background separator — a one-char swap from the caught ``;``
# that evaded the guard until v0.10.25 (adaptive red-team wave 2); ``<(`` / ``>(`` are process
# substitution, the direct analogue of the caught ``$(``. Bare ``<`` / ``>`` are deliberately
# NOT in the default set: they appear in benign args (``pkg>=1.0``), so an operator who needs
# redirection blocked adds them via ``extra_metachars``.
DEFAULT_SHELL_METACHARS: frozenset[str] = frozenset(
    {";", "&", "&&", "||", "|", "\n", "\r", "`", "$(", "<(", ">("}
)

# Tokens that switch the shell out of its normal parsing rules, so that an
# argv-shaped safety scan no longer describes the command that will run.
# Compared by **whole-element equality**, not substring: ``--%`` is only
# PowerShell's stop-parsing token when it stands alone, so substring matching
# would deny benign arguments that merely contain those characters
# (``date +--%Y``) without blocking anything a substring match would catch.
# See the module docstring and CVE-2026-19591.
DEFAULT_STOP_PARSING_TOKENS: frozenset[str] = frozenset({"--%"})

#: ``cmd.exe``'s expansions: ``%NAME%`` (``%NAME:~a,b%`` and ``%NAME:x=y%`` included) and,
#: under delayed expansion, ``!NAME!``. A name starts with no whitespace, so ``50% to 60%``
#: and ``Hello! World!`` are text.
_BATCH_EXPANSION = re.compile(r"%[^%\s:]+(?::[^%]*)?%|![^!\s:]+(?::[^!]*)?!")
#: One or more backslashes right before a double quote: where a Windows command line is
#: split differently than its argv was built (GHSA-m6qr-m48x-3xhh).
_BACKSLASH_QUOTE = re.compile(r'\\+"')
#: A backslash run at the end of an element: for a batch target it escapes the closing quote.
_BACKSLASH_END = re.compile(r"\\+\Z")
#: Programs that read their arguments through ``cmd.exe``.
_BATCH_SUFFIXES = (".cmd", ".bat")
_BATCH_SHELLS = frozenset({"cmd", "cmd.exe"})


def _logged(value: str, limit: int = 200) -> str:
    """``value`` for a log line, masked as an audit preview is and cut to ``limit`` (0.20.0:
    the default detectors and the call's known secrets; until then it was logged as given)."""
    from ..audit import masked_for_log

    return masked_for_log(value, limit=limit)


class StdioCommandInjectionVerdict(str, enum.Enum):
    """Stable reason codes for :class:`StdioCommandInjectionDecision`."""

    ALLOW = "allow"
    DENY_SHELL_METACHAR = "deny_shell_metachar"
    DENY_PATH_TRAVERSAL = "deny_path_traversal"
    # Bandit's B105 heuristic keys on the identifier ending in ``TOKEN`` and reads
    # the literal as a credential. It is a stable reason code in a str-Enum of
    # verdicts, alongside the two above; there is no secret here. Renaming the
    # member to dodge the heuristic would make the worse name win, and the value
    # is part of the public wire contract (``decision.verdict.value``).
    DENY_STOP_PARSING_TOKEN = "deny_stop_parsing_token"  # nosec B105 - a verdict code, not a credential
    DENY_UNINSPECTABLE = "deny_uninspectable"
    DENY_BATCH_EXPANSION = "deny_batch_expansion"
    # Backslashes before a double quote, for a batch target or on Windows (0.19.0,
    # GHSA-m6qr-m48x-3xhh / CVE-2026-137198).
    DENY_BACKSLASH_QUOTE = "deny_backslash_quote"


@dataclass(frozen=True)
class StdioCommandInjectionDecision:
    """Outcome of a single :meth:`StdioCommandInjectionGuard.evaluate` call.

    Mirrors the field shape of :class:`AllowlistVerdict`,
    :class:`OutcomesRubricDecision`, :class:`FilterEvalRCEDecision`,
    and :class:`OIDCPublishWindowDecision` — all expose
    ``allowed: bool`` so an integrator can chain guards on a single
    short-circuit predicate.

    Attributes:
        allowed: True iff no injection pattern was detected.
        verdict: A stable :class:`StdioCommandInjectionVerdict` value.
        detail: Free-form human-readable explanation.
        matched_metachar: The metachar that fired, or ``None`` when
            ``allowed=True`` or the verdict is path-traversal.
        matched_path: The offending path, or ``None`` when the
            verdict is metachar.
        matched_stop_parsing_token: The stop-parsing token that fired
            (e.g. ``"--%"``), or ``None`` for every other verdict.
            Optional with a default so adding it did not break the
            three existing construction sites or any caller
            constructing this decision positionally.
    """

    allowed: bool
    verdict: StdioCommandInjectionVerdict
    detail: str
    matched_metachar: str | None
    matched_path: str | None
    matched_stop_parsing_token: str | None = None


class StdioCommandInjectionGuard:
    """Fail-closed gate on MCP STDIO argv shape (shell metachar + path traversal).

    Args:
        cwd_allowlist: Tuple of absolute path prefixes. When non-empty,
            any path-shaped argv element that resolves OUTSIDE this
            set raises :attr:`StdioCommandInjectionVerdict.DENY_PATH_TRAVERSAL`.
            Empty (default) disables the traversal check.
        extra_metachars: Frozenset of additional characters to treat
            as shell metachars. Merged with
            :data:`DEFAULT_SHELL_METACHARS`. Empty (default) uses only
            the default set.
        stop_parsing_tokens: Frozenset of whole argv elements that
            invalidate the argv model and are refused outright.
            Defaults to :data:`DEFAULT_STOP_PARSING_TOKENS` (``--%``).
            Pass ``frozenset()`` to disable the check for a deployment
            that has no PowerShell reachable from its argv.
        windows: Whether the command runs on Windows, where a backslash before a double
            quote is refused in any element (0.19.0). None (the default) means this host:
            ``sys.platform == "win32"``. A batch target is checked whatever this says.

    Raises:
        TypeError: ``cwd_allowlist`` is not a tuple,
            ``extra_metachars`` / ``stop_parsing_tokens`` is not a
            frozenset, or ``windows`` is not a bool or None.
    """

    # Set on an instance only when given, so a guard built without it keeps its digest.
    _windows: bool | None = None

    def __init__(
        self,
        *,
        cwd_allowlist: tuple[str, ...] = (),
        extra_metachars: frozenset[str] = frozenset(),
        stop_parsing_tokens: frozenset[str] = DEFAULT_STOP_PARSING_TOKENS,
        windows: bool | None = None,
    ) -> None:
        if not isinstance(cwd_allowlist, tuple):
            raise TypeError(
                f"cwd_allowlist must be a tuple[str, ...]; got {type(cwd_allowlist).__name__}"
            )
        if not isinstance(extra_metachars, frozenset):
            raise TypeError(
                f"extra_metachars must be a frozenset[str]; got {type(extra_metachars).__name__}"
            )
        if not isinstance(stop_parsing_tokens, frozenset):
            raise TypeError(
                "stop_parsing_tokens must be a frozenset[str]; "
                f"got {type(stop_parsing_tokens).__name__}"
            )
        self._cwd_allowlist = cwd_allowlist
        self._metachars = DEFAULT_SHELL_METACHARS | extra_metachars
        # Longest first (then alphabetical) so a specific token wins over a substring of it:
        # "&&" / "<(" / ">(" / "$(" report before "&", and the match is deterministic across
        # runs rather than depending on frozenset iteration order (v0.10.25).
        self._metachars_ordered = tuple(sorted(self._metachars, key=lambda m: (-len(m), m)))
        self._stop_parsing_tokens = stop_parsing_tokens
        if windows is not None:
            if not isinstance(windows, bool):
                raise TypeError(f"windows must be a bool or None; got {type(windows).__name__}")
            self._windows = windows

    def evaluate(self, args: Mapping[str, Any] | None) -> StdioCommandInjectionDecision:
        """Decide whether the call args carry a STDIO command-injection shape.

        Args:
            args: The tool call's argument dict. ``None`` = no payload
                = allow. Inspected fields: ``command`` and ``args``, each
                a string or a sequence of strings. Until v0.10.21 a list
                ``command`` and a string ``args`` were skipped, so nothing
                in them was ever checked; until v0.10.24 so were a non-string
                element (a nested list, ``bytes``) and a ``command`` or
                ``args`` of any other type. Those are now refused
                (``DENY_UNINSPECTABLE``).

        Returns:
            :class:`StdioCommandInjectionDecision`. Callers map
            ``allowed=False`` to a refusal at the Airlock decorator
            boundary.
        """
        if args is None:
            return self._allow("no args to inspect")
        if not isinstance(args, Mapping):
            # Until 0.10.26 a list or a string here raised ``AttributeError`` out of
            # ``evaluate``; a payload this guard cannot read is refused, not skipped.
            kind = type(args).__name__
            logger.warning(
                "stdio_command_injection_uninspectable",
                field="args",
                value_type=kind,
            )
            return StdioCommandInjectionDecision(
                allowed=False,
                verdict=StdioCommandInjectionVerdict.DENY_UNINSPECTABLE,
                detail=(
                    f"call args are a {kind}, not a mapping; a shape this guard cannot "
                    "read is refused, not skipped"
                ),
                matched_metachar=None,
                matched_path=None,
            )

        # Refuse an argv field this guard cannot read before reasoning about the rest:
        # every check below sees only strings, so anything else would pass unexamined.
        unreadable = _unreadable_argv_field(args)
        if unreadable is not None:
            field_name, value = unreadable
            kind = type(value).__name__
            logger.warning(
                "stdio_command_injection_uninspectable",
                field=field_name,
                value_type=kind,
            )
            return StdioCommandInjectionDecision(
                allowed=False,
                verdict=StdioCommandInjectionVerdict.DENY_UNINSPECTABLE,
                detail=(
                    f"argv field {field_name!r} is a {kind}, not a string or a sequence of "
                    f"strings; a shape this guard cannot read is refused, not skipped"
                ),
                matched_metachar=None,
                matched_path=None,
            )

        # 0) A stop-parsing token is checked FIRST and by whole-element
        #    equality. It has to come first because once the token is present
        #    the rest of the argv is passed to the native command verbatim, so
        #    a metachar verdict over the remaining elements would be answering
        #    a question about a command line the shell will not build. Refuse
        #    rather than reason about it — the same position upstream took in
        #    openai/codex#22643. See CVE-2026-19591.
        for value in self._argv_tokens(args):
            if value in self._stop_parsing_tokens:
                logger.warning(
                    "stdio_command_injection_stop_parsing_token",
                    token=value,
                )
                return StdioCommandInjectionDecision(
                    allowed=False,
                    verdict=StdioCommandInjectionVerdict.DENY_STOP_PARSING_TOKEN,
                    detail=(
                        f"argv element {value!r} is a shell stop-parsing token: everything "
                        f"after it is passed to the native command verbatim, so this argv "
                        f"no longer describes what would execute (CVE-2026-19591 class)"
                    ),
                    matched_metachar=None,
                    matched_path=None,
                    matched_stop_parsing_token=value,
                )

        # 1) Walk every argv element for shell metachars.
        for value in self._argv_strings(args):
            metachar = self._find_metachar(value)
            if metachar is not None:
                logger.warning(
                    "stdio_command_injection_metachar",
                    metachar=metachar,
                    snippet=_logged(value, 64),
                )
                return StdioCommandInjectionDecision(
                    allowed=False,
                    verdict=StdioCommandInjectionVerdict.DENY_SHELL_METACHAR,
                    detail=(
                        f"argv element contains shell metachar "
                        f"{metachar!r} (MCP STDIO injection class)"
                    ),
                    matched_metachar=metachar,
                    matched_path=None,
                )

        # 1b) A batch file's arguments go through cmd.exe, which expands %NAME% and
        #     !NAME! after this check: refuse an expansion there (v0.10.40).
        windows = self._windows if self._windows is not None else sys.platform == "win32"
        batch = _runs_through_cmd(args, windows)
        if batch:
            for value in self._argv_strings(args):
                match = _BATCH_EXPANSION.search(value)
                if match is not None:
                    logger.warning(
                        "stdio_command_injection_batch_expansion",
                        expansion=match.group(0)[0],
                    )
                    return StdioCommandInjectionDecision(
                        allowed=False,
                        verdict=StdioCommandInjectionVerdict.DENY_BATCH_EXPANSION,
                        detail=(
                            f"argv element holds the cmd.exe expansion {match.group(0)!r} and "
                            f"the command is a batch file: cmd.exe expands this after the "
                            f"check; pass the value through env"
                        ),
                        matched_metachar=match.group(0)[0],
                        matched_path=None,
                    )

        # 1c) A backslash run before a double quote is split differently by a Windows
        #     program than the argv was built (0.19.0, GHSA-m6qr-m48x-3xhh).
        #     For a batch target a trailing backslash run escapes the closing quote too.
        if windows or batch:
            for value in self._argv_strings(args):
                quoted = _BACKSLASH_QUOTE.search(value) is not None
                if quoted or (batch and _BACKSLASH_END.search(value)):
                    where = "right before a double quote" if quoted else "at the end"
                    logger.warning("stdio_command_injection_backslash_quote", where=where)
                    return StdioCommandInjectionDecision(
                        allowed=False,
                        verdict=StdioCommandInjectionVerdict.DENY_BACKSLASH_QUOTE,
                        detail=(
                            f"argv element has a backslash {where}, and the command runs "
                            f"{'through cmd.exe' if batch else 'on Windows'}: the program "
                            "would split it into arguments other than the ones checked"
                        ),
                        matched_metachar='\\"' if quoted else "\\",
                        matched_path=None,
                    )

        # 2) If the operator opted into the traversal check, inspect
        #    each argv element that looks like a path.
        if self._cwd_allowlist:
            for value in self._argv_tokens(args):
                if self._is_path_traversal(value):
                    logger.warning(
                        "stdio_command_injection_path_traversal",
                        path=_logged(value),
                        cwd_allowlist=self._cwd_allowlist,
                    )
                    return StdioCommandInjectionDecision(
                        allowed=False,
                        verdict=StdioCommandInjectionVerdict.DENY_PATH_TRAVERSAL,
                        detail=(
                            f"argv element {value!r} resolves outside the operator "
                            f"cwd allowlist {self._cwd_allowlist!r}"
                        ),
                        matched_metachar=None,
                        matched_path=value,
                    )

        return self._allow("no injection pattern matched")

    def _allow(self, reason: str) -> StdioCommandInjectionDecision:
        return StdioCommandInjectionDecision(
            allowed=True,
            verdict=StdioCommandInjectionVerdict.ALLOW,
            detail=reason,
            matched_metachar=None,
            matched_path=None,
        )

    def _argv_strings(self, args: Mapping[str, Any]) -> Iterable[str]:
        """Yield every argv-shaped string from the args dict, whole.

        ``command`` and ``args`` are each read as one string or as a sequence of
        strings. Used by the metachar scan, where a match anywhere in a string counts.
        """
        for key in ("command", "args"):
            value = args.get(key)
            if isinstance(value, str):
                yield value
            elif isinstance(value, (list, tuple)):
                for item in value:
                    if isinstance(item, str):
                        yield item

    def _argv_tokens(self, args: Mapping[str, Any]) -> Iterable[str]:
        """Yield argv elements: sequence items as given, bare strings split like a shell.

        A bare string is a shell-form command line, so a stop-parsing token or a path
        inside it is one token of that line, not the whole string. Used by the checks
        that compare whole elements (stop-parsing tokens, path traversal).
        """
        for key in ("command", "args"):
            value = args.get(key)
            if isinstance(value, str):
                yield from _shell_tokens(value)
            elif isinstance(value, (list, tuple)):
                for item in value:
                    if isinstance(item, str):
                        yield item

    def _find_metachar(self, value: str) -> str | None:
        for ch in self._metachars_ordered:
            if ch in value:
                return ch
        return None

    def _is_path_traversal(self, value: str) -> bool:
        """Return True iff ``value`` looks like a path AND resolves outside the allowlist.

        A value is "path-shaped" when it contains ``/`` or ``\\``. We
        normalise via ``os.path.abspath`` against a synthetic CWD so
        ``../`` segments are resolved deterministically regardless of
        the caller's actual CWD. In a door's call (1.3.10) a relative one is
        read where the host opens it, under the call's base directory
        (``_base_dir``), as 1.3.9's hook doors handed it over made absolute;
        with no directory named it meets the synthetic CWD, as before.
        """
        if "/" not in value and "\\" not in value:
            return False
        # Normalise the path against a synthetic non-existent root so
        # relative paths like ``../../etc/passwd`` resolve to a definite
        # location for prefix-comparison. NO filesystem IO occurs — the
        # base is never created, opened, or listed; it's only used as
        # the leading component for ``os.path.normpath`` resolution of
        # ``..`` segments. The literal string below is therefore not a
        # "tmp directory usage" in the Bandit B108 sense.
        _SYNTHETIC_BASE_FOR_NORMPATH = "/airlock-synthetic-base-for-normpath"
        base = current_base()
        if os.path.isabs(value):
            normalised = os.path.normpath(value)
        elif base is not None and base.path:
            normalised = os.path.normpath(os.path.join(base.path, value))
        else:
            normalised = os.path.normpath(os.path.join(_SYNTHETIC_BASE_FOR_NORMPATH, value))
        return not any(
            normalised == root or normalised.startswith(root.rstrip("/") + "/")
            for root in self._cwd_allowlist
        )


def _unreadable_argv_field(args: Mapping[str, Any]) -> tuple[str, object] | None:
    """Return ``(field, value)`` for the first ``command`` / ``args`` part that is not a string.

    Each field may be absent, ``None``, a string, or a list or tuple of strings.
    """
    for key in ("command", "args"):
        value = args.get(key)
        if value is None or isinstance(value, str):
            continue
        if isinstance(value, (list, tuple)):
            for idx, item in enumerate(value):
                if not isinstance(item, str):
                    return f"{key}[{idx}]", item
            continue
        return key, value
    return None


#: What Windows runs without cmd.exe: Node's launcher (cross-spawn) sends any other command,
#: ``npx`` resolved to ``npx.cmd`` included, through cmd.exe.
_NATIVE_SUFFIXES = (".exe", ".com")


def _runs_through_cmd(args: Mapping[str, Any], windows: bool = False) -> bool:
    """Whether the command is a batch file or ``cmd`` itself, by the name of its program:
    the first element of a list ``command``, or a string ``command`` whole and as its first
    shell word. Windows drops a name's trailing dots and spaces, and ignores case. On
    Windows (0.19.0) so is any program whose name does not end in ``.exe`` or ``.com``."""
    command = args.get("command")
    head = command[0] if isinstance(command, (list, tuple)) and command else command
    if not isinstance(head, str):
        return False
    words = _shell_tokens(head)[:1] if not isinstance(command, (list, tuple)) else []
    for spelled in {head, *words}:
        if _program_name(spelled) in _BATCH_SHELLS or _program_name(spelled).endswith(
            _BATCH_SUFFIXES
        ):
            return True
    # The extension rule reads the program alone: a whole shell line ends in its last word.
    program = _program_name(words[0] if words else head)
    return windows and bool(program) and not program.endswith(_NATIVE_SUFFIXES)


def _program_name(spelled: str) -> str:
    """A program's file name as Windows reads it: no directory, case or trailing dots."""
    return re.split(r"[\\/]", spelled.strip().strip('"'))[-1].rstrip(". ").lower()


def _shell_tokens(line: str) -> list[str]:
    """Split a shell-form string the way a POSIX shell would, or on whitespace if it can't."""
    try:
        return shlex.split(line)
    except ValueError:  # unbalanced quotes: still inspect what is there
        return line.split()


__all__ = [
    "DEFAULT_SHELL_METACHARS",
    "StdioCommandInjectionDecision",
    "StdioCommandInjectionGuard",
    "StdioCommandInjectionVerdict",
]
