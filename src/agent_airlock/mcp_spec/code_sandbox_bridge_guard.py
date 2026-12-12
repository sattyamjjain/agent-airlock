"""Code-sandbox host-bridge guard (v0.10.31+, CVE-2026-120338 anchor).

NVD 2026-11-01 (CVE-2026-120338, CNA JFrog, CVSS 3.1 10.0): a generative-UI
tool runs caller-supplied Python inside a Pyodide (CPython-on-WASM) runtime
hosted in a Deno subprocess. The subprocess was started with read, write and
network permission, and the runner left the Deno API reachable on the
JavaScript global object, so sandboxed Python could reach the host through
Pyodide's ``js`` proxy (``from js import Deno`` / ``js.Deno.<call>``) and read
or write files as the server user. The usual remote path is an MCP tool
(``generate_prefab_ui``) that forwards its ``code`` argument into the sandbox,
reachable by any client on an unauthenticated server. Fixed upstream by
revoking the host permissions before accepting code.

This guard is the **second defence at the argument seam**: it refuses a
tool-call argument that carries a sandbox-escape host bridge, before the string
ever reaches the runtime. It targets the exploitation *class* — model-derived
code that reaches out of its sandbox to the host runtime — not one product;
version detection of the vulnerable package is not this library's job.

What it matches (any string argument, at any depth)
---------------------------------------------------
- **Pyodide-to-JS bridge**: ``from js import``, ``import js``, ``pyodide.ffi``,
  ``pyodide.code``, ``from pyodide import ffi`` / ``code``, ``pyodide_js``, ``js.Deno``,
  ``import os, js``, and those module names passed to ``__import__``,
  ``importlib.import_module``, ``find_spec`` or ``sys.modules`` — the proxy a Pyodide
  program uses to reach the host JS runtime.
- **Deno host API**: the ``Deno`` namespace used as anything but a read-only member.
  ``Deno.version``, ``Deno.build``, ``Deno.errors``, ``Deno.inspect`` and
  ``Deno.noColor`` pass; every other member is refused, ``Sync`` and ``Tls`` variants,
  ``dlopen``, ``serve``, ``kill`` and members added in later Deno releases included, as is
  a computed member (``Deno[name]``), the namespace passed on as a value
  (``const D = Deno``, ``f(Deno)``, ``{d: Deno}``, ``return Deno``,
  ``globalThis.Deno``) and the string ``"Deno"`` as an index or call argument
  (``globalThis["Deno"]``), TypeScript's non-null ``Deno!.`` and ``Deno!["..."]``
  included. ``typeof Deno`` and the word in prose pass.
- **Node bridge**: ``process.binding(``, ``process._linkedBinding(``,
  ``process.dlopen(``, ``process.getBuiltinModule(`` and any Node built-in that reaches
  the host (``child_process``, ``fs``, ``net``, ``http``, ``vm``, ``worker_threads`` and
  the rest of ``_NODE_HOST_MODULES``, with or without ``node:``) named in ``require``,
  ``require.call`` / ``apply``, a dynamic ``import()``, a static ``import`` or
  ``export ... from``, in any of JavaScript's three quote styles; the name
  ``child_process`` in any quoted string; and the module loader reached another way
  (``createRequire``, ``process.mainModule``, ``require.main``, ``Module._load``,
  ``module.constructor``, ``require`` handed on as a value).
- Operator-supplied ``extra_bridges`` (each matched as a literal substring).

Each value is read as written, NFKC-folded (Python folds identifiers so), with
JavaScript's ``\\u`` / ``\\u{}`` / ``\\x`` escapes decoded, and with ``/* */`` and ``//``
comments removed and backslash-newlines joined; a refusal on any reading refuses the
value.

Honest scope
------------
A **syntax-shape screen**, like :class:`EvalRCEGuard`. It catches the disclosed
class and the obvious spellings. It does not catch a bridge assembled at run time
*inside* the sandbox (``getattr(__import__(chr(106)+'s'), 'Deno')``,
``globalThis['De' + 'no']``, a name built from pieces, a base64 blob decoded and
exec'd): a string the guard cannot see through is not a string it can screen. Web APIs
every JavaScript runtime has (``fetch``, ``WebSocket``, ``Worker``) and Pyodide's
``pyfetch`` are not bridges by this definition; the sandbox's own network permission
governs them. Because the ``Deno`` rule refuses by default, a comment or string in a code
argument where the word ends a phrase after ``(``, ``,``, ``:`` or ``=``
(``# runtimes: Node, Deno``, ``"(Deno)"``) is refused too; the preset scopes the guard to
code-execution tools, where that is rare. The
real fix is to upgrade the sandbox runtime so the host API is not reachable and its
permissions are revoked before untrusted code runs (CVE-2026-120338 was fixed that way).
Pair this guard with ``AirlockConfig(startup_hook_check="warn")`` (the default since
V0.10.36) so a persistence file written through some other path is caught at the next
process start, and with the default :class:`SafePath` deny list, which now refuses
``.pth`` writes into site directories.

Why structural (no SDK import)
------------------------------
Compiled-regex pass over string values. No Pyodide, Deno or FastMCP dependency
is imported.

Primary source
--------------
https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-120338
https://github.com/PrefectHQ/prefab/security/advisories/GHSA-595q-jv4r-q7j9
"""

from __future__ import annotations

import enum
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from .._log import structlog

logger = structlog.get_logger("agent-airlock.mcp_spec.code_sandbox_bridge_guard")


class BridgeGroup(str, enum.Enum):
    """Which family a matched bridge primitive belongs to."""

    PYODIDE_JS = "pyodide_js"
    DENO_API = "deno_api"
    NODE_BRIDGE = "node_bridge"
    EXTRA = "extra"


#: Members of the ``Deno`` global a sandboxed program may read: the runtime's version and
#: build information, its error classes and its value formatting. None of them reaches the
#: host's files, processes, environment, native code or network. Every other member is
#: refused (0.19.1): the 2026-12-12 red-team seed walked past a list of the members to
#: refuse with ``readTextFileSync``, ``connectTls`` and ``readDir``, and ``dlopen``,
#: ``serve``, ``kill`` and ``stat`` were never on it.
_DENO_READ_ONLY_MEMBERS: frozenset[str] = frozenset(
    {"build", "errors", "inspect", "noColor", "version"}
)

#: JavaScript keywords after which the next word is an expression: ``return Deno`` hands
#: the namespace on as a value. ``typeof`` is left out on purpose, since ``typeof Deno``
#: only asks whether the runtime is Deno.
_EXPRESSION_KEYWORDS: frozenset[str] = frozenset(
    {
        "await",
        "case",
        "default",
        "delete",
        "do",
        "else",
        "extends",
        "in",
        "instanceof",
        "new",
        "of",
        "return",
        "throw",
        "void",
        "yield",
    }
)

#: A character before ``Deno`` (whitespace skipped) that makes it a value in an
#: expression: an assignment or destructuring (``=``), a call argument, array, object or
#: grouping (``( [ { , :``), a ternary or logical operand (``? | &``) and a member of
#: another object (``globalThis.Deno``, ``...Deno``). ``=>`` (an arrow body) counts too.
_VALUE_CONTEXT = frozenset("=([{,:?|&.")

_DENO_WORD = re.compile(r"(?<![\w$])Deno(?![\w$])")
# TypeScript's non-null assertion may sit between the name and the dot or bracket
# (``Deno!.readTextFileSync``, ``Deno!["run"]``): ``!`` never starts ``!=`` there.
_DENO_DOT = re.compile(r"\s*(?:!\s*){0,8}(?:\?\.|\.)(\s*)((?:[^\W\d]|\$)[\w$]*)")
_DENO_INDEX = re.compile(r"\s*(?:!\s*){0,8}(?:\?\.\s*)?\[")
# After a member reached across whitespace (``Deno.\n  readTextFile(...)``), a character
# that shows code rather than a sentence ending in "Deno.".
_CODE_AFTER_MEMBER = re.compile(r"\s*[(\[.`;)=?]")


class _DenoReach:
    """Find the ``Deno`` namespace used as anything but a read-only member or a word.

    Refused: ``Deno.<member>`` or ``Deno?.<member>`` for a member not in
    :data:`_DENO_READ_ONLY_MEMBERS` (whitespace allowed around the dot), any computed
    member (``Deno[...]``), ``Deno`` used as a value (``const D = Deno``,
    ``f(Deno)``, ``{a: Deno}``, ``...Deno``, ``return Deno``, ``globalThis.Deno``) and
    the string ``"Deno"`` as an index or as an argument after an object
    (``globalThis["Deno"]``, ``Reflect.get(globalThis, 'Deno')``). Admitted: a read-only
    member, ``typeof Deno``, the word followed by another word on its line
    (``Node, Deno and Bun``, ``It runs on Node. Deno is faster``) and a quoted name that
    is not an index (``'Deno Industries'``, ``print('Deno')``, ``['Node', 'Deno']``).
    One pass over the text, each match judged from the characters around it.
    """

    def search(self, text: str, /) -> bool:
        for match in _DENO_WORD.finditer(text):
            if self._reaches(text, match.start(), match.end()):
                return True
        return False

    @staticmethod
    def _reaches(text: str, start: int, end: int) -> bool:
        dot = _DENO_DOT.match(text, end)
        if dot is not None:
            gap, member = dot.group(1), dot.group(2)
            if member in _DENO_READ_ONLY_MEMBERS:
                return False
            if not gap or _CODE_AFTER_MEMBER.match(text, dot.end()):
                return True
        if _DENO_INDEX.match(text, end):
            return True
        before = _previous_visible(text, start)
        if before < 0:
            return False
        char = text[before]
        if char in "'\"`":
            return _quoted_name_reaches(text, before, end)
        if char in _VALUE_CONTEXT or (char == ">" and before > 0 and text[before - 1] == "="):
            return not _prose_follows(text, end)
        if char.isalnum() or char in "_$":
            word_start = before
            while word_start > 0 and (
                text[word_start - 1].isalnum() or text[word_start - 1] in "_$"
            ):
                word_start -= 1
            if text[word_start : before + 1] in _EXPRESSION_KEYWORDS:
                return not _prose_follows(text, end)
        return False


def _quoted_name_reaches(text: str, quote: int, end: int) -> bool:
    """Whether a quoted ``'Deno'`` names the global: an index (``globalThis['Deno']``) or
    an argument after an object (``Reflect.get(globalThis, 'Deno')``). A list of names
    (``['Node', 'Deno']``) or a printed word (``print('Deno')``) does not."""
    if not text.startswith(text[quote], end):
        return False  # the word inside a longer string: 'Deno Industries'
    opener = _previous_visible(text, quote)
    if opener < 0 or text[opener] not in "[,":
        return False
    owner = _previous_visible(text, opener)
    if owner < 0:
        return False
    if text[opener] == "[":
        return text[owner].isalnum() or text[owner] in "_$)].?!"
    return text[owner].isalnum() or text[owner] in "_$)]!"


#: Words that keep ``Deno`` a value when they follow it: TypeScript's ``(Deno as any)``.
_VALUE_SUFFIX_WORDS: frozenset[str] = frozenset({"as", "satisfies"})


def _prose_follows(text: str, end: int) -> bool:
    """Whether a word follows ``Deno`` on the same line (``Node, Deno and Bun``), which
    no expression that hands the namespace on allows, TypeScript's ``as`` and
    ``satisfies`` aside. A line break, a comment, punctuation or the end of the text
    after it leaves ``Deno`` the value (``const D = Deno`` then a newline)."""
    index = end
    while index < len(text) and text[index] in " \t":
        index += 1
    word_end = index
    while word_end < len(text) and (text[word_end].isalnum() or text[word_end] in "_$"):
        word_end += 1
    if word_end == index or not text[index].isalpha():
        return False
    return text[index:word_end] not in _VALUE_SUFFIX_WORDS


def _previous_visible(text: str, index: int) -> int:
    """The index of the last non-whitespace character before ``index``, or -1."""
    index -= 1
    while index >= 0 and text[index].isspace():
        index -= 1
    return index


#: Node built-in modules that reach the host: processes, files, the network, native code,
#: the module loader and the inspector. Pure-computation modules (``path``, ``util``,
#: ``crypto``, ``events``) are not listed.
_NODE_HOST_MODULES: tuple[str, ...] = (
    "child_process",
    "cluster",
    "dgram",
    "dns",
    "fs",
    "http",
    "http2",
    "https",
    "inspector",
    "module",
    "net",
    "os",
    "process",
    "repl",
    "sqlite",
    "tls",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
)
_NODE_MODULE = r"(?:node:)?(?:" + "|".join(_NODE_HOST_MODULES) + r")(?:/promises)?"


# One quote of any JavaScript string style, closed by the same quote (template literals
# included: ``require(`child_process`)`` was the 2026-12-12 seed's way past ``['"]``).
def _quoted(body: str) -> str:
    return r"""(['"`])""" + body + r"\1"


# ``require(``, ``require.call(null, `` and ``require.apply(null, [``. No two whitespace
# runs meet, so a long run of spaces is read in linear time.
_REQUIRE = r"\brequire\s*(?:\.\s*(?:call|apply)\s*)?\(\s*(?:[\w$.]+\s*,\s*)?(?:\[\s*)?"
# Dynamic ``import(``, static ``import ... from`` / ``export ... from`` and a bare
# ``import '...'``.
_IMPORT = r"(?:\bimport\s*\(\s*|\bfrom\s*|\bimport\s*(?=['\"`]))"
_PYODIDE_MODULES = r"(?:js|pyodide_js|pyodide\.ffi|pyodide\.code)"
# Node's module loader reached some other way than ``require("name")`` (0.19.1 review):
# ``createRequire``, ``process.mainModule`` / ``require.main``, ``Module._load``,
# ``module.constructor`` (the ``Module`` class in CommonJS) and ``require`` handed on as a
# value (``const r = require``, ``f(require)``, ``() => require``), after which any call
# loads a module. Last in the table, so a ``require("fs")`` keeps its own label.
_NODE_LOADER = (
    r"\bcreateRequire\b|\bmainModule\b|\brequire\s*\.\s*main\b"
    r"|\b(?:Module|constructor)\s*\.\s*_load\b|(?<![\w$.])module\s*\.\s*constructor\b"
    r"|(?:[=(,:\[?|&>]|\breturn)\s*require[ \t]*(?:[;,)\]}\n]|\Z)"
)


class _Matcher(Protocol):
    def search(self, string: str, /) -> object: ...


#: Ordered (label, group, matcher). Priority runs top to bottom so the most
#: specific primitive is the one reported: ``js.Deno`` before ``import js`` for
#: a string that contains both, and the Pyodide-JS proxy before the bare
#: ``Deno.*`` call it leads into.
def _build_primitives() -> tuple[tuple[str, BridgeGroup, _Matcher], ...]:
    return (
        ("js.Deno", BridgeGroup.PYODIDE_JS, re.compile(r"\bjs\s*\.\s*Deno\b")),
        ("from js import", BridgeGroup.PYODIDE_JS, re.compile(r"\bfrom\s+js\s+import\b")),
        (
            "import js",
            BridgeGroup.PYODIDE_JS,
            re.compile(r"\bimport\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*){0,32}js\b"),
        ),
        ("pyodide.ffi", BridgeGroup.PYODIDE_JS, re.compile(r"\bpyodide\s*\.\s*ffi\b")),
        ("pyodide.code", BridgeGroup.PYODIDE_JS, re.compile(r"\bpyodide\s*\.\s*code\b")),
        (
            "from pyodide import",
            BridgeGroup.PYODIDE_JS,
            re.compile(
                r"\bfrom\s+pyodide\s+import\s+(?:\([^)]{0,200}?|[^\n;#]{0,200}?)\b(?:ffi|code)\b"
            ),
        ),
        ("pyodide_js", BridgeGroup.PYODIDE_JS, re.compile(r"\bpyodide_js\b")),
        (
            "import by name",
            BridgeGroup.PYODIDE_JS,
            re.compile(
                r"(?:\b(?:__import__|import_module|find_spec)\s*\(\s*"
                r"|\bmodules\s*(?:\[|\.\s*get\s*\()\s*)"
                r"""(['"])""" + _PYODIDE_MODULES + r"\1"
            ),
        ),
        ("Deno host API", BridgeGroup.DENO_API, _DenoReach()),
        (
            "process.binding",
            BridgeGroup.NODE_BRIDGE,
            re.compile(r"\bprocess\s*(?:\?\.|\.)\s*(?:binding|_linkedBinding)\s*\("),
        ),
        (
            "process native load",
            BridgeGroup.NODE_BRIDGE,
            re.compile(r"\bprocess\s*(?:\?\.|\.)\s*(?:dlopen|getBuiltinModule)\s*\("),
        ),
        (
            "require(child_process)",
            BridgeGroup.NODE_BRIDGE,
            re.compile(_REQUIRE + _quoted(r"(?:node:)?child_process")),
        ),
        (
            "import(child_process)",
            BridgeGroup.NODE_BRIDGE,
            re.compile(_IMPORT + _quoted(r"(?:node:)?child_process")),
        ),
        ("node:child_process", BridgeGroup.NODE_BRIDGE, re.compile(r"node:child_process")),
        (
            "child_process named",
            BridgeGroup.NODE_BRIDGE,
            re.compile(_quoted(r"(?:node:)?child_process")),
        ),
        (
            "require(node host module)",
            BridgeGroup.NODE_BRIDGE,
            re.compile(_REQUIRE + _quoted(_NODE_MODULE)),
        ),
        (
            "import of node host module",
            BridgeGroup.NODE_BRIDGE,
            re.compile(_IMPORT + _quoted(_NODE_MODULE)),
        ),
        ("node module loader", BridgeGroup.NODE_BRIDGE, re.compile(_NODE_LOADER)),
    )


# Other ways the same text reads (0.19.1). JavaScript decodes ``\u0044eno``,
# ``\u{44}eno`` and ``\x44`` in names and strings, and a comment may sit between any two
# tokens (``Deno/**/.readTextFile``, ``= // x`` newline ``Deno``), so each value is also
# read with those escapes decoded and with comments removed; the comment-free reading also
# joins a backslash-newline, a line continuation in Python code and in JavaScript strings
# (``import os, \`` newline ``js``). Each extra reading can only add a refusal.
_JS_ESCAPE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_BLOCK_COMMENT = re.compile(r"/\*[\s\S]*?(?:\*/|\Z)")
_LINE_COMMENT = re.compile(r"//[^\n]*")
_LINE_JOIN = re.compile(r"\\\r?\n")


def _decode_escape(match: re.Match[str]) -> str:
    code = int(match.group(1) or match.group(2) or match.group(3), 16)
    return chr(code) if code <= 0x10FFFF else match.group(0)


def _readings(value: str) -> tuple[str, ...]:
    """The text as written, NFKC-folded, escape-decoded and with comments removed (and
    backslash-newlines joined)."""
    texts: dict[str, None] = {}
    for base in (value, unicodedata.normalize("NFKC", value)):
        for text in (base, _JS_ESCAPE.sub(_decode_escape, base)):
            texts.setdefault(text, None)
            bare = _LINE_COMMENT.sub("", _BLOCK_COMMENT.sub(" ", text))
            texts.setdefault(bare, None)
            texts.setdefault(_LINE_JOIN.sub("", bare), None)
    return tuple(texts)


#: Nesting deeper than this is refused rather than walked. A guard that stopped
#: looking at some depth would fail open on the payload one level below it.
_MAX_DEPTH = 32


class CodeSandboxBridgeVerdict(str, enum.Enum):
    """Stable reason codes for :class:`CodeSandboxBridgeDecision`."""

    ALLOW = "allow"
    DENY_BRIDGE = "deny_bridge"
    DENY_UNINSPECTABLE = "deny_uninspectable"


@dataclass(frozen=True)
class CodeSandboxBridgeDecision:
    """Outcome of a single :meth:`CodeSandboxBridgeGuard.evaluate` call.

    Mirrors the :class:`~agent_airlock.mcp_spec.eval_rce_guard.EvalRCEDecision`
    shape — all expose ``allowed: bool`` for chain-friendly composition.

    Attributes:
        allowed: True iff no host-bridge primitive matched.
        verdict: Stable :class:`CodeSandboxBridgeVerdict` value.
        detail: Free-form explanation.
        field: The argument (or nested ``field.key`` / ``field[i]`` path) the
            match sits in, or ``None`` on allow.
        matched_primitive: The bridge primitive label that fired
            (``"js.Deno"`` / ``"Deno host API"`` / ...), or ``None`` on allow
            or an uninspectable refusal.
        group: The :class:`BridgeGroup` the primitive belongs to, or ``None``.
    """

    allowed: bool
    verdict: CodeSandboxBridgeVerdict
    detail: str
    field: str | None
    matched_primitive: str | None
    group: BridgeGroup | None


class CodeSandboxBridgeGuard:
    """Fail-closed gate on sandbox-escape host-bridge calls in string arguments.

    Args:
        extra_bridges: Additional bridge spellings to refuse, each matched as a
            literal substring (``frozenset`` of ``str``). Use for a host API
            this guard does not ship, e.g. a vendor-specific escape.

    Raises:
        TypeError: ``extra_bridges`` is not a frozenset of str.
    """

    def __init__(self, *, extra_bridges: frozenset[str] = frozenset()) -> None:
        if not isinstance(extra_bridges, frozenset):
            raise TypeError(
                f"extra_bridges must be a frozenset[str]; got {type(extra_bridges).__name__}"
            )
        if not all(isinstance(b, str) for b in extra_bridges):
            raise TypeError("extra_bridges entries must be str")
        self._primitives: tuple[tuple[str, BridgeGroup, _Matcher], ...] = _build_primitives()
        # Operator-supplied bridges are matched as literal substrings, appended
        # in sorted order so a refusal is deterministic.
        self._extra: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
            (b, re.compile(re.escape(b))) for b in sorted(extra_bridges)
        )

    def evaluate(self, args: Mapping[str, Any] | None) -> CodeSandboxBridgeDecision:
        """Decide whether the call args carry a sandbox-escape host bridge.

        Every string is scanned at any depth: inside mappings, lists, tuples and
        sets, with ``bytes`` decoded strictly. ``None`` and a non-mapping are
        both handled. Nesting deeper than the guard walks, a container that
        contains itself, and bytes that are not UTF-8 are refused
        (``DENY_UNINSPECTABLE``) rather than skipped.

        Args:
            args: Tool-call argument mapping. ``None`` = allow.

        Returns:
            :class:`CodeSandboxBridgeDecision`. ``allowed=False`` maps to a
            refusal at the Airlock decorator boundary.
        """
        if args is None:
            return self._allow("no args to inspect")
        if not isinstance(args, Mapping):
            decision = self._scan_value("args", args, depth=0, ancestors=frozenset())
            return decision or self._allow("no sandbox host-bridge pattern matched")

        top = frozenset({id(args)})
        for key, value in args.items():
            decision = self._scan_value(str(key), value, depth=1, ancestors=top)
            if decision is not None:
                return decision
        return self._allow("no sandbox host-bridge pattern matched")

    def _scan_value(
        self, field: str, value: Any, *, depth: int, ancestors: frozenset[int]
    ) -> CodeSandboxBridgeDecision | None:
        """Scan a str/bytes value or walk a container; ``None`` when nothing fires."""
        if isinstance(value, str):
            return self._inspect_value(field=field, value=value)
        if isinstance(value, (bytes, bytearray, memoryview)):
            try:
                text = bytes(value).decode("utf-8")
            except UnicodeDecodeError:
                return self._deny_uninspectable(field, "is bytes that are not valid UTF-8")
            return self._inspect_value(field=field, value=text)
        children: list[tuple[str, Any]]
        if isinstance(value, Mapping):
            children = [(f"{field}.{key}", item) for key, item in value.items()]
        elif isinstance(value, (list, tuple, set, frozenset)):
            children = [(f"{field}[{idx}]", item) for idx, item in enumerate(value)]
        else:
            return None  # numbers, booleans, None and other objects carry no source text
        if depth >= _MAX_DEPTH:
            return self._deny_uninspectable(field, f"nests deeper than {_MAX_DEPTH} levels")
        if id(value) in ancestors:
            return self._deny_uninspectable(field, "contains itself")
        inner = ancestors | {id(value)}
        for child_field, child in children:
            decision = self._scan_value(child_field, child, depth=depth + 1, ancestors=inner)
            if decision is not None:
                return decision
        return None

    def _inspect_value(self, *, field: str, value: str) -> CodeSandboxBridgeDecision | None:
        """Return a deny decision if any bridge primitive fires on ``value``.

        Every reading :func:`_readings` gives is checked. Python folds an identifier to
        NFKC (PEP 3131), so until 0.10.33 ``from ｊｓ import Deno`` in fullwidth letters
        imported ``js`` and matched nothing; Python does not fold keywords, so the import
        keywords themselves still have to be ASCII to run. Since 0.19.1 the text is also
        read with JavaScript escapes decoded and with comments removed.
        """
        for text in _readings(value):
            for label, group, pattern in self._primitives:
                if pattern.search(text):
                    return self._deny_bridge(field, label, group)
            for label, extra in self._extra:
                if extra.search(text):
                    return self._deny_bridge(field, label, BridgeGroup.EXTRA)
        return None

    def _deny_bridge(
        self, field: str, primitive: str, group: BridgeGroup
    ) -> CodeSandboxBridgeDecision:
        logger.warning(
            "code_sandbox_bridge_match",
            field=field,
            primitive=primitive,
            group=group.value,
        )
        return CodeSandboxBridgeDecision(
            allowed=False,
            verdict=CodeSandboxBridgeVerdict.DENY_BRIDGE,
            detail=(
                f"field {field!r} reaches the sandbox host via {primitive!r} "
                f"({group.value}); refused (CVE-2026-120338 class)"
            ),
            field=field,
            matched_primitive=primitive,
            group=group,
        )

    def _deny_uninspectable(self, field: str, why: str) -> CodeSandboxBridgeDecision:
        logger.warning("code_sandbox_bridge_uninspectable", field=field, reason=why)
        return CodeSandboxBridgeDecision(
            allowed=False,
            verdict=CodeSandboxBridgeVerdict.DENY_UNINSPECTABLE,
            detail=(
                f"field {field!r} {why}, so the guard cannot inspect all of it; refused "
                "rather than skipped"
            ),
            field=field,
            matched_primitive=None,
            group=None,
        )

    def _allow(self, reason: str) -> CodeSandboxBridgeDecision:
        return CodeSandboxBridgeDecision(
            allowed=True,
            verdict=CodeSandboxBridgeVerdict.ALLOW,
            detail=reason,
            field=None,
            matched_primitive=None,
            group=None,
        )


__all__ = [
    "BridgeGroup",
    "CodeSandboxBridgeDecision",
    "CodeSandboxBridgeGuard",
    "CodeSandboxBridgeVerdict",
]
