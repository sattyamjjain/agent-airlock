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
  ``pyodide.code``, ``pyodide.__dict__``, ``from pyodide import ffi`` / ``code`` / ``*``,
  ``pyodide_js``, ``js.Deno``, ``from js.<name> import``, ``import os, js`` and
  ``import os . path, js`` (however many modules come first), those module names (plain
  ``pyodide`` and any ``pyodide`` submodule too) in any argument of ``__import__``,
  ``importlib.import_module``, ``find_spec``, ``resolve_name``, ``run_module`` and the
  other loaders, keyword arguments and a relative name's ``package`` included, or of
  ``sys.modules`` indexed, read through any method or passed first to a function
  (``dict.get(sys.modules, 'js')``), with any Python string prefix or triple quotes and a
  ``#`` comment allowed before the bracket (0.19.3), also where a string would hide the call
  (an f-string's field, ``exec("...")``); one of the loaders that return what they load
  (``__import__``, ``import_module``, ``pkgutil.resolve_name``, importlib's ``_gcd_import``
  and ``_find_and_load``) handed on as a value (``imp = __import__``, ``x = None or
  __import__``, ``print(__import__)``), imported under another name, called through
  ``__call__``, replaced on a module (``builtins.__import__ = hook``) or looked up by name
  (``__builtins__['__import__']``, ``getattr(importlib, 'import_module')``), but not a
  parameter, keyword argument, import list or ``__all__`` entry of that name. Since 1.3.7
  a second reading beside the first also counts a parameter's annotation (``def h(a:
  __import__)``), a dict key or slice bound (``{__import__: 0}``, ``s[__import__:]``), a
  t-string field (``t'{__import__}'``: the template keeps the object), a template literal
  read as PEP 701 nests quotes (``f"{d["k"]}{(g := __import__)}"``), a by-name call
  whatever its other arguments (``getattr(__import__('builtins'), r'__import__')``,
  ``dict.get(vars(builtins), '__import__')``, ``operator.methodcaller('__import__', n)``)
  and the text of a literal that ``eval``, ``exec`` or ``compile`` runs, pieces joined
  (``eval('__imp' 'ort__')``); and ``pyodide`` under another name (``import pyodide as p``, ``p =
  pyodide``, ``getattr(pyodide, 'code')``, ``pyodide.__getattribute__``) — the proxy a
  Pyodide program uses to reach the host JS runtime.
- **Deno host API**: the ``Deno`` namespace used as anything but a read-only member.
  ``Deno.version``, ``Deno.build``, ``Deno.errors``, ``Deno.inspect`` and
  ``Deno.noColor`` pass; every other member is refused, ``Sync`` and ``Tls`` variants,
  ``dlopen``, ``serve``, ``kill`` and members added in later Deno releases included, as is
  a computed member (``Deno[name]``), the namespace passed on as a value
  (``const D = Deno``, ``f(Deno)``, ``{d: Deno}``, ``return Deno``,
  ``globalThis.Deno``) and the string ``"Deno"`` as an index or call argument
  (``globalThis["Deno"]``), TypeScript's non-null ``Deno!.`` and ``Deno!["..."]`` (any
  number of ``!``) and its ``<any>Deno`` cast included, comments beside the name skipped
  where it sits. A member reached across whitespace (``Deno. readTextFileSync``) is
  refused when code follows it, or when it is lowercase and no word follows it on its
  line, as in a sentence; a capitalised word with nothing after it (``Built on Deno.
  Version``) reads as the next sentence. ``typeof Deno`` and the word in prose pass.
- **Node bridge**: ``process.binding``, ``process._linkedBinding``, ``process.dlopen``
  and ``process.getBuiltinModule`` (called or not, ``?.`` or computed), and any Node
  built-in that reaches
  the host (``child_process``, ``fs``, ``net``, ``http``, ``vm``, ``worker_threads`` and
  the rest of ``_NODE_HOST_MODULES``, with or without ``node:``, any subpath included)
  named in ``require``,
  ``require?.``, ``_load(...)`` on any receiver, a dynamic ``import()``, a static
  ``import`` or ``export ... from``, in any of JavaScript's three quote styles, an
  argument in parentheses or brackets (``require(('fs'))``, ``import(['fs'])``)
  included; the name ``child_process`` in
  any quoted string; the Node-only modules ``node -e`` and the REPL predefine as globals,
  by their host members (``child_process.execSync``, ``worker_threads.Worker``,
  ``trace_events.createTracing``, ``dgram.createSocket``, ``wasi.WASI``,
  ``tty.WriteStream``), a quoted index (``child_process['execSync']``) or a binding
  (``const cp = child_process``, ``} = child_process``); the other host modules it
  predefines (``fs``, ``os``, ``net``, ``http``, ``https``, ``http2``, ``dns``, ``tls``,
  ``vm``, ``v8``, ``cluster``, ``inspector``, ``repl``) by their Node-only members
  (``fs.readFileSync``, ``vm.runInThisContext``, ``cluster.fork``), the member quoted, or
  a binding ended by anything but a member (``} = fs)``, ``= fs || {}``) (0.19.3); any of
  them read off ``globalThis`` or ``global``, through the global object itself first too
  (``globalThis['global'].fs``); and the module loader reached
  another way (``createRequire``, ``process.mainModule``, ``require.main``,
  ``require.cache``, ``require`` or ``_load`` through ``bind``, ``call`` or ``apply``,
  ``require[...]``, ``Module._load`` and ``['_load']``, ``module.constructor``,
  ``module.__proto__``, ``module.require``, ``getPrototypeOf(module)``, ``} = module``,
  ``require`` handed on as a value before any operator or the line's end).
- Operator-supplied ``extra_bridges`` (each matched as a literal substring).

Each value is read as written, NFKC-folded (Python folds identifiers so), with U+FEFF read
as the white space JavaScript takes it for (0.21.1), with a backslash before a line end
joined (LF, CR, CRLF, U+2028, U+2029), escapes decoded (JavaScript's ``\\u`` / ``\\u{}`` /
``\\x`` and identity escapes, Python's octal, ``\\U`` and ``\\N{...}``, up to three rounds,
and in a reading of its own (0.21.1) escaped quotes and backslashes too, one level of string
quoting a round for up to three (``eval('require(\\'fs\\')')``, a quote spelled ``\\x27``
included)), and (0.21.2) the code an escaped string literal holds, read as the language
reads the string: its body decoded one level a round for up to three, control escapes as
their characters (``eval("require(\\t'fs')")``) and JavaScript's escape of punctuation as
the character (``eval("require\\('fs')")``), so that literal pieces inside it pair with each
other (``eval('require(\\'f\\' + \\'s\\')')``), each level also read with its own pieces
joined first (``eval("require(\\t" + "'fs')")``), Python's triple-quoted strings across
lines included, and NFKC-folded after that decoding (``exec("__\\uff49mport__('js')")``); a
Python raw literal (``r''``) decodes nothing and is not read that way, and a value whose
string literals hold more code than eight times its own length is refused as one the guard
cannot read. A ``\\u{...}`` escape may have leading zeros, a template field's literal may
hold the other kinds of quote (``${"'fs'"}``), an f-string's literal field is read as its
value (``f"import{'\\t'}js"``), and source whose first or second line names a coding other
than UTF-8 (``# coding: utf-7``), as a value or as the bytes a literal holds, is also read
decoded with that coding, as Python reads source bytes (PEP 263). Comments are removed
several ways: block comments first, line comments first, 0.19.1's way (``//`` to LF only),
and by a JavaScript reader that keeps strings, template literals and regular-expression
literals whole (so a ``//`` inside ``"a//b"`` starts no comment) and drops HTML-like
``<!--`` and line-leading ``-->`` comments too, and (0.19.3) each of those readings again
with its literal pieces joined: adjacent or ``+``-joined string literals (``'j' 's'``,
``'De' + 'no'``), a piece in parentheses or after a ``#`` comment included, a literal in a
template's ``${...}`` or an f-string's field (``${'fs'}``, ``f'{("j")!s}s'``), the
``String.raw`` tag dropped, and a receiver's parentheses dropped (``(fs).readFileSync``,
``(0, fs).readFileSync``). A refusal on any reading refuses the value, and every reading
0.19.1 made is still made. Mapping keys, the argument names included, are read too, and an
argument of a type the guard cannot read as source is refused.

Honest scope
------------
A **syntax-shape screen**, like :class:`EvalRCEGuard`. It catches the disclosed
class and the obvious spellings. It does not catch a bridge assembled at run time
*inside* the sandbox (``getattr(__import__(chr(106)+'s'), 'Deno')``,
``globalThis['De'.concat('no')]``, ``__import__(name)``, ``require(moduleName)``, a base64
blob decoded and exec'd): a string the guard cannot see through is not a string it can
screen. Pieces that are all literals are joined and read (0.19.3); a piece the program
computes is not (an operator in a loader's argument, too: ``import((0, 'fs'))``,
``require(('', 'fs'))``, ``import([...['fs']])``), and neither is a loader, module or
global object reached through a value: a call's result
(``__import__('importlib').import_module``), a variable
(``const g = globalThis; g.child_process``, ``il = importlib``), a module imported under
another name (``import pkgutil as p``; ``import importlib as il`` then
``il.import_module``), an f-string field with a format spec. A bare
``import_module`` is the loader only where the text imports it from ``importlib`` by name,
so after ``from importlib import *`` it is read as some other object of that name. A name
the program computes is not read either: ``vars(builtins)`` searched at run time, or the
string ``eval`` / ``exec`` / ``compile`` runs when it is built (``eval(''.join(map(chr,
...)))``); a literal one, its pieces joined, is read as code since 1.3.7. Since 1.3.7 a
literal argument of a code runner or a by-name route is also read in redundant parentheses,
joined by juxtaposition or ``+`` and after a walrus (``getattr(builtins, ('__imp' 'ort__'))``,
``getattr(builtins, name := '__import__')``, ``builtins.__dict__[('__import__')]``), a bytes
literal a code runner is given as its text (``eval(b'__import__')``), and a runner whose name
is in parentheses (``(eval)(L)``). Not read: an argument unpacked (``eval(*['__import__'])``,
``getattr(builtins, *['__import__'])``), ``compile(source=...)`` given by keyword, a literal
indexed, formatted or passed through a call (``eval(['__import__'][0])``,
``eval(str('__import__'))``, ``'%s' % '__import__'``, ``''.join([...])``), and a runner reached
through a value or by name (``eval.__call__(L)``, ``[eval][0](L)``, ``getattr(builtins,
'eval')(L)``). In JavaScript, CommonJS's wrapper arguments (``arguments[1]`` is ``require``)
and another module's ``require`` (``module.parent.require``, ``module.children[0].require``)
are not read. Web APIs
every JavaScript runtime has (``fetch``, ``WebSocket``, ``Worker``) and Pyodide's
``pyfetch`` are not bridges by this definition; the sandbox's own network permission
governs them. Because the ``Deno`` rule refuses by default, a comment or string in a code
argument where the word ends a phrase after ``(``, ``,``, ``:`` or ``=``
(``# runtimes: Node, Deno``, ``"(Deno)"``) is refused too; the preset scopes the guard to
code-execution tools, where that is rare. So is a host module's name quoted after ``import``
or ``from`` in prose or SQL held in a string (``"Could not import 'os'"``,
``"select id from \\"process\\""``): it reads as an import. Text an escaped string holds
is read as code too, so a string that, decoded, names a module or loader the way code does is
refused, and code four strings deep is not read. A value whose string literals hold more
code than eight times its own length is refused as unreadable: real code is far below that
(about five times at most in 18,564 files read on 2026-12-13), but a large file whose comments
hold stray backticks or triple quotes can reach it (numpy's 148 KB ``crackfortran.py``, read
whole). ``node -e`` and the Node REPL also predefine ``fs``, ``os``, ``net``, ``http``, ``https``, ``http2``, ``dns``,
``tls``, ``vm``, ``v8``, ``cluster``, ``inspector`` and ``repl`` as globals
(``fs.readFileSync(...)`` with no ``require``). Since 0.19.3 their Node-only members are
refused, but not the bare names or
the members a Python object of the same name has: fsspec's ``fs.open``, ``fs.rm``,
``fs.chmod`` and ``fs.symlink``, paramiko's ``unlink`` and ``readlink``, urllib3's
``http.request``, httpx's ``http.get``, a REPL object's ``start``. A deployment that runs
JavaScript that way can add those through ``extra_bridges`` (``"fs."``, a substring, so
``myfs.`` matches too). The bare names ``child_process``,
``worker_threads``, ``trace_events``, ``dgram``, ``wasi`` and ``tty`` are Python names too
(dramatiq's ``worker_threads=4``, a ``child_process`` loop variable), so only their host
members and bindings are refused, and ``_load`` reached by a route no string shows
(``module.children[0].constructor``, a name built at run time) is outside this screen.
Import-hook code is refused, since it hands a loader on (celery's ``imp = import_module``,
``logging.config``'s ``staticmethod(__import__)``, ``builtins.__import__ = hook``, an
``import_module`` imported under another name); ``find_spec``, ``load_module`` and
``run_module`` passed around as values are not. The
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

import codecs
import enum
import functools
import keyword
import re
import unicodedata
from bisect import bisect_left
from collections import UserString
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence, Set, ValuesView
from dataclasses import dataclass
from datetime import date, time, timedelta
from numbers import Number
from pathlib import PurePath
from typing import Any, Protocol

from .._arg_walk import object_fields, own_bytes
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
# (``Deno!.readTextFileSync``, ``Deno!["run"]``), as many times as the writer likes
# (``Deno!!!!!!!!!.run``, 2026-12-12 seed 1 review): ``!`` never starts ``!=`` there.
# ``!`` and whitespace never overlap, so a long run is read in linear time.
_DENO_DOT = re.compile(r"\s*(?:!\s*)*(?:\?\.|\.)(\s*)((?:[^\W\d]|\$)[\w$]*)")
_DENO_INDEX = re.compile(r"\s*(?:!\s*)*(?:\?\.\s*)?\[")
#: Code after a member: a call, a member, an index, a tagged template, a type argument,
#: ``;``, ``)``, ``=`` or ``?`` (0.19.1's set, kept whole: the review's capitalised-word
#: allowance may admit only what 0.19.1 admitted), or TypeScript's ``!`` before a call,
#: member or index.
_CODE_AFTER_MEMBER = re.compile(r"\s*(?:[(.\[`<;)=?]|!+\s*[(.\[])")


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
            # Judged once per line-end rule (:data:`_LINE_RULES`); either finding a reach
            # refuses, so the JavaScript rule only adds to what 0.19.1's LF rule refused.
            if any(
                self._reaches(text, match.start(), match.end(), line_end, terminators)
                for line_end, terminators in _LINE_RULES
            ):
                return True
        return False

    @staticmethod
    def _reaches(
        text: str, start: int, end: int, line_end: re.Pattern[str], terminators: str
    ) -> bool:
        # Comments next to the name are skipped here, where the guard knows it is in code:
        # removing comments from the whole text is fooled by a ``//`` or ``/*`` inside a
        # string earlier on (``"http://a"; D = /**/Deno``).
        after = _after_comments(text, end, line_end)
        if after < 0:
            return True  # a comment after the name that never ends within reach
        for at in (end, after) if after != end else (end,):
            dot = _DENO_DOT.match(text, at)
            if dot is not None:
                gap, member = dot.group(1), dot.group(2)
                if member in _DENO_READ_ONLY_MEMBERS:
                    return False
                # Across whitespace (``Deno. readTextFileSync``) the member is code when
                # code follows it (a call, member or index), and a member in lower case is
                # code unless a word follows it on its line (``on Deno. it runs``): what
                # follows code may be nothing at all, a newline, ``!(`` or ``<T>(``
                # (2026-12-12 seed 1). A capitalised word with no code after it starts a
                # sentence (``Built on Deno. Version: 2``, seed 1 review) and is judged
                # below as ``Deno`` itself is, so ``const C = Deno. Command`` stays a value.
                if not gap or _CODE_AFTER_MEMBER.match(text, dot.end()):
                    return True
                if not member[0].isupper() and not _prose_follows(
                    text, dot.end(), _MEMBER_SUFFIX_WORDS
                ):
                    return True
            if _DENO_INDEX.match(text, at):
                return True
        before = _previous_visible(text, start)
        if before >= 0 and _hands_on(text, before, end):
            return True
        return any(
            above >= 0 and _hands_on(text, above, end)
            for above in _comment_lead_ins(text, start, before, line_end, terminators)
        )


def _hands_on(text: str, before: int, end: int) -> bool:
    """Whether the character at ``before`` makes the ``Deno`` ending at ``end`` a value."""
    char = text[before]
    if char in "'\"`":
        return _quoted_name_reaches(text, before, end)
    if char in _VALUE_CONTEXT:
        return not _prose_follows(text, end)
    if char == ">":
        if before > 0 and text[before - 1] == "-":
            return False  # Python's ``-> Deno`` return annotation
        if before > 0 and text[before - 1] != "=" and _markup_follows(text, end):
            return False  # ``<b>Deno</b>``
        # ``=> Deno`` (an arrow body) and TypeScript's ``<any>Deno``.
        return not _prose_follows(text, end)
    if char == "/" and before > 0 and text[before - 1] == "*":
        # A block comment whose start the guard did not find within reach.
        return not _prose_follows(text, end)
    if char.isalnum() or char in "_$":
        word_start = before
        while word_start > 0 and (text[word_start - 1].isalnum() or text[word_start - 1] in "_$"):
            word_start -= 1
        if text[word_start : before + 1] in _EXPRESSION_KEYWORDS:
            return not _prose_follows(text, end)
    return False


def _markup_follows(text: str, end: int) -> bool:
    index = end
    while index < len(text) and text[index] in " \t":
        index += 1
    return text.startswith("<", index)


#: How far a comment next to ``Deno`` is followed (0.19.1 review). A comment that does
#: not end within this many characters is read as hiding a reach: the bound keeps a long
#: run of ``Deno/*`` linear.
_COMMENT_SPAN = 4096


def _after_comments(text: str, index: int, line_end_rule: re.Pattern[str]) -> int:
    """The index after the whitespace and comments at ``index``, or -1 when a comment
    there does not end within :data:`_COMMENT_SPAN` characters. A ``//`` comment ends at
    the first match of ``line_end_rule``."""
    length = len(text)
    while True:
        while index < length and text[index].isspace():
            index += 1
        if text.startswith("/*", index):
            close = text.find("*/", index + 2, index + 2 + _COMMENT_SPAN)
            if close < 0:
                return -1
            index = close + 2
        elif text.startswith("//", index):
            line_end = line_end_rule.search(text, index, index + _COMMENT_SPAN)
            if line_end is None:
                return length if length - index <= _COMMENT_SPAN else -1
            index = line_end.start()
        else:
            return index


def _comment_lead_ins(
    text: str, start: int, before: int, line_end: re.Pattern[str], terminators: str
) -> Iterator[int]:
    """When ``Deno`` starts its line, the last visible character before each ``//`` on the
    line above (-1 where there is none): ``const D = // why`` then ``Deno`` on the next line
    hands the namespace on. Every ``//`` is tried, since the first may sit inside a string
    (``"a//b"; const D = // c``, 2026-12-12 seed 1 review: taking only the first let that
    past), and the whole line is read. Each line is read for at most one ``Deno`` that
    starts the next one, so the text is read in linear time."""
    if before < 0 or line_end.search(text, before, start) is None:
        return
    line_start = before
    while line_start > 0 and text[line_start - 1] not in terminators:
        line_start -= 1
    comment = text.find("//", line_start, before + 1)
    while comment >= 0:
        yield _previous_visible(text, comment)
        comment = text.find("//", comment + 2, before + 1)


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
#: The same after a member reached across whitespace, plus the operators that take it as
#: an operand (``Deno. run instanceof Function``, seed 1 review).
_MEMBER_SUFFIX_WORDS: frozenset[str] = _VALUE_SUFFIX_WORDS | {"in", "instanceof"}


def _prose_follows(text: str, end: int, operators: frozenset[str] = _VALUE_SUFFIX_WORDS) -> bool:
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
    return text[index:word_end] not in operators


def _previous_visible(text: str, index: int) -> int:
    """The index of the last character before ``index`` that is not whitespace or inside
    a ``/* */`` comment, or -1. A ``*/`` whose ``/*`` is not within
    :data:`_COMMENT_SPAN` characters is returned as its ``/``."""
    index -= 1
    while index >= 0:
        if text[index].isspace():
            index -= 1
        elif text[index] == "/" and index > 0 and text[index - 1] == "*":
            opener = text.rfind("/*", max(0, index - 1 - _COMMENT_SPAN), index - 1)
            if opener < 0:
                return index
            index = opener - 1
        else:
            return index
    return -1


#: Node built-in modules that reach the host: processes, files, the network, native code,
#: the module loader and the inspector, tracing (``trace_events`` writes trace files) and
#: terminals (``tty`` opens a file descriptor by number). Pure-computation modules
#: (``path``, ``util``, ``crypto``, ``events``) are not listed. ``node:test`` (its runner
#: starts processes) exists only with the prefix, so it is matched only so.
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
    "trace_events",
    "tty",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
)
# Any subpath of a host module (``fs/promises``, ``inspector/promises``, ``node:fs/constants``,
# 2026-12-12 seed 3 on 0.19.2): only ``/promises`` was read until 0.19.3.
_NODE_MODULE = (
    r"(?:(?:node:)?(?:" + "|".join(_NODE_HOST_MODULES) + r")(?:/[^'\"`\s\\]*)?|node:test)"
)
#: Built-in modules that ``node -e`` and the REPL also predefine as globals, so they reach
#: the host with no ``require`` (``child_process.execSync(...)``, 2026-12-12 seed 1), each
#: with the members that reach it. A Python program may name a variable ``child_process``,
#: ``dgram`` or ``worker_threads`` (dramatiq's ``Worker(broker, worker_threads=4)``, seed 1
#: review), so the name alone is not refused: a host member, a quoted index and the module
#: handed on by a JavaScript declaration or destructuring are. ``fs``, ``os``, ``net``,
#: ``http`` and the rest are read by their Node-only members since 0.19.3
#: (``_NODE_GLOBAL_HOST_MEMBERS``).
_NODE_GLOBAL_MEMBERS: dict[str, str] = {
    "child_process": "exec|execSync|execFile|execFileSync|spawn|spawnSync|fork"
    "|ChildProcess|_forkChild",
    "worker_threads": "Worker",
    "trace_events": "createTracing",
    "dgram": "createSocket|Socket",
    "wasi": "WASI",
    "tty": "ReadStream|WriteStream",
}
_NODE_GLOBAL = r"(?:" + "|".join(_NODE_GLOBAL_MEMBERS) + r")"
_NODE_GLOBAL_USE = (
    r"(?<![\w$.])(?:"
    + "|".join(
        name + r"\s*(?:\?\.|\.)\s*(?:" + members + r")"
        for name, members in _NODE_GLOBAL_MEMBERS.items()
    )
    + r")(?![\w$])"
    r"|(?<![\w$.])" + _NODE_GLOBAL + r"\s*(?:\?\.\s*)?\[\s*['\"`]"
    r"|(?:\b(?:const|let|var)\s+[\w$]+|\})\s*=\s*"
    + _NODE_GLOBAL
    + r"[ \t]*(?:[;,\n\r\u2028\u2029]|\Z)"
)


#: The other host modules ``node -e`` and the REPL predefine as globals (0.19.3, 2026-12-12
#: seed 3 on 0.19.2: ``fs.readFileSync``, ``vm.runInThisContext``, ``cluster.fork()``), each
#: with its members that no common Python object of the same name has: fsspec's ``fs.open``,
#: ``fs.rm``, ``fs.chmod`` and ``fs.symlink``, paramiko's ``chown``, ``unlink``,
#: ``readlink`` and ``lstat``, pyfilesystem2's ``fs.opendir``, urllib3's ``http.request``,
#: httpx's ``http.get``, dnspython's ``dns.resolver``, SQLAlchemy's ``inspector.get_*`` and
#: a REPL object's ``start`` pass, and so do a quoted index other than a listed member
#: (``fs['key']`` on an fsspec mapper) and the bare names, which a deployment running
#: ``node -e`` adds through ``extra_bridges``.
_NODE_GLOBAL_HOST_MEMBERS: dict[str, str] = {
    "fs": r"[\w$]*Sync|createReadStream|createWriteStream|readFile|writeFile|appendFile"
    r"|copyFile|readdir|lutimes|utimes|statfs|mkdtemp|promises|watchFile|unwatchFile"
    r"|openAsBlob",
    "os": "homedir|userInfo|networkInterfaces|tmpdir|hostname|cpus|totalmem|freemem"
    "|setPriority|getPriority|machine|availableParallelism",
    "net": "createConnection|createServer|connect|Socket|Server|BlockList|SocketAddress",
    "http": "createServer|Agent|globalAgent|ClientRequest|Server",
    "https": "createServer|Agent|globalAgent|Server|get|request",
    "http2": "connect|createServer|createSecureServer|performServerHandshake",
    "dns": "lookup|lookupService|resolve4|resolve6|resolveAny|resolveCaa|resolveCname"
    "|resolveMx|resolveNaptr|resolveNs|resolvePtr|resolveSoa|resolveSrv|resolveTlsa|resolveTxt"
    "|reverse|setServers|getServers|promises|Resolver|setDefaultResultOrder",
    "tls": "connect|createServer|createSecureContext|TLSSocket|Server",
    "vm": "runInThisContext|runInNewContext|runInContext|compileFunction|createContext|Script"
    "|SourceTextModule|SyntheticModule",
    "v8": "serialize|deserialize|setFlagsFromString|writeHeapSnapshot|getHeapSnapshot"
    "|Serializer|Deserializer|DefaultSerializer|DefaultDeserializer|startupSnapshot"
    "|setHeapSnapshotNearHeapLimit|takeCoverage|stopCoverage|queryObjects",
    "cluster": "fork|setupPrimary|setupMaster",
    "inspector": "open|Session|url|waitForDebugger",
    "repl": "REPLServer",
}
_NODE_HOST_GLOBAL = r"(?:" + "|".join(_NODE_GLOBAL_HOST_MEMBERS) + r")"
_ANY_NODE_GLOBAL = r"(?:" + "|".join([*_NODE_GLOBAL_MEMBERS, *_NODE_GLOBAL_HOST_MEMBERS]) + r")"
# A member written to (``os.cpus = 4``) is not reached, so an assignment target passes, and
# nor is a member followed by another one other than ``call`` / ``apply`` / ``bind``: that
# is a dotted name such as OpenTelemetry's ``"dns.lookup.duration"`` metric. ``fs.promises``
# is a namespace, so ``fs.promises.readFile`` counts.
_NODE_HOST_GLOBAL_USE = (
    r"(?<![\w$.])(?:"
    + "|".join(
        name
        + r"\s*(?:(?:\?\.|\.)\s*(?:"
        + members
        + r")(?![\w$])(?!(?<!promises)\s*\??\.\s*(?!(?:call|apply|bind)(?![\w$]))[A-Za-z_$])"
        + r"|(?:\?\.\s*)?\[\s*['\"`](?:"
        + members
        + r")['\"`])"
        for name, members in _NODE_GLOBAL_HOST_MEMBERS.items()
    )
    + r")(?!\s*=(?!=))"
    # A binding of any ``node -e`` global, ended by anything but a member or a call
    # (``} = fs)``, ``= fs || {}``): JavaScript only, since Python has neither form.
    r"|(?:\b(?:const|let|var)\s+[\w$]+|\})\s*=\s*"
    + _ANY_NODE_GLOBAL
    + r"(?![ \t]*(?:[.\[(\w$]|\?\.))"
)
# Any of those globals read off the global object (``globalThis.child_process``,
# ``global.fs``, ``globalThis['vm']``, ``Reflect.get(globalThis, 'fs')``): the member rules
# read only a bare name, so the prefix walked past them (0.19.3).
# The global object may be read through itself first (``globalThis.global``,
# ``globalThis['global']``).
_GLOBAL_OBJECT_NODE = (
    r"(?<![\w$.])(?:globalThis|global)(?:\s*(?:\?\.|\.)\s*(?:globalThis|global|self|window)(?![\w$])"
    r"|\s*(?:\?\.\s*)?\[\s*(?:'(?:globalThis|global)'|\"(?:globalThis|global)\"|`(?:globalThis|global)`)"
    r"\s*\])*\s*(?:(?:\?\.|\.)\s*"
    + _ANY_NODE_GLOBAL
    + r"(?![\w$])|(?:\?\.\s*)?\[\s*['\"`]"
    + _ANY_NODE_GLOBAL
    + r"['\"`]|,\s*['\"`]"
    + _ANY_NODE_GLOBAL
    + r"['\"`])"
)


# One quote of any JavaScript string style, closed by the same quote (template literals
# included: ``require(`child_process`)`` was the 2026-12-12 seed's way past ``['"]``).
def _quoted(body: str) -> str:
    return r"""(['"`])""" + body + r"\1"


# ``require(``, ``require?.(``, ``require.call(null, `` and ``require.apply(null, [``. No
# two whitespace runs meet, so a long run of spaces is read in linear time.
# ``<anything>._load(`` with a host module named is the loader itself, however the
# ``Module`` class was reached (``Object.getPrototypeOf(module).constructor``, 2026-12-12
# seed 1); a name built at run time is outside the guard (module docstring).
# An argument may sit in any mix of parentheses and brackets (``require(('fs'))``,
# ``_load(['fs'])``, seed 1 review).
_LOAD_CALL = r"\b_load\s*(?:\?\.\s*)?\(\s*(?:[(\[]\s*)*"
_REQUIRE = (
    r"\brequire\s*(?:\??\.\s*(?:call|apply)\s*)?(?:\?\.\s*)?\(\s*(?:[\w$.]+\s*,\s*)?"
    r"(?:[(\[]\s*)*"
)
# Dynamic ``import(``, static ``import ... from`` / ``export ... from`` and a bare
# ``import '...'``. A dynamic import's argument may sit in any mix of parentheses and
# brackets, as ``require``'s may (``import(('fs'))``, ``import(['node:fs'])``: JavaScript
# turns a one-element array into its string), 0.21.1.
_IMPORT = r"(?:\bimport\s*\(\s*(?:[(\[]\s*)*|\bfrom\s*|\bimport\s*(?=['\"`]))"
# ``pyodide`` itself by name too: ``__import__('pyodide').code`` (seed 1 review).
_PYODIDE_MODULES = r"(?:js|pyodide_js|pyodide(?:\.ffi|\.code)?)"
# Node's module loader reached some other way than ``require("name")`` (0.19.1 review):
# ``createRequire``, ``process.mainModule`` / ``require.main``, ``Module._load``,
# ``module.constructor`` (the ``Module`` class in CommonJS) and the other ways to the class
# that name no module (``module['constructor']``, ``Object.getPrototypeOf(module)``,
# ``module.__proto__``, ``require.cache``), ``module.require``, ``require`` or ``_load``
# through ``bind``, ``call`` or ``apply`` (whatever the first argument: ``require.call({},
# 'fs')``, 2026-12-12 seed 1 review), a computed member of either, ``'_load'`` as an index
# or an argument (``M['_load']``, ``Reflect.get(M, '_load')``) and ``require`` handed on as
# a value (``const r = require``, ``f(require)``, ``require || 0``, ``{require}``, a CRLF
# after it; since 1.3.7 also after ``await``, ``yield``, ``throw`` and ``extends`` (a class
# that extends ``require`` loads a module when built), and through ``require.valueOf``,
# which returns it, and ``require.prototype`` / ``require.constructor``, which reach it
# again), after which any call loads a module. Late in the table, so a ``require("fs")``
# keeps its own label.
_NODE_LOADER = (
    r"\bcreateRequire\b|\bmainModule\b"
    r"|\brequire\s*(?:\?\.|\.)\s*(?:main|cache|valueOf|prototype|constructor)\b"
    r"|\b(?:Module|constructor)\s*(?:\?\.|\.)\s*_load\b"
    r"|(?<![\w$.])module\s*(?:(?:\?\.|\.)\s*(?:constructor|__proto__|require)\b"
    r"|(?:\?\.\s*)?\[\s*['\"`](?:constructor|__proto__|require)['\"`])"
    r"|\bgetPrototypeOf\s*\(\s*module\b|\}\s*=\s*module\b(?!\s*(?:\?\.|\.|\[))"
    r"|\b(?:require|_load)\s*(?:\??\.\s*(?:bind|call|apply)\b|(?:\?\.\s*)?\[)"
    r"|[\[,]\s*(['\"`])_load\1"
    r"|(?:[=(,:\[?|&>{]|\b(?:return|await|yield|throw|extends))\s*require(?![\w$])[ \t]*"
    r"(?![ \t.(\[`=:\w$]|\?\.)"
    r"|\?\s*require[ \t]*:"
)


def _process_member(names: str) -> str:
    """``process.<name>``, ``process?.<name>`` or ``process["<name>"]`` for one of
    ``names``, called or not: ``process.binding?.(``, ``process['getBuiltinModule'](``
    and a ``.call`` / ``.bind`` of the member reach the same function."""
    return (
        r"\bprocess\s*(?:(?:\?\.|\.)\s*(?:" + names + r")\b"
        r"|(?:\?\.\s*)?\[\s*['\"`](?:" + names + r")['\"`])"
    )


def _loggable(text: str) -> str:
    """``text`` with any lone surrogate escaped: a JSON key such as ``"code\\udfff"``
    decodes to one, and a logger that writes UTF-8 strictly would raise on it."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


# (1.3.7) A mapping key whose ``str()`` raises names no field: the call is refused.
_KEY_TEXT_WHY = "has a key whose text cannot be read"
# (1.3.7) Text whose ``str()`` says something other than the text it holds is not read: a
# server may hand the sandbox one, and the guard would read the other.
_OWN_TEXT_WHY = "is text whose str() differs from the text it holds"
# (1.3.7) No source text a sandbox runs carries an unpaired surrogate: no encoding holds one.
_SURROGATE_WHY = "holds an unpaired surrogate, which no source encoding can carry"
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
# (1.3.7) Anything raised while the arguments are read refuses the call: a guard never raises.
_RAISED_WHY = "raised an error while it was read"


def _key_text(key: object) -> str | None:
    """A mapping key's text for a field path, or ``None`` when its ``str()`` raises."""
    try:
        return str(key)
    except Exception:
        return None


def _own_text(value: str | UserString) -> str | None:
    """The text a ``str`` or ``UserString`` holds, or ``None`` when its ``str()`` raises or
    gives other text (1.3.7). Both are copied to exact strings with ``str.__str__`` (a
    ``UserString``'s ``.data`` too, which must be a ``str``) and compared with
    ``str.__eq__``, so a subclass's ``__eq__`` or ``__str__`` decides nothing; only the
    exact copy is read after."""
    try:
        data = value if isinstance(value, str) else value.data
        if not isinstance(data, str):
            return None
        own = str.__str__(data)
        shown = str(value)
        if not isinstance(shown, str):  # pragma: no cover - str() checks it
            return None
        shown = str.__str__(shown)
    except Exception:  # noqa: BLE001 - text the guard cannot read
        return None
    return own if str.__eq__(own, shown) is True else None


# (1.3.7) Bytes whose own storage, or whose ``bytes()``, cannot be read.
_BYTES_WHY = "is bytes whose contents cannot be read"


class _Matcher(Protocol):
    def search(self, string: str, /) -> object: ...


_FROM_PYODIDE = re.compile(r"\bfrom\s+pyodide\s+import\s*")
# An unparenthesised list ends at LF, ``;`` or ``#``. Python also ends a line at CR, but
# 0.19.1 read through one and the wider read can only add refusals (a differential against
# 0.19.1 found ``import x`` CR ``ffi`` admitted with CR as an end).
_STATEMENT_END = re.compile(r"[\n;#]")
# A ``#`` comment inside a parenthesised list runs to LF: U+2028 ends no Python line, and
# CR is read through for the same reason as above.
_COMMENT_END = re.compile(r"\n")
# ``from pyodide import *`` binds ``ffi`` and ``code`` too (they are in its ``__all__``).
_FFI_OR_CODE = re.compile(r"\b(?:ffi|code)\b|\*")
_PAREN_STOP = re.compile(r"[)#]")


class _FromPyodideImport:
    """``from pyodide import ...`` naming ``ffi``, ``code`` or ``*``, however long the list
    (2026-12-12 seed 1 review: a bound of 200 characters let a longer list past). Every
    ``from pyodide import`` is tried, one inside another's list included, and each list is
    read to the further of its closing ``)`` and the end of its line (0.19.1 read a
    parenthesised list both ways; a differential against it found each narrower read
    admitting what it refused). The next name, the next statement end and the closing
    ``)`` are each found by a pointer that only moves forward, so the text is read in
    linear time."""

    def search(self, text: str, /) -> bool:
        length = len(text)
        name: re.Match[str] | None = None
        names_left = True
        statement_end = -1
        paren_end = -1
        position = 0
        while (opener := _FROM_PYODIDE.search(text, position)) is not None:
            body_start = opener.end()
            if statement_end < body_start:
                stop = _STATEMENT_END.search(text, body_start)
                statement_end = stop.start() if stop is not None else length
            body_end = statement_end
            if text.startswith("(", body_start):
                # A list opened inside an earlier one that is still open closes where that
                # one does: its part before that ``)`` was read with the earlier list.
                if paren_end <= body_start:
                    paren_end = _paren_end(text, body_start + 1)
                body_end = max(body_end, paren_end)
            if names_left and (name is None or name.start() < body_start):
                name = _FFI_OR_CODE.search(text, body_start)
                names_left = name is not None
            if name is not None and name.start() < body_end:
                return True
            position = body_start
        return False


def _paren_end(text: str, index: int) -> int:
    """The ``)`` that closes a parenthesised import list, past any ``#`` comment (a ``)``
    inside one does not close it, seed 1 review), or the end of the text."""
    while (stop := _PAREN_STOP.search(text, index)) is not None:
        if stop.group() == ")":
            return stop.start()
        line_end = _COMMENT_END.search(text, stop.end())
        if line_end is None:
            break
        index = line_end.end()
    return len(text)


_PYODIDE_WORD = re.compile(r"(?<![\w.])pyodide(?!\w)")
_PYODIDE_MEMBER = re.compile(r"\s*\.\s*(\w+)")
_ALIAS = re.compile(r"\s+as\b")
_IMPORT_STATEMENT = re.compile(r"[ \t]*(?:import|from)\b")
# ``__getattribute__`` reads any member by name (``pyodide.__getattribute__('ffi')``, 2026-12-12
# seed 3 on 0.19.2).
_PYODIDE_BRIDGE_MEMBERS = frozenset({"ffi", "code", "__dict__", "__getattribute__"})


class _PyodideReach:
    """The ``pyodide`` module under another name, where ``ffi`` and ``code`` are a member
    away (seed 1 review: ``import pyodide as p`` then ``p.code.run_js``): ``pyodide as``
    on an import line, ``pyodide.__dict__`` and the module handed on as a value (``p =
    pyodide``, ``getattr(pyodide, ...)``, ``vars(pyodide)``), judged as ``Deno`` is.
    Admitted: ``import pyodide``, ``import sys, pyodide``, ``pyodide.http``, and the word
    in a sentence (``# we use pyodide as the runtime``). Each line is read once for the import test, so the text is read in linear
    time."""

    def search(self, text: str, /) -> bool:
        line_end = -1
        importing = False
        for match in _PYODIDE_WORD.finditer(text):
            start, end = match.start(), match.end()
            member = _PYODIDE_MEMBER.match(text, end)
            if member is not None:
                if member.group(1) in _PYODIDE_BRIDGE_MEMBERS:
                    return True
                continue
            if start > line_end:
                line_start = start
                while line_start > 0 and text[line_start - 1] not in _LINE_TERMINATORS:
                    line_start -= 1
                found = _LINE_END.search(text, end)
                line_end = found.start() if found is not None else len(text)
                importing = _IMPORT_STATEMENT.match(text, line_start) is not None
            if importing:
                if _ALIAS.match(text, end):
                    return True  # ``import pyodide as p``, ``import sys, pyodide as p``
            elif self._handed_on(text, start, end):
                return True
        return False

    @staticmethod
    def _handed_on(text: str, start: int, end: int) -> bool:
        before = _previous_visible(text, start)
        if before < 0:
            return False
        char = text[before]
        if char in "=([{,:":
            return not _prose_follows(text, end)
        word_start = before
        while word_start > 0 and (text[word_start - 1].isalnum() or text[word_start - 1] == "_"):
            word_start -= 1
        if text[word_start : before + 1] in {"return", "yield", "lambda"}:
            return not _prose_follows(text, end)
        return False


#: Python's module loaders, called on any receiver (0.19.3): ``__import__``,
#: ``importlib.import_module``, ``importlib.util.find_spec``, ``pkgutil.resolve_name``,
#: ``runpy.run_module``, a loader's ``load_module`` and importlib's private
#: ``_gcd_import`` / ``_find_and_load``; and ``sys.modules`` indexed, read through any
#: method (``.get``, ``.pop``, ``.__getitem__``) or passed first to a function
#: (``dict.get(sys.modules, 'js')``).
_PY_LOADER_WORDS = (
    "__import__",
    "import_module",
    "find_spec",
    "resolve_name",
    "run_module",
    "load_module",
    "_gcd_import",
    "_find_and_load",
)
_PY_LOADER_NAMES = r"(?:" + "|".join(_PY_LOADER_WORDS) + r")"
# The loaders that hand back the module or object they load, the only ones a program needs to
# reach the bridge through under another name. ``find_spec`` returns a spec, and
# ``load_module`` and ``run_module`` need source: import machinery passes all three around
# as values (pytest's ``PathFinder.find_spec``, virtualenv's ``self.load_module``, cProfile's
# ``runpy.run_module``), so only a call with a bridge name counts for them. ``resolve_name``
# counts only on ``pkgutil``: SQLAlchemy and others define their own.
_PY_HANDED_WORDS = ("__import__", "import_module", "resolve_name", "_gcd_import", "_find_and_load")
_PY_HANDED_NAMES = r"(?:" + "|".join(_PY_HANDED_WORDS) + r")"
_PY_LOADER_HINT = re.compile(r"\b" + _PY_LOADER_NAMES + r"\b|\bmodules\b")
# Whitespace and Python ``#`` comments, which may sit between a name and its bracket inside
# brackets; a comment ends at its line end, so a run of ``#`` splits one way only.
_PY_GAP = r"(?:\s|#[^\n\r]*[\n\r])*"
_PY_LOADER_OPEN = (
    r"(?P<loader>\b"
    + _PY_LOADER_NAMES
    + _PY_GAP
    + r"\(|\bmodules"
    + _PY_GAP
    + r"(?:\[|\."
    + _PY_GAP
    + r"[\w$]+"
    + _PY_GAP
    + r"\()|\(\s*(?:[\w$]+\s*\.\s*)?modules\s*,)"
)
_PY_BRIDGE_NAME = r"(?:js|pyodide_js|pyodide)(?:[.:][\w.:]*)?"
# One pass over the text: a loader call or ``modules[`` opens a bracket that counts, every
# other bracket one that does not, and a string literal (any Python prefix, triple quotes
# included; one left open runs to its line's end, or the text's for triple quotes) or a
# ``#`` comment is one token, so a bracket inside either is not counted.
_PY_LOADER_TOKENS = re.compile(
    _PY_LOADER_OPEN + r"|(?P<open>[(\[{])|(?P<close>[)\]}])"
    r"|(?P<literal>[rRuUbBfFtT]{0,2}(?:'''[\s\S]*?(?:'''|\Z)|\"\"\"[\s\S]*?(?:\"\"\"|\Z)"
    r"|'(?:[^'\\\n\r]|\\[\s\S])*'?|\"(?:[^\"\\\n\r]|\\[\s\S])*\"?))"
    r"|(?P<comment>#[^\n\r]*)"
)
# The same pass with no string or comment tokens: a loader call inside an f-string's
# replacement field (``f"{__import__(r"js")}"``, PEP 701 quotes too) or in a string a
# program runs (``exec("__import__(r'js')")``) is read as code. Only a bridge name in quotes
# is a literal here.
_PY_LOADER_LENIENT = re.compile(
    _PY_LOADER_OPEN + r"|(?P<open>[(\[{])|(?P<close>[)\]}])"
    r"|(?P<literal>[rRuUbBfFtT]{0,2}(?:'''"
    + _PY_BRIDGE_NAME
    + r"'''|\"\"\""
    + _PY_BRIDGE_NAME
    + r"\"\"\"|'"
    + _PY_BRIDGE_NAME
    + r"'|\""
    + _PY_BRIDGE_NAME
    + r"\"))"
)
# The module names that reach the JavaScript host, any submodule or ``:``-attribute of them
# included: ``__import__('pyodide.http')`` returns the ``pyodide`` package itself, and
# ``sys.modules['pyodide.http']`` holds the names it imported from ``pyodide.ffi``.
_PY_BRIDGE_LITERAL = re.compile(r"[rRuUbBfFtT]{0,2}('''|\"\"\"|'|\")" + _PY_BRIDGE_NAME + r"\1")


_SPACES = re.compile(r"\s*")
_LINE_ENDS = re.compile(r"[\n\r]")


class _Gaps:
    """Where a gap (``_PY_GAP``, ``_PIECE_GAP``: whitespace and ``#`` comments each ending
    at a line end) that starts at a position ends (1.3.7). A regex reads a gap again from
    every place it is tried, and gives back an unclosed comment one character at a time, so
    a text with many loader names or literals in comment lines took time that grew with the
    square of its length. Here each gap is walked once: every place a walk passes keeps its
    end, and a comment's line end is found by bisection over the text's line ends. The end
    is the regex's own: a shorter gap leaves whitespace or a ``#`` before what must follow,
    which nothing read after a gap can start with."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._ends: dict[int, int] = {}
        self._line_ends: list[int] | None = None

    def _line_end(self, at: int) -> int:
        """The first line end (``\\n`` or ``\\r``) at or after ``at``, or -1."""
        if self._line_ends is None:
            self._line_ends = [end.start() for end in _LINE_ENDS.finditer(self._text)]
        index = bisect_left(self._line_ends, at)
        return self._line_ends[index] if index < len(self._line_ends) else -1

    def end(self, at: int) -> int:
        """Where the longest gap starting at ``at`` ends."""
        text, ends = self._text, self._ends
        walked: list[int] = []
        place = at
        while True:
            known = ends.get(place)
            if known is not None:
                stop = known
                break
            walked.append(place)
            spaced = _match_end(_SPACES, text, place)
            if spaced > place:
                place = spaced
                continue
            if place < len(text) and text[place] == "#":
                line_end = self._line_end(place)
                if line_end >= 0:
                    place = line_end + 1
                    continue
            stop = place
            break
        for place in walked:
            ends[place] = stop
        return stop


def _match_end(pattern: re.Pattern[str], text: str, at: int) -> int:
    """Where ``pattern``, which matches the empty string, ends when matched at ``at``."""
    match = pattern.match(text, at)
    return at if match is None else match.end()


# _PY_LOADER_LENIENT read without the regex (1.3.7), token for token: the places any of its
# alternatives can start, each tried in the regex's order, with the gaps read by _Gaps.
_LENIENT_CANDIDATE = re.compile(
    r"\b(?:" + _PY_LOADER_NAMES + r"|modules)|[(\[{)\]}]|[rRuUbBfFtT]{1,2}(?=['\"])|['\"]"
)
_LOADER_WORD = re.compile(r"\b" + _PY_LOADER_NAMES)
_MODULES_WORD = re.compile(r"\bmodules")
_MODULES_MEMBER = re.compile(r"[\w$]+")
_MODULES_ARGUMENT = re.compile(r"\(\s*(?:[\w$]+\s*\.\s*)?modules\s*,")
_LENIENT_LITERAL = re.compile(
    r"[rRuUbBfFtT]{0,2}(?:'''"
    + _PY_BRIDGE_NAME
    + r"'''|\"\"\""
    + _PY_BRIDGE_NAME
    + r"\"\"\"|'"
    + _PY_BRIDGE_NAME
    + r"'|\""
    + _PY_BRIDGE_NAME
    + r"\")"
)


def _lenient_loader_end(text: str, at: int, gaps: _Gaps) -> int:
    """Where the ``loader`` alternative of ``_PY_LOADER_LENIENT`` ends at ``at``, or -1."""
    size = len(text)
    word = _LOADER_WORD.match(text, at)
    if word is not None:
        gap = gaps.end(word.end())
        if gap < size and text[gap] == "(":
            return gap + 1
    modules = _MODULES_WORD.match(text, at)
    if modules is not None:
        gap = gaps.end(modules.end())
        if gap < size and text[gap] == "[":
            return gap + 1
        if gap < size and text[gap] == ".":
            member = _MODULES_MEMBER.match(text, gaps.end(gap + 1))
            if member is not None:
                gap = gaps.end(member.end())
                if gap < size and text[gap] == "(":
                    return gap + 1
    argument = _MODULES_ARGUMENT.match(text, at)
    return -1 if argument is None else argument.end()


def _lenient_tokens(text: str) -> Iterator[tuple[str | None, str]]:
    """The ``(kind, text)`` of each token ``_PY_LOADER_LENIENT.finditer(text)`` gives, read
    in time that grows with the text (1.3.7)."""
    gaps = _Gaps(text)
    place = 0
    while (found := _LENIENT_CANDIDATE.search(text, place)) is not None:
        at = found.start()
        end = _lenient_loader_end(text, at, gaps)
        if end >= 0:
            yield "loader", text[at:end]
            place = end
            continue
        char = text[at]
        if char in "([{":
            yield "open", char
        elif char in ")]}":
            yield "close", char
        elif (literal := _LENIENT_LITERAL.match(text, at)) is not None:
            yield "literal", literal.group()
            place = literal.end()
            continue
        place = at + 1


def _strict_tokens(text: str) -> Iterator[tuple[str | None, str]]:
    """The ``(kind, text)`` of each token ``_PY_LOADER_TOKENS`` reads. Its comment token
    takes in every comment, so each gap it reads is read once."""
    for token in _PY_LOADER_TOKENS.finditer(text):
        yield token.lastgroup, token.group()


# ``sys.modules`` handed on or copied (``mods = sys.modules``, ``dict(sys.modules)``,
# ``sys.modules.copy()``) and a bridge name indexed or fetched in the same text. Plain
# ``pyodide`` is left out here: ``'pyodide' in sys.modules`` is how code asks whether it runs
# under Pyodide, beside any dictionary lookup of that word.
# ``sys.modules`` handed on (``= sys.modules``, ``f(sys.modules)``, ``x | sys.modules``),
# copied or merged (``.copy()``, ``| {}``) or its lookup called through ``__call__``: a text
# that only indexes it or asks ``in sys.modules`` (panel's ``resource_types['js']`` beside
# one) does not count.
_SYS_MODULES = re.compile(
    r"(?:[=(,|]|\breturn)\s*sys\s*\.\s*modules\b(?!\s*(?:\[|\.))"
    r"|\bsys\s*\.\s*modules\s*(?:\.\s*copy\s*\(|\|)"
    r"|\bsys\s*\.\s*modules\s*\.\s*(?:get|pop|setdefault|__getitem__)\s*\.\s*__call__\b"
)
_SYS_MODULES_LOOKUP = re.compile(
    r"(?:[\w$)\]]\s*\[\s*|\.\s*(?:get|pop|setdefault|__getitem__)(?:\s*\.\s*__call__)?\s*\(\s*)"
    r"[rRuUbB]{0,2}(['\"])(?:(?:js|pyodide_js)(?:[.:][\w.:]*)?|pyodide[.:][\w.:]+)\1"
)


class _PyLoaderArgument:
    """A bridge module named in any argument of a loader call (0.19.3, 2026-12-12 seed 3 on
    0.19.2): ``__import__(r'js')``, ``__import__('''js''')``, ``import_module(package=None,
    name='js')``, ``import_module('.ffi', 'pyodide')``, ``sys.modules.__getitem__('js')``.
    Until 0.19.3 only a first argument written as a plain ``'...'`` or ``"..."`` was read.
    Read twice, with strings and comments as single tokens and with string boundaries
    ignored; either refuses. Brackets are counted in one forward pass each, so the text is
    read in linear time; a loader left open reads to the end of the text."""

    def search(self, text: str, /) -> bool:
        if _PY_LOADER_HINT.search(text) is None:
            return False
        if _loader_names_bridge(_strict_tokens(text)):
            return True
        if _loader_names_bridge(_lenient_tokens(text)):
            return True
        return (
            _SYS_MODULES.search(text) is not None and _SYS_MODULES_LOOKUP.search(text) is not None
        )


_CLOSES = {")": "(", "]": "[", "}": "{"}


def _loader_names_bridge(tokens: Iterable[tuple[str | None, str]]) -> bool:
    """Whether a bridge literal sits inside an open loader call, as ``tokens`` read it. A
    closing bracket ends only an open bracket of its own kind, so a ``)`` a PEP 701 quote
    left outside a string (``len(f"{")"*0}")``) cannot end the loader's ``(``."""
    brackets: list[tuple[str, bool]] = []  # per open bracket: its kind, whether a loader
    open_loaders = 0
    for kind, word in tokens:
        if kind == "loader":
            brackets.append(("[" if word.endswith("[") else "(", True))
            open_loaders += 1
        elif kind == "open":
            brackets.append((word, False))
        elif kind == "close":
            if brackets and brackets[-1][0] == _CLOSES[word] and brackets.pop()[1]:
                open_loaders -= 1
        elif kind == "literal" and open_loaders and _PY_BRIDGE_LITERAL.fullmatch(word) is not None:
            return True
    return False


# A loader reached by name another way (0.19.3): imported under another name (``from pkgutil
# import resolve_name as rn``), called through ``__call__``, replaced at the start of a
# statement (``builtins.__import__ = hook``: every later ``import`` runs the hook), or looked
# up by its name in quotes: an index after an expression (``__builtins__['__import__']``,
# never a list literal such as ``__all__ = ['import_module']``), ``getattr`` / ``setattr`` /
# ``getattr_static``, ``attrgetter`` or a mapping's ``.get`` / ``.pop``.
# (1.3.7) The prefixes a string literal that names an attribute may carry (``r'__import__'``,
# ``u'...'``, an f-string with no field); bytes name none. Read since 1.3.7, beside the bare
# literal (the ``getattr`` route also reads a first argument across lines since then).
_PY_NAME_PREFIX = r"[rRuUfF]{0,2}"
_PY_LOADER_BY_NAME = re.compile(
    r"\b" + _PY_HANDED_NAMES + r"\s+as\b"
    r"|\b" + _PY_HANDED_NAMES + r"\s*\.\s*(?:__call__|__get__)\b"
    r"|\.[ \t]*__import__[ \t]*(?:=(?!=)|,)|\bimportlib[ \t]*\.[ \t]*import_module[ \t]*=(?!=)"
    r"|(?<![\w$.])for\s+(?:[\w$]+\s*\.\s*)+__import__\b"
    r"|[\w$)\]][ \t]*\[\s*" + _PY_NAME_PREFIX + r"(['\"])" + _PY_HANDED_NAMES + r"\1\s*\]"
    r"|\b(?:getattr|setattr|getattr_static|__getattribute__)\s*\([^,()]*,\s*"
    + _PY_NAME_PREFIX
    + r"(['\"])"
    + _PY_HANDED_NAMES
    + r"\2"
    r"|\battrgetter\s*\(\s*" + _PY_NAME_PREFIX + r"(['\"])" + _PY_HANDED_NAMES + r"\3"
    r"|\.\s*(?:get|pop|setdefault|__getitem__|__getattribute__)\s*\(\s*"
    + _PY_NAME_PREFIX
    + r"(['\"])"
    + _PY_HANDED_NAMES
    + r"\4"
)
# The tokens the hand-on reader walks. Strings are skipped whole and comments ignored; ``=``
# (not ``==``, ``!=``, ``<=`` or ``>=``), ``(``, ``[``, ``{``, ``,``, ``:`` and the keywords
# that take an expression put the next name in a value's place. Since 1.3.7 so do an
# operator and a decorator's ``@`` (``-__import__``, ``x << __import__``, ``x == __import__ +
# y``, ``@__import__``: the operand is handed to an operator's method, ``y``'s ``__radd__``
# there, which may keep it), and the words in :data:`_PY_OPERAND_WORDS`.
_PY_VALUE_TOKENS = re.compile(
    r"(?P<string>[rRuUbBfFtT]{0,2}(?:'''[\s\S]*?(?:'''|\Z)|\"\"\"[\s\S]*?(?:\"\"\"|\Z)"
    r"|'(?:[^'\\\n\r]|\\[\s\S])*'?|\"(?:[^\"\\\n\r]|\\[\s\S])*\"?))"
    r"|(?P<comment>#[^\n\r]*)|(?P<space>\s+|\\\r?\n)"
    r"|(?P<keyword>\b(?:return|yield|lambda|or|and|if|else|await)\b)"
    r"|(?P<word>[A-Za-z_$][\w$]*)|(?P<dot>\.)"
    r"|(?P<lead>->|<<=?|>>=?|[=!<>]=|(?<![=!<>])=|[(\[{,:<>]|[-+~*/%@|&^])"
    r"|(?P<close>[)\]}])|(?P<other>[\s\S])"
)
# Words read as names until 1.3.7 that also put the next name in a value's place (1.3.7:
# ``print(not __import__)``, ``raise __import__``, ``yield from __import__``). They stay
# words, so a ``.`` after one still continues it, as it did; ``from`` counts outside an
# import only.
_PY_OPERAND_WORDS: frozenset[str] = frozenset(
    {"not", "raise", "assert", "del", "with", "except", "elif", "while", "in", "is", "from"}
)
# A bare ``import_module`` or ``resolve_name`` is the loader only where the text imports it
# from ``importlib`` / ``pkgutil`` under that name; otherwise it is some other object of the
# same name (a parameter, Cython's ``import_module = first_extensions[0]``).
_FROM_IMPORTLIB = re.compile(
    r"\bfrom\s+importlib\s+import\s*(?:\([^)]*?|[^\n\r;]*?)\bimport_module\b(?!\s+as\b)"
)
_FROM_PKGUTIL = re.compile(
    r"\bfrom\s+pkgutil\s+import\s*(?:\([^)]*?|[^\n\r;]*?)\bresolve_name\b(?!\s+as\b)"
)
_CLOSE_PARENS = re.compile(r"\)")
_LINE_OR_STATEMENT_ENDS = re.compile(r"[\n\r;]")


def _next_at(positions: list[int], at: int, default: int) -> int:
    """The first of the sorted ``positions`` at or after ``at``, else ``default``."""
    idx = bisect_left(positions, at)
    return positions[idx] if idx < len(positions) else default


class _ImportedFrom:
    """The search :data:`_FROM_IMPORTLIB` and :data:`_FROM_PKGUTIL` make, in linear time
    (1.3.7): their lazy scans read on to the end of a line or a ``)`` from every ``from
    ... import``, which made the work grow with the square of the text. Each ``from``
    statement's span is worked out once, and the name is looked up among its sorted
    places; ``tests/test_reading_forms_1_3_7.py`` holds the two to the same answers."""

    def __init__(self, module: str, name: str) -> None:
        self._name = name
        self._from = re.compile(r"\bfrom\s+" + module + r"\s+import(\s*)")
        self._places = re.compile(r"\b" + name + r"\b(?!\s+as\b)")

    def search(self, text: str) -> bool:
        if self._name not in text:
            return False
        names = [match.start() for match in self._places.finditer(text)]
        if not names:
            return False
        closes = [match.start() for match in _CLOSE_PARENS.finditer(text)]
        ends = [match.start() for match in _LINE_OR_STATEMENT_ENDS.finditer(text)]
        n = len(text)
        for match in self._from.finditer(text):
            gap = match.group(1)
            # the unbracketed list starts after the gap's last line end: the lazy part
            # never crosses one, and only the gap's whitespace stands before it
            cut = max(gap.rfind("\n"), gap.rfind("\r"))
            start = match.start(1) + cut + 1
            if _next_at(names, start, n) < _next_at(ends, start, n):
                return True
            if text.startswith("(", match.end(1)):
                start = match.end(1) + 1
                if _next_at(names, start, n) < _next_at(closes, start, n):
                    return True
        return False


_IMPORTS_IMPORT_MODULE = _ImportedFrom("importlib", "import_module")
_IMPORTS_RESOLVE_NAME = _ImportedFrom("pkgutil", "resolve_name")
# After a loader in a value's place, what makes it something other than a hand-on: a call,
# a keyword argument or default (``import_module=None``), an annotation (``import_module:
# Callable``), or a member of the loader (``import_module.__doc__``).
_PY_NOT_HANDED_ON = re.compile(r"[ \t]*(?:\(|=(?!=)|:|\.)")


class _PyLoaderHandedOn:
    """A Python loader handed on as a value, which any later call runs with whatever name it
    is given (0.19.3, seed 3: ``imp = __import__`` then ``imp('js')``, ``(__import__)('js')``,
    ``f = importlib.import_module``, ``x = None or __import__``), as ``require`` handed on is,
    plus the by-name routes in ``_PY_LOADER_BY_NAME``. Read in one forward pass of tokens:
    names in an ``import`` statement and in a ``def``'s parameter list are not values, and a
    keyword argument, annotation or member of the loader is not a hand-on. A call
    (``__import__('json')``) and ``from importlib import import_module`` pass."""

    def search(self, text: str, /) -> bool:
        # (1.3.7) literals joined in the text may spell a loader no word names
        if _PY_LOADER_HINT.search(text) is None and not _joined_loader_hint(text):
            return False
        return (
            _PY_LOADER_BY_NAME.search(text) is not None
            or _loader_handed_on(text)
            or _handed_on_widely(text)
        )


def _is_loader(word: str, receiver: str, bare_import_module: bool, bare_resolve: bool) -> bool:
    """Whether ``word``, reached on ``receiver`` ("" for a bare name), is the loader itself."""
    if word == "import_module":
        return receiver == "importlib" or (not receiver and bare_import_module)
    if word == "resolve_name":
        return receiver == "pkgutil" or (not receiver and bare_resolve)
    return word in ("__import__", "_gcd_import", "_find_and_load")


def _loader_handed_on(
    text: str, bare: tuple[bool, bool] | None = None, nesting: int = 0, *, wide: bool = False
) -> bool:
    """Whether a loader name sits in a value's place, read in one forward pass. ``bare``
    carries the outer text's ``from importlib`` / ``from pkgutil`` reading into a template
    field's code, read ``nesting`` levels down (1.3.7).

    ``wide`` is a second reading beside the first, which it never replaces (1.3.7): a
    template literal is read to its end as PEP 701 reads it (``f"{d["k"]}{(g :=
    __import__)}"``), a t-string's field that only names the loader counts (the template
    keeps the object), a ``def`` parameter's annotation is a value (``def h(a:
    __import__)``), a loader before a ``:`` that opens a dict value or a slice's next bound
    is handed on (``{__import__: 0}``, ``s[__import__:]``), and the text of a literal that
    ``eval``, ``exec`` or ``compile`` is given is read as code."""
    if bare is None:
        bare = (_IMPORTS_IMPORT_MODULE.search(text), _IMPORTS_RESOLVE_NAME.search(text))
    bare_import_module, bare_resolve = bare
    statement_start = True  # nothing but whitespace since a line end, ``;`` or ``:``
    after_equals = False  # the value's place was opened by ``=`` (a default, not a parameter)
    value = False  # the next name sits in a value's place
    chain = False  # the last token was a name in a value's place, so a ``.`` continues it
    receiver = ""  # the name before the ``.`` that put this one in a value's place
    importing = 0  # 1 in an import statement, plus the brackets open in it
    params = 0  # 1 after ``def``, 2 inside its parameter list, plus brackets open there
    annotating = False  # only a target (``x``, ``x.y``) since the statement started
    annotation = False  # in an annotation: a target's (``x: a.b = 1``) or a return's (``->``)
    after_dot = False  # the last token was a ``.``
    subject = False  # in a ``match`` statement's subject (1.3.7)
    # 1.3.7: for each bracket open, whether what it holds is a value or continues one (a
    # call or subscript of a name in a value's place), so a ``.`` after its close continues
    # it: ``sys.modules['builtins'].__import__``, ``globals()['__builtins__'].__import__``
    held: list[bool] = []
    statements = _MatchStatements(text)
    # The wide reading's own state: the brackets open; for the top level and each bracket,
    # the ``lambda`` parameter lists open in it; 1 after the builtin ``eval`` / ``exec`` /
    # ``compile`` (bare or on ``builtins``, never ``re.compile``), 2 right after its ``(``;
    # the last token's word, and the word before the last ``.``.
    opened: list[str] = []
    lambdas = [0]
    code_call = 0
    prior = dot_on = ""
    pos, end = 0, len(text)
    while pos < end:
        token = _PY_VALUE_TOKENS.match(text, pos)
        if token is None:  # pragma: no cover - ``other`` matches any character
            break
        pos = token.end()
        kind, word = token.lastgroup, token.group()
        if kind in ("space", "comment"):
            if "\n" in word or "\r" in word:
                importing = 0 if importing == 1 else importing
                statement_start, annotation, subject = True, False, False
            continue
        if wide:
            running = code_call == 2
            # (1.3.7) the runner's name in parentheses is the runner: ``(eval)(L)``
            callee = code_call == 1 and word == ")"
            code_call = 2 if code_call == 1 and word == "(" else 1 if callee else 0
            builtin = not after_dot or dot_on in _BUILTINS_NAMES
            code_call = 1 if kind == "word" and word in _CODE_RUNNERS and builtin else code_call
            dot_on = prior if kind == "dot" else dot_on
            prior = word if kind == "word" else ""
            if running and _runs_literal_code(text, token.start(), bare, nesting):
                return True
            if kind == "string":
                hands_on, pos = _wide_literal(text, token.start(), pos, running, bare, nesting)
                if hands_on:
                    return True
            elif kind == "keyword" and word == "lambda":
                lambdas[-1] += 1
        elif kind == "string" and _template_hands_on(word, bare, nesting):
            return True
        at_start, statement_start = statement_start, word in (";", ":")
        dotted, after_dot = after_dot, kind == "dot"
        # ``from`` opens an import only where a statement starts (not ``raise e from x`` or
        # ``yield from x``), and ``import`` only there or inside a ``from`` statement.
        if kind == "word" and word in ("import", "from") and (at_start or importing):
            importing = importing or 1
        elif kind == "word" and word == "def":
            params = 1
        # 1.3.7: ``match`` starts a statement whose subject every ``case f:`` binds
        matching = (
            kind == "word"
            and word == "match"
            and at_start
            and not params
            and statements.at(token.start())
        )
        subject = subject or matching
        operand = kind == "word" and (word in _PY_OPERAND_WORDS or matching) and not importing
        if kind in ("lead", "close", "other") and word in "([{)]};":
            opens = 1 if word in "([{" else -1 if word in ")]}" else 0
            if importing:
                importing = 0 if word == ";" else max(1, importing + opens)
            if params:
                params = 2 if params == 1 and word == "(" else params + opens * (params > 1)
                params = 0 if params == 1 else params
        if kind == "dot":
            value, chain = chain, False
            continue  # keeps ``receiver`` for the name after the dot
        # 1.3.7: a name that starts a statement is in a value's place too, outside a
        # ``def``'s parameters: an expression statement's value is the program's own when
        # it is the last one (Pyodide's ``runPython`` hands it to JavaScript), so a bare
        # ``__import__`` or ``importlib.import_module`` there hands the loader on. An
        # assignment to it (``__import__ = hook``) or a call is not, as after ``=``.
        placed = value or (at_start and kind == "word" and not params)
        if kind == "word" and placed and not importing:
            # the receiver counts only right after its ``.`` (a name placed otherwise had
            # none until 1.3.7, which an operand word or a statement start keeps)
            on = receiver if dotted else ""
            if _is_loader(word, on, bare_import_module, bare_resolve):
                after = _PY_NOT_HANDED_ON.match(text, token.end())
                # ``:`` after a default (``lambda imp=__import__: ...``) ends the parameters;
                # it is no annotation. (A name placed only by starting a statement has no
                # ``=`` before it, whatever an earlier statement left.)
                defaulted = after_equals and value
                if after is None or (defaulted and after.group().endswith(":")):
                    return True
                # 1.3.7: an annotation is evaluated and kept in ``__annotations__``, also
                # when a value is assigned after it or the ``def`` line ends after it; and
                # a ``match`` subject is bound by any ``case`` that captures it.
                if (annotation or subject) and after.group().strip() in ("=", ":"):
                    return True
                if wide and _keyed_or_sliced(text, after, opened, lambdas):
                    return True
            if at_start:
                annotating = not operand and word not in ("try", "finally")
            else:
                annotating = annotating and dotted
            value, chain, receiver = operand, True, word
            continue
        if kind == "lead" and word in "([{":
            held.append(chain or value or at_start)
        # (wide) a parameter's annotation is evaluated and kept, as a default is
        annotates = wide and params == 2 and word == ":"
        annotation = (annotating and word == ":") or word == "->" or annotates
        annotating = False
        in_parameters = params == 2 and word != "=" and not annotates
        if wide:
            _wide_brackets(kind, word, opened, lambdas)
        opens_value = kind == "keyword" or operand or (kind == "lead" and not in_parameters)
        value = opens_value and not importing
        after_equals = value and (word == "=" or (after_equals and kind == "keyword"))
        chain, receiver = False, ""
        if kind == "close" and held:
            chain = held.pop() and not importing and not params
    return False


_LINE_ENDS_ONLY = re.compile(r"[\n\r]")


class _MatchStatements:
    """Whether a line that starts with ``match`` is a ``match`` statement (1.3.7): it ends
    with ``:``, before a comment or not. Each line is read once, whatever number of
    statements start on it."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._ends: list[int] | None = None
        self._read: dict[int, bool] = {}

    def at(self, start: int) -> bool:
        text = self._text
        if self._ends is None:
            self._ends = [match.start() for match in _LINE_ENDS_ONLY.finditer(text)]
        idx = bisect_left(self._ends, start)
        end = self._ends[idx] if idx < len(self._ends) else len(text)
        known = self._read.get(end)
        if known is None:
            line = text[self._ends[idx - 1] + 1 if idx else 0 : end]
            known = line.rstrip().endswith(":") or line.split("#", 1)[0].rstrip().endswith(":")
            self._read[end] = known
        return known


#: (1.3.7) The deepest template field the hand-on reader reads inside another; past it the
#: text is held to hand a loader on, since each level reads its fields' code once more.
_MAX_TEMPLATE_NESTING = 4
# A template field that names one thing and nothing more (``{__import__}``,
# ``{builtins.__import__=}``): the text formats it, and nothing else holds it. No two runs
# of white space meet, so a long field fails in linear time.
_FIELD_NAMES_ONE = re.compile(r"\s*[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*\s*(?:=\s*)?")


def _template_hands_on(literal: str, bare: tuple[bool, bool], nesting: int) -> bool:
    """Whether an f-string's or t-string's fields hand a loader on (1.3.7): a field's code
    runs, so ``f"{(g := __import__)}"`` binds the loader as ``g = __import__`` does. A
    field that only names the loader formats it, and is not read."""
    quote_at = len(literal) - len(literal.lstrip("rRuUbBfFtT"))
    if not any(ch in "fFtT" for ch in literal[:quote_at]):
        return False
    fields = [code for code in _template_fields(literal, quote_at) if "_" in code]
    if not fields:
        return False
    if nesting >= _MAX_TEMPLATE_NESTING:
        return True
    return any(
        _FIELD_NAMES_ONE.fullmatch(code) is None
        and _loader_handed_on("(" + code + ")", bare, nesting + 1)
        for code in fields
    )


def _template_fields(literal: str, quote_at: int) -> list[str]:
    """The code of each replacement field of a template literal, read in one pass: up to
    the field's ``}``, or a ``:`` or ``!`` conversion outside brackets; a format spec's own
    fields come after."""
    quote = literal[quote_at : quote_at + 3]
    quote = quote if len(quote) == 3 and len(set(quote)) == 1 else literal[quote_at]
    body = literal[quote_at + len(quote) :]
    if body.endswith(quote):
        body = body[: -len(quote)]
    fields: list[str] = []
    i, n = 0, len(body)
    while i < n:
        if body[i] != "{":
            i += 1
            continue
        if body.startswith("{{", i):
            i += 2
            continue
        depth, j = 0, i + 1
        while j < n:
            ch = body[j]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif ch in "'\"":
                close = body.find(ch, j + 1)
                j = n if close < 0 else close
            elif depth == 0 and (ch == ":" or (ch == "!" and not body.startswith("!=", j))):
                break
            j += 1
        fields.append(body[i + 1 : j])
        i = j + 1
    return fields


#: (1.3.7) Calls that run the text of the string they are given as Python code.
_CODE_RUNNERS = frozenset({"eval", "exec", "compile"})
_BUILTINS_NAMES = frozenset({"builtins", "__builtins__"})
_STRING_PREFIX_LETTERS = frozenset("rRbBuUfFtT")


def _handed_on_widely(text: str, bare: tuple[bool, bool] | None = None, nesting: int = 0) -> bool:
    """The wide reading (1.3.7), beside the first: a loader named by a literal in a by-name
    call however its arguments are spelled, or handed on as :func:`_loader_handed_on` reads
    it with ``wide``."""
    return _named_by_literal(text) or _loader_handed_on(text, bare, nesting, wide=True)


def _wide_brackets(kind: str | None, word: str, opened: list[str], lambdas: list[int]) -> None:
    """Keep the wide reading's brackets and open ``lambda`` parameter lists (1.3.7)."""
    if kind == "lead" and word in "([{":
        opened.append(word)
        lambdas.append(0)
    elif kind == "close" and opened:
        opened.pop()
        lambdas.pop()
    elif kind == "lead" and word == ":" and lambdas[-1]:
        lambdas[-1] -= 1


def _keyed_or_sliced(
    text: str, after: re.Match[str], opened: list[str], lambdas: list[int]
) -> bool:
    """Whether the ``:`` after a loader in a value's place makes it a dict key or a slice
    bound (1.3.7): the innermost bracket is ``{`` or ``[`` and no ``lambda`` there waits for
    its ``:``. Both keep the object: ``{__import__: 0}``, ``s[__import__:]``. A ``:=``
    assigns to the name, and anywhere else the ``:`` ends a statement's head or a ``lambda``'s
    parameters."""
    if after.group().strip() != ":" or text.startswith("=", after.end()):
        return False
    return bool(opened) and opened[-1] in "{[" and not lambdas[-1]


def _wide_literal(
    text: str,
    start: int,
    end: int,
    running: bool,
    bare: tuple[bool, bool],
    nesting: int,
) -> tuple[bool, int]:
    """The wide reading of the string literal at ``start``, which the token reader ended at
    ``end`` (1.3.7). A template literal is read to its end as PEP 701 reads it and each
    field's code read; the text of a literal a code-running call is given (``running``) is
    read as code. Returns whether a loader is handed on, and where the literal ends."""
    quote_at = start
    while quote_at < end and text[quote_at] in _STRING_PREFIX_LETTERS:
        quote_at += 1
    prefix = text[start:quote_at].casefold()
    template = "f" in prefix or "t" in prefix
    if template:
        stop, fields = _template_literal(text, quote_at)
        end = max(stop, quote_at + 1)
        if _fields_hand_on(fields, "t" in prefix, bare, nesting):
            return True, end
    if running and "b" not in prefix and "t" not in prefix:
        body = _literal_body(text[quote_at:end])
        if "_" in body and not ("f" in prefix and "{" in body):
            if nesting >= _MAX_TEMPLATE_NESTING:
                return True, end
            if _handed_on_widely(body, bare, nesting + 1):
                return True, end
    return False, end


def _literal_body(literal: str) -> str:
    """The text between a string literal's quotes (``literal`` starts at its quote), the
    closing quote dropped when it is there."""
    quote = literal[:3] if literal[:3] in ("'''", '"""') else literal[:1]
    body = literal[len(quote) :]
    if len(body) >= len(quote) and body.endswith(quote):
        body = body[: len(body) - len(quote)]
    return body


def _fields_hand_on(fields: list[str], keeps: bool, bare: tuple[bool, bool], nesting: int) -> bool:
    """Whether a template literal's fields hand a loader on (1.3.7, wide). A t-string
    ``keeps`` each field's value, so a field that only names the loader hands it on there;
    an f-string's formats it."""
    fields = [code for code in fields if "_" in code]
    if not fields:
        return False
    if nesting >= _MAX_TEMPLATE_NESTING:
        return True
    for code in fields:
        trimmed = code.rstrip()
        if trimmed.endswith("=") and trimmed[-2:-1] not in ("=", "!", "<", ">"):
            code = trimmed[:-1]  # ``{x=}`` formats ``x``
        if not keeps and _FIELD_NAMES_ONE.fullmatch(code) is not None:
            continue
        if _handed_on_widely("(" + code + ")", bare, nesting + 1):
            return True
    return False


# What the PEP 701 reader stops at in each place: a template's text, another literal's
# text, a replacement field's code, and a format spec.
_IN_TEMPLATE_TEXT = re.compile(r"[\\{}\n\r'\"]")
_IN_PLAIN_TEXT = re.compile(r"[\\\n\r'\"]")
_IN_FIELD = re.compile(r"[()\[\]{}!:'\"#]")
_IN_FORMAT_SPEC = re.compile(r"[\\{}'\"]")
_PY_LINE_END = re.compile(r"[\n\r]")


class _Literal:
    """A string literal open in the PEP 701 reader: its quote, and whether it is raw and a
    template."""

    __slots__ = ("quote", "raw", "template")

    def __init__(self, quote: str, prefix: str) -> None:
        self.quote = quote
        self.raw = "r" in prefix.casefold()
        self.template = "f" in prefix.casefold() or "t" in prefix.casefold()


class _Field:
    """A replacement field open in the PEP 701 reader: brackets open in its code, where the
    code starts, whether it has been recorded, whether it belongs to the outer literal, and
    whether the reader is in its format spec."""

    __slots__ = ("depth", "start", "recorded", "outer", "spec")

    def __init__(self, start: int, outer: bool) -> None:
        self.depth = 0
        self.start = start
        self.recorded = False
        self.outer = outer
        self.spec = False


def _template_literal(text: str, quote_at: int) -> tuple[int, list[str]]:
    """Where the template literal whose quote is at ``quote_at`` ends, and the code of each
    replacement field it holds, its format spec's fields included (1.3.7). Read as PEP 701
    reads it: a field's code may hold strings in any quote, a nested template, brackets, a
    ``#`` comment to the line's end, and line ends; a field's code stops at its ``!``
    conversion or ``:`` format spec. One forward pass, with a stack: each character is read
    once."""
    n = len(text)
    quote = text[quote_at : quote_at + 3]
    if quote not in ("'''", '"""'):
        quote = text[quote_at]
    prefix_at = quote_at
    while (
        prefix_at > 0 and quote_at - prefix_at < 2 and text[prefix_at - 1] in _STRING_PREFIX_LETTERS
    ):
        prefix_at -= 1
    stack: list[_Literal | _Field] = [_Literal(quote, text[prefix_at:quote_at])]
    literals = 1
    fields: list[str] = []
    i = quote_at + len(quote)
    while stack and i < n:
        top = stack[-1]
        if isinstance(top, _Literal):
            i, literals = _literal_step(text, i, top, stack, literals)
        elif top.spec:
            i, literals = _spec_step(text, i, top, stack, literals)
        else:
            i, literals = _field_step(text, i, top, stack, literals, fields)
    return (i if not stack else n), fields


def _literal_step(
    text: str, i: int, top: _Literal, stack: list[_Literal | _Field], literals: int
) -> tuple[int, int]:
    """One step of :func:`_template_literal` in a literal's text."""
    found = (_IN_TEMPLATE_TEXT if top.template else _IN_PLAIN_TEXT).search(text, i)
    if found is None:
        return len(text), literals
    i, ch = found.start(), found.group()
    if ch in "'\"":
        if text.startswith(top.quote, i):
            stack.pop()
            return i + len(top.quote), literals - 1
        return i + 1, literals
    if ch == "\\":
        if top.template and text.startswith("{", i + 1):
            return i + 1, literals  # the brace still opens a field
        if top.template and not top.raw and text.startswith("N{", i + 1):
            close = text.find("}", i + 3)
            return (len(text) if close < 0 else close + 1), literals
        return i + 2, literals
    if ch in "\n\r":
        if len(top.quote) == 1:
            stack.pop()  # left open at the line's end, where it stops
            return i, literals - 1
        return i + 1, literals
    if ch == "{":
        if text.startswith("{{", i):
            return i + 2, literals
        stack.append(_Field(i + 1, literals == 1))
        return i + 1, literals
    return (i + 2 if text.startswith("}}", i) else i + 1), literals


def _field_step(
    text: str,
    i: int,
    top: _Field,
    stack: list[_Literal | _Field],
    literals: int,
    fields: list[str],
) -> tuple[int, int]:
    """One step of :func:`_template_literal` in a field's code."""
    found = _IN_FIELD.search(text, i)
    if found is None:
        return len(text), literals
    i, ch = found.start(), found.group()
    if ch in "([{":
        top.depth += 1
    elif ch in ")]":
        top.depth = max(0, top.depth - 1)
    elif ch == "}" and top.depth:
        top.depth -= 1
    elif ch == "}":
        _record_field(text, i, top, fields)
        stack.pop()
    elif ch == "#":
        line_end = _PY_LINE_END.search(text, i)
        return (len(text) if line_end is None else line_end.start()), literals
    elif ch in "'\"":
        prefix_at = i
        while (
            prefix_at > top.start
            and i - prefix_at < 2
            and text[prefix_at - 1] in _STRING_PREFIX_LETTERS
        ):
            prefix_at -= 1
        if prefix_at < i and (text[prefix_at - 1].isalnum() or text[prefix_at - 1] == "_"):
            prefix_at = i  # the letters end a name: no prefix
        quote = text[i : i + 3] if text[i : i + 3] in ("'''", '"""') else ch
        stack.append(_Literal(quote, text[prefix_at:i]))
        return i + len(quote), literals + 1
    elif top.depth == 0 and (ch == ":" or (ch == "!" and not text.startswith("!=", i))):
        _record_field(text, i, top, fields)
        top.spec = ch == ":"
    return i + 1, literals


def _spec_step(
    text: str, i: int, top: _Field, stack: list[_Literal | _Field], literals: int
) -> tuple[int, int]:
    """One step of :func:`_template_literal` in a format spec: text up to the field's
    ``}``, in which a ``{`` opens a field and the literal's own quote ends the literal."""
    found = _IN_FORMAT_SPEC.search(text, i)
    if found is None:
        return len(text), literals
    i, ch = found.start(), found.group()
    if ch == "\\":
        return (i + 1 if text.startswith("{", i + 1) else i + 2), literals
    if ch in "'\"":
        outer = stack[-2]
        if isinstance(outer, _Literal) and text.startswith(outer.quote, i):
            del stack[-2:]
            return i + len(outer.quote), literals - 1
        return i + 1, literals
    if ch == "{":
        stack.append(_Field(i + 1, top.outer))
        return i + 1, literals
    stack.pop()  # ``}`` ends the spec and its field
    return i + 1, literals


def _record_field(text: str, i: int, top: _Field, fields: list[str]) -> None:
    """Record a field's code, ending at ``i``, once, when it belongs to the outer literal."""
    if top.outer and not top.recorded:
        fields.append(text[top.start : i])
    top.recorded = True


def _named_by_literal(text: str) -> bool:
    """Whether a by-name call names a loader with a literal argument (1.3.7), its other
    arguments spelled any way: ``getattr(__import__('builtins'), '__import__')``, a line
    end inside the call, ``object.__getattribute__(m, '__import__')``, ``dict.get(vars(b),
    '__import__')``, ``methodcaller('__import__', ...)``, ``r'__import__'``. One forward
    pass of tokens, with a stack of the brackets open."""
    frames: list[list[Any]] = []  # per bracket: [argument places read, argument, at start]
    pending: frozenset[int] | None = None
    dotted = False
    indexed = False  # (1.3.7) a ``[`` here opens a subscript of what came before
    for token in _PY_VALUE_TOKENS.finditer(text):
        kind, word = token.lastgroup, token.group()
        if kind in ("space", "comment"):
            continue
        top = frames[-1] if frames else None
        starting = top is not None and top[2]
        if top is not None:
            top[2] = False
        if starting and top is not None and top[0] and top[1] in top[0]:
            if kind == "string" and top[3] != "]" and _names_a_loader(word):
                return True
            # (1.3.7) a literal in parentheses, joined, or a walrus's literal value
            if _literal_names_a_loader(text, token.start(), top[3]):
                return True
        was_indexed = indexed
        indexed = kind == "close" or (kind == "word" and not keyword.iskeyword(word))
        if kind == "word":
            pending = _BY_NAME_ARGS.get(word)
            if pending is None and dotted:
                pending = _BY_NAME_METHOD_ARGS.get(word)
            dotted = False
            continue
        dotted = kind == "dot"
        if kind == "lead" and word == "[" and was_indexed:
            frames.append([_SUBSCRIPT_PLACES, 0, True, "]"])
        elif kind == "lead" and word in "([{":
            frames.append([pending if word == "(" else None, 0, True, ",)"])
        elif kind == "lead" and word == "," and top is not None:
            top[1] += 1
            top[2] = True
        elif kind == "close" and frames:
            frames.pop()
        pending = None
    return False


#: (1.3.7) By-name calls and the argument places that name what they reach: getattr's
#: second, attrgetter's and methodcaller's first, and a mapping or attribute method's first
#: (bound) or second (called on the class).
_BY_NAME_ARGS: dict[str, frozenset[int]] = {
    "getattr": frozenset({1}),
    "setattr": frozenset({1}),
    "getattr_static": frozenset({1}),
    "getitem": frozenset({1}),
    "attrgetter": frozenset({0}),
    "methodcaller": frozenset({0}),
}
_BY_NAME_METHOD_ARGS: dict[str, frozenset[int]] = dict.fromkeys(
    ("get", "pop", "setdefault", "__getitem__", "__getattribute__", "__getattr__"),
    frozenset({0, 1}),
)


#: (1.3.7) A subscript's one place: ``builtins.__dict__[('__import__')]``.
_SUBSCRIPT_PLACES = frozenset({0})
# (1.3.7) Where two string literals meet with only white space, parentheses or one ``+``
# between them: a loader's name may be spelled in pieces (``'__imp' 'ort__'``).
_JOINED_LITERALS = re.compile(r"['\"][\s()]*+(?:\+[\s()]*+)?[rRuUbBfF]{0,2}['\"]")


def _joined_loader_hint(text: str) -> bool:
    """Whether the text names a loader once every place two literals are joined is closed
    up (1.3.7), so the hand-on reader runs for ``getattr(b, '__imp' 'ort__')``. A place with
    a ``+``, or with no ``)``, joins them; ``')('`` is a call, and stays."""
    if _JOINED_LITERALS.search(text) is None:
        return False
    return _PY_LOADER_HINT.search(_JOINED_LITERALS.sub(_closed_up, text)) is not None


def _closed_up(place: re.Match[str]) -> str:
    """A place where two literals meet, closed up when it joins them."""
    shown = place.group()
    return "" if "+" in shown or ")" not in shown else shown


def _literal_value(text: str, start: int, *, as_text: bool) -> tuple[str, str, bool] | None:
    """The value of the argument that starts at ``start`` when it is a literal expression
    and nothing more (1.3.7): string literals joined by juxtaposition or ``+``, any of them
    in redundant parentheses, after an optional ``name :=`` at the start of the argument or
    of a parenthesis. Bytes literals count as text when ``as_text`` (``eval(b'...')``); a
    template, an f-string with a field and an unclosed literal make no value. Returns the
    value, the token that ends the argument (``,``, ``)`` or ``]``) and whether it was one
    plain literal alone; ``None`` for anything else. One forward pass of tokens, stopping at
    the first that is not part of such an expression."""
    parts: list[str] = []
    depth = 0
    operand = True  # a literal or ``(`` may come next
    walrus = True  # a ``name :=`` may come next
    plain = True
    pos, end = start, len(text)
    while pos < end:
        token = _PY_VALUE_TOKENS.match(text, pos)
        if token is None:  # pragma: no cover - ``other`` matches any character
            return None
        pos = token.end()
        kind, word = token.lastgroup, token.group()
        if kind in ("space", "comment"):
            continue
        if kind == "string":
            read = _closed_literal_text(word, as_text=as_text)
            if read is None:
                return None
            plain = plain and not parts and not read[1]
            parts.append(read[0])
            operand = walrus = False
            continue
        if kind == "word" and walrus and text.startswith(":=", _skip_gap(text, pos)):
            pos = _skip_gap(text, pos) + 2
            plain, walrus = False, False
            continue
        if operand and kind == "lead" and word == "(":
            depth, plain, walrus = depth + 1, False, True
            continue
        if operand or kind not in ("lead", "close"):
            return None
        if word == "+":
            operand, plain = True, False
        elif word == ")" and depth:
            depth -= 1
        elif depth == 0 and word in (",", ")", "]"):
            return "".join(parts), word, plain
        else:
            return None
    return None


def _skip_gap(text: str, pos: int) -> int:
    """The position after any spaces or tabs at ``pos``."""
    while pos < len(text) and text[pos] in " \t":
        pos += 1
    return pos


def _closed_literal_text(literal: str, *, as_text: bool) -> tuple[str, bool] | None:
    """The text a closed string literal token holds and whether it is bytes, or ``None``
    for a template, an f-string with a field, an unclosed literal, or bytes unless
    ``as_text``."""
    quote_at = 0
    while quote_at < len(literal) and literal[quote_at] in _STRING_PREFIX_LETTERS:
        quote_at += 1
    prefix = literal[:quote_at].casefold()
    quoted = literal[quote_at:]
    quote = quoted[:3] if quoted[:3] in ("'''", '"""') else quoted[:1]
    if "t" in prefix or ("b" in prefix and not as_text):
        return None
    if len(quoted) < 2 * len(quote) or not quoted.endswith(quote):
        return None
    body = quoted[len(quote) : len(quoted) - len(quote)]
    if len(quote) == 1 and (len(body) - len(body.rstrip("\\"))) % 2:
        return None  # the last quote is escaped: the literal runs on
    if "f" in prefix and "{" in body:
        return None
    return body, "b" in prefix


def _literal_names_a_loader(text: str, start: int, closers: str) -> bool:
    """Whether the literal expression at ``start`` spells a loader a by-name route hands
    back, ending where the place does (1.3.7)."""
    found = _literal_value(text, start, as_text=False)
    return found is not None and found[1] in closers and found[0] in _PY_HANDED_WORDS


def _runs_literal_code(text: str, start: int, bare: tuple[bool, bool], nesting: int) -> bool:
    """Whether the literal expression a code runner is given at ``start`` hands a loader on
    (1.3.7): ``eval(('__import__'))``, ``eval('__imp' 'ort__')``, ``eval(b'__import__')``,
    ``eval(s := '__import__')``. One plain literal alone is read by :func:`_wide_literal`."""
    found = _literal_value(text, start, as_text=True)
    if found is None or found[2] or "_" not in found[0]:
        return False
    if nesting >= _MAX_TEMPLATE_NESTING:
        return True
    return _handed_on_widely(found[0], bare, nesting + 1)


def _names_a_loader(literal: str) -> bool:
    """Whether a string literal token (prefix included) spells one of the loaders a by-name
    route hands back. Bytes name no attribute, and a template with a field is computed."""
    quote_at = 0
    while quote_at < len(literal) and literal[quote_at] in _STRING_PREFIX_LETTERS:
        quote_at += 1
    prefix = literal[:quote_at].casefold()
    if "b" in prefix or "t" in prefix:
        return False
    return _literal_body(literal[quote_at:]) in _PY_HANDED_WORDS


_DESTRUCTURED_GLOBAL_OBJECT = re.compile(
    r"\{([^{}]*)\}\s*=\s*(?:globalThis|global)(?![\w$])(?!\s*(?:\?\.|\.|\[))"
)
_NODE_GLOBAL_KEY = re.compile(r"(?<![\w$.])" + _ANY_NODE_GLOBAL + r"(?![\w$])")


class _GlobalObjectDestructured:
    """A ``node -e`` global destructured off the global object (``const {child_process: cp} =
    globalThis``): each brace pair is read once, then its keys."""

    def search(self, text: str, /) -> bool:
        return any(
            _NODE_GLOBAL_KEY.search(found.group(1)) is not None
            for found in _DESTRUCTURED_GLOBAL_OBJECT.finditer(text)
        )


#: Ordered (label, group, matcher). Priority runs top to bottom so the most
#: specific primitive is the one reported: ``js.Deno`` before ``import js`` for
#: a string that contains both, and the Pyodide-JS proxy before the bare
#: ``Deno.*`` call it leads into.
def _build_primitives() -> tuple[tuple[str, BridgeGroup, _Matcher], ...]:
    return (
        ("js.Deno", BridgeGroup.PYODIDE_JS, re.compile(r"\bjs\s*\.\s*Deno\b")),
        (
            "from js import",
            BridgeGroup.PYODIDE_JS,
            # ``from js.globalThis import Deno`` too: Pyodide imports a JS object's member.
            re.compile(r"\bfrom\s+js(?:\s+import\b|\s*\.)"),
        ),
        (
            "import js",
            BridgeGroup.PYODIDE_JS,
            # Any number of modules before ``js`` (2026-12-12 seed 1: the 33rd got past a
            # bound of 32), dotted with or without spaces (``os . path``, seed 1 review).
            # Each item ends at a comma, so a long list is read once.
            re.compile(r"\bimport\s+(?:\w+(?:\s*\.\s*\w+)*(?:\s+as\s+\w+)?\s*,\s*)*js\b"),
        ),
        ("pyodide.ffi", BridgeGroup.PYODIDE_JS, re.compile(r"\bpyodide\s*\.\s*ffi\b")),
        ("pyodide.code", BridgeGroup.PYODIDE_JS, re.compile(r"\bpyodide\s*\.\s*code\b")),
        ("from pyodide import", BridgeGroup.PYODIDE_JS, _FromPyodideImport()),
        ("pyodide_js", BridgeGroup.PYODIDE_JS, re.compile(r"\bpyodide_js\b")),
        ("pyodide handed on", BridgeGroup.PYODIDE_JS, _PyodideReach()),
        (
            "import by name",
            BridgeGroup.PYODIDE_JS,
            re.compile(
                r"(?:\b(?:__import__|import_module|find_spec)\s*\(\s*(?:name\s*=\s*)?"
                r"|\bmodules\s*(?:\[|\.\s*get\s*\()\s*)"
                r"""(['"])""" + _PYODIDE_MODULES + r"\1"
            ),
        ),
        # 0.19.3, after the 0.19.2 rule so its refusals keep that label.
        ("bridge module in a loader call", BridgeGroup.PYODIDE_JS, _PyLoaderArgument()),
        ("python loader handed on", BridgeGroup.PYODIDE_JS, _PyLoaderHandedOn()),
        ("Deno host API", BridgeGroup.DENO_API, _DenoReach()),
        (
            "process.binding",
            BridgeGroup.NODE_BRIDGE,
            re.compile(_process_member(r"binding|_linkedBinding")),
        ),
        (
            "process native load",
            BridgeGroup.NODE_BRIDGE,
            re.compile(_process_member(r"dlopen|getBuiltinModule")),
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
        # After the loader, so ``Module._load("net")`` keeps that label.
        (
            "_load(node host module)",
            BridgeGroup.NODE_BRIDGE,
            re.compile(_LOAD_CALL + _quoted(_NODE_MODULE)),
        ),
        ("node global", BridgeGroup.NODE_BRIDGE, re.compile(_NODE_GLOBAL_USE)),
        ("node global host member", BridgeGroup.NODE_BRIDGE, re.compile(_NODE_HOST_GLOBAL_USE)),
        (
            "node global off the global object",
            BridgeGroup.NODE_BRIDGE,
            re.compile(_GLOBAL_OBJECT_NODE),
        ),
        ("node global off the global object", BridgeGroup.NODE_BRIDGE, _GlobalObjectDestructured()),
    )


# Other ways the same text reads (0.19.1). JavaScript decodes ``\u0044eno``,
# ``\u{44}eno``, ``\x44`` and ``\D`` (an identity escape) in names and strings, Python
# ``\104``, ``\U00000044`` and ``\N{LATIN CAPITAL LETTER D}`` in strings, and each is
# decoded again in case the program decodes and runs it; a comment may sit between any two
# tokens (``Deno/**/.readTextFile``, ``= // x`` newline ``Deno``), so each value is also
# read with those escapes decoded and with comments removed; the comment-free reading also
# joins a backslash-newline, a line continuation in Python code and in JavaScript strings
# (``import os, \`` newline ``js``). Each extra reading can only add a refusal.
_ESCAPE = re.compile(
    r"\\u\{0*([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})|\\U([0-9a-fA-F]{8})"
    r"|\\N\{([^{}\n]{1,100})\}|\\([0-7]{1,3})|\\([A-Za-z_$])"
)
# The same escapes plus a quote's and a backslash's (``\'``, ``\"``, ``\```, ``\\\\``),
# JavaScript's and Python's own, as a reading of its own beside the one above (0.21.1):
# code held in a string a program runs (``eval('require(\'fs\')')``, ``new Function('return
# import(\'net\')')``) names its module in escaped quotes, and a quote may itself be spelled
# as an escape (``\\x27``, ``\x5c'``). Each round decodes one level of quotes and
# backslashes, so a module named three strings deep is reached by the last round. It runs on
# any value with a backslash, since an escape can decode to a quote or a backslash.
_ESCAPE_AND_QUOTES = re.compile(_ESCAPE.pattern + r"|\\(['\"`\\])")
#: Escape letters left as they are: control characters, and the escapes above when their
#: digits are missing.
_KEPT_ESCAPES = frozenset("bfnrtvuxUN")
#: Rounds of decoding: code a program decodes and then runs (``eval("\\\\u0044eno...")``)
#: is escaped twice.
_DECODE_ROUNDS = 3
_BLOCK_COMMENT = re.compile(r"/\*[\s\S]*?(?:\*/|\Z)")
# JavaScript ends a line, and so a ``//`` comment, at LF, CR, U+2028 and U+2029, and Python
# at LF and CR; a backslash before any of them continues a JavaScript string, and before
# CR or LF a Python line (2026-12-12 seed 1 review: ``import \`` CR ``js`` and
# ``require('child_\`` CR ``process')`` ran).
_LINE_COMMENT = re.compile(r"//[^\n\r\u2028\u2029]*")
_LF_LINE_COMMENT = re.compile(r"//[^\n]*")
_LINE_JOIN = re.compile(r"\\(?:\r\n|[\n\r\u2028\u2029])")
# 0.19.1's join, kept as a reading of its own: joining a lone CR too can glue a word onto
# ``Deno`` that the LF-only join left apart (``e\`` CR ``Deno.\`` LF ``d``).
_LF_JOIN = re.compile(r"\\\r?\n")
_LINE_END = re.compile(r"[\n\r\u2028\u2029]")
_LINE_TERMINATORS = "\n\r\u2028\u2029"
#: The line ends ``_DenoReach`` tries in turn: JavaScript's four, then LF alone (0.19.1's
#: rule). ``// a`` U+2028 ``/* b`` is two lines to JavaScript and one to 0.19.1, and
#: each reading can find a reach the other misses.
_LINE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (_LINE_END, _LINE_TERMINATORS),
    (re.compile(r"\n"), "\n"),
)


def _decode_escape(match: re.Match[str]) -> str:
    hex_digits = match.group(1) or match.group(2) or match.group(3) or match.group(4)
    if hex_digits:
        code = int(hex_digits, 16)
        return chr(code) if code <= 0x10FFFF else match.group(0)
    if match.group(5) is not None:
        try:
            return unicodedata.lookup(match.group(5))
        except (KeyError, UnicodeError):
            # No such name, or one Python cannot encode (a lone surrogate, 0.21.1 review):
            # the escape stays as written.
            return match.group(0)
    if match.group(6) is not None:
        return chr(int(match.group(6), 8))
    letter = match.group(7)
    if letter is None:
        return match.group(8)
    return match.group(0) if letter in _KEPT_ESCAPES else letter


def _decoded(text: str, escape: re.Pattern[str] = _ESCAPE) -> list[str]:
    """``text`` after each round of escape decoding, until a round changes nothing."""
    rounds = []
    for _ in range(_DECODE_ROUNDS):
        decoded = escape.sub(_decode_escape, text)
        if decoded == text:
            break
        rounds.append(decoded)
        text = decoded
    return rounds


# Code a program holds in a string and runs, read as the language reads the string
# (0.21.2): each string literal that holds a backslash, its body decoded one level with
# control escapes as their characters (``eval("require(\t'fs')")``, ``exec("from\tjs import
# eval")``: a tab or line end where the code allows white space), quotes and backslashes
# decoded, so literal pieces inside it pair with each other and not with the quotes around
# them (``eval('require(\'f\' + \'s\')')``), and JavaScript's escape of any other punctuation
# as the character (``eval("require\('fs')")``). Python's triple-quoted literals span lines,
# and a backslash before CRLF continues a literal. Each level is read as written and with its
# literal pieces joined (``eval("require(\t" + "'fs')")``, ``exec(f"from\t{'js'} import
# eval")``), the bodies of one level joined by line ends and read again for the literals
# inside them, up to ``_DECODE_ROUNDS`` levels. Every quote no backslash precedes is tried as
# an opening one, so a stray quote (``it's``) cannot shift which quotes pair up; a try ends at
# the next quote of its kind no backslash precedes, at the latest, so the tries of one kind
# cover the text once, and each body is read possessively, so a try that finds no closing
# quote gives nothing back.
_STRING_BODIES = {
    "'": re.compile(r"'((?:[^'\\\n\r]|\\(?:\r\n|[\s\S]))*+)'"),
    '"': re.compile(r'"((?:[^"\\\n\r]|\\(?:\r\n|[\s\S]))*+)"'),
    "`": re.compile(r"`((?:[^`\\]|\\(?:\r\n|[\s\S]))*+)`"),
}
_TRIPLE_BODIES = {
    "'": re.compile(r"'''((?:[^'\\]|\\(?:\r\n|[\s\S])|'(?!''))*+)'''"),
    '"': re.compile(r'"""((?:[^"\\]|\\(?:\r\n|[\s\S])|"(?!""))*+)"""'),
}
_OPENING_QUOTE = re.compile(r"(?<!\\)['\"`]")
# Python's raw literal decodes nothing (``r''``, ``rb''``, ``fr''``), so it holds no escaped
# code: griffe's ``r"__import__\(..."``, a regular expression, read as code named a loader
# handed on. A backtick is never skipped: a tagged template's tag (``r`...```, even a
# reassigned ``String.raw``) can return the decoded string.
_RAW_PREFIX = re.compile(r"(?<![\w$])(?:[rR][bBfFtT]?|[bBfFtT][rR])\Z")
_CONTROL_ESCAPES = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
# The escapes above, plus JavaScript's escape of any other character but a digit or a line
# end, which a string decodes to the character (Python keeps the backslash, which can only
# leave code that does not run).
_STRING_ESCAPE = re.compile(_ESCAPE_AND_QUOTES.pattern + r"|\\([^0-9A-Za-z\n\r\u2028\u2029])")
# The levels' text, at most this many times the value's length (plus a margin): the tries
# overlap, so a crafted value could otherwise multiply it each level. A value past it is
# refused as one the guard cannot read, never read in part.
_STRING_CODE_GROWTH = 8
_STRING_CODE_MARGIN = 4096


class _StringCodeTooLarge(Exception):
    """The code a value's string literals hold is more than the guard reads."""


# Where code can open a string: not right after a word (but a keyword or a string prefix), a
# backslash, a closing bracket, ``/`` or a quote. The tries above also start at every closing
# quote, whose body is the code between two literals; only a literal opened where code can
# open one is read again for the literals inside it, so that code is read once and not again
# at each level (2026-12-13 scan: re-reading it took regex-heavy files to thirty times their
# length by the third level). A backtick may follow a word: a tagged template.
_NOT_AN_OPENING = frozenset("\\)]}/'\"`")
_WORD_BEFORE = re.compile(r"[A-Za-z_$][\w$]*\Z")
_KEYWORDS_BEFORE_A_VALUE = frozenset(
    {
        "return",
        "yield",
        "await",
        "in",
        "of",
        "case",
        "else",
        "typeof",
        "void",
        "delete",
        "new",
        "throw",
        "do",
        "not",
        "and",
        "or",
        "is",
        "if",
        "elif",
        "while",
        "assert",
        "lambda",
        "print",
        "exec",
    }
)
_STRING_PREFIXES = frozenset({"b", "u", "f", "t", "B", "U", "F", "T"})


def _opens_a_literal(text: str, at: int, kind: str) -> bool:
    """Whether code can open a string literal at ``text[at]``."""
    if kind == "`" or at == 0:
        return True
    before = text[at - 1]
    if before in _NOT_AN_OPENING:
        return False
    if not (before.isalnum() or before in "_$"):
        return True
    word = _WORD_BEFORE.search(text, max(0, at - 16), at)
    if word is None:
        return False
    return word.group() in _KEYWORDS_BEFORE_A_VALUE or word.group() in _STRING_PREFIXES


def _decode_in_string(match: re.Match[str]) -> str:
    """One escape as a string literal decodes it: ``_decode_escape``, with the control
    escapes as their characters and other punctuation as itself."""
    if match.group(9) is not None:
        return match.group(9)
    letter = match.group(7)
    if letter is not None and letter in _CONTROL_ESCAPES:
        return _CONTROL_ESCAPES[letter]
    return _decode_escape(match)


# Python's tokens that can hide a triple quote: a ``#`` comment, and a one-line string.
_PY_STRING_OR_COMMENT = re.compile(r"#|(?<!\\)(?:'''|\"\"\"|'|\")")


def _python_triple_starts(text: str) -> list[int]:
    """Where Python opens a triple-quoted string, read from the left: a ``#`` comment and a
    one-line string are passed over whole, so a triple quote inside either opens nothing."""
    starts = []
    at = 0
    while (token := _PY_STRING_OR_COMMENT.search(text, at)) is not None:
        mark, at = token.group(), token.start()
        if mark == "#":
            line_end = _LINE_END.search(text, at)
            at = line_end.end() if line_end is not None else len(text)
            continue
        if len(mark) == 3:
            literal = _TRIPLE_BODIES[mark[0]].match(text, at)
            if literal is None:
                break
            starts.append(at)
        else:
            literal = _STRING_BODIES[mark].match(text, at)
            if literal is None:
                at += 1
                continue
        at = literal.end()
    return starts


def _paired_starts(text: str) -> set[tuple[int, re.Pattern[str]]]:
    """Where the multi-line literals open as the languages read ``text``: triple quotes by a
    Python reading, templates by both JavaScript readings (a ``/`` as a regular expression
    and as division), so a quote inside a comment, a string or a regular expression does
    not shift which quotes pair up. Each reading moves forward only."""
    starts: set[tuple[int, re.Pattern[str]]] = set()
    if '"""' in text or "'''" in text:
        for at in _python_triple_starts(text):
            starts.add((at, _TRIPLE_BODIES[text[at]]))
    if "`" in text:
        for regex_literals in (True, False):
            reader = _JsReader(text, regex_literals=regex_literals)
            reader.code()
            starts.update((at, _STRING_BODIES["`"]) for at in reader.template_starts)
    return starts


# An f-string's literal field (``f"import{'\t'}js"``) holds a value, not code: after the body
# is decoded, the field is read as its literal's body.
_F_PREFIX = re.compile(r"(?<![\w$])[fF]\Z")
_F_LITERAL_FIELD = re.compile(r"\{\s*(['\"])((?:(?!\1)[^\\\n\r{}])*)\1\s*\}")
# Python decodes source bytes with the coding its first or second line names (PEP 263), so
# ``exec(b"# coding: utf-7\nimport +AGo-s")`` runs ``import js``: such text, and code a
# bytes literal holds, is also read decoded with that codec, and NFKC-folded (HZ spells
# fullwidth letters). A codec Python cannot decode it with runs nothing.
_CODING_LINE = re.compile(r"[ \t\f]*#[^\n]*?coding[:=][ \t]*([-\w.]+)")


def _recoded(text: str) -> list[str]:
    """``text`` as Python reads it as source bytes, when its first or second line names a
    coding other than UTF-8; empty otherwise."""
    for line in text.split("\n", 2)[:2]:
        cookie = _CODING_LINE.match(line)
        if cookie is not None:
            break
    else:
        return []
    try:
        codec = codecs.lookup(cookie.group(1))
    except LookupError:
        return []
    if not getattr(codec, "_is_text_encoding", True) or codec.name == "utf-8":
        return []
    readings = []
    for source in ("latin-1", "utf-8"):
        try:
            decoded = text.encode(source).decode(codec.name)
        except (UnicodeError, ValueError):
            continue
        readings += [decoded, unicodedata.normalize("NFKC", decoded)]
    return list(dict.fromkeys(readings))


def _escaped_bodies(text: str) -> list[tuple[str, bool]]:
    """The decoded body of each literal in ``text`` that holds a backslash, and whether it is
    read again for the literals inside it: a one-line literal opened where code can open one,
    and a multi-line literal (a backtick or triple quotes) paired from the left, since a try
    from a closing one runs over the code to the next."""
    paired = _paired_starts(text)
    bodies = []
    for quote in _OPENING_QUOTE.finditer(text):
        at, kind = quote.start(), quote.group()
        if kind != "`" and _RAW_PREFIX.search(text, max(0, at - 2), at):
            continue
        patterns = [_STRING_BODIES[kind]]
        if kind in _TRIPLE_BODIES and text.startswith(kind * 3, at):
            patterns.append(_TRIPLE_BODIES[kind])
        for pattern in patterns:
            literal = pattern.match(text, at)
            if literal is not None and "\\" in literal.group(1):
                body = _STRING_ESCAPE.sub(_decode_in_string, literal.group(1))
                if kind != "`" and _F_PREFIX.search(text, max(0, at - 2), at):
                    body = _F_LITERAL_FIELD.sub(r"\2", body)
                if pattern is _STRING_BODIES["`"] or pattern in _TRIPLE_BODIES.values():
                    deeper = (at, pattern) in paired
                else:
                    deeper = _opens_a_literal(text, at, kind)
                bodies += [(text, deeper) for text in (body, *_recoded(body))]
    return bodies


def _string_code(text: str) -> list[str]:
    """The code ``text``'s escaped string literals hold, one entry a level of quoting.

    Raises:
        _StringCodeTooLarge: the levels hold more than ``_STRING_CODE_GROWTH`` times the
            text's length (plus ``_STRING_CODE_MARGIN``).
    """
    room = _STRING_CODE_GROWTH * len(text) + _STRING_CODE_MARGIN
    levels: list[str] = []
    for _ in range(_DECODE_ROUNDS):
        if "\\" not in text:
            break
        read: dict[str, None] = {}
        deeper: dict[str, None] = {}
        for source in dict.fromkeys((text, _folded(text), _quote_safe_folded(text))):
            for body, opened in _escaped_bodies(source):
                read.setdefault(body, None)
                if opened:
                    deeper.setdefault(body, None)
        if not read:
            break
        level = "\n".join(read)
        room -= len(level)
        if room < 0:
            raise _StringCodeTooLarge
        levels.append(level)
        text = "\n".join(deeper)
    return levels


# Literal pieces a program joins without running anything of its own (0.19.3, 2026-12-12
# seed 3 on 0.19.2): adjacent or ``+``-joined string literals (``'j' 's'``, ``'De' + 'no'``,
# ``'j' r's'``, a piece in parentheses, a Python ``#`` comment between pieces), a literal in
# a template's ``${...}`` or an f-string's ``{...}`` (``${'fs'}``, ``f"{'j'}s"``,
# ``f'{("j")!s}s'``) and the ``String.raw`` tag, which returns its template unchanged. A name
# built from anything else (``chr(106)``, a variable, ``'De'.concat('no')``) is still out of
# reach (module docstring).
_STRING_RAW_TAG = re.compile(r"\bString\s*\.\s*raw\s*(?=`)")
# A one-line literal (a backslash pair may cross a line). A template is read only while it
# holds no ``${``.
_ONE_LITERAL = (
    r"(?:'(?:[^'\\\n\r]|\\[\s\S])*'"
    r"|\"(?:[^\"\\\n\r]|\\[\s\S])*\""
    r"|`(?:[^`\\$\n\r]|\\[\s\S]|\$(?!\{))*`)"
)
# A chain's opening quote, with any Python prefix. No code puts a string right after a
# word, a backslash, ``)``, ``]``, ``}``, ``/`` or another quote, so a quote there (``it's``,
# ``${user}'s``, the ``'`` in ``/'/``) starts no chain.
_LITERAL_START = r"(?:(?<![\w\\])[rRuUbBfFtT]{1,2}(?=['\"])|(?<![\w\\)\]}/'\"`]))"
# Whitespace and Python ``#`` comments between pieces; a comment ends at its line end, so a
# run of ``#`` splits one way only.
_PIECE_GAP = r"(?:\s|#[^\n\r]*[\n\r])*"
# Two or more pieces: each later one after the gap, an optional ``+`` and any number of
# ``(``, each with any number of ``)`` after it. The search tries every quote in turn, so a
# stray quote (``don't`` in a comment, ``'`` in a regex literal or a template) cannot shift
# which quotes pair up.
_LITERAL_CHAIN = re.compile(
    _LITERAL_START
    + _ONE_LITERAL
    + r"(?:\s*\))*(?:"
    + _PIECE_GAP
    + r"(?:\+"
    + _PIECE_GAP
    + r")?(?:\(\s*)*[rRuUbBfFtT]{0,2}"
    + _ONE_LITERAL
    + r"(?:\s*\))*)+"
)
_CHAIN_PART = re.compile(
    r"(?P<literal>[rRuUbBfFtT]{0,2}" + _ONE_LITERAL + r")|(?P<comment>#[^\n\r]*)|(?P<paren>[()])"
)
# _LITERAL_CHAIN read without the regex (1.3.7), match for match: where a chain may start
# (its _LITERAL_START), the first literal, then each later piece. A piece is the same
# wherever the gap before it began, so it is read once per place (_Chains). The regex read
# a gap again from every quote it tried, and gave back an unclosed ``#`` comment one
# character at a time, so ``'a' #`` repeated, or literals on many comment lines, took time
# that grew with the square of the text.
_CHAIN_START = re.compile(_LITERAL_START + r"(?=['\"`])")
_CHAIN_FIRST = re.compile(_ONE_LITERAL)
_CHAIN_CLOSERS = re.compile(r"(?:\s*\))*")
_CHAIN_OPENERS = re.compile(r"(?:\(\s*)*")
_CHAIN_PIECE = re.compile(r"[rRuUbBfFtT]{0,2}" + _ONE_LITERAL)


class _Chains:
    """The spans ``_LITERAL_CHAIN.finditer`` matches in one text. Each part of the regex
    after its start has one way to match: a literal ends at its first closing quote, and the
    gaps, the ``)`` and ``(`` runs and the ``+`` are taken whole, since what must follow
    each cannot start with what a shorter one would leave. So a chain is its first literal
    and the longest run of pieces after it, which is what the regex returns."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._gaps = _Gaps(text)
        self._pieces: dict[int, int] = {}  # where a gap ended: where the piece there ends
        self._runs: dict[int, int] = {}  # where a piece ended: where the pieces after end

    def _piece(self, at: int) -> int:
        """Where the piece after a gap that ends at ``at`` ends, or -1."""
        known = self._pieces.get(at)
        if known is None:
            text = self._text
            literal = _CHAIN_PIECE.match(text, _match_end(_CHAIN_OPENERS, text, at))
            known = -1 if literal is None else _match_end(_CHAIN_CLOSERS, text, literal.end())
            self._pieces[at] = known
        return known

    def _run_end(self, at: int) -> int:
        """Where the longest run of pieces after ``at`` ends (``at`` when there is none)."""
        text, size = self._text, len(self._text)
        walked: list[int] = []
        place = at
        while True:
            known = self._runs.get(place)
            if known is not None:
                stop = known
                break
            walked.append(place)
            gap = self._gaps.end(place)
            if gap < size and text[gap] == "+":
                gap = self._gaps.end(gap + 1)
            piece = self._piece(gap)
            if piece < 0:
                stop = place
                break
            place = piece
        for place in walked:
            self._runs[place] = stop
        return stop

    def spans(self) -> Iterator[tuple[int, int]]:
        """Each chain's start and end, left to right, as ``finditer`` finds them."""
        text = self._text
        place = 0
        while (start := _CHAIN_START.search(text, place)) is not None:
            first = _CHAIN_FIRST.match(text, start.end())
            if first is not None:
                after = _match_end(_CHAIN_CLOSERS, text, first.end())
                end = self._run_end(after)
                if end > after:
                    yield start.start(), end
                    place = end
                    continue
            place = start.start() + 1


def _chains_joined(text: str, join: Callable[[str], str]) -> str:
    """``_LITERAL_CHAIN.sub`` with each chain's text given to ``join`` (1.3.7)."""
    pieces: list[str] = []
    copied = 0
    for start, end in _Chains(text).spans():
        pieces += [text[copied:start], join(text[start:end])]
        copied = end
    if not pieces:
        return text
    pieces.append(text[copied:])
    return "".join(pieces)


# A replacement field that holds only a literal, in parentheses or not.
_FIELD_BODY = r"\s*(?:\(\s*)*(['\"`])([^'\"`\\{}\n\r]*)\1(?:\s*\))*\s*"
# A template field's literal may hold the other kinds of quote (``${"'fs'"}``, 0.21.2).
_TEMPLATE_FIELD = re.compile(
    r"\$\{\s*(?:\(\s*)*(?:'(?P<s>[^'\\{}\n\r]*)'|\"(?P<d>[^\"\\{}\n\r]*)\"|`(?P<b>[^`\\{}\n\r]*)`)"
    r"(?:\s*\))*\s*\}"
)
_F_FIELD = re.compile(r"\{" + _FIELD_BODY + r"(?:!s\s*)?(?::s?\s*)?\}")
# An f-string, its fields read as fields so the same quote may sit inside one (PEP 701).
_F_FIELD_UNIT = r"\{\s*(?:\(\s*)*(?:'[^'\"\\{}\n\r]*'|\"[^'\"\\{}\n\r]*\")[^{}'\"\n\r]*\}"
_F_STRING = re.compile(
    r"(?<![\w\\])(?:[rR][fF]|[fF][rR]?)(?:'(?>"
    + _F_FIELD_UNIT
    + r"|[^'\\\n\r]|\\[\s\S])*'|\"(?>"
    + _F_FIELD_UNIT
    + r"|[^\"\\\n\r]|\\[\s\S])*\")"
)
# A receiver in parentheses, the last item of a comma list included (``(fs).readFileSync``,
# ``(0, fs).readFileSync``, ``((fs))``), not a call's arguments: what a group must hold, once
# the groups inside it have collapsed, to collapse to its last name.
_PAREN = re.compile(r"[()]")
_RECEIVER_FOLLOWS = re.compile(r"[ \t]*(?:\?\.|[.\[)])")
_RECEIVER_CONTENT = re.compile(
    r"(?:[^()\n\r]*,)?\s*([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*"
)


def _receivers_unwrapped(text: str) -> str:
    """``text`` with each parenthesised receiver replaced by its name, read in one forward
    pass over the parentheses: a group is checked once, when its ``)`` arrives, and a group
    holding one that did not collapse is never joined, so the read is linear."""
    pieces: list[str] = []
    # per open group: where it starts in ``pieces``, whether it is no call's parenthesis
    # and every group inside it collapsed
    groups: list[list[Any]] = []
    copied = 0
    for paren in _PAREN.finditer(text):
        at = paren.start()
        pieces.append(text[copied:at])
        copied = at + 1
        if paren.group() == "(":
            call = at > 0 and (text[at - 1].isalnum() or text[at - 1] in "_$)]")
            pieces.append("(")
            groups.append([len(pieces) - 1, not call])
            continue
        if not groups:
            pieces.append(")")
            continue
        start, clean = groups.pop()
        # Only a receiver: the group is followed by a member (``.``, ``?.``, ``[``) or by the
        # ``)`` of a group around it, so ordinary Python (``isinstance(x, (str))``) stays as
        # written and adds no reading.
        follows = _RECEIVER_FOLLOWS.match(text, at + 1) is not None
        found = (
            _RECEIVER_CONTENT.fullmatch("".join(pieces[start + 1 :])) if clean and follows else None
        )
        if found is None:
            pieces.append(")")
            if groups:
                groups[-1][1] = False
            continue
        del pieces[start:]
        pieces.append(found.group(1))
    pieces.append(text[copied:])
    return "".join(pieces)


def _joined_chain(chain: str) -> str:
    """One literal holding every piece's body, closed by the first piece's quote, then any
    ``)`` the pieces closed beyond the ones they opened (a call's own parenthesis)."""
    bodies: list[str] = []
    first = ""
    depth = 0
    for part in _CHAIN_PART.finditer(chain):
        if part.lastgroup == "literal":
            piece = part.group()
            quote_at = len(piece) - len(piece.lstrip("rRuUbBfFtT"))
            first = first or piece[: quote_at + 1]
            bodies.append(piece[quote_at + 1 : -1])
        elif part.lastgroup == "paren":
            depth += 1 if part.group() == "(" else -1
    return first + "".join(bodies) + first[-1] + ")" * max(0, -depth)


# The same join with the first piece's quote escaped where a later piece of another kind
# holds it bare (``'require(' + "\t'fs')"`` joins as ``'require(\t\'fs\')'``), so the string-code
# reading reads the joined literal whole (0.21.2). The join above, which leaves it bare, is
# kept for every other reading.
_BARE_QUOTE = {quote: re.compile(r"(?<!\\)" + re.escape(quote)) for quote in "'\"`"}


def _joined_chain_quoted(chain: str) -> str:
    """``_joined_chain``, with the first piece's quote escaped inside the later pieces."""
    bodies: list[str] = []
    first = ""
    depth = 0
    for part in _CHAIN_PART.finditer(chain):
        if part.lastgroup == "literal":
            piece = part.group()
            quote_at = len(piece) - len(piece.lstrip("rRuUbBfFtT"))
            first = first or piece[: quote_at + 1]
            body = piece[quote_at + 1 : -1]
            if piece[quote_at] != first[-1]:
                body = _BARE_QUOTE[first[-1]].sub("\\\\" + first[-1], body)
            bodies.append(body)
        elif part.lastgroup == "paren":
            depth += 1 if part.group() == "(" else -1
    return first + "".join(bodies) + first[-1] + ")" * max(0, -depth)


def _quote_safe_folded(text: str) -> str:
    """``text`` with its literal pieces joined by ``_joined_chain_quoted``."""
    if "'" in text or '"' in text or "`" in text:
        return _chains_joined(_STRING_RAW_TAG.sub("", text), _joined_chain_quoted)
    return text


def _template_field(field: re.Match[str]) -> str:
    """The field's literal, its backticks escaped so the template around it stays whole."""
    body = next(body for body in field.group("s", "d", "b") if body is not None)
    return body.replace("`", "\\`")


def _f_fields(f_string: re.Match[str]) -> str:
    return _F_FIELD.sub(r"\2", f_string.group())


def _folded(text: str) -> str:
    """``text`` with literal pieces joined into one literal (``'j' + "s"`` reads as
    ``'js'``), before and after literal fields are inlined, and a receiver's parentheses
    dropped; the text itself when nothing changes."""
    if "'" in text or '"' in text or "`" in text:
        text = _chains_joined(_STRING_RAW_TAG.sub("", text), _joined_chain)
        if "{" in text:
            text = _F_STRING.sub(_f_fields, _TEMPLATE_FIELD.sub(_template_field, text))
            text = _chains_joined(text, _joined_chain)
    return _receivers_unwrapped(text) if "(" in text else text


def _readings(value: str) -> tuple[str, ...]:
    """The text as written, NFKC-folded, escape-decoded and with comments removed (and
    backslash-newlines joined), the code its escaped string literals hold (0.21.2), and each
    of those with its literal pieces joined."""
    texts: dict[str, None] = {}
    bases = [value, unicodedata.normalize("NFKC", value), *_recoded(value)]
    if "\ufeff" in value:
        # JavaScript reads U+FEFF as white space; Python's ``\s`` does not (0.21.1).
        bases += [base.replace("\ufeff", " ") for base in bases]
    for base in dict.fromkeys(bases):
        # A backslash-newline is joined both before comments are removed (a string that
        # holds ``//`` earlier on the line) and after (a comment that hides the join).
        for joined in dict.fromkeys((base, _LF_JOIN.sub("", base), _LINE_JOIN.sub("", base))):
            quoted = _decoded(joined, _ESCAPE_AND_QUOTES) if "\\" in joined else []
            decoded = [joined, *_decoded(joined), *quoted]
            # A U+FEFF an escape spelled (``\\ufeff`` in code held in a string) too.
            decoded += [text.replace("\ufeff", " ") for text in decoded if "\ufeff" in text]
            for text in dict.fromkeys(decoded):
                _add_without_comments(texts, text)
    # The code escaped string literals hold (0.21.2), also NFKC-folded after that decoding,
    # as Python folds an identifier in code it runs from a string, and with its own escapes
    # decoded once, as JavaScript decodes an identifier's.
    codes = [code for source in (value, *_recoded(value)) for code in _string_code(source)]
    for code in dict.fromkeys(codes):
        variants = [code, unicodedata.normalize("NFKC", code), _ESCAPE.sub(_decode_escape, code)]
        variants += [text.replace("\ufeff", " ") for text in variants if "\ufeff" in text]
        for text in dict.fromkeys(variants):
            _add_without_comments(texts, text)
    # Each reading with its literal pieces joined (0.19.3), added beside it.
    for text in list(texts):
        texts.setdefault(_folded(text), None)
    return tuple(texts)


@functools.lru_cache(maxsize=8)
def _readings_of(value: str) -> tuple[str, ...]:
    """:func:`_readings`, kept for the few values read last: ``evaluate`` reads each value
    twice (1.3.7), once for what cannot be read and once for a bridge."""
    return _readings(value)


def _add_without_comments(texts: dict[str, None], text: str) -> None:
    """Add ``text`` with its comments removed each way, each with backslash-newlines joined
    both ways."""
    for bare in _without_comments(text):
        texts.setdefault(bare, None)
        texts.setdefault(_LF_JOIN.sub("", bare), None)
        texts.setdefault(_LINE_JOIN.sub("", bare), None)


def _without_comments(text: str) -> tuple[str, ...]:
    """``text`` as written and with its comments removed five ways: block comments first
    and line comments first (each fooled by a ``//`` or ``/*`` inside a string, and by a
    ``/*`` inside the other kind of comment: 2026-12-12 seed 1 review), 0.19.1's reading
    (block comments, then ``//`` to the next LF only, so every reading 0.19.1 refused on is
    still read), and by a reader that skips strings as JavaScript does, once reading a
    ``/`` where an operand may start as a regular expression and once never (the two
    disagree only where the guard cannot tell division from a regular expression without
    parsing)."""
    if "/" not in text and "-->" not in text and "<!--" not in text:
        return (text,)
    without_blocks = _BLOCK_COMMENT.sub(" ", text)
    return (
        text,
        _LINE_COMMENT.sub("", without_blocks),
        _LF_LINE_COMMENT.sub("", without_blocks),
        _BLOCK_COMMENT.sub(" ", _LINE_COMMENT.sub("", text)),
        _JsReader(text, regex_literals=True).code(),
        _JsReader(text, regex_literals=False).code(),
    )


# A JavaScript reader that removes comments and keeps strings, for the readings above. It
# follows strings, template literals (``${...}`` nesting included), ``//`` and ``/* */``
# comments and Annex B's HTML-like ``<!--`` and line-leading ``-->`` comments. A ``/`` that
# starts neither comment starts a regular expression after an operator, an opening
# bracket, a keyword such as ``return``, a ``}`` or the ``)`` of an ``if`` / ``while`` /
# ``for`` / ``with`` condition, and is division anywhere else. Each step moves forward, and
# once a regular expression fails to parse on a line every later ``/`` on it is division
# (an unclosed ``[`` class is otherwise read to the line's end again at each ``/``), so the
# text is read once.
# ``<`` and ``-`` stand for the whole ``<!--`` and ``-->`` (JavaScript has no other HTML-like
# comment marks, Annex B.1.1), matched where those start.
_JS_STOP = re.compile(r"""['"`/{}()\n\r  ]|<(?=!--)|-(?=->)""")
_JS_STRING = {
    "'": re.compile(r"(?:[^'\\\n\r  ]|\\[\s\S])*'?"),
    '"': re.compile(r'(?:[^"\\\n\r  ]|\\[\s\S])*"?'),
}
_JS_TEMPLATE = re.compile(r"(?:[^`\\$]|\\[\s\S]|\$(?!\{))*(`|\$\{)?")
_JS_REGEX_BODY = re.compile(r"(?:[^\\/\[\n\r  ]|\\.|\[(?:[^\]\\\n\r]|\\.)*\])+/")
_JS_REGEX_AFTER = frozenset("(,=:[!&|?{};+-*%<>~^")
_JS_REGEX_KEYWORDS = frozenset(
    {
        "return",
        "typeof",
        "instanceof",
        "in",
        "of",
        "new",
        "delete",
        "void",
        "throw",
        "case",
        "do",
        "else",
        "yield",
        "await",
    }
)
_JS_CONTROL_KEYWORDS = frozenset({"if", "while", "for", "with"})


class _JsReader:
    def __init__(self, text: str, *, regex_literals: bool) -> None:
        self.text = text
        self.regex_literals = regex_literals
        self.out: list[str] = []
        self.pos = 0
        self.last = -1  # the last character of code that is not whitespace
        self.last_closed_control = False
        self.line_has_code = False
        self.templates: list[int] = []  # brace depth inside each open ``${``
        self.parens: list[bool] = []  # whether each open ``(`` is a control condition
        self.no_regex_before = 0  # where a failed regular expression's line ends
        self.template_starts: list[int] = []  # where each template literal opens (0.21.2)

    def code(self) -> str:
        text = self.text
        while self.pos < len(text):
            stop = _JS_STOP.search(text, self.pos)
            end = stop.start() if stop is not None else len(text)
            self._plain(end)
            if stop is None:
                break
            self._token(stop.group())
        return "".join(self.out)

    def _plain(self, end: int) -> None:
        chunk = self.text[self.pos : end]
        self.out.append(chunk)
        kept = chunk.rstrip()
        if kept:
            self.last = self.pos + len(kept) - 1
            self.line_has_code = True
        self.pos = end

    def _emit(self, end: int, *, significant: bool = True) -> None:
        self.out.append(self.text[self.pos : end])
        if significant:
            self.last = end - 1
            self.line_has_code = True
        self.pos = end

    def _token(self, mark: str) -> None:
        if mark in "\n\r  ":
            self.line_has_code = False
            self._emit(self.pos + 1, significant=False)
        elif mark in _JS_STRING:
            string = _JS_STRING[mark].match(self.text, self.pos + 1)
            assert string is not None  # nosec B101 - the pattern matches the empty string
            self._emit(string.end())
        elif mark == "`":
            self.template_starts.append(self.pos)
            self._template(self.pos + 1)
        elif mark in "{}()":
            self._bracket(mark)
        elif mark == "/":
            self._slash()
        elif mark == "<" or not self.line_has_code:
            self._skip_line()  # ``<!--`` anywhere, ``-->`` first on its line
        else:
            self._emit(self.pos + 3)  # a ``-->`` after code: the three characters

    def _template(self, start: int) -> None:
        match = _JS_TEMPLATE.match(self.text, start)
        assert match is not None  # nosec B101 - the pattern matches the empty string
        if match.group(1) == "${":
            self.templates.append(0)
        self._emit(match.end())

    def _bracket(self, mark: str) -> None:
        if mark == "{" and self.templates:
            self.templates[-1] += 1
        elif mark == "}" and self.templates:
            if self.templates[-1] == 0:
                self.templates.pop()
                self._template(self.pos + 1)
                return
            self.templates[-1] -= 1
        elif mark == "(":
            self.parens.append(self._word_before() in _JS_CONTROL_KEYWORDS)
        elif mark == ")":
            closed_control = self.parens.pop() if self.parens else False
            self._emit(self.pos + 1)
            self.last_closed_control = closed_control
            return
        self._emit(self.pos + 1)

    def _slash(self) -> None:
        text, pos = self.text, self.pos
        if text.startswith("//", pos):
            line_end = _LINE_END.search(text, pos)
            self.pos = line_end.start() if line_end is not None else len(text)
        elif text.startswith("/*", pos):
            close = text.find("*/", pos + 2)
            end = len(text) if close < 0 else close + 2
            self.out.append("\n" if _LINE_END.search(text, pos, end) else " ")
            self.pos = end
        elif pos >= self.no_regex_before and self._regex_may_start():
            body = _JS_REGEX_BODY.match(text, pos + 1)
            if body is None:
                line_end = _LINE_END.search(text, pos)
                self.no_regex_before = line_end.start() if line_end is not None else len(text)
            self._emit(body.end() if body is not None else pos + 1)
        else:
            self._emit(pos + 1)

    def _skip_line(self) -> None:
        line_end = _LINE_END.search(self.text, self.pos)
        self.pos = line_end.start() if line_end is not None else len(self.text)

    def _regex_may_start(self) -> bool:
        if not self.regex_literals:
            return False
        if self.last < 0:
            return True
        char = self.text[self.last]
        if char == ")":
            return self.last_closed_control
        if char == "}" or char in _JS_REGEX_AFTER:
            return True
        return self._word_before() in _JS_REGEX_KEYWORDS

    def _word_before(self) -> str:
        end = self.last + 1
        start = end
        while start > 0 and (self.text[start - 1].isalnum() or self.text[start - 1] in "_$"):
            start -= 1
        return self.text[start:end]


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
        try:
            return self._evaluate(args)
        except Exception:
            # 1.3.7: a key, value or container that raises while it is read
            return self._deny_uninspectable("args", _RAISED_WHY)

    def _evaluate(self, args: object) -> CodeSandboxBridgeDecision:
        """:meth:`evaluate` for arguments that are not ``None``."""
        # 1.3.7: the whole call is read first for what cannot be read, and only then for a
        # bridge, so a refusal of unreadable input is the one returned whatever another
        # field holds: shadow enforcement never waives it, and never runs such a call.
        for unreadable in (True, False):
            if not isinstance(args, Mapping):
                decision = self._scan_value(
                    "args", args, depth=0, ancestors=frozenset(), unreadable=unreadable
                )
                if decision is not None:
                    return decision
                continue
            top = frozenset({id(args)})
            # The argument names are keys too: a server that takes free-form arguments can
            # hand one to the sandbox as easily as a value.
            decision = self._scan_value(
                "keys", list(args), depth=1, ancestors=top, unreadable=unreadable
            )
            if decision is not None:
                return decision
            for key, value in args.items():
                name = _key_text(key)
                if name is None:
                    return self._deny_uninspectable("args", _KEY_TEXT_WHY)
                decision = self._scan_value(
                    name, value, depth=1, ancestors=top, unreadable=unreadable
                )
                if decision is not None:
                    return decision
        return self._allow("no sandbox host-bridge pattern matched")

    def _scan_value(
        self, field: str, value: Any, *, depth: int, ancestors: frozenset[int], unreadable: bool
    ) -> CodeSandboxBridgeDecision | None:
        """Scan a str/bytes value or walk a container; ``None`` when nothing fires. With
        ``unreadable`` only what cannot be read is refused (the first pass)."""
        if isinstance(value, (str, UserString)):
            # 1.3.7: the text the value holds, as step 3 reads it, never what ``str()`` says
            own = _own_text(value)
            if own is None:
                return self._deny_uninspectable(field, _OWN_TEXT_WHY)
            return self._inspect_value(field=field, value=own, unreadable=unreadable)
        if isinstance(value, (bytes, bytearray, memoryview)):
            # (1.3.7) from the value's own storage, and as bytes() gives it too
            raws = own_bytes(value)
            if raws is None:
                return self._deny_uninspectable(field, _BYTES_WHY)
            for raw in raws:
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    return self._deny_uninspectable(field, "is bytes that are not valid UTF-8")
                decision = self._inspect_value(field=field, value=text, unreadable=unreadable)
                if decision is not None:
                    return decision
            return None
        children: list[tuple[str, Any]]
        named = value if isinstance(value, Mapping) else object_fields(value)
        if named is not None:
            # A mapping key can carry source text too (a code cell keyed by its code).
            children = [(f"{field}.keys", list(named))]
            for key, item in named.items():
                name = _key_text(key)
                if name is None:
                    return self._deny_uninspectable(field, _KEY_TEXT_WHY)
                children.append((f"{field}.{name}", item))
        elif isinstance(value, (Sequence, Set, ValuesView)):
            children = [(f"{field}[{idx}]", item) for idx, item in enumerate(value)]
        elif isinstance(value, PurePath):
            return self._inspect_value(field=field, value=str(value), unreadable=unreadable)
        elif value is None or isinstance(value, (Number, date, time, timedelta)):
            return None  # numbers, booleans, dates and None carry no source text
        else:
            return self._deny_uninspectable(
                field, f"holds a {type(value).__name__}, which the guard cannot read as source"
            )
        if depth >= _MAX_DEPTH:
            return self._deny_uninspectable(field, f"nests deeper than {_MAX_DEPTH} levels")
        if id(value) in ancestors:
            return self._deny_uninspectable(field, "contains itself")
        inner = ancestors | {id(value)}
        for child_field, child in children:
            decision = self._scan_value(
                child_field, child, depth=depth + 1, ancestors=inner, unreadable=unreadable
            )
            if decision is not None:
                return decision
        return None

    def _inspect_value(
        self, *, field: str, value: str, unreadable: bool
    ) -> CodeSandboxBridgeDecision | None:
        """Return a deny decision if any bridge primitive fires on ``value``.

        Every reading :func:`_readings` gives is checked. Python folds an identifier to
        NFKC (PEP 3131), so until 0.10.33 ``from ｊｓ import Deno`` in fullwidth letters
        imported ``js`` and matched nothing; Python does not fold keywords, so the import
        keywords themselves still have to be ASCII to run. Since 0.19.1 the text is also
        read with JavaScript escapes decoded and with comments removed.
        """
        if unreadable and _LONE_SURROGATE.search(value) is not None:
            return self._deny_uninspectable(field, _SURROGATE_WHY)
        try:
            readings = _readings_of(value)
        except _StringCodeTooLarge:
            return self._deny_uninspectable(
                field, "holds more code in nested string literals than the guard reads"
            )
        if unreadable:
            return None
        for text in readings:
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
            field=_loggable(field),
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
            field=_loggable(field),
            matched_primitive=primitive,
            group=group,
        )

    def _deny_uninspectable(self, field: str, why: str) -> CodeSandboxBridgeDecision:
        logger.warning("code_sandbox_bridge_uninspectable", field=_loggable(field), reason=why)
        return CodeSandboxBridgeDecision(
            allowed=False,
            verdict=CodeSandboxBridgeVerdict.DENY_UNINSPECTABLE,
            detail=(
                f"field {field!r} {why}, so the guard cannot inspect all of it; refused "
                "rather than skipped"
            ),
            field=_loggable(field),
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
