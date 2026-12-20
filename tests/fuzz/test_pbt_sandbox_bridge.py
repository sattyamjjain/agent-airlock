"""Property tests for ``CodeSandboxBridgeGuard``: refusals only, linear time, a reference.

Four properties, each over generated input biased toward the guard's own bridge lists:

1. ``evaluate`` returns a decision for any argument mapping and never raises: any text
   (control characters, NUL, lone surrogates, long runs), any nesting, any value type.
2. It stays linear: a value four times as long costs about four times as much, never
   about sixteen.
3. A value it cannot read (an object it has no reading for, bytes that are not UTF-8,
   nesting past 32 levels, a container that holds itself) is refused as
   ``DENY_UNINSPECTABLE``, wherever it sits among readable siblings.
4. When it admits a call, the red-team harness's independent detector
   (``_has_sandbox_bridge``, written apart from the guard) finds no bridge either.

"""

from __future__ import annotations

import dataclasses
import gc
import time
from collections.abc import Callable
from typing import Any

import pytest
from benchmarks.adaptive_redteam.adapters.registry import _has_sandbox_bridge
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from agent_airlock.mcp_spec.code_sandbox_bridge_guard import (
    _DENO_READ_ONLY_MEMBERS,
    _NODE_GLOBAL_HOST_MEMBERS,
    _NODE_GLOBAL_MEMBERS,
    _NODE_HOST_MODULES,
    _PY_LOADER_WORDS,
    _PYODIDE_BRIDGE_MEMBERS,
    CodeSandboxBridgeDecision,
    CodeSandboxBridgeGuard,
    CodeSandboxBridgeVerdict,
)
from tests._coverage_state import coverage_active

GUARD = CodeSandboxBridgeGuard()


def _members(table: dict[str, str]) -> list[str]:
    """The plain member names of a guard table whose values are ``|``-joined patterns."""
    return sorted({m for spec in table.values() for m in spec.split("|") if m.isidentifier()})


# Words the guard's rules turn on, read from its own lists, plus the words around them in
# real code. A generated value mixes these with punctuation, escapes, comment marks and
# arbitrary text, so most examples sit near a rule's edge.
_WORDS: tuple[str, ...] = (
    *_NODE_HOST_MODULES,
    *sorted(_DENO_READ_ONLY_MEMBERS),
    *sorted(_NODE_GLOBAL_MEMBERS),
    *sorted(_NODE_GLOBAL_HOST_MEMBERS),
    *_members(_NODE_GLOBAL_MEMBERS),
    *_members(_NODE_GLOBAL_HOST_MEMBERS),
    *_PY_LOADER_WORDS,
    *sorted(_PYODIDE_BRIDGE_MEMBERS),
    *("Deno", "js", "pyodide", "pyodide_js", "require", "import", "from", "export", "as"),
    *("process", "binding", "_linkedBinding", "dlopen", "getBuiltinModule", "globalThis"),
    *("global", "module", "Module", "_load", "createRequire", "mainModule", "constructor"),
    *("__proto__", "importlib", "sys", "modules", "pkgutil", "builtins", "getattr", "eval"),
    *("exec", "String", "raw", "readTextFile", "run", "Command", "env", "node:fs", "typeof"),
    *("satisfies", "in", "return", "const", "let", "def", "lambda", "print", "x", "a", "call"),
    *("apply", "bind", "cache", "main", "get", "open", "ｊｓ", "Ｄｅｎｏ", "ｒｅｑｕｉｒｅ"),
)
_MARKS: tuple[str, ...] = (
    *("(", ")", "[", "]", "{", "}", ".", "?.", "!", ",", ";", ":", "=", "+", "*", " ", "\t"),
    *("\n", "\r", "\r\n", "\u2028", "\u2029", "\ufeff", "\x00", "'", '"', "`", "'''", '"""'),
    *("${", "f'", 'f"', "r'", "b'", "//", "/*", "*/", "#", "<!--", "-->", "\\", "\\\n"),
    *("\\u0044", "\\u{44}", "\\x44", "\\104", "\\N{LATIN SMALL LETTER J}", "\\'", '\\"'),
    *("<any>", "# coding: utf-7\n", "+AGo-", "=>", "\ud800", "\udc80"),
)
_any_char = st.characters(exclude_categories=())
_pieces = st.one_of(
    st.sampled_from(_WORDS),
    st.sampled_from(_MARKS),
    st.text(_any_char, max_size=6),
)
code = st.lists(_pieces, max_size=28).map("".join)

_keys = st.one_of(st.sampled_from(("code", "source", "script", "cell", "args")), code)


@dataclasses.dataclass
class _Cell:
    """A tool's own dataclass argument: the guard reads it by its fields."""

    source: str
    lines: list[str]


class _Opaque:
    """An object with no reading as source: the guard must refuse it, never skip it."""


_scalars = st.one_of(
    code,
    code.map(lambda text: text.encode("utf-8", "surrogatepass")),
    st.binary(max_size=12),
    st.integers(),
    st.floats(allow_nan=True),
    st.booleans(),
    st.none(),
)
_values = st.recursive(
    _scalars,
    lambda inner: st.one_of(
        st.lists(inner, max_size=4),
        st.tuples(inner, inner),
        st.dictionaries(_keys, inner, max_size=4),
        st.frozensets(st.one_of(code, st.integers()), max_size=3),
        st.builds(_Cell, source=code, lines=st.lists(code, max_size=3)),
        st.just(_Opaque()),
    ),
    max_leaves=12,
)
_args = st.dictionaries(_keys, _values, max_size=4)


def _decision_is_well_formed(decision: CodeSandboxBridgeDecision) -> None:
    assert isinstance(decision, CodeSandboxBridgeDecision)
    assert decision.allowed is (decision.verdict is CodeSandboxBridgeVerdict.ALLOW)
    if decision.allowed:
        assert decision.field is None and decision.matched_primitive is None
    else:
        assert decision.field is not None


class TestItOnlyDecides:
    """``evaluate`` returns a decision for anything it is handed, and never raises."""

    @given(_args)
    @example({"code": "\x00"})
    @example({"code": "\ud800 from js import Deno"})
    @example({"\udfff": 1})
    @example({"code": "\\u{110000}\\N{NO SUCH NAME}\\x4"})
    def test_any_argument_mapping(self, args: dict[str, Any]) -> None:
        _decision_is_well_formed(GUARD.evaluate(args))

    @given(_values)
    def test_any_value_where_the_mapping_belongs(self, value: Any) -> None:
        _decision_is_well_formed(GUARD.evaluate(value))

    @given(code, st.integers(min_value=1, max_value=4_000))
    def test_one_long_token(self, text: str, length: int) -> None:
        token = (text or "x") * (length // max(1, len(text or "x")))
        _decision_is_well_formed(GUARD.evaluate({"code": token}))

    def test_none_is_admitted(self) -> None:
        assert GUARD.evaluate(None).allowed


def _nest(value: Any, depth: int, kinds: list[int]) -> Any:
    for level in range(depth):
        kind = kinds[level % len(kinds)]
        value = [value] if kind == 0 else (value,) if kind == 1 else {"k": value}
    return value


def _self_holding(kind: int) -> Any:
    if kind == 0:
        loop: list[Any] = []
        loop.append(loop)
        return loop
    table: dict[str, Any] = {}
    table["self"] = table
    return table


def _utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


_unreadable = st.one_of(
    st.just(_Opaque()),
    st.just(object()),
    st.just(range(3)).map(iter),
    st.binary(min_size=1, max_size=8).filter(lambda b: not _utf8(b)),
    st.integers(min_value=0, max_value=1).map(_self_holding),
    st.lists(st.integers(0, 2), min_size=1, max_size=3).map(lambda kinds: _nest(1, 33, kinds)),
)


class TestWhatItCannotReadIsRefused:
    """An unreadable value is refused as ``DENY_UNINSPECTABLE``, at any depth, under any key,
    beside siblings that read cleanly."""

    @given(
        _unreadable,
        st.integers(min_value=0, max_value=6),
        st.lists(st.integers(0, 2), min_size=1, max_size=3),
        st.lists(st.one_of(st.integers(), st.none(), st.just("print(1)")), max_size=3),
        st.sampled_from(("code", "source", "x")),
    )
    def test_refused_wherever_it_sits(
        self, bad: Any, depth: int, kinds: list[int], siblings: list[Any], key: str
    ) -> None:
        decision = GUARD.evaluate({key: [*siblings, _nest(bad, depth, kinds)]})
        assert not decision.allowed
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_UNINSPECTABLE

    @given(_unreadable)
    def test_refused_as_the_whole_argument(self, bad: Any) -> None:
        decision = GUARD.evaluate(bad)
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_UNINSPECTABLE


class TestAdmittedMeansTheReferenceSeesNoBridge:
    """Every call the guard admits, the red-team reference reads as bridge-free too. A call
    the guard refuses and the reference admits is fine: the guard may be stricter."""

    @settings(suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much])
    @given(st.dictionaries(st.sampled_from(("code", "source")), code, min_size=1, max_size=2))
    @example({"code": "import os\nprint(os.getcwd())"})
    @example({"code": "console.log(Deno.version.deno)"})
    @example({"code": "const fs = require('fs')"})
    @example({"code": "from js import Deno"})
    @example({"code": "fsspec.filesystem('s3').open(path)"})
    def test_a_flat_code_argument(self, args: dict[str, str]) -> None:
        if GUARD.evaluate(args).allowed:
            assert not _has_sandbox_bridge(args), args

    @given(st.dictionaries(_keys, _values, max_size=3))
    @example({"code": "", "source": "0\x85_gcd_import"})  # deep profile, 2026-12-20
    @example({"source": "0\r_gcd_import"})
    def test_any_nested_arguments(self, args: dict[str, Any]) -> None:
        if GUARD.evaluate(args).allowed:
            assert not _has_sandbox_bridge(args), args


def _best_of(evaluate: Callable[[], object], runs: int = 5) -> float:
    """The fastest of ``runs`` timings, the collector off while each runs."""
    best = float("inf")
    collecting = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        for _ in range(runs):
            start = time.perf_counter()
            evaluate()
            best = min(best, time.perf_counter() - start)
    finally:
        if collecting:
            gc.enable()
    return best


#: Four times the input costs about four times as much when the guard reads linearly, and
#: about sixteen times on a quadratic path. Eight leaves room for noise; coverage slows
#: both sizes alike, so the ratio needs no widening, only a floor for runs too fast to time.
_RATIO = 8.0
_FLOOR = 0.004 * (6.0 if coverage_active() else 1.0)


def _assert_linear(shape: Callable[[int], str], small: int) -> None:
    def cost(n: int) -> float:
        text = shape(n)
        return _best_of(lambda: GUARD.evaluate({"code": text}))

    # A quadratic path fails every attempt; a busy host's hiccup does not repeat three times.
    timings: list[tuple[float, float]] = []
    for _ in range(3):
        low, high = cost(small), cost(small * 4)
        if high < max(low * _RATIO, _FLOOR):
            return
        timings.append((low, high))
    raise AssertionError(f"four times the input cost more than {_RATIO} times as much: {timings}")


class TestLinearTime:
    """Each shape costs about four times as much at four times the length."""

    @pytest.mark.parametrize(
        "unit",
        [
            "Deno ",
            "Deno. x ",
            "from pyodide import ",
            "require(",
            "import(((",
            "/*",
            "//\n",
            "\\u",
            "'a' + ",
            "${'a'}",
            "__import__(",
            "sys.modules[",
            "globalThis.",
            "a\n",
            "(",
            " ",
        ],
    )
    def test_a_repeated_shape(self, unit: str) -> None:
        _assert_linear(lambda n: unit * n, 4_000 // len(unit))

    @settings(max_examples=max(8, settings().max_examples // 100), deadline=None)
    @given(st.lists(_pieces, min_size=1, max_size=4).map("".join).filter(bool))
    def test_a_drawn_unit_repeated(self, unit: str) -> None:
        _assert_linear(lambda n: unit * n, max(1, 3_000 // len(unit)))
