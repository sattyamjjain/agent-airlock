"""A door contract reads a JSON Schema ``pattern`` as ECMA-262 reads it (1.3.10).

JSON Schema's ``pattern`` is an ECMA-262 regular expression, matched anywhere in the value.
pydantic reads it with the Rust ``regex`` crate's Unicode classes, so until 1.3.10 a door
admitted ``\\d`` as an Arabic-Indic digit, ``\\w`` as a Cyrillic letter and ``.`` as a carriage
return or line separator. Each row below gives the verdict an ECMA-262 engine without the
``u`` flag gives (checked against Node 22's ``new RegExp(pattern).test(value)``); the
contract admits a value only when that verdict is a match. A pattern with a construct the
check cannot read as ECMA-262 does is refused when the contract is built, under ``strict``
or not, with an error that names the construct.
"""

from __future__ import annotations

import json
import random
import shutil
import subprocess
from pathlib import Path
from typing import Annotated, Any

import pytest
from pydantic import StringConstraints

from agent_airlock import SecurityPolicy
from agent_airlock.doors import ContractError, DecisionEngine, ToolContract

#: (pattern, value, ECMA-262's verdict: does the pattern match the value).
ECMA_VERDICTS: list[tuple[str, str, bool]] = [
    # \d is [0-9]
    (r"^\d{1,6}$", "123", True),
    (r"^\d{1,6}$", "\u0661\u0662\u0663", False),  # Arabic-Indic digits
    (r"^\d{1,6}$", "\U0001d7cf", False),  # mathematical bold digit one
    (r"^\d{1,6}$", "\uff11", False),  # fullwidth digit one
    (r"^\d{1,6}$", "\u0967", False),  # Devanagari digit one
    # \w is [A-Za-z0-9_]
    (r"^[\w.-]+$", "report.txt", True),
    (r"^[\w.-]+$", "r\u00e9port.txt", False),  # e with acute
    (r"^[\w.-]+$", "\u0441\u0430t.txt", False),  # Cyrillic es and a
    (r"^[\w.-]+$", "\u212a", False),  # Kelvin sign
    (r"^[\w.-]+$", "\u017f", False),  # long s
    (r"^\w+$", "a\u0301", False),  # a combining acute accent
    (r"^\w+$", "\u00aa", False),  # feminine ordinal indicator
    # . is any code unit but LF, CR, LS and PS
    (r"^.{1,5}$", "abc", True),
    (r"^.{1,5}$", "ab\rc", False),
    (r"^.{1,5}$", "ab\u2028c", False),
    (r"^.{1,5}$", "ab\u2029c", False),
    (r"^.{1,5}$", "ab\nc", False),
    (r"^.{1,5}$", "ab\u0085c", True),  # NEL is no ECMA-262 line terminator
    (r"^.$", "\U0001f600", False),  # two code units without the u flag
    (r"^.{1,5}$", "\U0001f600\U0001f600\U0001f600", False),  # six code units
    (r"^.{1,5}$", "\U0001f600\U0001f600", True),  # four code units
    # \s is ECMA-262 WhiteSpace and LineTerminator, U+FEFF and the Zs separators included
    (r"^\S+$", "abc", True),
    (r"^\S+$", "a\ufeffb", False),
    (r"^\S+$", "a\u00a0b", False),
    (r"^\S+$", "a\u3000b", False),
    (r"^\S+$", "a\u2007b", False),  # figure space
    (r"^\S+$", "a\u180eb", True),  # Mongolian vowel separator: no longer a space (Cf)
    (r"^[^\s]+$", "a\ufeffb", False),
    (r"^[^\s]+$", "ab", True),
    (r"^\s$", "\u0085", False),  # NEL is no ECMA-262 white space
    (r"^\s$", "\u180e", False),
    (r"^\s+$", " \t", True),
    # ^ and $ are the ends of the input: no newline before $
    (r"^a$", "a", True),
    (r"^a$", "a\n", False),
    (r"^[a-z0-9_]+$", "abc\n", False),
    (r"^[a-z0-9_]+$", "ABC", False),
    # \b and \B read ASCII word characters
    (r"\bfoo\b", "a foo b", True),
    (r"\bfoo\b", "afoo", False),
    (r"\bfoo\b", "foo_", False),
    (r"\Bfoo", "afoo", True),
    (r"\Bfoo", "\u00e9foo", False),  # e-acute is no word character, so there is a boundary
    (r"\Bfoo", "\u0444foo", False),  # Cyrillic ef
    # unanchored, alternation, groups, escapes
    ("abc", "xabcx", True),
    ("abc", "ab", False),
    ("^a|b$", "xb", True),
    ("^a|b$", "ax", True),
    ("^a|b$", "x", False),
    ("^(?:ab)+$", "abab", True),
    ("^(?:ab)+$", "aba", False),
    (r"^(?<y>\d{4})-\d{2}$", "2026-12", True),
    (r"^(?<y>\d{4})-\d{2}$", "\u0662\u0660\u0662\u0666-12", False),
    (r"^[^/]+$", "a\nb", True),
    (r"^[^/]+$", "a/b", False),
    (r"^[a-z]+\/[a-z]+$", "a/b", True),
    (r"^\x41\u0042$", "AB", True),
    (r"^[\u0400-\u04ff]+$", "\u0441\u0430\u0442", True),
    (r"^[\u0400-\u04ff]+$", "cat", False),
    (r"^[a-z]{2,}?$", "ab", True),
    ("^a]}$", "a]}", True),  # Annex B: a lone ] or } is the character
    (r"^[\]\[]+$", "][", True),
]

#: Values ECMA-262 matches that pydantic's own reading of the pattern refuses: the contract
#: admits a value only when both readings do, so these stay refused, as in 1.3.9.
BOTH_READINGS_KEPT: list[tuple[str, str]] = [
    (r"^\s*$", " \ufeff"),  # U+FEFF is no Unicode White_Space
    (r"^[\s\S]{2}$", "\U0001f600"),  # one code point, two code units
    (r"\bfoo\b", "\u00e9foo"),  # e-acute is a Unicode word character
    (r"^\D$", "\u0661"),
    (r"^\W$", "\u00e9"),
    (r"^\S$", "\u0085"),
]

#: Rows only the ECMA-262 reading itself is checked against (pydantic's Rust engine cannot
#: compile a surrogate escape, so a contract holding one refuses every call): code units.
CODE_UNIT_VERDICTS: list[tuple[str, str, bool]] = [
    (r"^[^\uD83D]+$", "\U0001f600", False),
    (r"^\uD83D\uDE00$", "\U0001f600", True),
    (r"^[\uD800-\uDBFF][\uDC00-\uDFFF]$", "\U0001f600", True),
    ("^\U0001f600+$", "\U0001f600\U0001f600", False),  # the + repeats the low surrogate
    ("^\U0001f600+$", "\U0001f600", True),
    (r"^.$", "\ud83d", True),  # a lone surrogate is one code unit
    (r"^[\s\S]$", "\udc00", True),
    (r"^[^\uDC00]$", "\udc00", False),
    (r"^\S$", "\U000f0000", False),  # two code units, whatever stands in for them
]

#: (pattern, words the refusal must carry): constructs the contract cannot read exactly.
UNREADABLE: list[tuple[str, str]] = [
    (r"^(?!.*\.\.)[^/]+$", "lookahead"),
    ("(?=a)a", "lookahead"),
    ("(?<=a)b", "lookbehind"),
    ("(?<!a)b", "lookbehind"),
    (r"(a)\1", "backreference"),
    (r"\1", "backreference"),
    (r"\8", "backreference"),
    (r"(?<n>a)\k<n>", "named backreference"),
    (r"^a\Z", "\\Z"),
    (r"\Aabc", "\\A"),
    (r"abc\z", "\\z"),
    (r"\p{L}+", "property escape"),
    (r"\P{L}", "property escape"),
    (r"\h", "\\h"),
    ("(?i)abc", "(?"),
    ("(?P<n>a)", "(?"),
    ("(?>a)", "(?"),
    ("(?#note)a", "(?"),
    ("a*+", "nothing to repeat"),
    ("a++", "nothing to repeat"),
    ("a{2}{3}", "unescaped {"),
    ("a{,5}", "unescaped {"),
    ("{", "unescaped {"),
    ("^{2}", "assertion"),
    ("*a", "nothing to repeat"),
    ("^*", "assertion"),
    (r"\b+", "assertion"),
    ("[[:alpha:]]", "unescaped ["),
    (r"[\d-z]", "range end"),
    ("[z-a]", "out of order"),
    ("a{3,2}", "greater than"),
    (r"\00", "octal"),
    (r"[\01]", "octal"),
    (r"\c1", "\\c"),
    (r"[\c_]", "\\c"),
    (r"\x4", "\\x"),
    (r"\u004", "\\u"),
    (r"\u{41}", "\\u{"),
    ("(", "unclosed ("),
    ("a)", "unmatched )"),
    ("[a", "unclosed ["),
    ("a\\", "backslash at the end"),
    ("(?<n>a)(?<n>b)", "used twice"),
    ("(?<1n>a)", "group name"),
    ("a{1234567890}", "too large"),
    ("(?:.){1,100000}", "cannot compile"),
    ("(" * 65 + ")" * 65, "nested more than 64"),
]


def _schema(pattern: str) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {"v": {"type": "string", "pattern": pattern}},
        "required": ["v"],
    }


@pytest.fixture(scope="module")
def engine(tmp_path_factory: pytest.TempPathFactory) -> DecisionEngine:
    return DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path_factory.mktemp("state")
    )


def _decision(engine: DecisionEngine, schema: dict[str, Any], value: Any) -> str:
    request = {
        "schema": "airlock.check/v1",
        "tool": {"name": "t", "input_schema": schema},
        "arguments": {"v": value},
    }
    return engine.check(request).decision


class TestPatternAsEcma262:
    @pytest.mark.parametrize(("pattern", "value", "matches"), ECMA_VERDICTS)
    def test_admits_only_what_ecma_262_matches(
        self, engine: DecisionEngine, pattern: str, value: str, matches: bool
    ) -> None:
        expected = "allow" if matches else "deny"
        assert _decision(engine, _schema(pattern), value) == expected

    @pytest.mark.parametrize(("pattern", "value"), BOTH_READINGS_KEPT)
    def test_pydantics_own_refusals_stay(
        self, engine: DecisionEngine, pattern: str, value: str
    ) -> None:
        assert _decision(engine, _schema(pattern), value) == "deny"

    def test_every_place_a_string_schema_sits(self, engine: DecisionEngine) -> None:
        digits = {"type": "string", "pattern": r"^\d+$"}
        places = [
            {"type": "object", "properties": {"v": {"pattern": r"^\d+$"}}},  # no type
            {"type": "object", "properties": {"v": {"type": ["string", "null"], **digits}}},
            {"type": "object", "properties": {"v": {"anyOf": [digits, {"type": "integer"}]}}},
            {"type": "object", "properties": {"v": {"enum": ["\u0661", "1"], **digits}}},
            {
                "type": "object",
                "$defs": {"D": digits},
                "properties": {"v": {"$ref": "#/$defs/D"}},
            },
        ]
        for schema in places:
            assert _decision(engine, schema, "1") == "allow", schema
            assert _decision(engine, schema, "\u0661") == "deny", schema
        nested = {
            "type": "object",
            "properties": {
                "v": {"type": "array", "items": {"type": "object", "properties": {"n": digits}}}
            },
        }
        assert _decision(engine, nested, [{"n": "7"}]) == "allow"
        assert _decision(engine, nested, [{"n": "\u0667"}]) == "deny"
        odd = {"type": "object", "properties": {"-n": digits}}  # travels through **extra
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "odd", "input_schema": odd},
            "arguments": {"-n": "\u0667"},
        }
        assert engine.check(request).decision == "deny"


class TestTheEcmaReadingAlone:
    """The ECMA-262 reading on its own, without pydantic's reading beside it, so a change
    that only pydantic's refusal hides still fails here."""

    @pytest.mark.parametrize(
        ("pattern", "value", "matches"),
        ECMA_VERDICTS
        + [(pattern, value, True) for pattern, value in BOTH_READINGS_KEPT]
        + CODE_UNIT_VERDICTS,
    )
    def test_matches_as_ecma_262_does(self, pattern: str, value: str, matches: bool) -> None:
        from agent_airlock.doors._ecma_pattern import ecma_pattern

        assert ecma_pattern(pattern).admits(value) is matches


class TestUnreadablePatterns:
    @pytest.mark.parametrize("strict", [True, False])
    @pytest.mark.parametrize(("pattern", "named"), UNREADABLE)
    def test_refused_when_the_contract_is_built(
        self, pattern: str, named: str, strict: bool
    ) -> None:
        with pytest.raises(ContractError) as raised:
            ToolContract.from_json_schema("t", _schema(pattern), strict=strict)
        assert named in str(raised.value)
        assert "pattern" in str(raised.value)

    def test_a_door_denies_the_call(self, engine: DecisionEngine) -> None:
        assert _decision(engine, _schema(r"^a\Z"), "a") == "deny"
        assert _decision(engine, _schema(r"\p{Nd}"), "1") == "deny"

    @pytest.mark.parametrize(
        "pattern",
        [
            r"^[A-Za-z0-9._~-]+$",
            r"^https?:\/\/[^\s]+$",
            r"^[a-f0-9]{40}$",
            r"^(?:[01]\d|2[0-3]):[0-5]\d$",
            r"^\$\{[A-Z_]+\}$",
            r"^[^\x00-\x1f]*$",
            r"^\cA\0\t\v\f$",
            "^\U0001f600+$",
            "(" * 64 + "a" + ")" * 64,
            "[]",
            "[^]",
            "",
        ],
    )
    def test_ordinary_patterns_build(self, pattern: str) -> None:
        ToolContract.from_json_schema("t", _schema(pattern))


#: A counted repetition of one unit between units that are not repeated, as length caps are
#: written: each must build wherever pydantic's own reading of it builds.
COUNTED_SHAPES = [
    "^.{1,%d}$",
    "^.{0,%d}$",
    "^.{%d,}$",
    r"^[\s\S]{1,%d}$",
    r"^[^\n]{1,%d}$",
    '^[^"]{1,%d}$',
    "^https://.{1,%d}$",
    r"^.{1,%d}\.txt$",
    r"^[A-Z]-.{0,%d}-[0-9]$",
    ".{1,%d}",
    "^.{1,%d}",
    ".{1,%d}$",
]


def _pydantic_builds(pattern: str) -> bool:
    from pydantic_core import SchemaValidator, core_schema

    try:
        SchemaValidator(core_schema.str_schema(pattern=pattern))
    except Exception:  # noqa: BLE001 - any failure to build is the answer
        return False
    return True


class TestCountedRepetitions:
    """A long length cap (``^.{1,10000}$``) is matched without its count, so it builds
    wherever pydantic's own reading builds, as every such pattern did in 1.3.9."""

    @pytest.mark.parametrize("count", [10_000, 10_082])
    @pytest.mark.parametrize("shape", COUNTED_SHAPES)
    def test_builds_where_pydantic_builds(self, shape: str, count: int) -> None:
        from agent_airlock.doors._ecma_pattern import ecma_pattern

        pattern = shape % count
        if _pydantic_builds(pattern):
            ecma_pattern(pattern)
            ToolContract.from_json_schema("t", _schema(pattern))

    def test_a_door_checks_the_length(self, engine: DecisionEngine) -> None:
        schema = _schema("^.{1,10000}$")
        assert _decision(engine, schema, "x" * 10_000) == "allow"
        assert _decision(engine, schema, "x" * 10_001) == "deny"
        assert _decision(engine, schema, "") == "deny"
        assert _decision(engine, schema, "a\nb") == "deny"

    @pytest.mark.parametrize(
        ("pattern", "value", "matches"),
        [
            ("^.{1,2}$", "\U0001f600", True),  # two code units
            ("^.{1,2}$", "\U0001f600a", False),  # three
            ("^.{3,}$", "ab", False),
            ("^.{3,}$", "abc", True),
            ("^.{2,2}$", "ab", True),
            ("^.{2,2}$", "abc", False),
            ("^ab.{1,3}c$", "abxc", True),
            ("^ab.{1,3}c$", "abc", False),
            ("^ab.{1,3}c$", "abxxxxc", False),
            ("^ab.{1,3}c$", "zbxc", False),
            ("^ab.{1,3}c$", "abxd", False),
            ("^[a-z]{0,3}$", "", True),
            ("^[a-z]{0,3}$", "ab1", False),
            ("^[]{0,2}$", "", True),
            ("^[]{0,2}$", "a", False),
            (".{2,5}", "\n\nab\n", True),
            (".{2,5}", "a\nb", False),
            ("x.{2,5}", "zzxabcdefgh", True),
            (".{2,5}y$", "abcdefgy", True),
            ("^a.{2,5}", "abcdefgh", True),
            ("^a.{2,5}", "ab", False),
            ("a.{2,3}b", "axxxxb", False),
            ("a.{2,3}b", "axxxb", True),
            ("a.{2,3}b$", "axxxb", True),
            ("^a.{2,3}b", "axxxb", True),
            ("^a*.{1,2}$", "aaaa", True),
            ("^(?:ab){1,2}$", "abab", True),
            ("^a{2}.{1,3}$", "aaxyz", True),
        ],
    )
    def test_matches_as_ecma_262_does(self, pattern: str, value: str, matches: bool) -> None:
        from agent_airlock.doors._ecma_pattern import ecma_pattern

        assert ecma_pattern(pattern).admits(value) is matches


#: Node reads each line ``{"p": pattern, "s": [values]}`` and prints ``RegExp(p).test`` for
#: each value, or null when the pattern is no ECMA-262 pattern.
_NODE_SCRIPT = """
const lines = require("fs").readFileSync(0, "utf8").split("\\n").filter(Boolean);
const out = lines.map((line) => {
  const {p, s} = JSON.parse(line);
  let re;
  try { re = new RegExp(p); } catch (e) { return "null"; }
  return JSON.stringify(s.map((v) => re.test(v)));
});
process.stdout.write(out.join("\\n") + "\\n");
"""

_ATOMS = (
    *("a", "Z", "0", "_", "-", " ", ".", "]", "}", "\u00e9", "\U0001f600", "\u2028"),
    *(r"\d", r"\D", r"\w", r"\W", r"\s", r"\S", r"\b", r"\B", r"\.", r"\/", r"\n"),
    *(r"\u0041", r"\x61", r"\0", r"\cJ", r"\uD83D", r"\uDE00", r"\$", "^", "$"),
    *("[a-z]", "[^a]", r"[\d]", r"[^\s]", r"[\w.-]", "[]", "[^]", "[a-]", r"[\b]"),
    *(r"[\uD800-\uDFFF]", r"[\S\s]", r"[\--/]", "(?:a)", "(a|b)", "(?<n>a)"),
)
_CHARS = (
    *("a", "Z", "0", "_", "-", ".", " ", "\n", "\r", "\t", "\x0b", "\x08", "\x00"),
    *("\u2028", "\u2029", "\u00a0", "\ufeff", "\u0661", "\u00e9", "\u0441", "\u1680"),
    *("\u0085", "\u180e", "\u3000", "\U0001f600", "\U0001d7cf", "\ud83d", "\ude00"),
    *("/", "$", "^", "\\", "]", "}", "\u212a", "\u017f"),
)
_QUANTIFIERS = ("", "", "", "*", "+", "?", "{2}", "{1,3}", "{0,}", "*?", "{2,}?")


def _random_pattern(rnd: random.Random, depth: int = 0) -> str:
    terms = []
    for _ in range(rnd.randint(1, 4)):
        if depth < 2 and rnd.random() < 0.15:
            atom = (
                "(" + ("?:" if rnd.random() < 0.5 else "") + _random_pattern(rnd, depth + 1) + ")"
            )
        else:
            atom = rnd.choice(_ATOMS)
        terms.append(atom + rnd.choice(_QUANTIFIERS))
    pattern = "".join(terms)
    if rnd.random() < 0.15:
        pattern += "|" + _random_pattern(rnd, depth + 1)
    return ("^" if rnd.random() < 0.3 else "") + pattern + ("$" if rnd.random() < 0.3 else "")


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node on PATH")
class TestAgainstNode:
    def test_every_pattern_it_builds_matches_as_node_does(self) -> None:
        from agent_airlock.doors._ecma_pattern import PatternUnreadable, ecma_pattern

        rnd = random.Random(1310)
        cases = []
        for _ in range(400):
            values = ["".join(rnd.choices(_CHARS, k=rnd.randint(0, 6))) for _ in range(10)]
            cases.append((_random_pattern(rnd), values))
        cases += [(pattern, [value]) for pattern, value, _ in ECMA_VERDICTS]
        lines = "".join(json.dumps({"p": p, "s": s}) + "\n" for p, s in cases)
        answer = subprocess.run(
            ["node", "-e", _NODE_SCRIPT], input=lines, capture_output=True, text=True, check=True
        ).stdout.splitlines()
        assert len(answer) == len(cases)
        built = compared = 0
        for (pattern, values), line in zip(cases, answer, strict=True):
            try:
                reading = ecma_pattern(pattern)
            except PatternUnreadable:
                continue
            built += 1
            assert line != "null", f"node refuses {pattern!r}, which the check reads"
            for value, matches in zip(values, json.loads(line), strict=True):
                compared += 1
                assert reading.admits(value) is matches, (pattern, value, matches)
        assert built > 300 and compared > 3000

    def test_counted_repetitions_match_as_node_does(self) -> None:
        """Patterns :func:`_uncounted` reads without the count, against values of every
        length around it."""
        from agent_airlock.doors._ecma_pattern import PatternUnreadable, ecma_pattern

        rnd = random.Random(13102)
        units = [atom for atom in _ATOMS if atom not in ("^", "$", r"\b", r"\B")]
        units = [atom for atom in units if not atom.startswith("(") and len(atom) < 12]
        units.remove("\U0001f600")  # two code units: two units
        cases = []
        for _ in range(600):
            low = rnd.randint(0, 3)
            count = rnd.choice(
                [f"{{{low}}}", f"{{{low},}}", f"{{{low},{low + rnd.randint(0, 3)}}}"]
            )
            pattern = "".join(rnd.choices(units, k=rnd.randint(0, 2)))
            pattern += rnd.choice(units) + count + rnd.choice(["", "?"])
            pattern += "".join(rnd.choices(units, k=rnd.randint(0, 2)))
            pattern = ("^" if rnd.random() < 0.6 else "") + pattern
            pattern += "$" if rnd.random() < 0.6 else ""
            values = ["".join(rnd.choices(_CHARS, k=rnd.randint(0, 9))) for _ in range(12)]
            values += ["".join(rnd.choices("aZ0_- .", k=rnd.randint(0, 9))) for _ in range(12)]
            cases.append((pattern, values))
        lines = "".join(json.dumps({"p": p, "s": s}) + "\n" for p, s in cases)
        answer = subprocess.run(
            ["node", "-e", _NODE_SCRIPT], input=lines, capture_output=True, text=True, check=True
        ).stdout.splitlines()
        held = compared = 0
        for (pattern, values), line in zip(cases, answer, strict=True):
            try:
                reading = ecma_pattern(pattern)
            except PatternUnreadable:
                continue
            held += reading.lengths is not None
            assert line != "null", f"node refuses {pattern!r}, which the check reads"
            for value, matches in zip(values, json.loads(line), strict=True):
                compared += 1
                assert reading.admits(value) is matches, (pattern, value, matches)
        assert held > 150 and compared > 10_000


#: (pattern, value) a Python tool's own pydantic validation accepts. The ECMA-262 reading
#: refuses each value or the whole schema (round 2 of the 1.3.10 review).
IN_PROCESS_ROWS: list[tuple[str, str]] = [
    (r"^[\w\s]+$", "caf\u00e9 au lait"),
    (r"^\w+$", "M\u00fcller"),
    (r"^\d{4}$", "\u0661\u0662\u0663\u0664"),
    (r"(?i)^(yes|no)$", "YES"),
    (r"\A[a-z]+\z", "abc"),
    (r"^\p{L}+$", "abc"),
    (r"^(?P<user>[a-z]+)$", "abc"),
]


def _tool_schema(pattern: str) -> dict[str, Any]:
    """The schema pydantic generates for a tool taking ``q: Annotated[str, Field(pattern)]``,
    and a check that the tool's own validation reads ``pattern``."""
    from pydantic import Field, create_model

    model = create_model("search_args", q=(Annotated[str, Field(pattern=pattern)], ...))
    return model.model_json_schema()


class TestInProcessAdaptersReadAPatternAsPydanticDoes:
    """The in-process framework adapters (``ToolCallGate``: LlamaIndex, Agno, Haystack, DSPy,
    Strands, Semantic Kernel, Microsoft Agent Framework) check a Python tool against the
    schema pydantic generated from its annotations, and the tool validates with pydantic's
    reading. Their contracts read a pattern as pydantic does only, as in 1.3.9; the doors,
    whose schemas come from a client, read it as ECMA-262 does too."""

    @pytest.mark.parametrize(("pattern", "value"), IN_PROCESS_ROWS)
    def test_the_gate_admits_what_the_tool_admits(
        self, tmp_path: Path, pattern: str, value: str
    ) -> None:
        from pydantic import TypeAdapter

        from agent_airlock import AirlockConfig
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        schema = _tool_schema(pattern)
        TypeAdapter(Annotated[str, StringConstraints(pattern=pattern)]).validate_python(value)
        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"]),
            host="test",
            config=AirlockConfig(audit_log_path=tmp_path / "audit.json"),
        )
        assert gate.check("search", schema, {"q": value}).decision == "allow"

    @pytest.mark.parametrize(("pattern", "value"), IN_PROCESS_ROWS)
    def test_through_the_llamaindex_adapter(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str, value: str
    ) -> None:
        from agent_airlock import AirlockConfig
        from agent_airlock.integrations import llamaindex

        monkeypatch.setattr(llamaindex, "_sdk", lambda: (None,) * 5)
        monkeypatch.setattr(llamaindex, "_check_version", lambda: None)
        tools = llamaindex.AirlockLlamaIndexTools(
            SecurityPolicy(allowed_tools=["*"]),
            config=AirlockConfig(audit_log_path=tmp_path / "audit.json"),
        )
        admitted, refusal = tools._decide("search", _tool_schema(pattern), {"q": value})
        assert refusal is None and admitted == {"q": value}

    @pytest.mark.parametrize(("pattern", "value"), IN_PROCESS_ROWS)
    def test_through_the_agno_adapter(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str, value: str
    ) -> None:
        from agent_airlock import AirlockConfig
        from agent_airlock.integrations import agno

        monkeypatch.setattr(agno, "_sdk", lambda: (None,) * 3)
        monkeypatch.setattr(agno, "_check_version", lambda: None)
        hook = agno.AirlockAgnoHook(
            SecurityPolicy(allowed_tools=["*"]),
            config=AirlockConfig(audit_log_path=tmp_path / "audit.json"),
        )
        arguments = {"q": value}
        hook._admit("search", _tool_schema(pattern), arguments, None, None)  # raises if refused
        assert arguments == {"q": value}

    @pytest.mark.parametrize(("pattern", "value"), IN_PROCESS_ROWS)
    def test_a_door_still_refuses(self, engine: DecisionEngine, pattern: str, value: str) -> None:
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "search", "input_schema": _tool_schema(pattern)},
            "arguments": {"q": value},
        }
        assert engine.check(request).decision == "deny"
