r"""A JSON Schema ``pattern`` read as ECMA-262 reads it (1.3.10).

JSON Schema says a ``pattern`` is an ECMA-262 regular expression, matched anywhere in the
string. pydantic reads one with the Rust ``regex`` crate's syntax and Unicode classes, so
``\d`` takes Arabic-Indic digits, ``\w`` Cyrillic letters and ``.`` a carriage return,
where ECMA-262 takes ASCII digits, ASCII word characters and no line terminator.

:func:`ecma_pattern` parses a pattern as an ECMA-262 engine without the ``u`` flag reads it,
over UTF-16 code units, and writes it again in the Rust crate's syntax with every class
spelled out, so pydantic-core's linear-time engine runs it: ``.`` is any code unit but a
line terminator, ``\d`` / ``\w`` / ``\b`` are ASCII, ``\s`` is ECMA-262's white space and
line terminators (U+FEFF and the space separators included), ``^`` and ``$`` are the ends
of the input. A value is read as the same code units (:func:`code_units`): a character
outside the Basic Multilingual Plane is two, and each surrogate code unit is carried by a
stand-in from the Supplementary Private Use Area-A that a mapped value cannot otherwise hold.

A construct whose ECMA-262 meaning it cannot write exactly, or that engines read in
different ways, is refused with :class:`PatternUnreadable`, which names it: lookarounds,
backreferences, legacy octal escapes, ``\c`` / ``\x`` / ``\u`` escapes Annex B reads as
plain characters, an escaped ASCII letter (``\A``, ``\Z``, ``\p``: ECMA-262 without the
``u`` flag reads it as the letter), an unescaped ``{`` that is no quantifier, a ``[``
inside a class, a class escape as a range end, ``(?`` syntax other than a non-capturing,
named or lookaround group, and a pattern the engine cannot compile within its size limit.
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from typing import NoReturn

from pydantic_core import SchemaError, SchemaValidator, ValidationError, core_schema

__all__ = ["EcmaPattern", "PatternUnreadable", "code_units", "ecma_pattern"]

#: Code units are 0..0xFFFF; a surrogate code unit is carried by a stand-in at
#: ``_STAND_IN + (unit - 0xD800)``, which no mapped value holds as itself.
_HIGHEST_UNIT = 0xFFFF
_SURROGATES = (0xD800, 0xDFFF)
_STAND_IN = 0xF0000

#: Groups nested deeper than this are refused (the parser recurses per group).
_MAX_DEPTH = 64
#: A repetition count with more digits than this is refused.
_MAX_COUNT_DIGITS = 9

_Ranges = tuple[tuple[int, int], ...]

_DIGITS: _Ranges = ((0x30, 0x39),)
_WORD: _Ranges = ((0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A))
#: ECMA-262 WhiteSpace (TAB, VT, FF, SP, NBSP, ZWNBSP and the Zs space separators) and
#: LineTerminator (LF, CR, LS, PS).
_SPACE: _Ranges = (
    (0x09, 0x0D),
    (0x20, 0x20),
    (0xA0, 0xA0),
    (0x1680, 0x1680),
    (0x2000, 0x200A),
    (0x2028, 0x2029),
    (0x202F, 0x202F),
    (0x205F, 0x205F),
    (0x3000, 0x3000),
    (0xFEFF, 0xFEFF),
)
_LINE_TERMINATORS: _Ranges = ((0x0A, 0x0A), (0x0D, 0x0D), (0x2028, 0x2029))
_CONTROL_ESCAPES = {"f": 0x0C, "n": 0x0A, "r": 0x0D, "t": 0x09, "v": 0x0B}
_GROUP_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_HEX = frozenset(b"0123456789abcdefABCDEF")
#: What a value holds that is not one code unit below the surrogates or above them.
_WIDE = re.compile(r"[\ud800-\udfff\U00010000-\U0010ffff]")


class PatternUnreadable(ValueError):
    """A pattern holds a construct the check cannot read exactly as ECMA-262 does.

    Attributes:
        construct: The construct, in words.
    """

    def __init__(self, construct: str) -> None:
        self.construct = construct
        super().__init__(construct)


def _merged(ranges: list[tuple[int, int]] | _Ranges) -> _Ranges:
    """``ranges`` sorted, overlapping and touching ones joined."""
    out: list[tuple[int, int]] = []
    for low, high in sorted(ranges):
        if out and low <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], high))
        else:
            out.append((low, high))
    return tuple(out)


def _complement(ranges: _Ranges) -> _Ranges:
    """Every code unit ``ranges`` does not hold."""
    out: list[tuple[int, int]] = []
    start = 0
    for low, high in _merged(ranges):
        if low > start:
            out.append((start, low - 1))
        start = high + 1
    if start <= _HIGHEST_UNIT:
        out.append((start, _HIGHEST_UNIT))
    return tuple(out)


_CLASS_ESCAPES: dict[str, _Ranges] = {
    "d": _DIGITS,
    "D": _complement(_DIGITS),
    "w": _WORD,
    "W": _complement(_WORD),
    "s": _SPACE,
    "S": _complement(_SPACE),
}


def _stand_in(unit: int) -> int:
    low, high = _SURROGATES
    return _STAND_IN + unit - low if low <= unit <= high else unit


def _units(text: str) -> list[int]:
    """``text`` as UTF-16 code units."""
    units: list[int] = []
    for char in text:
        point = ord(char)
        if point > _HIGHEST_UNIT:
            point -= 0x10000
            units += (0xD800 + (point >> 10), 0xDC00 + (point & 0x3FF))
        else:
            units.append(point)
    return units


def _mapped(match: re.Match[str]) -> str:
    return "".join(chr(_stand_in(unit)) for unit in _units(match.group()))


def code_units(value: str) -> str:
    """``value`` as the code units an ECMA-262 engine reads, one character each: a
    character outside the Basic Multilingual Plane as its two surrogate code units, and
    every surrogate code unit (a lone one included) as its stand-in."""
    return _WIDE.sub(_mapped, value)


def _hex(point: int) -> str:
    return f"\\x{{{point:X}}}"


def _class(ranges: _Ranges) -> str:
    """A Rust class matching exactly the code units in ``ranges``, surrogates through their
    stand-ins."""
    low_surrogate, high_surrogate = _SURROGATES
    mapped: list[tuple[int, int]] = []
    for low, high in _merged(ranges):
        for start, end in (
            (low, min(high, low_surrogate - 1)),
            (max(low, low_surrogate), min(high, high_surrogate)),
            (max(low, high_surrogate + 1), high),
        ):
            if start <= end:
                mapped.append((_stand_in(start), _stand_in(end)))
    if not mapped:
        return r"[^\x{0}-\x{10FFFF}]"
    if len(mapped) == 1 and mapped[0][0] == mapped[0][1]:
        return _hex(mapped[0][0])
    return "[" + "".join(_hex(a) if a == b else f"{_hex(a)}-{_hex(b)}" for a, b in mapped) + "]"


class _Parser:
    """One pattern's code units, parsed as ECMA-262 without the ``u`` flag (Annex B where it
    is unambiguous) and written as a Rust ``regex`` pattern."""

    def __init__(self, source: str) -> None:
        self.units = _units(source)
        self.at = 0
        self.depth = 0
        self.names: set[str] = set()

    def peek(self, ahead: int = 0) -> int | None:
        index = self.at + ahead
        return self.units[index] if index < len(self.units) else None

    def take(self) -> int:
        unit = self.peek()
        if unit is None:
            raise PatternUnreadable("an unexpected end of the pattern")
        self.at += 1
        return unit

    @staticmethod
    def refuse(construct: str) -> NoReturn:
        raise PatternUnreadable(construct)

    def parse(self) -> str:
        text = self.disjunction()
        if self.at < len(self.units):
            self.refuse("an unmatched )")
        return text

    def disjunction(self) -> str:
        parts = [self.alternative()]
        while self.peek() == ord("|"):
            self.at += 1
            parts.append(self.alternative())
        return "|".join(parts)

    def alternative(self) -> str:
        terms: list[str] = []
        while (unit := self.peek()) is not None and unit not in (ord("|"), ord(")")):
            terms.append(self.term())
        return "".join(terms)

    def term(self) -> str:
        atom, quantifiable = self.atom()
        quantifier = self.quantifier()
        if quantifier is None:
            return atom
        if not quantifiable:
            self.refuse("a quantifier on an assertion (^, $, \\b or \\B)")
        return atom + quantifier

    def quantifier(self) -> str | None:
        unit = self.peek()
        if unit in (ord("*"), ord("+"), ord("?")):
            self.at += 1
            text = chr(unit)
        elif unit == ord("{"):
            braced = self.braces()
            if braced is None:
                return None  # Annex B reads a literal {; the next term refuses it
            text = braced
        else:
            return None
        if self.peek() == ord("?"):
            self.at += 1  # lazy: it matches the same strings
        return text

    def _digits(self) -> str:
        digits = ""
        while (unit := self.peek()) is not None and ord("0") <= unit <= ord("9"):
            digits += chr(unit)
            self.at += 1
        return digits

    def braces(self) -> str | None:
        """``{n}``, ``{n,}`` or ``{n,m}`` at the cursor, consumed, or None (nothing
        consumed) when the brace starts no quantifier."""
        start = self.at
        self.at += 1
        low = self._digits()
        high = low
        if low and self.peek() == ord(","):
            self.at += 1
            high = self._digits()
        if not low or self.peek() != ord("}"):
            self.at = start
            return None
        self.at += 1
        if len(low) > _MAX_COUNT_DIGITS or len(high) > _MAX_COUNT_DIGITS:
            self.refuse("a repetition count too large")
        if not high:
            return f"{{{int(low)},}}"
        if int(high) < int(low):
            self.refuse("a repetition {n,m} with n greater than m")
        return f"{{{int(low)},{int(high)}}}"

    def atom(self) -> tuple[str, bool]:
        unit = self.take()
        if unit == ord("^"):
            return r"\A", False
        if unit == ord("$"):
            return r"\z", False
        if unit == ord("."):
            return _class(_complement(_LINE_TERMINATORS)), True
        if unit == ord("("):
            return self.group(), True
        if unit == ord("["):
            return self.char_class(), True
        if unit == ord("\\"):
            return self.atom_escape()
        if unit in (ord("*"), ord("+"), ord("?")):
            self.refuse("a quantifier with nothing to repeat")
        if unit == ord("{"):
            self.refuse("an unescaped { (write \\{ for the character)")
        return _class(((unit, unit),)), True

    def atom_escape(self) -> tuple[str, bool]:
        letter = chr(self.take_escaped())
        if letter == "b":
            return r"(?-u:\b)", False
        if letter == "B":
            return r"(?-u:\B)", False
        if letter in _CLASS_ESCAPES:
            return _class(_CLASS_ESCAPES[letter]), True
        unit = self.character_escape(letter)
        return _class(((unit, unit),)), True

    def take_escaped(self) -> int:
        if self.peek() is None:
            self.refuse("a backslash at the end of the pattern")
        return self.take()

    def character_escape(self, letter: str) -> int:
        """The code unit ``\\<letter>`` (already consumed) stands for, reading what follows
        it, or a refusal."""
        if letter in _CONTROL_ESCAPES:
            return _CONTROL_ESCAPES[letter]
        if letter == "c":
            control = self.peek()
            if control is not None and chr(control).isascii() and chr(control).isalpha():
                self.at += 1
                return control % 32
            self.refuse("a \\c escape without a control letter")
        if letter == "x":
            return self.hex_escape(2, "\\x")
        if letter == "u":
            if self.peek() == ord("{"):
                self.refuse("a \\u{...} escape, a code point only under the u flag")
            return self.hex_escape(4, "\\u")
        if letter == "0":
            following = self.peek()
            if following is not None and ord("0") <= following <= ord("9"):
                self.refuse("a legacy octal escape")
            return 0
        if "1" <= letter <= "9":
            self.refuse(f"\\{letter}, a backreference or legacy octal escape")
        if letter == "k":
            self.refuse("a named backreference \\k")
        if letter in ("p", "P"):
            self.refuse(f"\\{letter}, a Unicode property escape only under the u flag")
        if letter.isascii() and letter.isalpha():
            self.refuse(f"\\{letter}, which ECMA-262 reads as the letter {letter}")
        return ord(letter)

    def hex_escape(self, count: int, name: str) -> int:
        digits = [self.peek(i) for i in range(count)]
        if any(d is None or d not in _HEX for d in digits):
            self.refuse(f"a {name} escape without {count} hex digits")
        self.at += count
        return int("".join(chr(d) for d in digits if d is not None), 16)

    def class_atom(self) -> int | _Ranges:
        unit = self.peek()
        if unit is None:
            self.refuse("an unclosed [")
        self.at += 1
        if unit == ord("["):
            self.refuse("an unescaped [ inside a character class")
        if unit != ord("\\"):
            return unit
        letter = chr(self.take_escaped())
        if letter == "b":
            return 0x08
        if letter == "-":
            return 0x2D
        if letter in _CLASS_ESCAPES:
            return _CLASS_ESCAPES[letter]
        return self.character_escape(letter)

    def char_class(self) -> str:
        negated = self.peek() == ord("^")
        if negated:
            self.at += 1
        ranges: list[tuple[int, int]] = []
        while True:
            unit = self.peek()
            if unit is None:
                self.refuse("an unclosed [")
            if unit == ord("]"):
                self.at += 1
                break
            first = self.class_atom()
            following = self.peek(1)
            if self.peek() == ord("-") and following is not None and following != ord("]"):
                self.at += 1
                last = self.class_atom()
                if not isinstance(first, int) or not isinstance(last, int):
                    self.refuse("a character class escape as a range end")
                if first > last:
                    self.refuse("a character range out of order")
                ranges.append((first, last))
            elif isinstance(first, int):
                ranges.append((first, first))
            else:
                ranges += first
        held = _merged(ranges)
        return _class(_complement(held) if negated else held)

    def group(self) -> str:
        if self.depth >= _MAX_DEPTH:
            self.refuse(f"groups nested more than {_MAX_DEPTH} deep")
        if self.peek() == ord("?"):
            self.at += 1
            kind = self.peek()
            if kind == ord(":"):
                self.at += 1
            elif kind in (ord("="), ord("!")):
                self.refuse("a lookahead (?= or (?!")
            elif kind == ord("<") and self.peek(1) in (ord("="), ord("!")):
                self.refuse("a lookbehind (?<= or (?<!")
            elif kind == ord("<"):
                self.at += 1
                self.group_name()
            else:
                self.refuse("(? syntax ECMA-262 does not define (an inline flag, a Python group)")
        self.depth += 1
        body = self.disjunction()
        self.depth -= 1
        if self.peek() != ord(")"):
            self.refuse("an unclosed (")
        self.at += 1
        return f"(?:{body})"

    def group_name(self) -> None:
        name = ""
        while (unit := self.peek()) is not None and unit != ord(">"):
            name += chr(unit)
            self.at += 1
        if unit is None or not _GROUP_NAME.fullmatch(name):
            self.refuse("a group name other than ASCII letters, digits, _ and $")
        if name in self.names:
            self.refuse("a group name used twice")
        self.names.add(name)
        self.at += 1


@dataclass(frozen=True)
class EcmaPattern:
    """A pattern as ECMA-262 reads it, compiled for pydantic-core's linear-time engine.

    Attributes:
        source: The pattern as the schema writes it.
        rust: The same pattern in the Rust ``regex`` crate's syntax, over :func:`code_units`.
    """

    source: str
    rust: str
    validator: SchemaValidator

    def admits(self, value: str) -> bool:
        """Whether ``value`` matches the pattern anywhere, as ECMA-262 reads both."""
        try:
            self.validator.validate_python(code_units(value))
        except ValidationError:
            return False
        return True

    def admit(self, value: str) -> str:
        """The validator.

        Raises:
            ValueError: ``value`` does not match.
        """
        if not self.admits(value):
            raise ValueError(
                f"String should match pattern {self.source!r} as JSON Schema (ECMA-262) reads it"
            )
        return value


@functools.lru_cache(maxsize=256)
def ecma_pattern(source: str) -> EcmaPattern:
    """``source`` read as an ECMA-262 pattern (no flags).

    Raises:
        PatternUnreadable: A construct it cannot read exactly, named.
    """
    rust = _Parser(source).parse()
    try:
        validator = SchemaValidator(core_schema.str_schema(pattern=rust))
    except SchemaError as exc:
        lines = [line.strip() for line in str(exc).splitlines() if line.strip()]
        raise PatternUnreadable(
            "a pattern the linear-time engine cannot compile"
            + (f" ({lines[-1][:120]})" if lines else "")
        ) from None
    return EcmaPattern(source, rust, validator)
