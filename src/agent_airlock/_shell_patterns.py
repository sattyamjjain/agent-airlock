"""What a shell's operators make of a known value: ``${X#q}``, ``${X/a/b}``, ``$X:t`` (1.3.15).

Every function takes text and gives every text a covered shell may make of it, or None when it
does not compute that: the caller turns None into :data:`CANNOT`, a character no line holds,
which stays in the value wherever the line puts it. A value may also hold :data:`STAR` and
:data:`ANY`, what an unquoted ``*`` and ``?`` of a loop's list stand for: a file's name, so no
``/``. Matching works on whole numbers whose bits are places in the value, which keeps it
linear in the pattern, and each step is counted against one budget for the decision
(:class:`Work`).
"""

from __future__ import annotations

import re
import string
from collections.abc import Callable
from dataclasses import dataclass, field

#: Text the environment gives, not the line.
UNKNOWN = "\ue000"
#: Text the check does not compute; and the same where it may hold a ``;`` or a ``$``.
CANNOT = "\ue001"
CODE = "\ue002"
#: ``*``, and ``?`` or a bracket expression, that the shell matches against file names.
STAR = "\ue003"
ANY = "\ue004"
#: Where the shell parts one expansion into several words.
PART = "\ue005"
#: A number the shell counts (``((i++))``): digits, whichever they are.
COUNT = "\ue006"
MARKS = frozenset((UNKNOWN, CANNOT, CODE, STAR, ANY, PART, COUNT))
#: The marks that stand for any text, and those of them whose text may hold a ``/``.
_HELD = frozenset((UNKNOWN, CANNOT, CODE, COUNT))
_RUNS = _HELD | {STAR}
_META = frozenset(";&|<>()`$\n\r")

MAX_VALUE = 4096
MAX_OPERATOR = 4096
MAX_CHOICES = 512


class Spent(Exception):
    """The decision's work budget is spent."""


@dataclass
class Work:
    """The steps one decision may still take, and what it computed already."""

    left: int = 400_000
    made: dict[tuple[str, ...], list[str] | None] = field(default_factory=dict)
    masks: dict[tuple[object, str], int] = field(default_factory=dict)
    patterns: dict[tuple[str, str, bool, bool], list[Piece] | None] = field(default_factory=dict)

    def spend(self, steps: int) -> None:
        self.left -= steps
        if self.left < 0:
            raise Spent


def uncomputed(value: str) -> str:
    """The mark for what an operator makes of ``value`` when the check does not compute it."""
    return CODE if _META & set(value) or CODE in value else CANNOT


@dataclass(frozen=True)
class Piece:
    """One piece of a pattern: ``*`` (``star``), or the characters it takes."""

    star: bool = False
    every: bool = False
    negated: bool = False
    ranges: tuple[tuple[str, str], ...] = ()
    classes: tuple[str, ...] = ()

    def takes(self, character: str) -> bool:
        if self.every:
            return True
        found = any(low <= character <= high for low, high in self.ranges)
        found = found or any(_CLASSES[name](character) for name in self.classes)
        return found != self.negated


_CLASSES: dict[str, Callable[[str], bool]] = {
    "alpha": str.isalpha,
    "digit": lambda character: character in string.digits,
    "alnum": str.isalnum,
    "upper": str.isupper,
    "lower": str.islower,
    "space": str.isspace,
    "blank": lambda character: character in " \t",
    "punct": lambda character: character in string.punctuation,
    "word": lambda character: character.isalnum() or character == "_",
    "xdigit": lambda character: character in string.hexdigits,
    "graph": lambda character: character.isprintable() and character != " ",
    "print": str.isprintable,
    "cntrl": lambda character: character < " " or character == "\x7f",
}
_STAR_PIECE, _ANY_PIECE = Piece(star=True), Piece(every=True)


def _one(character: str) -> Piece:
    return Piece(ranges=((character, character),))


def escaped(text: str) -> str:
    """``text`` as a pattern that matches only itself."""
    return re.sub(r"([\\*?\[\]()|<>~^#!&/-])", r"\\\1", text)


def _bracket(pattern: str, start: int) -> tuple[Piece | None, int]:
    """The bracket expression at ``start`` and where it ends: a piece, or None for a form not
    read; a ``[`` that is never closed is itself."""
    index = start + 1
    negated = pattern[index : index + 1] in ("!", "^")
    index += negated
    ranges: list[tuple[str, str]] = []
    classes: list[str] = []
    first = True
    while index < len(pattern) and (first or pattern[index] != "]"):
        first = False
        if pattern[index] == "[" and pattern[index + 1 : index + 2] in (":", ".", "="):
            end = pattern.find(pattern[index + 1] + "]", index + 2)
            name = pattern[index + 2 : end]
            if end < 0 or pattern[index + 1] != ":" or name not in _CLASSES:
                return None, index
            classes.append(name)
            index = end + 2
            continue
        index += pattern[index] == "\\" and index + 1 < len(pattern)
        low = high = pattern[index]
        if pattern[index + 1 : index + 2] == "-" and pattern[index + 2 : index + 3] not in (
            "",
            "]",
        ):
            index += 2
            index += pattern[index] == "\\" and index + 1 < len(pattern)
            high = pattern[index]
        ranges.append((low, high))
        index += 1
    if index >= len(pattern):
        return _one("["), start + 1
    return Piece(negated=negated, ranges=tuple(ranges), classes=tuple(classes)), index + 1


def compiled(
    pattern: str, shell: str, work: Work, extended: bool, folded: bool
) -> list[Piece] | None:
    """The pieces of ``pattern`` (:func:`escaped` keeps a character from it), or None for one
    not read: an extended glob, zsh's groups and numeric ranges. ``folded``: whatever the
    letters' case."""
    key = (pattern, shell, extended, folded)
    if key not in work.patterns:
        work.spend(len(pattern) + 1)
        found = None if len(pattern) > MAX_OPERATOR else _pieces(pattern, shell, extended)
        if folded and found is not None:
            found = [_folded(piece) for piece in found]
        work.patterns[key] = found
    return work.patterns[key]


def _folded(piece: Piece) -> Piece:
    ranges = [(a, b) for low, high in piece.ranges for a, b in _cases(low, high)]
    return Piece(piece.star, piece.every, piece.negated, tuple(ranges), piece.classes)


def _cases(low: str, high: str) -> list[tuple[str, str]]:
    return [(low, high), (low.lower(), high.lower()), (low.upper(), high.upper())]


def _pieces(pattern: str, shell: str, extended: bool) -> list[Piece] | None:
    found: list[Piece] = []
    index = 0
    while index < len(pattern):
        character = pattern[index]
        index += 1
        if character == "\\":
            found.append(_one(pattern[index : index + 1] or "\\"))
            index += 1
        elif character == "[":
            piece, index = _bracket(pattern, index - 1)
            if piece is None:
                return None
            found.append(piece)
        elif character == "*":
            if not found or not found[-1].star:
                found.append(_STAR_PIECE)
        elif character == "?":
            found.append(_ANY_PIECE)
        elif _groups(pattern, index - 1, shell, extended):
            return None
        else:
            found.append(_one(character))
    return found


def _groups(pattern: str, index: int, shell: str, extended: bool) -> bool:
    """Whether the character at ``index`` starts a form of pattern :func:`_pieces` does not
    read, in ``shell``."""
    character = pattern[index]
    if shell == "zsh":
        ranged = character == "<" and re.match(r"<\d*-\d*>", pattern[index:]) is not None
        return character == "(" or ranged or (extended and character in "#^~")
    return character == "(" and extended and shell == "bash"


def _mask(piece: Piece, value: str, work: Work) -> int:
    """The places of ``value`` whose character ``piece`` takes, as bits."""
    key = (piece, value)
    if key not in work.masks:
        work.spend(len(value) // 4 + 1)
        bits = "".join("1" if piece.takes(character) else "0" for character in reversed(value))
        work.masks[key] = int(bits or "0", 2)
    return work.masks[key]


def _ends(value: str, pieces: list[Piece], start: int, work: Work) -> int:
    """Where a match of ``pieces`` that starts at ``start`` may end, as bits."""
    work.spend(len(pieces) * (1 + len(value) // 512) + 1)
    every = (1 << (len(value) + 1)) - 1
    ends = 1 << start
    for piece in pieces:
        if not ends:
            break
        if piece.star:
            ends = every & ~((ends & -ends) - 1)
        else:
            ends = (ends & _mask(piece, value, work)) << 1
    return ends


def removed(value: str, pieces: list[Piece], longest: bool, suffix: bool, work: Work) -> list[str]:
    """``value`` without the shortest or longest start, or end, ``pieces`` match."""
    text, order = (value[::-1], pieces[::-1]) if suffix else (value, pieces)
    if MARKS & set(text):
        kept = _removed_from_names(text, order, longest, work)
    else:
        ends = _ends(text, order, 0, work)
        cut = (
            0 if not ends else ends.bit_length() - 1 if longest else (ends & -ends).bit_length() - 1
        )
        kept = [text[cut:]]
    return [each[::-1] for each in kept] if suffix else kept


def _removed_from_names(text: str, pieces: list[Piece], longest: bool, work: Work) -> list[str]:
    """:func:`removed` for text that stands for file names: what is left at every place the
    match may end, up to the first (or last) where it surely does. A cut inside what a ``*``
    stands for leaves a ``*``."""
    may, sure = _name_ends(text, pieces, work)
    places = range(len(text), -1, -1) if longest else range(len(text) + 1)
    kept: dict[str, None] = {}
    for place in places:
        if may >> place & 1:
            kept[text[place:]] = None
        if sure >> place & 1:
            return list(kept)
    return [*kept, text]


def _name_ends(text: str, pieces: list[Piece], work: Work) -> tuple[int, int]:
    """Where a match of ``pieces`` from the start of ``text`` may end, and where it surely
    does whatever its :data:`STAR` and :data:`ANY` stand for."""
    work.spend((len(pieces) + 1) * (len(text) + 1))
    may, sure = _through_stars(text, 1), 1
    every = (1 << (len(text) + 1)) - 1
    for piece in pieces:
        if piece.star:
            may = every & ~((may & -may) - 1) if may else 0
            sure = every & ~((sure & -sure) - 1) if sure else 0
            continue
        next_may = next_sure = 0
        slash = not piece.every and not piece.negated and piece.ranges == (("/", "/"),)
        for place, character in enumerate(text):
            named = character in _RUNS or character == ANY
            takes = (not slash or character in _HELD) if named else piece.takes(character)
            if may >> place & 1 and takes:
                next_may |= 1 << (place + 1) | (1 << place if character in _RUNS else 0)
            if sure >> place & 1 and takes and (not named or (character == ANY and piece.every)):
                next_sure |= 1 << (place + 1)
        may, sure = _through_stars(text, next_may), next_sure
    return may, sure


def _through_stars(text: str, places: int) -> int:
    """``places`` with those past each :data:`STAR` there: it may stand for no text."""
    for place, character in enumerate(text):
        if character in _RUNS and places >> place & 1:
            places |= 1 << (place + 1)
    return places


def replaced(
    value: str, pieces: list[Piece], put: Callable[[str], str], every: bool, anchor: str, work: Work
) -> list[str]:
    """``value`` with what ``pieces`` match made ``put`` of it: the first longest match,
    ``every`` one, or one at the start (``anchor`` ``#``) or the end (``%``)."""
    named = bool(MARKS & set(value))
    if anchor and not named:
        text, order = (value[::-1], pieces[::-1]) if anchor == "%" else (value, pieces)
        ends = _ends(text, order, 0, work)
        if not ends:
            return [value]
        cut = ends.bit_length() - 1
        if anchor == "%":
            return [value[: len(value) - cut] + put(value[len(value) - cut :])]
        return [put(value[:cut]) + value[cut:]]
    if named:
        return _replaced_in_names(value, pieces, put, every, anchor, work)
    if not value:
        return ["", put("")] if all(piece.star for piece in pieces) else [""]
    out: list[str] = []
    index = 0
    first = -1 if pieces[0].star else _mask(pieces[0], value, work)
    while index < len(value):
        ends = _ends(value, pieces, index, work) if first >> index & 1 else 0
        end = ends.bit_length() - 1
        if end <= index:
            out.append(value[index])
            index += 1
            continue
        out.append(put(value[index:end]))
        index = end
        if not every:
            break
    return ["".join(out) + value[index:]]


def _replaced_in_names(
    value: str, pieces: list[Piece], put: Callable[[str], str], every: bool, anchor: str, work: Work
) -> list[str]:
    """:func:`replaced` for text that stands for file names. An anchored match is cut as
    :func:`removed` cuts it; another is exact where the pattern holds a ``/``, which no name
    does, or meets none of the text, and else leaves any name."""
    if anchor:
        kept = removed(value, pieces, True, anchor == "%", work)
        made = put("")
        found = [value if each == value else each + made for each in kept]
        return found if anchor == "%" else [value if e == value else made + e for e in kept]
    if COUNT in value and any(piece.star or _mask(piece, string.digits, work) for piece in pieces):
        return [CANNOT]
    if not (STAR in value or ANY in value):  # what the line gives beside what it does not
        apart = re.split(f"([{''.join(_HELD)}])", value)
        ends = [
            replaced(each, pieces, put, every, "", work) if each and each not in _HELD else [each]
            for each in apart
        ]
        return ["".join(each[0] for each in ends)]
    slashes = any(piece.ranges == (("/", "/"),) and not piece.negated for piece in pieces)
    if slashes and len(pieces) == 1:
        return [value.replace("/", put("/"), -1 if every else 1)]
    return [f"{STAR}/{STAR}" if "/" in value + put("") else STAR]


def cased(value: str, rest: str, pieces: list[Piece], work: Work) -> str:
    """bash's ``${X,}``, ``${X,,}``, ``${X^}``, ``${X^^}``, ``${X~}`` and ``${X~~}``."""
    work.spend(len(value) + 1)
    change = {",": str.lower, "^": str.upper, "~": str.swapcase}[rest[0]]
    taken = pieces or [_ANY_PIECE]
    if len([piece for piece in taken if not piece.star]) > 1:
        return value  # the pattern is matched against one character
    mask = -1 if taken[0].star and len(taken) == 1 else _mask(taken[-1], value, work)
    every = rest[1:2] == rest[0]
    return "".join(
        change(character) if mask >> index & 1 and (every or not index) else character
        for index, character in enumerate(value)
    )


def transformed(value: str, letter: str, ansi: Callable[[str], str]) -> list[str] | None:
    """bash's ``${X@U}`` and the like."""
    if letter in ("U", "u", "L"):
        upper = value[:1].upper() + value[1:]
        return [{"U": value.upper(), "u": upper, "L": value.lower()}[letter]]
    if letter in ("Q", "K"):
        return ["'" + value.replace("'", "'\\''") + "'"]
    if letter == "k":
        return [value]
    if letter == "a":
        return [""]
    if letter == "E":
        return [ansi(value)]
    if letter == "P":
        return None if set("\\$`!") & set(value) else [value]
    return None


def modified(value: str, rest: str) -> list[str] | None:
    """zsh's modifiers ``rest`` (``:t:r``, ``:s/a/b/``) of ``value``."""
    while rest:
        found = re.match(r":(g?s(.)(.*?)\2(.*?)(?:\2|$)|[a-zA-Z]\d*)", rest, re.DOTALL)
        if found is None:
            return None
        text = found.group(1)
        if found.group(2):
            count = -1 if text[0] == "g" else 1
            if not found.group(3) or "&" in found.group(4) or "\\" in text:
                return None
            value = value.replace(found.group(3), found.group(4), count)
        else:
            made = _modifier(value, text[0], text[1:])
            if made is None:
                return None
            value = made
        rest = rest[found.end() :]
    return [value]


def _modifier(value: str, letter: str, count: str) -> str | None:
    if letter in "ht" and count:
        parts = value.split("/")
        size = int(count)
        if not size or "" in parts[1:]:
            return None
        return "/".join(parts[-size:] if letter == "t" else parts[: size + (parts[0] == "")]) or "/"
    if count:
        return None
    if letter in "hter":
        return _path_part(value, letter)
    if letter in "lu":
        return value.lower() if letter == "l" else value.upper()
    if letter in "aAP":
        plain = value.startswith("/") and not re.search(r"/(?:\.{0,2})(?:/|$)", value)
        return value if plain else f"{UNKNOWN}/{value}"
    if letter == "Q":
        return unquoted(value)
    if letter in "qx":
        return value if re.fullmatch(r"[\w./:@%+,-]*", value) else None
    return value if letter == "c" else None  # the program of that name, as a path


def _path_part(value: str, letter: str) -> str:
    """zsh's ``:h``, ``:t``, ``:r`` and ``:e``."""
    head, slash, tail = value.rstrip("/").rpartition("/")
    if letter in "ht":
        return tail if letter == "t" else head.rstrip("/") or ("/" if slash else ".")
    stem, dot, end = value.rpartition(".")
    cut = bool(dot) and "/" not in end and bool(stem) and not stem.endswith("/")
    return (stem if cut else value) if letter == "r" else (end if cut else "")


def unquoted(value: str) -> str:
    """``value`` with one level of quotes and backslashes taken out."""
    return re.sub(
        r"'([^']*)'|\"((?:\\.|[^\"\\])*)\"|\\(.)",
        lambda found: (
            found.group(1) or re.sub(r"\\(.)", r"\1", found.group(2) or "") or found.group(3) or ""
        ),
        value,
        flags=re.DOTALL,
    )


def substring(value: str, start: int, length: int | None, shell: str) -> list[str]:
    """``${X:START:LENGTH}``."""
    if start < 0:
        start += len(value)
        if start < 0:
            return ["", value] if shell == "zsh" else [""]
    if start > len(value):
        return [""]
    end = len(value) if length is None else start + length if length >= 0 else len(value) + length
    return [value[start:end]] if end >= start else []
