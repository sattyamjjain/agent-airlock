"""Where a scan pattern can match, from the words every match of it holds (1.3.11).

:func:`plan` reads a pattern's parse tree once and gives two things: words (ASCII, lower
case) of which every match holds at least one, and how far past its start a match attempt
reads, what its lookaheads read included. :func:`search` then runs the pattern only near the
places where the window's text, case-folded by :func:`fold`, holds one of the words, and
cuts each run off past the last place a match holding such a word can read to. It finds the
match a search of the whole window finds (see :func:`search`); a pattern whose tree this
does not read is searched whole, as is text :func:`fold` cannot keep the length of.
"""

from __future__ import annotations

import functools
import importlib
import re
from dataclasses import dataclass
from typing import Any

#: A width past any the patterns have: a pattern that reads this far is searched whole.
_UNBOUNDED = 1 << 40

try:
    _parser: Any = importlib.import_module("re._parser")
    _ops: Any = importlib.import_module("re._constants")
except ImportError:  # pragma: no cover - every supported Python has both
    _parser = _ops = None


@dataclass(frozen=True)
class Plan:
    """Every match of the pattern holds one of ``words`` (in :func:`fold`'s form), and a
    match attempt reads at most ``reach`` characters from where it starts."""

    words: tuple[str, ...]
    reach: int


@functools.cache
def plan(pattern: re.Pattern[str]) -> Plan | None:
    """The words and reach of ``pattern``, or None when its tree cannot be read so."""
    if _parser is None:
        return None
    try:
        tree = _parser.parse(pattern.pattern, pattern.flags)
        words = _required(list(tree))
        reach = _width(list(tree))
    except Exception:  # noqa: BLE001 - a tree read wrongly is searched whole
        return None
    if not words or reach >= _UNBOUNDED:
        return None
    return Plan(tuple(sorted(words)), reach)


def reach(pattern: re.Pattern[str]) -> int:
    """How far past its start a match attempt of ``pattern`` reads, lookaheads included;
    :data:`_UNBOUNDED` when that cannot be read from its tree."""
    if _parser is None:  # pragma: no cover
        return _UNBOUNDED
    return _width(list(_parser.parse(pattern.pattern, pattern.flags)))


def fold(text: str) -> str | None:
    """``text`` in lower case, with each character that matches an ASCII letter when case is
    ignored (Kelvin sign, long s, dotted and dotless i) read as that letter; None when that
    would change its length, since positions in it must be positions in ``text``."""
    if text.isascii():
        return text.lower()
    if "\u0130" in text:
        text = text.replace("\u0130", "i")
    folded = text.lower()
    if "\u017f" in folded:
        folded = folded.replace("\u017f", "s")
    if "\u0131" in folded:
        folded = folded.replace("\u0131", "i")
    return folded if len(folded) == len(text) else None


def search(
    pattern: re.Pattern[str], text: str, folded: str | None, lo: int, hi: int, final: bool
) -> re.Match[str] | None:
    """The first match of ``pattern`` in ``text`` that starts in ``[lo, hi)`` and, unless
    ``final``, ends before ``len(text)``, as a search from ``lo`` finds it.

    A match holds one of the plan's words at some place ``q``, so it starts no earlier than
    ``q - reach`` and its attempt reads no further than ``q + reach``. The places are
    grouped where those spans meet, and each group is searched from its first place less
    ``reach`` with the text cut off at its last place plus ``reach``. A match the cut text
    gives holds a place of that group or an earlier one, so its attempt read nothing past
    the cut: it is the match the whole text gives at that start, and every match the whole
    text gives there is found. ``folded`` is ``fold(text)``.
    """
    words = plan(pattern)
    if words is None or folded is None:
        return _counting(pattern, text, lo, len(text), hi, final)
    best: re.Match[str] | None = None
    at = lo
    upcoming = {word: folded.find(word, lo) for word in words.words}
    while (place := _next(folded, upcoming, at)) >= 0:
        start = max(lo, place - words.reach)
        if start >= hi or (best is not None and start >= best.start()):
            break
        end = place + words.reach
        while (later := _last(folded, words.words, place + 1, end)) >= 0:
            place, end = later, later + words.reach
        found = _counting(pattern, text, start, min(end, len(text)), hi, final)
        if found is not None and (best is None or found.start() < best.start()):
            best = found
        at = end + 1
    return best


def _counting(
    pattern: re.Pattern[str], text: str, pos: int, endpos: int, hi: int, final: bool
) -> re.Match[str] | None:
    found = pattern.search(text, pos, endpos)
    while found is not None and found.start() < hi:
        if final or found.end() < len(text):
            return found
        found = pattern.search(text, found.start() + 1, endpos)
    return None


def _next(folded: str, upcoming: dict[str, int], at: int) -> int:
    """The first place at or after ``at`` where one of the words starts, or -1;
    ``upcoming`` holds each word's next place found so far, -1 for none, and is moved on."""
    for word, place in upcoming.items():
        if 0 <= place < at:
            upcoming[word] = folded.find(word, at)
    places = [place for place in upcoming.values() if place >= 0]
    return min(places) if places else -1


def _last(folded: str, words: tuple[str, ...], low: int, high: int) -> int:
    """The last place in ``[low, high]`` where one of ``words`` starts, or -1."""
    return max((folded.rfind(word, low, high + len(word)) for word in words), default=-1)


def _op(name: str) -> object:
    return getattr(_ops, name, None)


def _width(items: list[Any]) -> int:
    """The most characters a match attempt of ``items`` reads from where it starts, what
    its lookaheads and position tests read included: an upper bound."""
    return _extent(items)[1]


def _extent(items: list[Any]) -> tuple[int, int]:
    """``(consumed, read)``: the most characters a match of ``items`` consumes, and the most
    an attempt reads from where it starts."""
    consumed = read = 0
    for op, av in items:
        item_consumed, item_read = _item_extent(op, av)
        read = max(read, consumed + item_read)
        consumed += item_consumed
        if read >= _UNBOUNDED:
            return _UNBOUNDED, _UNBOUNDED
    return consumed, read


def _item_extent(op: object, av: Any) -> tuple[int, int]:
    if op in (_op("LITERAL"), _op("NOT_LITERAL"), _op("ANY"), _op("IN"), _op("CATEGORY")):
        return 1, 1
    if op == _op("AT"):
        return 0, 1
    if op == _op("BRANCH"):
        extents = [_extent(list(alternative)) for alternative in av[1]]
        return max(c for c, _ in extents), max(r for _, r in extents)
    if op == _op("SUBPATTERN"):
        return _extent(list(av[3]))
    if op == _op("ATOMIC_GROUP"):
        return _extent(list(av))
    if op in (_op("MAX_REPEAT"), _op("MIN_REPEAT"), _op("POSSESSIVE_REPEAT")):
        _low, high, item = av
        consumed, read = _extent(list(item))
        if high >= _ops.MAXREPEAT:
            return _UNBOUNDED, _UNBOUNDED
        if high == 0:
            return 0, 0
        return min(_UNBOUNDED, high * consumed), min(_UNBOUNDED, (high - 1) * consumed + read)
    if op in (_op("ASSERT"), _op("ASSERT_NOT")):
        direction, item = av
        return 0, (_extent(list(item))[1] if direction == 1 else 0)
    return _UNBOUNDED, _UNBOUNDED


def _required(items: list[Any]) -> frozenset[str] | None:
    """Words of which every match of ``items`` holds one, or None when none is known: the
    most telling of its runs of ASCII literals and of what each of its parts requires."""
    best: frozenset[str] | None = None
    run: list[str] = []

    def weigh(words: frozenset[str] | None) -> None:
        nonlocal best
        if words and (best is None or _rank(words) > _rank(best)):
            best = words

    for op, av in items:
        if op == _op("LITERAL") and av < 0x80:
            run.append(chr(av).lower())
            continue
        if op == _op("AT"):
            continue
        if run:
            weigh(frozenset({"".join(run)}))
            run = []
        weigh(_item_required(op, av))
    if run:
        weigh(frozenset({"".join(run)}))
    return best


def _rank(words: frozenset[str]) -> tuple[int, int]:
    return min(len(word) for word in words), -len(words)


def _item_required(op: object, av: Any) -> frozenset[str] | None:
    if op == _op("BRANCH"):
        found = [_required(list(alternative)) for alternative in av[1]]
        if any(words is None for words in found):
            return None
        return frozenset().union(*(words for words in found if words is not None))
    if op == _op("SUBPATTERN"):
        return _required(list(av[3]))
    if op == _op("ATOMIC_GROUP"):
        return _required(list(av))
    if op in (_op("MAX_REPEAT"), _op("MIN_REPEAT"), _op("POSSESSIVE_REPEAT")):
        low, _high, item = av
        return _required(list(item)) if low >= 1 else None
    return None
