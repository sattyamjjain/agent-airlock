"""How the skill scan reads a bundled file's text (1.3.11): in parts, in every reading the
patterns run over.

A file is decoded :data:`CHUNK_BYTES` at a time and never held whole. Its text is checked in
windows: a window holds up to :data:`WINDOW` characters of its own after the last
:data:`OVERLAP` characters of the one before, and a match counts in the window it starts in.
A match attempt of every pattern reads at most half of :data:`OVERLAP` characters from where
it starts (:func:`._pattern_words.reach`), so each match is found once, as it is in the
whole text, and every file the scan read whole before (up to ``MAX_FILE_BYTES``) is one
window. A pattern is run only near the places a window holds one of its words
(:func:`._pattern_words.search`).

The patterns run over each reading of the text (:func:`readings`): as the scan read it
before 1.3.11 (a lone carriage return a line break, invisible characters dropped), with
every other control character read as a space, and with every other control character
dropped; each of those with every backslash-newline joined, as a shell joins it; and the
text as it was read before 1.3.11, invisible characters kept. A NUL is dropped first, as
bash and dash drop one. A check that matches any reading counts.
"""

from __future__ import annotations

import codecs
import copy
import functools
import os
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field

from .._text_fold import _invisible
from . import _pattern_words

#: Bytes read from a file at a time.
CHUNK_BYTES = 1 << 20
#: Characters a window holds of its own: more than ``MAX_FILE_BYTES``, so a file of that size
#: is one window.
WINDOW = 1 << 20
#: Characters a window repeats of the one before: twice the widest pattern's longest match,
#: so a pattern's look past its match is inside the window too.
OVERLAP = 1 << 17
#: Bytes of one bundled file the scan reads (1.3.11); a larger file fails its skill. The
#: largest bundled file in the skill and plugin folders of one machine was 206 MB.
MAX_CHECKED_BYTES = 256 * 1024 * 1024
#: Characters of one file's readings the patterns run over, all readings counted: the work
#: the scan spends on one file. A file whose readings come to more fails its skill. Plain
#: text is one reading; a binary file's control bytes make six, and cost about ten times
#: as much a character. Of media only the reading as before counts (``read_stream``'s
#: ``extra_bytes``).
MAX_WORK = 128 * 1024 * 1024

#: Every control character but tab and newline.
_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_CONTINUATION = re.compile(r"\\\r?\n")
_LONE_RETURNS = re.compile(r"\r\n?")


@functools.cache
def _invisible_characters() -> re.Pattern[str]:
    """Every character :func:`agent_airlock._text_fold._invisible` drops, as one class."""
    ranges: list[list[int]] = []
    for code in range(0x110000):
        if 0xD800 <= code <= 0xDFFF or not _invisible(chr(code)):
            continue
        if ranges and ranges[-1][1] == code - 1:
            ranges[-1][1] = code
        else:
            ranges.append([code, code])
    parts = (
        re.escape(chr(low)) + ("" if low == high else "-" + re.escape(chr(high)))
        for low, high in ranges
    )
    return re.compile("[" + "".join(parts) + "]")


def visible(text: str) -> str:
    """:func:`agent_airlock._text_fold._visible` in one substitution: the characters it drops,
    dropped from the NFKC form."""
    if text.isascii():
        return _invisible_characters().sub("", text)
    return _invisible_characters().sub("", unicodedata.normalize("NFKC", text))


#: The readings, as (how other control characters are read, backslash-newlines joined); the
#: reading of the text as before 1.3.11 first.
Key = tuple[str, bool]
KEYS: tuple[Key, ...] = (
    ("before", False),
    ("before", True),
    ("spaced", False),
    ("spaced", True),
    ("dropped", False),
    ("dropped", True),
    ("kept", False),
)


def _form(text: str, mode: str) -> str:
    if mode in ("before", "kept"):
        return _LONE_RETURNS.sub("\n", text) if "\r" in text else text
    if not _CONTROLS.search(text):
        return text
    return _CONTROLS.sub(" " if mode == "spaced" else "", text)


def forms(text: str) -> dict[Key, str]:
    """Each reading of ``text`` by its key in :data:`KEYS` (see the module).

    The NFKC form is worked out once for the text and once with its backslash-newlines
    joined, and each reading made from it: a control character, a space, a carriage return
    and a newline are each a character composition stops at, so reading one as another
    before or after the fold gives the same text, and the reading as before 1.3.11 is the
    text the scan read then. Only a control character dropped between a letter and a mark
    that would compose with it is read uncomposed.
    """
    text = text.replace("\x00", "")
    joined = _CONTINUATION.sub("", text) if "\\\n" in text or "\\\r\n" in text else text
    out: dict[Key, str] = {}
    folds: dict[str, str] = {}
    shown: dict[str, str] = {}
    for mode, join in KEYS:
        if mode == "kept":
            out[(mode, join)] = _form(text, mode)
            continue
        source = joined if join else text
        if source not in folds:
            folds[source] = _nfkc(source)
        form = _form(folds[source], mode)
        if form not in shown:
            shown[form] = _invisible_characters().sub("", form)
        out[(mode, join)] = shown[form]
    return out


def _nfkc(text: str) -> str:
    if text.isascii() or unicodedata.is_normalized("NFKC", text):
        return text
    return unicodedata.normalize("NFKC", text)


def readings(text: str) -> list[str]:
    """Each reading of ``text`` the patterns run over, each once (see the module)."""
    return list(dict.fromkeys(forms(text).values()))


@dataclass
class Window:
    """One window of a reading: a match counts when it starts in ``[lo, hi)`` and, unless
    ``final``, ends before ``len(text)``. ``text[0]`` is character ``base`` of the reading,
    and ``keys`` are the readings it is (:data:`KEYS`)."""

    text: str
    lo: int
    hi: int
    final: bool
    base: int
    keys: frozenset[Key]
    _folded: str | None = field(default=None, repr=False)
    _folded_yet: bool = field(default=False, repr=False)

    @property
    def kept_only(self) -> bool:
        """Whether this is only the reading with invisible characters kept, which the
        names under ``.git`` are read in and the patterns are not."""
        return all(mode == "kept" for mode, _join in self.keys)

    @property
    def as_before(self) -> bool:
        """Whether this window is of the reading as before 1.3.11, backslash-newlines joined
        or not: a match here is not one only a reading with control bytes as spaces or
        dropped found."""
        return any(mode == "before" for mode, _join in self.keys)

    def first(self, pattern: re.Pattern[str]) -> str | None:
        """The first match of ``pattern`` that counts in the window, as text, or None; a
        search of the places that can hold one (:mod:`._pattern_words`)."""
        if not self._folded_yet:
            self._folded, self._folded_yet = _pattern_words.fold(self.text), True
        found = _pattern_words.search(
            pattern, self.text, self._folded, self.lo, self.hi, self.final
        )
        return None if found is None else found.group(0)


#: A check of each window of a reading.
Check = Callable[[Window], None]


@dataclass
class _Stream:
    """One reading of a file, fed in parts and checked in windows."""

    checks: list[Check]
    keys: frozenset[Key] = field(default_factory=lambda: frozenset(KEYS))
    text: str = ""
    start: int = 0
    base: int = 0

    def feed(self, part: str, final: bool) -> None:
        self.text += part
        while len(self.text) - self.start >= WINDOW + OVERLAP:
            high = self.start + WINDOW
            self._check(Window(self.text, self.start, high, False, self.base, self.keys))
            kept = max(0, high - OVERLAP)
            self.base += kept
            self.text = self.text[kept:]
            self.start = high - kept
        if final:
            self._check(Window(self.text, self.start, len(self.text), True, self.base, self.keys))

    def _check(self, window: Window) -> None:
        for check in self.checks:
            check(window)


class NotUtf8(Exception):
    """A file read as strict UTF-8 is not UTF-8."""


@dataclass
class Read:
    """What :func:`read_stream` read: the bytes, at most ``limit + 1`` (more than ``limit``:
    the file is larger), each distinct reading's checks, the reading as before 1.3.11 first,
    and whether the readings came to more than ``work`` characters, the reading stopped
    there."""

    size: int
    checks: list[list[Check]]
    spent: bool = False


#: The readings with control bytes as spaces or dropped, which media reads over its first
#: part only (:func:`read_stream`'s ``extra_bytes``).
_EXTRA_KEYS: tuple[Key, ...] = tuple(key for key in KEYS if key[0] in ("spaced", "dropped"))


def read_stream(
    fd: int,
    make_checks: Callable[[], list[Check]],
    *,
    strict: bool,
    limit: int,
    work: int | None = None,
    extra_bytes: int | None = None,
) -> Read:
    """Feed the text of the open file ``fd``, from where it stands, to each reading's checks.
    ``make_checks`` builds the first reading's; a reading that parts from it gets a copy of
    them as they stand. ``work`` (default :data:`MAX_WORK`) bounds the characters of the
    readings the patterns run over. With ``extra_bytes`` (media, 1.3.11 third review) the
    readings with control bytes as spaces or dropped are read over the first
    ``extra_bytes`` bytes only, each checked as if the file ended there, and only the
    reading as before is charged against ``work``.

    Raises:
        NotUtf8: ``strict`` and the bytes are not UTF-8.
        OSError: The file cannot be read.
    """
    budget = MAX_WORK if work is None else work
    decoder = codecs.getincrementaldecoder("utf-8")("strict" if strict else "replace")
    first = _Stream(make_checks())
    streams: dict[Key, _Stream] = dict.fromkeys(KEYS, first)
    ended: list[_Stream] = []
    held = ""
    size = spent = 0
    while True:
        data = os.read(fd, min(CHUNK_BYTES, limit + 1 - size)) if size <= limit else b""
        size += len(data)
        final = not data
        try:
            text = held + decoder.decode(data, final=final)
        except UnicodeDecodeError as exc:
            raise NotUtf8 from exc
        part, held = _split(text, final)
        spent += _feed(streams, part, final, charge_all=extra_bytes is None)
        if extra_bytes is not None and size >= extra_bytes and not final:
            ended += _end_extra_readings(streams)
        if final or spent > budget:
            distinct = {id(stream): stream for stream in streams.values()}
            if not final:  # what was fed is checked, as if the file ended there
                for stream in distinct.values():
                    stream.feed("", True)
            checks = [stream.checks for stream in (*distinct.values(), *ended)]
            return Read(size, checks, spent > budget)


def _end_extra_readings(streams: dict[Key, _Stream]) -> list[_Stream]:
    """Take the readings with control bytes as spaces or dropped out of ``streams``, and
    return the streams no other reading still shares, each checked as if the file ended
    here; a stream another reading shares goes on as that reading's."""
    gone = {id(streams[key]): streams[key] for key in _EXTRA_KEYS if key in streams}
    for key in _EXTRA_KEYS:
        streams.pop(key, None)
    kept = {id(stream) for stream in streams.values()}
    ended = [stream for ident, stream in gone.items() if ident not in kept]
    for stream in ended:
        stream.feed("", True)
    return ended


def _split(text: str, final: bool) -> tuple[str, str]:
    """``text`` cut after its last line break, and what is held for the next part. A line
    longer than a part is cut before its last character, and further back past a backslash,
    a carriage return or a character that composes with the one before it."""
    if final:
        return text, ""
    cut = text.rfind("\n") + 1
    if cut == 0 and text:
        cut = len(text) - 1
        floor = max(0, cut - 64)
        while cut > floor and (text[cut - 1] in "\\\r" or _joins(text, cut)):
            cut -= 1
    return text[:cut], text[cut:]


def _joins(text: str, cut: int) -> bool:
    """Whether the character at ``cut`` may compose with the one before it under NFKC."""
    return cut < len(text) and (
        unicodedata.combining(text[cut]) > 0 or 0x1160 <= ord(text[cut]) <= 0x11FF
    )


def _feed(streams: dict[Key, _Stream], part: str, final: bool, *, charge_all: bool) -> int:
    """Feed each reading's stream its reading of ``part``, and return the characters fed to
    streams the patterns run over (only to streams of the reading as before unless
    ``charge_all``). Readings that are the same so far share one stream; a reading that
    parts from its stream gets a copy of it as it stands."""
    texts = forms(part)
    spent = 0
    charged = ("before", "spaced", "dropped") if charge_all else ("before",)
    groups: dict[int, list[Key]] = {}
    for key in streams:
        groups.setdefault(id(streams[key]), []).append(key)
    for keys in groups.values():
        stream = streams[keys[0]]
        by_text: dict[str, list[Key]] = {}
        for key in keys:
            by_text.setdefault(texts[key], []).append(key)
        owners = [stream] + [copy.deepcopy(stream) for _ in range(len(by_text) - 1)]
        for (text, members), owner in zip(by_text.items(), owners, strict=True):
            for key in members:
                streams[key] = owner
            owner.keys = frozenset(members)
            owner.feed(text, final)
            if any(mode in charged for mode, _join in members):
                spent += len(text)
    return spent
