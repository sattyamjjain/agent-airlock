"""Whether a value stays inside one URL path segment (1.3.0, the ``path_segment`` role).

A tool that puts an ID into a REST path (``/rest/api/content/{attachment_id}/download``)
trusts the ID to be one segment. mcp-atlassian's ``confluence_download_attachment`` did,
and a ``../`` in ``attachment_id`` reached other Confluence REST paths
(CVE-2026-152952, https://nvd.nist.gov/vuln/detail/CVE-2026-152952).

:func:`segment_problem` reads a value as written, percent-decoded (a server or a proxy may
decode it, more than once) and NFKC-folded (the fullwidth solidus ``／`` folds to ``/``),
and names the first problem any of those forms has: empty, a ``.`` or ``..`` segment (also
before a ``;`` path parameter, which Tomcat and Jetty drop: ``..;x`` is ``..`` there), a
``/`` or ``\\``, a ``?`` or ``#``, or a control character. A value that is still
percent-encoded after the rounds this reads is refused too, rather than read short.

Imports nothing from the package but :mod:`._url_paths`.
"""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote

from ._url_paths import _DOUBLE_DOT_SEGMENTS, _SINGLE_DOT_SEGMENTS

__all__ = ["segment_problem"]

#: How many times a value is decoded or folded in a row. A value that still changes
#: under percent-decoding after this many steps is refused, never read short.
_ROUNDS = 4

#: Characters that end a URL path segment, or start its query or fragment. Beside ``/``
#: and ``\\``: the division, fraction and big solidus (U+2215, U+2044, U+29F8) and the
#: reverse-solidus look-alikes (U+29F5, U+29F9), and ``¥`` and ``₩``, which Windows'
#: Japanese and Korean code pages read as ``\\`` (best-fit). NFKC does not fold these.
_SEPARATORS = frozenset("/\\\u2215\u2044\u29f8\u29f5\u29f9\u00a5\u20a9")
_MARKS = frozenset("?#")

#: IIS's ``%uXXXX`` escapes, and the overlong UTF-8 spellings of ``.``, ``/`` and ``\\``
#: an older decoder reads (``%c0%ae`` is ``.``).
_IIS_ESCAPE = re.compile(r"%[uU]([0-9a-fA-F]{4})")
#: An overlong UTF-8 sequence, percent-encoded: a lead byte that may start one (2 to 6
#: bytes) and its continuation bytes, read as a lenient decoder reads them.
_OVERLONG = re.compile(
    r"%(c[01])((?:%[89ab][0-9a-f]){1})|%(e0)((?:%[89ab][0-9a-f]){2})"
    r"|%(f0)((?:%[89ab][0-9a-f]){3})|%(f8)((?:%[89ab][0-9a-f]){4})"
    r"|%(fc)((?:%[89ab][0-9a-f]){5})",
    re.IGNORECASE,
)
_OVERLONG_LEADS = {"c0": (1, 0x1F), "c1": (1, 0x1F), "e0": (2, 0x0F), "f0": (3, 0x07)}
_OVERLONG_LEADS.update({"f8": (4, 0x03), "fc": (5, 0x01)})
#: What an overlong sequence may stand for that steps out of a segment.
_OVERLONG_TEXT = {0x2E: ".", 0x2F: "/", 0x5C: "\\"}


def _overlong(match: re.Match[str]) -> str:
    groups = [group for group in match.groups() if group is not None]
    lead = groups[0]
    count, mask = _OVERLONG_LEADS[lead.lower()]
    tails = groups[1].split("%")[1:]
    if len(tails) != count:
        return match.group(0)
    code = int(lead, 16) & mask
    for tail in tails:
        code = (code << 6) | (int(tail, 16) & 0x3F)
    return _OVERLONG_TEXT.get(code, match.group(0))


def _lenient(form: str) -> str:
    """``form`` with IIS ``%uXXXX`` escapes (either case) and overlong UTF-8 sequences
    (2 to 6 bytes) for ``.``, ``/`` and ``\\`` decoded."""
    form = _IIS_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), form)
    return _OVERLONG.sub(_overlong, form)


def _dropped(form: str) -> str:
    """``form`` percent-decoded with bytes that are not UTF-8 dropped, as a lenient decoder
    drops them (``%c0%ae%c0%ae%80`` is ``..`` there)."""
    return unquote(form, errors="ignore")


def _forms(value: str) -> tuple[set[str], bool]:
    """Every form a server could read ``value`` as, and whether it is encoded deeper
    than :data:`_ROUNDS` steps of decoding and folding reach."""
    seen = {value}
    frontier = [value]
    for _ in range(_ROUNDS):
        following: list[str] = []
        for form in frontier:
            for step in (
                unquote(form),
                _dropped(form),
                unicodedata.normalize("NFKC", form),
                _lenient(form),
            ):
                if step not in seen:
                    seen.add(step)
                    following.append(step)
        frontier = following
        if not frontier:
            return seen, False
    return seen, any(
        step not in seen
        for form in frontier
        for step in (
            unquote(form),
            _dropped(form),
            unicodedata.normalize("NFKC", form),
            _lenient(form),
        )
    )


def _problem(form: str) -> str | None:
    if not form:
        return "is empty"
    if _SEPARATORS.intersection(form):
        return "holds a path separator"
    if _MARKS.intersection(form):
        return "holds a query or fragment mark"
    if any(unicodedata.category(char) == "Cc" for char in form):
        return "holds a control character"
    segment = form.split(";", 1)[0].lower()  # `..;x`: a servlet path parameter
    if not segment:
        return "is empty"  # `;x`: Tomcat and Jetty drop the parameter, leaving `//`
    if segment.strip() in _SINGLE_DOT_SEGMENTS or segment.strip() in _DOUBLE_DOT_SEGMENTS:
        return "is a dot segment"  # ` ..`, `..\xa0`: a tool may strip the value first
    return None


def segment_problem(value: str) -> str | None:
    """Why ``value`` is not one URL path segment, or None when it is.

    The reason names the kind of problem, never the value or the character found, so it
    can go back to the model: "is empty", "is a dot segment", "holds a path separator",
    "holds a query or fragment mark", "holds a control character", or "is
    percent-encoded more deeply than the check reads", each with " once decoded or
    folded" when only a decoded or folded form has it.
    """
    as_written = _problem(value)
    if as_written is not None:
        return as_written
    forms, deeper = _forms(value)
    for form in sorted(forms - {value}):
        found = _problem(form)
        if found is not None:
            return f"{found} once decoded or folded"
    if deeper:
        return "is percent-encoded more deeply than the check reads"
    return None
