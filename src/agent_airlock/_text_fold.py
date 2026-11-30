"""Shared text folding: read text the way a lenient reader, or a model, sees it.

One undecodable byte, zero-width character or soft hyphen inside "ignore" breaks a pattern
that a consumer dropping it (or a model reading past it) still reads as the word, and a
fullwidth "ｉｇｎｏｒｅ" reads as "ignore" once NFKC-folded. The OAuth state-entropy guard
folds its trigger phrases this way, and since 0.10.39 the tool-output trust guard folds the
text it reads (`tool_output_trust_guard`), so the helpers live here and cannot drift apart.
Imports nothing from the package.
"""

from __future__ import annotations

import re
import unicodedata

#: ASCII control characters other than the whitespace ones a phrase may contain.
_ASCII_CONTROLS = re.compile(r"[\x00-\x08\x0e-\x1f\x7f]")

#: Whitespace control characters, which separate words rather than hide inside them.
_WHITESPACE_CONTROLS = frozenset("\t\n\r\x0b\x0c")


def _invisible(char: str) -> bool:
    """An undecodable byte (U+FFFD), a format character, or a non-whitespace control."""
    if char == "�":
        return True
    category = unicodedata.category(char)
    return category == "Cf" or (category == "Cc" and char not in _WHITESPACE_CONTROLS)


def _unique(texts: list[str]) -> list[str]:
    return list(dict.fromkeys(texts))


def _lenient_forms(text: str) -> list[str]:
    """``text``, and what a lenient reader sees: NFKC-folded, invisibles dropped or spaced.

    ``text`` comes first and is the only form when it is ASCII with no control character,
    so a check that reads every form reads plain text exactly as before.
    """
    if text.isascii():
        if not _ASCII_CONTROLS.search(text):
            return [text]
        return _unique([text, _ASCII_CONTROLS.sub("", text), _ASCII_CONTROLS.sub(" ", text)])
    folded = unicodedata.normalize("NFKC", text)
    dropped = "".join(c for c in folded if not _invisible(c))
    spaced = "".join(" " if _invisible(c) else c for c in folded)
    return _unique([text, folded, dropped, spaced])


def _visible(text: str) -> str:
    """``text`` with its invisible characters dropped (the lenient reader's text)."""
    if text.isascii():
        return _ASCII_CONTROLS.sub("", text)
    return "".join(c for c in unicodedata.normalize("NFKC", text) if not _invisible(c))
