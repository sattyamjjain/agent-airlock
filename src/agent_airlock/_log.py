"""Zero-dependency logging shim (v0.8.59+).

The airlock core is Pydantic-only: ``structlog`` is an optional ``[logging]``
extra, **not** a core runtime dependency. Every internal module logs through the
single name this module exports — ``from ._log import structlog`` — so the choice
of real dependency vs. fallback is made in exactly one place:

* When ``structlog`` is installed (the default for ``[dev]`` / ``[logging]`` /
  ``[all]`` installs, and every CI job that installs an extra), the ``structlog``
  exported here **is** the real module. Behaviour and structured-JSON output are
  byte-for-byte unchanged — the shim adds nothing to that path.
* On a bare ``pip install agent-airlock`` (Pydantic only), ``structlog`` here is
  a tiny stdlib-``logging``-backed fallback that accepts structlog's
  keyword-event call form. Log records still emit; they are plain-formatted
  rather than structured JSON.

The fallback deliberately covers only the API surface the library actually uses:
``get_logger`` (the ``logger = structlog.get_logger(...)`` sites across the
package) plus the ``configure`` / ``make_filtering_bound_logger`` /
``PrintLoggerFactory`` / ``processors`` / ``dev`` names touched by the four CLI
benchmark entrypoints. Install the real dependency for structured output::

    pip install "agent-airlock[logging]"
"""

from __future__ import annotations

import logging
import unicodedata
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

__all__ = ["TerminalFormatter", "escaped_for_terminal", "indented_lines", "structlog"]

#: Characters a terminal or log reader may act on rather than show: controls (ESC, CR, LF,
#: ...), format characters (bidirectional overrides), line and paragraph separators, and
#: lone surrogates, which a strict UTF-8 stream cannot write.
UNPRINTED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


#: Code points the escape table keeps: past this many, a character is worked out on each
#: use, so a value holding every code point cannot grow the table without bound.
_ESCAPE_TABLE_LIMIT = 65_536


class _EscapeTable(dict[int, "int | str"]):
    """``str.translate``'s table for ``escaped_for_terminal``, filled as characters are met:
    a code point maps to its escape, or to itself."""

    def __missing__(self, point: int) -> int | str:
        if unicodedata.category(chr(point)) not in UNPRINTED_CATEGORIES:
            value: int | str = point
        elif point < 0x100:
            value = f"\\x{point:02x}"
        elif point < 0x10000:
            value = f"\\u{point:04x}"
        else:
            value = f"\\U{point:08x}"
        if len(self) < _ESCAPE_TABLE_LIMIT:
            self[point] = value
        return value


_ESCAPES = _EscapeTable()


def escaped_for_terminal(text: str) -> str:
    """``text`` with every character in ``UNPRINTED_CATEGORIES`` written as a Python escape
    (``\\x1b``, ``\\u202e``). Idempotent: a backslash is shown as it is. ``str``'s own
    methods are called, so a subclass cannot change what is escaped, and the answer is a
    plain ``str``."""
    if str.isprintable(text):  # none of those categories is printable
        return str.__str__(text)
    return str.translate(text, _ESCAPES)


#: What starts each line ``indented_lines`` writes: no line of a traceback or a warning
#: starts at the left margin, where ``airlock run`` writes its own lines.
LINE_INDENT = "  "


def indented_lines(text: str, *, first: bool = True) -> str:
    """``text`` escaped line by line with ``escaped_for_terminal``, each line indented by
    ``LINE_INDENT`` (the first one too unless ``first`` is False), so a line break inside it
    starts no line a reader could take for one of Airlock's own. Only ``\\n`` breaks a line;
    an empty line stays empty."""
    lines = str.split(text, "\n")
    return "\n".join(
        ""
        if not line
        else escaped_for_terminal(line)
        if index == 0 and not first
        else LINE_INDENT + escaped_for_terminal(line)
        for index, line in enumerate(lines)
    )


class TerminalFormatter(logging.Formatter):
    """A stdlib ``Formatter`` for log lines a terminal or a log file shows: the message
    escaped (its later lines, a warning's source line for one, indented), and a traceback or
    stack escaped and indented line by line (``indented_lines``). The traceback is formatted
    here on every call, never read from a record's cached ``exc_text``, which another
    formatter may have written raw."""

    def format(self, record: logging.LogRecord) -> str:
        record.message = record.getMessage()
        if self.usesTime():
            record.asctime = self.formatTime(record, self.datefmt)
        text = indented_lines(self.formatMessage(record), first=False)
        if record.exc_info:
            text += "\n" + indented_lines(self.formatException(record.exc_info))
        elif record.exc_text:
            text += "\n" + indented_lines(record.exc_text)
        if record.stack_info:
            text += "\n" + indented_lines(self.formatStack(record.stack_info))
        return text


def _noop(*_args: Any, **_kwargs: Any) -> None:
    """Accept and ignore any arguments — a stand-in for a structlog processor."""
    return None


class _ShimBoundLogger:
    """stdlib-``logging``-backed stand-in for a structlog bound logger.

    structlog callers pass a positional ``event`` string plus arbitrary keyword
    context (``logger.info("blocked", tool=name, reason=why)``). stdlib
    ``logging`` rejects unknown keyword arguments, so the context is folded into
    the message here — that formatting difference is the one genuine
    incompatibility between the fallback and the real dependency.
    """

    __slots__ = ("_log",)

    def __init__(self, name: str) -> None:
        self._log = logging.getLogger(name)

    @staticmethod
    def _render(event: object, context: dict[str, Any]) -> str:
        # A CR or LF anywhere in the line could start a forged log line, so the whole line is
        # escaped last. Values are rendered with repr(), which already escapes them; the event
        # and the keys are not, and escaping the finished line is what CodeQL's
        # py/log-injection query recognises as a sanitiser (alert 141). Every other character
        # a terminal acts on (ESC, a bidirectional override, U+2028) is escaped after that.
        line = str(event)
        if context:
            line += " " + " ".join(f"{key}={value!r}" for key, value in context.items())
        return escaped_for_terminal(line.replace("\r", "\\r").replace("\n", "\\n"))

    def debug(self, event: object = "", **context: Any) -> None:
        self._log.debug(self._render(event, context))

    def info(self, event: object = "", **context: Any) -> None:
        self._log.info(self._render(event, context))

    def warning(self, event: object = "", **context: Any) -> None:
        self._log.warning(self._render(event, context))

    def error(self, event: object = "", **context: Any) -> None:
        self._log.error(self._render(event, context))

    def critical(self, event: object = "", **context: Any) -> None:
        self._log.critical(self._render(event, context))

    def exception(self, event: object = "", **context: Any) -> None:
        self._log.error(self._render(event, context), exc_info=True)

    def bind(self, **_context: Any) -> _ShimBoundLogger:
        # structlog.bind() returns a new bound logger; the fallback drops the
        # context (stdlib logging has no equivalent) and returns itself.
        return self


class _StructlogShim:
    """Module-shaped fallback exposing the structlog names the library uses."""

    @staticmethod
    def get_logger(name: str = "agent-airlock", *_args: Any, **_kwargs: Any) -> _ShimBoundLogger:
        return _ShimBoundLogger(name)

    @staticmethod
    def configure(*_args: Any, **_kwargs: Any) -> None:
        return None

    @staticmethod
    def make_filtering_bound_logger(*_args: Any, **_kwargs: Any) -> type[_ShimBoundLogger]:
        return _ShimBoundLogger

    @staticmethod
    def PrintLoggerFactory(*_args: Any, **_kwargs: Any) -> None:
        return None

    # ``configure`` is a no-op in the fallback, so these processor names only
    # need to exist and be callable; the CLI benches pass them into a config
    # that is discarded.
    processors = SimpleNamespace(add_log_level=_noop, TimeStamper=_noop, format_exc_info=_noop)
    dev = SimpleNamespace(ConsoleRenderer=_noop, plain_traceback=_noop)


if TYPE_CHECKING:
    import structlog
else:
    try:
        import structlog
    except ModuleNotFoundError:  # pragma: no cover - exercised only in the bare-install CI job
        structlog = _StructlogShim()
