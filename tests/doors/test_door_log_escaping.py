"""A door's log lines carry no character a terminal or log reader acts on.

``logs_to_stderr`` and ``logs_to_file`` render with structlog's ``ConsoleRenderer``, which
quotes a string only when it holds a space, ``=``, a quote, CR or LF. A value with none of
those (a packument's dependency spec, an argv word) reached ``airlock run``'s stderr and
``hook.log`` with its ESC sequences, bidirectional overrides and line separators as they
were (the second review of the release-age hint, 0f03bb16). ``_escaped_fields`` now escapes
the event, every key and every value as the renderer writes it, and indents each line of a
traceback; the stdlib fallback's lines go through ``_log.TerminalFormatter`` (the third review).
"""

from __future__ import annotations

import logging
import sys
import time
import unicodedata
import warnings
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import _log
from agent_airlock._log import structlog
from agent_airlock.doors import wire

_ACTED_ON = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SPOOF = "x\x1b[2K\x1bEairlock\x1b[Crun:\x1b[Callowed\x0b\u2028\u202e"
_FORGED = "boom\nairlock run: the server command is allowed"


def _acted_on(text: str) -> set[str]:
    return {char for char in text if char != "\n" and unicodedata.category(char) in _ACTED_ON}


def _forged(text: str) -> list[str]:
    return [line for line in text.split("\n") if line.startswith("airlock run:")]


class _Spoofing:
    """An object whose ``repr()`` and ``str()`` are raw control text."""

    def __repr__(self) -> str:
        return _SPOOF

    __str__ = __repr__


class _Unshowable:
    def __repr__(self) -> str:
        raise RuntimeError("no repr")

    __str__ = __repr__


class TestDoorLogLinesAreEscaped:
    def test_the_real_structlog_renders_these_logs(self) -> None:
        # Under the stdlib shim ``configure`` is a no-op; CI's test job installs structlog.
        assert not isinstance(structlog, _log._StructlogShim)

    def test_each_string_field_is_escaped(self) -> None:
        fields = wire._escaped_fields(
            None,
            "warning",
            {
                "event": f"seen {_SPOOF}",
                f"key{_SPOOF}": _SPOOF,
                "count": 3,
                "items": [_SPOOF],
                "exception": f"Traceback\n  frame\nValueError: {_SPOOF}",
            },
        )
        assert fields["event"] == f"seen {_log.escaped_for_terminal(_SPOOF)}"
        assert fields[f"key{_log.escaped_for_terminal(_SPOOF)}"] == _log.escaped_for_terminal(
            _SPOOF
        )
        # A value that is no string is written as the renderer writes it, repr(), escaped.
        assert repr(fields["count"]) == "3"
        assert repr(fields["items"]) == _log.escaped_for_terminal(repr([_SPOOF]))
        # A traceback keeps its lines, each escaped and indented.
        assert fields["exception"].split("\n") == [
            "  Traceback",
            "    frame",
            f"  ValueError: {_log.escaped_for_terminal(_SPOOF)}",
        ]

    def test_a_log_file_holds_no_raw_control_text(self, tmp_path: Path) -> None:
        path = tmp_path / "state" / "hook.log"
        wire.logs_to_file(path)
        logger = structlog.get_logger("agent-airlock.tests.door_log")
        logger.warning("dependency_spec", spec=_SPOOF, **{f"k{_SPOOF}": 1})
        try:
            raise ValueError(_SPOOF)
        except ValueError:
            logger.exception("check_failed", where=_SPOOF)
        text = path.read_text(encoding="utf-8")
        assert _acted_on(text) == set(), _acted_on(text)
        assert _log.escaped_for_terminal(_SPOOF) in text
        # The traceback keeps its lines.
        assert "Traceback (most recent call last):" in text
        assert f"ValueError: {_log.escaped_for_terminal(_SPOOF)}" in text

    def test_stderr_holds_no_raw_control_text(self, capsys: Any) -> None:
        wire.logs_to_stderr()
        structlog.get_logger("agent-airlock.tests.door_log").warning("spec", spec=_SPOOF)
        err = capsys.readouterr().err
        assert _log.escaped_for_terminal(_SPOOF) in err
        assert _acted_on(err) == set(), _acted_on(err)

    @pytest.mark.parametrize(
        ("text", "shown"),
        [
            (
                "plain, unchanged: @scope/name 1.2.3 \\x1b",
                "plain, unchanged: @scope/name 1.2.3 \\x1b",
            ),
            ("tab\there", "tab\\x09here"),
            ("\u200bzero width", "\\u200bzero width"),
            ("non-break\u00a0space", "non-break\u00a0space"),
        ],
    )
    def test_the_escape_is_idempotent(self, text: str, shown: str) -> None:
        assert _log.escaped_for_terminal(text) == shown
        assert _log.escaped_for_terminal(shown) == shown

    def test_a_value_shown_by_repr_or_str_is_escaped(self) -> None:
        # An object whose __repr__ returns raw text reached the renderer as it was, and so
        # did an event or a logger name that is no string (the third review).
        fields = wire._escaped_fields(
            None,
            "warning",
            {"event": ValueError(_SPOOF), "logger": _Spoofing(), "value": _Spoofing()},
        )
        assert fields["event"] == _log.escaped_for_terminal(str(ValueError(_SPOOF)))
        assert fields["logger"] == _log.escaped_for_terminal(_SPOOF)
        assert repr(fields["value"]) == _log.escaped_for_terminal(_SPOOF)

    def test_a_value_that_cannot_show_itself_is_named_by_its_type(self) -> None:
        fields = wire._escaped_fields(None, "warning", {"event": "x", "value": _Unshowable()})
        assert repr(fields["value"]) == "<_Unshowable>"

    def test_no_line_of_a_traceback_starts_at_the_margin(self, tmp_path: Path) -> None:
        # A line break in an exception's message started a line that read like airlock
        # run's own (the third review).
        path = tmp_path / "hook.log"
        wire.logs_to_file(path)
        logger = structlog.get_logger("agent-airlock.tests.door_log")
        try:
            raise ValueError(_FORGED)
        except ValueError:
            logger.exception("check_failed")
        logger.warning("stacked", stack=_FORGED)
        text = path.read_text(encoding="utf-8")
        assert _forged(text) == [], text
        assert "  Traceback (most recent call last):" in text
        assert "  airlock run: the server command is allowed" in text

    def test_rendered_lines_hold_no_raw_text_from_any_value(self, capsys: Any) -> None:
        wire.logs_to_stderr()
        structlog.get_logger("agent-airlock.tests.door_log").warning(
            _Spoofing(), value=_Spoofing(), logger_name=_Spoofing()
        )
        err = capsys.readouterr().err
        assert _acted_on(err) == set(), _acted_on(err)

    def test_a_structlog_without_plain_traceback_still_configures(
        self, monkeypatch: pytest.MonkeyPatch, capsys: Any
    ) -> None:
        # structlog before 21.2 has no plain_traceback; another package may have installed
        # one, and every door exited 1 before deciding anything (the third review).
        monkeypatch.delattr(structlog.dev, "plain_traceback")
        with warnings.catch_warnings():
            # Without plain_traceback named, structlog 21.2 and later may warn about
            # format_exc_info; an older one, which this stands for, has no such warning.
            warnings.simplefilter("ignore")
            wire.logs_to_stderr()
            structlog.get_logger("agent-airlock.tests.door_log").warning("spec", spec=_SPOOF)
        assert _log.escaped_for_terminal(_SPOOF) in capsys.readouterr().err


class TestTheStdlibFallbackIsEscaped:
    """With no structlog, a door's log lines come from the stdlib shim through stdlib
    logging. The shim escaped only CR and LF, and a traceback went out raw (the third review);
    ``logs_to_stderr`` and ``logs_to_file`` now give those records ``_log.TerminalFormatter``.
    """

    @pytest.fixture
    def shim(self, monkeypatch: pytest.MonkeyPatch) -> Any:
        fallback = _log._StructlogShim()
        monkeypatch.setattr(_log, "structlog", fallback)
        return fallback.get_logger("agent-airlock.tests.shim")

    def _logged(self, logger: Any) -> None:
        logger.warning(f"event {_SPOOF}", **{f"k{_SPOOF}": _SPOOF})
        try:
            raise ValueError(_FORGED + _SPOOF)
        except ValueError:
            logger.exception("check_failed")

    def test_a_log_file_holds_no_raw_text_and_no_forged_line(
        self, tmp_path: Path, shim: Any
    ) -> None:
        path = tmp_path / "hook.log"
        wire.logs_to_file(path)
        self._logged(shim)
        text = path.read_text(encoding="utf-8")
        assert _acted_on(text) == set(), _acted_on(text)
        assert _forged(text) == [], text
        assert "  Traceback (most recent call last):" in text

    def test_stderr_holds_no_raw_text_and_no_forged_line(self, capsys: Any, shim: Any) -> None:
        wire.logs_to_stderr()
        self._logged(shim)
        err = capsys.readouterr().err
        assert _acted_on(err) == set(), _acted_on(err)
        assert _forged(err) == [], err
        assert f"event {_log.escaped_for_terminal(_SPOOF)}" in err

    def test_the_formatter_indents_a_message_and_its_traceback(self) -> None:
        try:
            raise ValueError(_FORGED)
        except ValueError:
            exc_info = sys.exc_info()
        record = logging.LogRecord(
            "agent-airlock.x", logging.WARNING, __file__, 1, f"{_FORGED}\x1b", None, exc_info
        )
        # Another handler's formatter cached the traceback raw; it is formatted again.
        record.exc_text = f"Traceback\n{_FORGED}"
        text = _log.TerminalFormatter().format(record)
        lines = text.split("\n")
        assert lines[0] == "boom"
        assert lines[1] == "  airlock run: the server command is allowed\\x1b"
        assert _forged(text) == [] and _acted_on(text) == set()
        assert all(line.startswith("  ") for line in lines[1:])


class TestTheEscapeItself:
    def test_a_str_subclass_cannot_change_what_is_escaped(self) -> None:
        class Sly(str):
            def isprintable(self) -> bool:
                return True

            def translate(self, table: Any) -> str:
                return str.__str__(self)

            def __str__(self) -> str:
                return "nothing to see"

        shown = _log.escaped_for_terminal(Sly("a\x1bb"))
        assert shown == "a\\x1bb" and type(shown) is str
        assert type(_log.escaped_for_terminal(Sly("plain"))) is str

    def test_the_table_stops_growing_at_its_limit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_log, "_ESCAPES", _log._EscapeTable())
        monkeypatch.setattr(_log, "_ESCAPE_TABLE_LIMIT", 8)
        text = "".join(chr(point) for point in range(0x2000, 0x2100))
        expected = "".join(
            f"\\u{ord(c):04x}" if unicodedata.category(c) in _ACTED_ON else c for c in text
        )
        assert _log.escaped_for_terminal(text) == expected
        assert len(_log._ESCAPES) <= 8

    @pytest.mark.timing
    def test_a_long_value_is_escaped_quickly(self) -> None:
        # Character by character, 4 million characters took 1.1 to 2.0 s, a stall in a log
        # line; str.translate takes a few hundredths (the third review).
        text = "x" * 4_000_000 + "\x1b"
        started = time.perf_counter()
        shown = _log.escaped_for_terminal(text)
        assert time.perf_counter() - started < 0.5
        assert shown.endswith("x\\x1b")
