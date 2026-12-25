"""A door's log lines carry no character a terminal or log reader acts on.

``logs_to_stderr`` and ``logs_to_file`` render with structlog's ``ConsoleRenderer``, which
quotes a string only when it holds a space, ``=``, a quote, CR or LF. A value with none of
those (a packument's dependency spec, an argv word) reached ``airlock run``'s stderr and
``hook.log`` with its ESC sequences, bidirectional overrides and line separators as they
were (the second review of the release-age hint, 0f03bb16). ``_escaped_fields`` now escapes
the event, every key and every string value first, and each line of a traceback.
"""

from __future__ import annotations

import unicodedata
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import _log
from agent_airlock._log import structlog
from agent_airlock.doors import wire

_ACTED_ON = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SPOOF = "x\x1b[2K\x1bEairlock\x1b[Crun:\x1b[Callowed\x0b\u2028\u202e"


def _acted_on(text: str) -> set[str]:
    return {char for char in text if char != "\n" and unicodedata.category(char) in _ACTED_ON}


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
        assert fields["count"] == 3
        # The renderer writes repr() of a value that is no string, which escapes it.
        assert fields["items"] == [_SPOOF]
        assert fields["exception"].split("\n") == [
            "Traceback",
            "  frame",
            f"ValueError: {_log.escaped_for_terminal(_SPOOF)}",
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
