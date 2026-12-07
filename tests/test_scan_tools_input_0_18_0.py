"""``airlock scan-tools`` never passes on input it did not read (0.18.0).

Until 0.18.0 the loader turned "could not parse JSON", "no JSON tool-definition files
found" and "no tool declarations found" into notes, and the command then exited 0,
"Status: PASSED", having checked nothing; a file that was not UTF-8 or was nested too
deeply raised out of the loader instead, and the traceback exited 1, which the GitHub
Action reads as a warning. ``--output sarif`` dropped every loader note.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.cli import scan_tools as cli
from agent_airlock.scan import load_tool_defs
from agent_airlock.scan.loaders import LoaderNote

_TOOL = {
    "name": "read_record",
    "description": "Read a single record by id.",
    "inputSchema": {
        "type": "object",
        "properties": {"id": {"type": "string", "maxLength": 64}},
        "additionalProperties": False,
    },
}
_COMMANDS_ONLY = {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "some-server"]}}}


def _write(path: Path, value: Any) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _sarif(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict[str, Any]]:
    capsys.readouterr()
    code = cli.main([*argv, "--output", "sarif"])
    return code, json.loads(capsys.readouterr().out)["runs"][0]


class TestUnreadableInputFails:
    @pytest.mark.parametrize(
        ("content", "why"),
        [
            (b"{not json", "could not parse JSON (Expecting"),
            (b"\xff\xfe{}", "not UTF-8 text"),
            (b"[" * 100_000 + b"]" * 100_000, "nested too deeply"),
        ],
        ids=["syntax", "not-utf8", "too-deep"],
    )
    def test_a_file_that_cannot_be_parsed_exits_two(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], content: bytes, why: str
    ) -> None:
        bad = tmp_path / "tools.json"
        bad.write_bytes(content)
        loaded = load_tool_defs(bad)
        assert loaded.unreadable == [str(bad)]
        assert any(why in w for w in loaded.warnings)
        assert cli.main([str(bad), "--policy", "permissive"]) == 2
        out = capsys.readouterr().out
        assert "Status: FAILED: 1 input(s) could not be read" in out
        assert "PASSED" not in out

    def test_allow_empty_does_not_excuse_an_unreadable_file(self, tmp_path: Path) -> None:
        bad = tmp_path / "tools.json"
        bad.write_text("{not json", encoding="utf-8")
        assert cli.main([str(bad), "--policy", "permissive", "--allow-empty"]) == 2

    def test_one_bad_file_beside_good_ones_still_fails(self, tmp_path: Path) -> None:
        _write(tmp_path / "good.json", {"tools": [_TOOL]})
        (tmp_path / "broken.json").write_text("{", encoding="utf-8")
        loaded = load_tool_defs(tmp_path)
        assert len(loaded.tools) == 1 and loaded.unreadable == [str(tmp_path / "broken.json")]
        assert cli.main([str(tmp_path), "--policy", "permissive"]) == 2

    def test_a_json_symlink_to_nothing_is_unreadable(self, tmp_path: Path) -> None:
        _write(tmp_path / "good.json", {"tools": [_TOOL]})
        os.symlink(tmp_path / "gone.json", tmp_path / "tools.json")
        loaded = load_tool_defs(tmp_path)
        assert loaded.unreadable == [str(tmp_path / "tools.json")]
        assert cli.main([str(tmp_path), "--policy", "permissive"]) == 2

    @pytest.mark.skipif(
        sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
        reason="directory permissions do not stop root, and Windows has no chmod 000",
    )
    def test_a_directory_that_cannot_be_listed_fails(self, tmp_path: Path) -> None:
        locked = tmp_path / "tools"
        locked.mkdir()
        _write(locked / "tools.json", {"tools": [_TOOL]})
        locked.chmod(0)
        try:
            loaded = load_tool_defs(locked)
            assert loaded.unreadable == [str(locked)] and not loaded.tools
            assert cli.main([str(locked), "--policy", "permissive", "--allow-empty"]) == 2
        finally:
            locked.chmod(0o755)


class TestEmptyInputFails:
    @pytest.mark.parametrize(
        "make",
        [
            lambda d: d,  # an empty directory
            lambda d: _write(d / "mcp.json", _COMMANDS_ONLY),  # commands only
            lambda d: _write(d / "tools.json", []),
            lambda d: _write(d / "tools.json", {"tools": []}),
            lambda d: _write(d / "package.json", {"name": "x", "version": "1.0.0"}),
        ],
        ids=["empty-dir", "commands-only", "empty-list", "empty-tools", "no-tool-shape"],
    )
    def test_no_tool_exits_two_unless_allowed(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], make: Any
    ) -> None:
        path = make(tmp_path)
        loaded = load_tool_defs(path)
        assert not loaded.tools and not loaded.unreadable and loaded.warnings
        assert cli.main([str(path), "--policy", "permissive"]) == 2
        assert "Status: FAILED: no tool declarations found" in capsys.readouterr().out
        assert cli.main([str(path), "--policy", "permissive", "--allow-empty"]) == 0
        assert "Status: PASSED: no tool declarations found" in capsys.readouterr().out

    def test_valid_input_keeps_its_exit_code(self, tmp_path: Path) -> None:
        """A directory with tools and a JSON file holding none is valid input, as before."""
        _write(tmp_path / "tools.json", {"tools": [_TOOL]})
        _write(tmp_path / "package.json", {"name": "x"})
        loaded = load_tool_defs(tmp_path)
        assert len(loaded.tools) == 1 and not loaded.unreadable
        assert any("no tool declarations found" in w for w in loaded.warnings)
        assert cli.main([str(tmp_path), "--policy", "permissive"]) == 0
        assert cli.main([str(tmp_path), "--policy", "strict"]) == 2  # unannotated: destructive

    def test_the_json_report_says_why(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bad = tmp_path / "tools.json"
        bad.write_text("{", encoding="utf-8")
        capsys.readouterr()
        assert cli.main([str(bad), "--output", "json"]) == 2
        data = json.loads(capsys.readouterr().out)
        assert data["exit_code"] == 2 and data["unreadable"] == [str(bad)]
        assert data["tools_scanned"] == 0


class TestSarifCarriesTheLoaderNotes:
    def test_an_unreadable_file_is_an_unsuccessful_run(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bad = tmp_path / "tools.json"
        bad.write_bytes(b"\xff\xfe{}")
        code, run = _sarif(capsys, str(bad))
        assert code == 2
        assert run["results"] == [] and run["properties"]["toolsScanned"] == 0
        (invocation,) = run["invocations"]
        assert invocation["executionSuccessful"] is False
        (note,) = invocation["toolExecutionNotifications"]
        assert note["level"] == "error"
        assert "not UTF-8 text" in note["message"]["text"]
        uri = note["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri == str(bad)

    def test_an_empty_path_completes_and_says_so(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        config = _write(tmp_path / "mcp.json", _COMMANDS_ONLY)
        code, run = _sarif(capsys, str(config))
        assert code == 2
        (invocation,) = run["invocations"]
        assert invocation["executionSuccessful"] is True
        (note,) = invocation["toolExecutionNotifications"]
        assert note["level"] == "warning" and "no tool declarations" in note["message"]["text"]
        assert run["properties"]["toolsScanned"] == 0

    def test_every_loader_warning_is_a_notification(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _write(tmp_path / "mcp.json", {"mcpServers": {"db": {"tools": [_TOOL]}}})
        _write(tmp_path / "package.json", {"name": "x"})
        code, run = _sarif(capsys, str(tmp_path), "--policy", "permissive", "--trust-server", "dbx")
        assert code == 0  # valid input: the notes do not change the outcome
        texts = [n["message"]["text"] for n in run["invocations"][0]["toolExecutionNotifications"]]
        assert any("package.json: no tool declarations found" in t for t in texts)
        assert "--trust-server dbx: no mcpServers entry of that name" in texts
        assert run["invocations"][0]["executionSuccessful"] is True
        assert run["properties"]["toolsScanned"] == 1

    def test_a_warning_appended_directly_is_not_dropped(self, tmp_path: Path) -> None:
        loaded = load_tool_defs(_write(tmp_path / "tools.json", {"tools": [_TOOL]}))
        loaded.warnings.append("added by a caller")
        assert loaded.all_notes()[-1] == LoaderNote("added by a caller")
        loaded.note("noted", path="x.json", unreadable=True)
        assert [n.message for n in loaded.all_notes()] == ["noted", "added by a caller"]
        assert loaded.unreadable == ["x.json"]

    def test_valid_input_reports_a_successful_run(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, run = _sarif(
            capsys, str(_write(tmp_path / "t.json", {"tools": [_TOOL]})), "--policy", "permissive"
        )
        assert code == 0 and run["results"] == []
        assert run["invocations"] == [{"executionSuccessful": True}]
        assert run["properties"] == {"policy": "permissive", "toolsScanned": 1}


class TestTheFlag:
    def test_help_documents_allow_empty(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit):
            cli.main(["--help"])
        assert "--allow-empty" in capsys.readouterr().out
