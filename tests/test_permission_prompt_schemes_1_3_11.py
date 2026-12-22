"""1.3.11: ``airlock permission-prompt`` and a string holding ``://`` it cannot place.

Claude Code's permission request names no working directory, so the server reads a relative
path under its own (1.3.10), the directory Claude Code usually starts it in. Since 1.3.10 a
string holding ``://`` is a path when the text before its first ``/`` names a directory or a
link where the tool opens it (``xy://creds`` opens ``xy:/creds`` beside a link ``xy:``), and
a URL when it names none. Read in the server's own directory, that reading follows the
server, not the tool: started anywhere else, ``{"document": "xy://creds"}`` was admitted.

So the server refuses such a string, at every place the filesystem step would read it as a
path if its first part were there, when that first part is shaped like a URL scheme, is no
known URL scheme, and names nothing in the server's directory. Where it names an entry
there, the 1.3.10 reading applies. Known schemes (``https``, ``s3``, ``file``...) keep their
1.3.10 verdicts, and so does every other door, which reads under the directory its host
names.
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.mcp.permission_prompt import _screened, decide

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no ':' in a Windows name")

_DENY = [".env", "*.pem"]


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    """The session's directory: ``xy:`` and ``link`` are links out of it, ``de:`` a
    directory in it holding a denied ``.env``, ``zz:`` a directory in it holding a note,
    ``sub`` a plain directory in it, and ``outside`` and ``elsewhere`` lie beside it."""
    ws = (tmp_path / "ws").resolve()
    outside = (tmp_path / "outside").resolve()
    (ws / "de:").mkdir(parents=True)
    (ws / "zz:").mkdir()
    (ws / "sub").mkdir()
    outside.mkdir()
    (tmp_path / "elsewhere").mkdir()
    (outside / "creds").write_text("s\n")
    (ws / "de:" / ".env").write_text("e\n")
    (ws / "zz:" / "notes.txt").write_text("n\n")
    (ws / "docs").mkdir()
    (ws / "docs" / "a.txt").write_text("a\n")
    os.symlink(outside, ws / "xy:")
    os.symlink(outside, ws / "link")
    return ws


def _engine(tmp_path: Path, ws: Path, *, paths: bool = True) -> DecisionEngine:
    fs = FilesystemPolicy(allowed_roots=[ws], deny_patterns=_DENY) if paths else None
    return DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(filesystem_policy=fs, audit_log_path=tmp_path / "audit.jsonl"),
        state_dir=tmp_path / "state",
    )


def _answer(engine: DecisionEngine, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    policy = SecurityPolicy(allowed_tools=["*"])
    return asyncio.run(decide(policy, tool, arguments, "toolu_1", engine=engine))


def _behavior(engine: DecisionEngine, tool: str, arguments: dict[str, Any]) -> str:
    return str(_answer(engine, tool, arguments)["behavior"])


#: The rule the server's new refusal names, as ``_screened`` reports it.
_NEW_RULE = "screen:door_unknown_scheme"


def _why(engine: DecisionEngine, tool: str, arguments: dict[str, Any]) -> str:
    """What decided the request, as the server logs it (``screen:<rule>``)."""
    return _screened(engine, tool, arguments, "toolu_1", None)[1]


#: Calls the server admitted when it ran outside the session's directory.
_UNPLACED = [
    ("mcp__fs__get", {"document": "xy://creds"}),
    ("mcp__fs__get", {"document": "de://.env"}),
    ("mcp__fs__get", {"document": " xy://creds"}),
    ("mcp__fs__get", {"document": "\ufeffxy://creds"}),
    ("mcp__fs__get", {"document": "XY://creds"}),
    ("mcp__fs__list", {"documents": ["xy://creds"]}),
]


class TestAStringTheServerCannotPlace:
    @pytest.mark.parametrize(("tool", "arguments"), _UNPLACED)
    def test_is_refused_from_another_directory(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch, tool: str,
        arguments: dict[str, Any],
    ) -> None:  # fmt: skip
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(tmp_path / "elsewhere")
        assert _behavior(engine, tool, arguments) == "deny"
        assert _why(engine, tool, arguments) == _NEW_RULE

    @pytest.mark.parametrize(
        ("tool", "arguments"),
        [
            ("mcp__fs__get", {"path": "xy://creds"}),
            ("mcp__fs__get", {"options": {"path": "xy://creds"}}),
            ("mcp__fs__get", {"document": "xy://creds"}),
            ("mcp__fs__get", {"document": "de://.env"}),
            ("Read", {"file_path": "xy://creds"}),
            ("Write", {"file_path": "xy://new.txt", "content": "x"}),
        ],
    )
    def test_is_refused_from_a_directory_inside_the_roots(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch, tool: str,
        arguments: dict[str, Any],
    ) -> None:  # fmt: skip
        # read under ws/sub, where nothing is named xy:, each lands inside the roots
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(ws / "sub")
        assert _behavior(engine, tool, arguments) == "deny"
        assert _why(engine, tool, arguments) == _NEW_RULE

    def test_the_refusal_says_to_send_an_absolute_path(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(tmp_path / "elsewhere")
        answer = _answer(engine, "mcp__fs__get", {"document": "xy://creds"})
        message = answer["message"]
        assert _why(engine, "mcp__fs__get", {"document": "xy://creds"}) == _NEW_RULE
        assert message.startswith("AIRLOCK_BLOCK: 'mcp__fs__get'")
        assert "absolute path" in message
        assert "xy" not in message  # the value is not repeated to the model

    def test_an_unknown_scheme_naming_nothing_beside_the_server_is_refused(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # the server cannot tell it from xy://creds: the tool may open it as a path
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(ws)
        assert _behavior(engine, "mcp__fs__get", {"document": "qq://creds"}) == "deny"


class TestWhatKeepsItsVerdict:
    @pytest.mark.parametrize(
        "arguments",
        [
            {"document": "xy://creds"},
            {"document": "de://.env"},
            {"path": "xy://creds"},
            {"document": "link/creds"},
        ],
    )
    def test_a_string_the_servers_directory_places_is_read_there(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch, arguments: dict[str, Any]
    ) -> None:
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(ws)
        assert _behavior(engine, "mcp__fs__get", arguments) == "deny"
        assert _why(engine, "mcp__fs__get", arguments) != _NEW_RULE  # the path check's own

    def test_an_entry_the_servers_directory_holds_inside_the_roots_is_admitted(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(ws)
        assert _behavior(engine, "mcp__fs__get", {"document": "zz://notes.txt"}) == "allow"

    @pytest.mark.parametrize(
        "arguments",
        [
            {"document": "https://example.com/a.json"},
            {"document": "HTTPS://example.com/a.json"},
            {"document": "s3://bucket/key.json"},
            {"document": "postgres://db.example.com/app"},
            {"url": "https://example.com/a"},
            {"document": "see xy://creds in the notes"},
            {"document": "a sentence with no path"},
            {"options": {"note": "xy://creds"}},
            {"document": "docs/a.txt"},
        ],
    )
    @pytest.mark.parametrize("where", ["ws", "sub", "elsewhere"])
    def test_ordinary_values_keep_their_verdict(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch,
        arguments: dict[str, Any], where: str,
    ) -> None:  # fmt: skip
        directory = {"ws": ws, "sub": ws / "sub", "elsewhere": tmp_path / "elsewhere"}[where]
        monkeypatch.chdir(directory)
        engine = _engine(tmp_path, ws)
        expected = "allow"
        if arguments == {"document": "docs/a.txt"} and where == "elsewhere":
            expected = "deny"  # read under elsewhere, outside the roots, as in 1.3.10
        assert _behavior(engine, "mcp__fs__get", arguments) == expected

    @pytest.mark.parametrize("where", ["ws", "sub"])
    def test_a_known_scheme_under_a_path_name_is_read_as_before(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch, where: str
    ) -> None:
        # 1.3.10 reads it as a relative path under the server's directory: inside the roots
        monkeypatch.chdir(ws if where == "ws" else ws / "sub")
        engine = _engine(tmp_path, ws)
        assert _behavior(engine, "mcp__fs__read", {"path": "https://example.com/a"}) == "allow"
        assert _behavior(engine, "mcp__fs__list", {"documents": ["s3://b/k.json"]}) == "allow"
        # a file: URI is read as the path it names, and refused for that path
        why = _why(engine, "mcp__fs__get", {"document": "file:///etc/passwd"})
        assert why.startswith("screen:") and why != _NEW_RULE

    def test_absolute_paths_keep_their_verdict(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path / "elsewhere")
        engine = _engine(tmp_path, ws)
        inside = str(ws / "docs" / "a.txt")
        assert _behavior(engine, "Read", {"file_path": inside}) == "allow"
        assert _behavior(engine, "Read", {"file_path": str(ws / "xy:" / "creds")}) == "deny"
        assert _behavior(engine, "Read", {"file_path": "/etc/passwd"}) == "deny"

    def test_commands_and_free_text_are_not_paths(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path / "elsewhere")
        engine = _engine(tmp_path, ws)
        assert _behavior(engine, "Bash", {"command": "cat xy://creds"}) == "allow"
        assert _behavior(engine, "WebFetch", {"url": "https://example.com", "prompt": "x"}) == (
            "allow"
        )
        write = {"file_path": str(ws / "n.txt"), "content": "xy://creds"}
        assert _behavior(engine, "Write", write) == "allow"

    def test_with_no_path_policy_nothing_is_read_as_a_path(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path / "elsewhere")
        engine = _engine(tmp_path, ws, paths=False)
        assert _behavior(engine, "mcp__fs__get", {"document": "xy://creds"}) == "allow"

    def test_deciding_by_name_is_unchanged(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path / "elsewhere")
        policy = SecurityPolicy(allowed_tools=["*"])
        answer = asyncio.run(decide(policy, "mcp__fs__get", {"document": "xy://creds"}, "t1"))
        assert answer["behavior"] == "allow"

    def test_a_hook_that_names_its_directory_reads_there(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # the hook's own cwd is where the tool opens it: 1.3.10's reading, unchanged
        monkeypatch.chdir(tmp_path / "elsewhere")
        engine = _engine(tmp_path, ws)

        def hook(document: str, cwd: Path) -> int:
            payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__fs__get",
                "tool_input": {"document": document},
                "tool_use_id": "toolu_1",
                "session_id": "s",
                "cwd": str(cwd),
            }
            return decide_hook(engine, HOSTS["claude-code"], payload).exit_code

        assert hook("xy://creds", ws) == 2
        assert hook("xy://creds", tmp_path / "elsewhere") == 0
        assert hook("qq://creds", ws) == 0
