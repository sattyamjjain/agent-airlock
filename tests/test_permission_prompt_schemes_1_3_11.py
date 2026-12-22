"""1.3.11: ``airlock permission-prompt`` and a string holding ``://`` it cannot place.

Claude Code's permission request names no working directory, so the server reads a relative
path under its own (1.3.10), the directory Claude Code usually starts it in. Since 1.3.10 a
string holding ``://`` is a path when the text before its first ``/`` names a directory or a
link where the tool opens it (``xy://creds`` opens ``xy:/creds`` beside a link ``xy:``), and
a URL when it names none. Read in the server's own directory, that reading follows the
server, not the tool: started anywhere else, ``{"document": "xy://creds"}`` was admitted.

So the server refuses such a string as a relative path no working directory was named for,
at every place the path check would read it as a path if its first part named an entry,
whatever that first part says (``https:`` and ``s3:`` too), unless a first part of it surely
names a directory or a link in the server's directory, where the 1.3.10 reading applies.
Only that first part is looked up: a relative path whose first part the server's directory
holds (``./xy://creds``, or ``xy:/creds`` with no ``://``) is still read there. A URL-named
argument or key and an argument with the ``url`` role keep the 1.3.10 reading, and so does
every door that reads under the directory its host names.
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


#: The rules the server's refusal of a relative path names, as ``_screened`` reports them:
#: the path check's, or the door's own where only the door reads the value as a path (an
#: item of a top-level list under a key named for no path).
_NEW_RULES = ("screen:relative_path", "screen:door_relative_path")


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
    # (round 2) no first part is exempt by its shape or its name
    ("mcp__fs__get", {"document": "x_y://creds"}),
    ("mcp__fs__get", {"document": "1x://creds"}),
    ("mcp__fs__get", {"document": "xy:://creds"}),
    ("mcp__fs__get", {"document": "a b://creds"}),
    ("mcp__fs__get", {"document": "x\udcffy://creds"}),
    ("mcp__fs__get", {"document": "sub/xy://creds"}),
    ("mcp__fs__get", {"document": "link/a://creds"}),
    ("mcp__fs__get", {"document": "https://creds"}),
    ("mcp__fs__get", {"document": "s3://bucket/key.json"}),
    ("mcp__fs__get", {"path": "gs://creds"}),
    ("mcp__fs__get", {"options": {"source": "hf://org/model"}}),
    ("mcp__fs__get", {"options": {"note": "xy://creds.txt"}}),
    ("mcp__fs__keys", {"options": {"xy://creds.json": 1}}),
    ("mcp__fs__name", {"xy://creds": "v"}),
    ("Read", {"file_path": "https://example.com/a"}),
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
        assert _why(engine, tool, arguments) in _NEW_RULES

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
    def test_is_refused_from_a_directory_where_its_first_part_names_nothing(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch, tool: str,
        arguments: dict[str, Any],
    ) -> None:  # fmt: skip
        # ws/sub, inside the roots, holds nothing named xy: or de:, so the first part names
        # nothing there. Only that first part is looked up: from ws/sub a string whose first
        # part ws/sub holds (``./xy://creds``), or a relative path with no ``://``
        # (``xy:/creds``), is still read in ws/sub, the server's own directory
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(ws / "sub")
        assert _behavior(engine, tool, arguments) == "deny"
        assert _why(engine, tool, arguments) in _NEW_RULES

    def test_the_refusal_says_to_send_an_absolute_path(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(tmp_path / "elsewhere")
        answer = _answer(engine, "mcp__fs__get", {"document": "xy://creds"})
        message = answer["message"]
        assert _why(engine, "mcp__fs__get", {"document": "xy://creds"}) in _NEW_RULES
        assert message.startswith("AIRLOCK_BLOCK: ") and "'mcp__fs__get'" in message
        assert "absolute path" in message  # the path check's refusal of a relative path

    @pytest.mark.parametrize(
        "arguments",
        [
            {"document": "qq://creds"},
            {"document": "https://example.com/a.json"},
            {"path": "https://example.com/a"},
            {"documents": ["s3://b/k.json"]},
            {"dataset": "hf://datasets/org/name"},
            {"dsn": "duckdb:///data.db"},
            {"object": "r2://bucket/key.json"},
            {"config": {"source": "hf://org/model/config.json"}},
        ],
    )
    def test_any_first_part_naming_nothing_beside_the_server_is_refused(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch, arguments: dict[str, Any]
    ) -> None:
        # the server cannot tell any of these from xy://creds: the tool may open each as a
        # path beside a link of that name. A known scheme is no exception at a path place
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(ws)
        assert _behavior(engine, "mcp__fs__get", arguments) == "deny"
        assert _why(engine, "mcp__fs__get", arguments) in _NEW_RULES

    def test_a_first_part_that_is_no_directory_or_link_places_nothing(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # a regular file named ``qq:`` beside the server: nothing opens a path through it
        (ws / "sub" / "qq:").write_text("x\n")
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(ws / "sub")
        assert _why(engine, "mcp__fs__get", {"document": "qq://creds"}) in _NEW_RULES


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
        assert _why(engine, "mcp__fs__get", arguments) not in _NEW_RULES  # the path check's own

    def test_an_entry_the_servers_directory_holds_inside_the_roots_is_admitted(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(ws)
        assert _behavior(engine, "mcp__fs__get", {"document": "zz://notes.txt"}) == "allow"

    @pytest.mark.parametrize(
        "arguments",
        [
            {"url": "https://example.com/a"},
            {"link": "obsidian://open?vault=v"},
            {"uri": "vscode://file/home/u/a.py"},
            {"urls": ["chrome://version"]},
            {"options": {"url": "s3://bucket/key.json"}},
            {"source": {"url": "https://example.com/a.json"}},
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

    @pytest.mark.parametrize("where", ["ws", "sub", "elsewhere"])
    def test_a_url_place_keeps_the_1_3_10_reading(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch, where: str
    ) -> None:
        # a URL-named key or argument is read as 1.3.10 read it: beside the server's own
        # ``xy:`` link a path (refused as a link), elsewhere a URL
        monkeypatch.chdir({"ws": ws, "sub": ws / "sub", "elsewhere": tmp_path / "elsewhere"}[where])
        engine = _engine(tmp_path, ws)
        for tool, arguments in (("mcp__fs__url", {"url": "xy://creds"}),
                                ("mcp__fs__link", {"link": "xy://creds"})):  # fmt: skip
            why = _why(engine, tool, arguments)
            assert why not in _NEW_RULES
            assert (why == "screen:allow") is (where != "ws"), (arguments, why)
        assert _why(engine, "mcp__fs__url", {"url": "file:///etc/passwd"}) not in _NEW_RULES

    def test_a_file_uri_at_a_path_place_is_refused_as_relative(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # a tool that opens its argument as a path opens ``file:/...`` beside an entry
        # named ``file:`` (1.3.9): the server cannot see whether one is there
        monkeypatch.chdir(ws)
        engine = _engine(tmp_path, ws)
        inside = (ws / "docs" / "a.txt").as_uri()
        for tool, arguments in (("mcp__fs__get", {"document": inside}),
                                ("mcp__fs__read", {"path": inside}),
                                ("mcp__fs__list", {"documents": [inside]})):  # fmt: skip
            assert _why(engine, tool, arguments) in _NEW_RULES, arguments
        assert _why(engine, "mcp__fs__url", {"url": inside}) not in _NEW_RULES  # as 1.3.10

    @pytest.mark.parametrize("where", ["ws", "elsewhere"])
    def test_a_drive_rooted_value_keeps_its_reading(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch, where: str
    ) -> None:
        # ``C:/`` is a drive on Windows: read as 1.3.10 read it, never by the new rule
        monkeypatch.chdir(ws if where == "ws" else tmp_path / "elsewhere")
        engine = _engine(tmp_path, ws)
        why = _why(engine, "mcp__fs__get", {"document": "C://Users/a.txt"})
        assert why not in _NEW_RULES

    def test_where_no_name_holds_a_colon_the_rule_is_off(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock import _base_dir

        monkeypatch.setattr(_base_dir, "_COLONS_IN_NAMES", False)  # as on Windows
        monkeypatch.chdir(tmp_path / "elsewhere")
        engine = _engine(tmp_path, ws)
        assert _behavior(engine, "mcp__fs__get", {"document": "xy://creds"}) == "allow"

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
