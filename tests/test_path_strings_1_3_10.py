"""1.3.10: a string holding ``://`` is a path when its first part names an entry where the
tool opens it.

On Linux and macOS a directory may be named ``xy:``, and ``open("xy://creds")`` opens
``xy:/creds``. Step 3 skipped every string holding ``://`` as a URL. It now reads one as a
path when the text up to its first ``/`` or ``\\`` exists (a dangling link too) in the
call's base directory, or this process's working directory when no door set one. Nothing
else decides: an ordinary URL (``https://``, ``s3://``, ``postgres://``) is read as in 1.3.9.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.guards import GuardCall

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no ':' in a Windows name")

_DENY = [".env", "*.pem"]


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The tool's directory: ``xy:`` and ``link`` are links out of it, ``de:`` a directory in
    it holding a denied ``.env``, and ``dl:`` a dangling link."""
    ws = (tmp_path / "ws").resolve()
    outside = (tmp_path / "outside").resolve()
    (ws / "de:").mkdir(parents=True)
    outside.mkdir()
    (outside / "creds").write_text("s\n")
    (ws / "de:" / ".env").write_text("e\n")
    (ws / "de:" / "notes.txt").write_text("n\n")
    (ws / "o.txt").write_text("o\n")
    os.symlink(outside, ws / "xy:")
    os.symlink(outside, ws / "link")
    os.symlink(tmp_path / "nowhere", ws / "dl:")
    monkeypatch.chdir(ws)
    return ws


def _config(ws: Path, **settings: Any) -> AirlockConfig:
    settings.setdefault("allowed_roots", [ws])
    settings.setdefault("deny_patterns", _DENY)
    return AirlockConfig(filesystem_policy=FilesystemPolicy(**settings))


def _tools(config: AirlockConfig) -> dict[str, Any]:
    @Airlock(config=config)
    def path(path: Any) -> str:
        return "ran"

    @Airlock(config=config)
    def paths(paths: Any) -> str:
        return "ran"

    @Airlock(config=config)
    def document(document: Any) -> str:
        return "ran"

    @Airlock(config=config)
    def options(options: Any) -> str:
        return "ran"

    @Airlock(config=config)
    def kwargs(**extra: Any) -> str:
        return "ran"

    @Airlock(config=config)
    async def adocument(document: Any) -> str:
        return "ran"

    return {
        "path": lambda v: path(path=v),
        "paths": lambda v: paths(paths=[v]),
        "document": lambda v: document(document=v),
        "options": lambda v: options(options={"path": v}),
        "nested": lambda v: options(options={"note": v}),
        "key": lambda v: options(options={"m": {v: 1}}),
        "kwargs name": lambda v: kwargs(**{v: 1}),
        "async": lambda v: asyncio.run(adocument(document=v)),
    }


_INTO_A_LINK = ["xy://creds", "de://.env", "link/a://b", " xy://creds", "\ufeffxy://creds"]


class TestAPathStringHoldingASchemeIsReadAsAPath:
    @pytest.mark.parametrize("value", _INTO_A_LINK)
    def test_every_shape_refuses_it(self, ws: Path, value: str) -> None:
        for shape, call in _tools(_config(ws)).items():
            assert isinstance(call(value), dict), (shape, value)

    @pytest.mark.parametrize("value", ["xy://creds", "de://.env"])
    def test_bytes(self, ws: Path, value: str) -> None:
        tools = _tools(_config(ws))
        for shape in ("path", "paths", "options"):
            assert isinstance(tools[shape](value.encode()), dict), shape

    def test_a_write_and_a_dangling_link(self, ws: Path) -> None:
        tools = _tools(_config(ws))
        assert isinstance(tools["document"]("xy://new"), dict)  # lands outside ws
        assert isinstance(tools["document"]("dl://x"), dict)  # the link names nothing
        assert tools["document"]("de://new.txt") == "ran"  # inside ws, no rule refuses it
        assert tools["paths"]("de://notes.txt") == "ran"

    def test_deny_patterns_alone(self, ws: Path) -> None:
        tools = _tools(_config(ws, allowed_roots=[]))
        assert isinstance(tools["document"]("de://.env"), dict)
        assert isinstance(tools["nested"]("de://.env"), dict)

    @pytest.mark.parametrize("symlinks", [False, True])
    def test_allowed_roots_alone(self, ws: Path, symlinks: bool) -> None:
        tools = _tools(_config(ws, deny_patterns=[], allow_symlinks=symlinks))
        for shape in ("paths", "document", "options", "nested"):
            assert isinstance(tools[shape]("xy://creds"), dict), shape
        assert tools["document"]("de://notes.txt") == "ran"


_URLS = [
    "https://example.com/a.json",
    "s3://bucket/key",
    "git+ssh://git@github.com/o/r.git",
    "postgres://u@db:5432/x",
    "Read https://example.com/a.json please",
    "see https://x.io/a/b.txt",
]


class TestAnOrdinaryUrlIsReadAsBefore:
    @pytest.mark.parametrize("inside", [True, False], ids=["cwd-in-roots", "cwd-elsewhere"])
    def test_admitted(
        self, ws: Path, tmp_path: Path, inside: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if not inside:
            elsewhere = tmp_path / "elsewhere"
            elsewhere.mkdir()
            monkeypatch.chdir(elsewhere)
        tools = _tools(_config(ws))
        for url in _URLS:
            for shape in ("paths", "document", "options", "nested", "async"):
                assert tools[shape](url) == "ran", (shape, url)

    def test_a_https_directory_does_not_rebind_a_url(self, ws: Path) -> None:
        (ws / "https:" / "example.com").mkdir(parents=True)
        config = _config(ws, bind_resolved_paths=True)
        seen: list[Any] = []

        @Airlock(config=config)
        def document(document: Any) -> str:
            seen.append(document)
            return "ran"

        url = "https://example.com/a.json"
        assert document(document=url) == "ran"
        assert document(document="de://notes.txt") == "ran"
        assert seen == [url, str(ws / "de:" / "notes.txt")]  # another scheme is bound


def _engine(tmp_path: Path, ws: Path, **config: Any) -> DecisionEngine:
    fs = FilesystemPolicy(allowed_roots=[ws], deny_patterns=_DENY)
    config.setdefault("audit_log_path", tmp_path / "audit.jsonl")  # this test's records only
    return DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(filesystem_policy=fs, **config),
        state_dir=tmp_path / "state",
    )


def _payload(host: str, document: str, ws: Path) -> dict[str, Any]:
    event = "preToolUse" if host == "cursor" else "PreToolUse"
    return {
        "hook_event_name": event,
        "tool_name": "mcp__fs__get",
        "tool_input": {"document": document},
        "cwd": str(ws),
    }


def _rules(engine: DecisionEngine) -> list[str | None]:
    log = Path(str(engine.config.audit_log_path))
    if not log.exists():
        return []
    lines = log.read_text().splitlines()
    return [json.loads(line).get("rule_id") for line in lines if line and line[0] != "#"]


class TestTheDoorsReadItWhereTheHostOpensIt:
    @pytest.mark.parametrize("host", ["claude-code", "codex", "cursor"])
    @pytest.mark.parametrize("value", ["xy://creds", "de://.env"])
    def test_a_hook_with_the_door_elsewhere(
        self, ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: str, value: str
    ) -> None:
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        monkeypatch.chdir(elsewhere)  # the door runs where no ``xy:`` is
        engine = _engine(tmp_path, ws)
        before = len(_rules(engine))
        assert decide_hook(engine, HOSTS[host], _payload(host, value, ws)).exit_code == 2
        # the engine refused it itself: one record, its own rule
        (rule,) = _rules(engine)[before:]
        assert rule is not None and not rule.startswith("door_"), rule
        answer = decide_hook(engine, HOSTS[host], _payload(host, "https://example.com/a", ws))
        assert answer.exit_code == 0 and '"deny"' not in answer.stdout

    def test_the_hook_doors_own_reading(
        self, ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.honeypot import BlockStrategy, HoneypotConfig

        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        monkeypatch.chdir(elsewhere)
        # step 3 logs and lets a path through under a soft block: the door's own reading
        # refuses it, read under the hook's cwd
        honeypot = HoneypotConfig(strategy=BlockStrategy.SOFT_BLOCK)
        engine = _engine(tmp_path, ws, honeypot_config=honeypot)
        payload = _payload("claude-code", "xy://creds", ws)
        payload["tool_input"] = {"o": {"note": "xy://creds"}}
        assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 2

    def test_serve_check_reads_the_cwd_header_base(
        self, ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock._base_dir import reading_under

        monkeypatch.chdir(tmp_path)  # serve's own directory holds no ``xy:``
        engine = _engine(tmp_path, ws)
        schema = {"type": "object", "properties": {"document": {"type": "string"}}}
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "get", "input_schema": schema},
            "arguments": {"document": "xy://creds"},
        }
        with reading_under(str(ws)):
            assert engine.check(request).decision == "deny"
            dangling = {**request, "arguments": {"document": "dl://x"}}
            assert engine.check(dangling).decision == "deny"  # a dangling link names one
        with reading_under(""):  # no directory named: read as a URL, as in 1.3.9
            assert engine.check(request).decision == "allow"

    def test_the_permission_prompt_reads_its_session_directory(
        self, ws: Path, tmp_path: Path
    ) -> None:
        from agent_airlock.mcp.permission_prompt import _screened

        engine = _engine(tmp_path, ws)
        answer, _ = _screened(engine, "mcp__fs__get", {"document": "xy://creds"}, "t1", None)
        assert answer["behavior"] == "deny"


class TestThePathsFact:
    def test_under_a_path_key(self, ws: Path) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.policy_engines import checked_facts

        def facts(arguments: dict[str, Any]) -> list[str]:
            call = GuardCall(tool="t", arguments=arguments, session_id=None, metadata={})
            with reading_under(str(ws)):
                return list(checked_facts(call)["paths"])

        creds = os.path.realpath(ws / "xy:" / "creds")
        assert creds in facts({"path": "xy://creds"})
        assert creds in facts({"files": ["xy://creds"]})
        assert facts({"document": "xy://creds"}) == []  # a non-path key: the decided scope
        assert facts({"path": "https://example.com/a.json"}) == []
        with contextlib.suppress(Exception):
            assert facts({"path": "s3://bucket/key"}) == []
