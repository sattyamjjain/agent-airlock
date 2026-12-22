"""1.3.10: a string holding ``://`` is a path when its first part names an entry where the
tool opens it.

On Linux and macOS a directory may be named ``xy:``, and ``open("xy://creds")`` opens
``xy:/creds``. Step 3 skipped every string holding ``://`` as a URL. It now reads one as a
path when the text up to its first ``/``, or up to its first ``/`` or ``\\``, is a
directory or a link (a dangling one too) in the call's base directory, or this process's
working directory when no door set one, or cannot be looked up for any reason but its
absence. Nothing else decides: an ordinary URL (``https://``, ``s3://``, ``postgres://``) is
read as in 1.3.9, and so is one beside a regular file so named. Nested under a key that
names no path, such a string meets the usual nested rule (a separator and a file
extension).
"""

from __future__ import annotations

import asyncio
import errno
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock._base_dir import NoBaseDirectory, names_a_local_entry, reading_under
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.guards import GuardCall

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no ':' in a Windows name")

_DENY = [".env", "*.pem"]


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The tool's directory: ``xy:``, ``a\\b:`` and ``link`` are links out of it, ``de:`` a
    directory in it holding a denied ``.env``, and ``dl:`` a dangling link."""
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
    os.symlink(outside, ws / "a\\b:")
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
#: The shapes read by the nested rule: a value, or a mapping key, under a key naming no path
_NESTED = ("nested", "key")


class TestAPathStringHoldingASchemeIsReadAsAPath:
    @pytest.mark.parametrize("value", [*_INTO_A_LINK, "a\\b://creds"])
    def test_every_shape_refuses_it(self, ws: Path, value: str) -> None:
        for shape, call in _tools(_config(ws)).items():
            if shape not in _NESTED:
                assert isinstance(call(value), dict), (shape, value)

    def test_nested_under_a_key_naming_no_path(self, ws: Path) -> None:
        # the usual nested rule: a separator and a file extension, as for any other string
        tools = _tools(_config(ws))
        for shape in _NESTED:
            for value in ("xy://creds", "link/a://b", "a\\b://creds", "zz://a/b.json"):
                assert tools[shape](value) == "ran", (shape, value)
            for value in ("de://.env", "xy://creds.txt", " xy://creds.json"):
                assert isinstance(tools[shape](value), dict), (shape, value)
        # the first part names no entry: a URL whatever its shape, as in 1.3.9
        assert tools["nested"]("zz://a/b.json") == "ran"

    def test_long_prose_beside_a_directory(self, ws: Path) -> None:
        (ws / "src").mkdir()
        tools = _tools(_config(ws))
        prose = "src/core.py: " + "the caller now reads the value and " * 40 + "see https://x.io"
        assert tools["nested"](prose) == "ran"
        assert tools["nested"]("src/" + "/".join(["a"] * 80) + " https://x.io") == "ran"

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
        for shape in ("paths", "document", "options"):
            assert isinstance(tools[shape]("xy://creds"), dict), shape
        assert isinstance(tools["nested"]("xy://creds.txt"), dict)
        assert tools["document"]("de://notes.txt") == "ran"

    @pytest.mark.parametrize("value", ["xy\ud800://creds", "xy\x00://creds"])
    def test_a_first_part_that_cannot_be_looked_up(self, ws: Path, value: str) -> None:
        # a name the file system cannot encode or hold: read as the path it may be, and
        # refused as its other spellings are, never as a URL
        tools = _tools(_config(ws))
        for shape in ("document", "path", "paths", "options"):
            assert isinstance(tools[shape](value), dict), (shape, value)


_URLS = [
    "https://example.com/a.json",
    "s3://bucket/key",
    "git+ssh://git@github.com/o/r.git",
    "postgres://u@db:5432/x",
    "Read https://example.com/a.json please",
    "see https://x.io/a/b.txt",
]


class TestTheLookup:
    @pytest.mark.parametrize(
        ("error", "found"),
        [
            (FileNotFoundError, False),
            (NotADirectoryError, False),
            (PermissionError, True),
            (OSError, True),
            (ValueError, True),
            (UnicodeEncodeError, True),
        ],
    )
    def test_what_an_error_means(
        self, ws: Path, monkeypatch: pytest.MonkeyPatch, error: type[Exception], found: bool
    ) -> None:
        def lstat(path: Any) -> Any:
            if error is UnicodeEncodeError:
                raise UnicodeEncodeError("utf-8", "x", 0, 1, "surrogates not allowed")
            raise error(path)

        monkeypatch.setattr(os, "lstat", lstat)
        assert names_a_local_entry("zz://a") is found

    def test_a_name_too_long_for_any_file_system(
        self, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sentence = "I read the notes and want the steps for our deployment " * 5 + "see https:"
        assert len(sentence) > 255
        assert names_a_local_entry(sentence + "//x.io/a") is False
        assert names_a_local_entry("é" * 300 + "://x") is False
        tools = _tools(_config(ws))
        assert tools["document"](sentence + "//example.com/notes") == "ran"
        with reading_under(str(ws)):
            assert names_a_local_entry(sentence + "//x.io/a") is False
        real = os.lstat

        def lstat(path: Any) -> Any:  # a base too deep to look up, a name joined onto it
            if os.path.isabs(path):
                raise OSError(errno.ENAMETOOLONG, "File name too long", path)
            return real(path)

        monkeypatch.setattr(os, "lstat", lstat)
        with reading_under(str(ws)):
            assert names_a_local_entry("zz://a") is True
            assert names_a_local_entry(sentence + "//x.io/a") is False

    def test_a_directory_or_a_link_only(self, ws: Path) -> None:
        (ws / "ff:").write_text("")
        os.mkfifo(ws / "fi:")
        assert names_a_local_entry("de://a") is True
        assert names_a_local_entry("xy://a") is True
        assert names_a_local_entry("dl://a") is True
        assert names_a_local_entry("ff://a") is False
        assert names_a_local_entry("fi://a") is False
        assert names_a_local_entry("zz://a") is False

    def test_each_first_part(self, ws: Path) -> None:
        assert names_a_local_entry("a\\b://creds") is True  # POSIX: one name, a\\b:
        assert names_a_local_entry("de:\\x://y") is True  # a Windows reader stops at \\
        assert names_a_local_entry("zz:\\x://y") is False
        assert names_a_local_entry("/abs://x") is False

    def test_on_windows_no_name_holds_a_colon(
        self, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        looked: list[str] = []
        real = os.lstat

        def lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            looked.append(str(path))
            return real(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", lstat)
        monkeypatch.setattr(os, "name", "nt")
        assert names_a_local_entry("xy://creds") is False  # there is a link ``xy:`` here
        assert names_a_local_entry("https://example.com/a.json") is False
        assert names_a_local_entry("link/a://b") is True  # no colon in ``link``
        assert names_a_local_entry("a\\b://creds") is False
        assert not [path for path in looked if ":" in os.path.basename(path)], looked

    def test_under_a_base_directory(self, ws: Path, tmp_path: Path) -> None:
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        with reading_under(str(elsewhere)):
            assert names_a_local_entry("xy://creds") is False
        with reading_under(str(ws)):
            assert names_a_local_entry("xy://creds") is True
        with reading_under(""):
            assert names_a_local_entry("xy://creds") is None  # nothing to look in

    def test_a_base_directory_no_lookup_can_read(
        self, ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # missing, not a directory: every name under it would read as absent
        for base in (tmp_path / "missing", ws / "o.txt", ws / "dl:"):
            with reading_under(str(base)):
                assert names_a_local_entry("xy://creds") is None, base
        real = os.lstat
        refused: set[str] = {os.path.join(str(ws), ".")}

        def lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) in refused:
                raise PermissionError(errno.EPERM, "Operation not permitted", path)  # a sandbox
            return real(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", lstat)
        # each first part is looked up first: a sandbox that refuses only the base itself
        # still answers for the names in it
        with reading_under(str(ws)):
            assert names_a_local_entry("xy://creds") is True
            assert names_a_local_entry("zz://creds") is False
        refused.add(os.path.join(str(ws), "zz:"))  # refused in it too: nothing to look in
        with reading_under(str(ws)):
            assert names_a_local_entry("zz://creds") is None
        refused.discard(os.path.join(str(ws), "."))  # the base answers, the name does not
        with reading_under(str(ws)):
            assert names_a_local_entry("zz://creds") is True

    @pytest.mark.skipif(os.geteuid() == 0, reason="root searches any directory")
    def test_a_base_directory_this_process_may_not_search(self, ws: Path, tmp_path: Path) -> None:
        locked = tmp_path / "locked"
        locked.mkdir()
        os.symlink(tmp_path / "outside", locked / "xy:")
        locked.chmod(0)
        try:
            with reading_under(str(locked)):
                assert names_a_local_entry("xy://creds") is None
                assert names_a_local_entry("https://example.com/a.json") is None
            engine = _engine(tmp_path, ws)
            payload = _payload("claude-code", "https://example.com/a.json", ws)
            payload["cwd"] = str(locked)
            # a URL under a key that names no path, as where the host named no directory
            assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 0
            payload["tool_input"] = {"o": {"path": "xy://creds"}}
            payload["tool_name"] = "mcp__fs__other"
            assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 2
        finally:
            locked.chmod(0o700)

    @pytest.mark.skipif(os.geteuid() == 0, reason="root searches any directory")
    def test_a_working_directory_this_process_may_not_search(
        self, ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # in process: a tool cannot open a relative path there either, so a URL stays one
        locked = tmp_path / "locked"
        locked.mkdir()
        os.symlink(tmp_path / "outside", locked / "xy:")
        tools = _tools(_config(ws))
        monkeypatch.chdir(locked)
        locked.chmod(0)
        from agent_airlock.policy_engines import checked_facts

        try:
            assert names_a_local_entry("https://example.com/a.json") is None
            for url in ("https://example.com/a.json", "see https://example.com/docs"):
                for shape in ("document", "nested", "options", "paths"):
                    assert tools[shape](url) == "ran", (shape, url)
            for arguments in ({"o": {"path": "https://x.io/a"}}, {"files": ["s3://b/k"]}):
                call = GuardCall(tool="t", arguments=arguments, session_id=None, metadata={})
                assert checked_facts(call)["paths"] == [], arguments
        finally:
            locked.chmod(0o700)
        assert names_a_local_entry("xy://creds") is True

    def test_each_first_part_is_looked_up_once_per_call(
        self, ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        looked: list[str] = []
        real = os.lstat

        bases: list[str] = []

        def lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path).endswith("https:"):
                looked.append(str(path))
            if str(path) == os.path.join(str(ws), "."):
                bases.append(str(path))
            return real(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", lstat)
        urls = [f"https://example.com/{i}/a.json" for i in range(300)]
        tools = _tools(_config(ws))
        assert tools["paths"](urls[0]) == "ran"
        looked.clear()

        @Airlock(config=_config(ws))
        def many(documents: list[str], note: dict[str, int]) -> str:
            return "ran"

        assert many(documents=urls, note=dict.fromkeys(urls, 1)) == "ran"
        assert len(looked) == 1, len(looked)
        looked.clear()
        from agent_airlock.policy_engines import checked_facts

        call = GuardCall(tool="t", arguments={"files": urls}, session_id=None, metadata={})
        assert checked_facts(call)["paths"] == []
        assert len(looked) == 1, len(looked)
        looked.clear()
        engine = _engine(tmp_path, ws)
        payload = _payload("claude-code", "x", ws)
        payload["tool_input"] = {"documents": urls}
        assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 0
        assert 1 <= len(looked) <= 2, len(looked)  # the door's reading and the check's
        assert 1 <= len(bases) <= 2, len(bases)  # the base directory too

    def test_a_memo_opened_around_calls_is_not_theirs(self, ws: Path, tmp_path: Path) -> None:
        from agent_airlock._base_dir import remembering_entries

        tools = _tools(_config(ws))
        with remembering_entries():
            assert tools["document"]("nn://creds") == "ran"  # no ``nn:``: a URL
            os.symlink(tmp_path / "outside", ws / "nn:")
            assert isinstance(tools["document"]("nn://creds"), dict)  # each call looks again
            with reading_under(str(ws)):
                assert names_a_local_entry("mm://x") is False
                os.mkdir(ws / "mm:")
                assert names_a_local_entry("mm://x") is False  # one door call: one answer
            with reading_under(str(ws)):
                assert names_a_local_entry("mm://x") is True  # the next call looks again
                assert names_a_local_entry("ll://x") is False
                os.mkdir(ws / "ll:")
                with reading_under(str(ws)):  # another call, though its directory is the same
                    assert names_a_local_entry("ll://x") is True

    def test_one_door_call_one_memo(
        self, ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # step 3 and the paths fact inside the door's check keep the call's memo
        from agent_airlock.guards import GuardBinding
        from agent_airlock.policy_engines import ExternalPolicyGuard

        class Anything:
            def decide(self, facts: Any) -> tuple[bool, str]:
                return True, ""

        looked: list[str] = []
        real = os.lstat

        def lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path).endswith("https:"):
                looked.append(str(path))
            return real(path, *args, **kwargs)

        guard = GuardBinding(ExternalPolicyGuard(Anything()), tools=("*",))
        fs = FilesystemPolicy(allowed_roots=[ws], deny_patterns=_DENY)
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], guards=(guard,)),
            config=AirlockConfig(filesystem_policy=fs, audit_log_path=tmp_path / "a.jsonl"),
            state_dir=tmp_path / "state",
        )
        schema = {"type": "object", "properties": {"files": {"type": "array"}}}
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "t", "input_schema": schema},
            "arguments": {"files": [f"https://example.com/{i}/a.json" for i in range(50)]},
        }
        monkeypatch.setattr(os, "lstat", lstat)
        with reading_under(str(ws)):
            assert engine.check(request).decision == "allow"
        assert len(looked) == 1, looked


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
        seen.clear()
        spelled = ["\ufeff" + url, "\xa0" + url, " " + url]
        for value in spelled:
            assert document(document=value) == "ran"
        assert seen == spelled  # in any text a host reads it as

    def test_a_regular_file_so_named_is_no_entry(
        self, ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        home = tmp_path / "home"  # outside the roots, with a stray file ``https:``
        home.mkdir()
        (home / "https:").write_text("")
        (home / "s3:").write_text("")
        monkeypatch.chdir(home)
        tools = _tools(_config(ws))
        for url in _URLS:
            for shape in ("paths", "document", "nested"):
                assert tools[shape](url) == "ran", (shape, url)
        (home / "s3:").unlink()
        (home / "s3:").mkdir()  # a directory so named is one
        assert isinstance(tools["document"]("s3://bucket/key"), dict)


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
        payload["tool_input"] = {"o": {"note": "xy://creds.txt"}}
        assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 2

    @pytest.mark.parametrize("host", ["claude-code", "codex", "cursor"])
    @pytest.mark.parametrize("value", ["a\\b://creds", "xy\ud800://creds", "xy\x00://creds"])
    def test_a_hook_reads_each_first_part(
        self, ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: str, value: str
    ) -> None:
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        monkeypatch.chdir(elsewhere)
        engine = _engine(tmp_path, ws)
        payload = json.loads(json.dumps(_payload(host, value, ws)))  # as the host sends it
        assert decide_hook(engine, HOSTS[host], payload).exit_code == 2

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
        with reading_under(""):
            # (1.3.11) no directory named: nothing tells where the tool opens it, so it is
            # refused as a relative path (it was read as a URL from 1.3.9 to 1.3.10)
            verdict = engine.check(request)
            assert verdict.decision == "deny" and verdict.rule_id == "relative_path"

    @pytest.mark.parametrize(
        "arguments",
        [{"path": "xy://creds"}, {"o": {"path": "xy://creds"}}, {"o": {"path": "https://x.io/a"}}],
    )
    def test_no_directory_named_and_a_path_key(
        self, ws: Path, tmp_path: Path, arguments: dict[str, Any]
    ) -> None:
        # a door whose host named no directory (a gateway, serve with no X-Airlock-Cwd, a
        # hook with no cwd): under a path-named key, a relative path it cannot read
        engine = _engine(tmp_path, ws)
        schema = {"type": "object", "properties": {"path": {}, "o": {}, "note": {}}}
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "get", "input_schema": schema},
            "arguments": arguments,
        }
        with reading_under(""):
            verdict = engine.check(request)
            assert verdict.decision == "deny"
            assert verdict.rule_id == "relative_path", verdict.rule_id
            # (1.3.11) where it would be a path if its first part named an entry, it is
            # refused under any key but a URL-named one (both were allowed in 1.3.10)
            for other in ({"note": "xy://creds"}, {"o": {"note": "xy://creds.txt"}}):
                verdict = engine.check({**request, "arguments": other})
                assert verdict.decision == "deny" and verdict.rule_id == "relative_path"
            for other in ({"o": {"note": "xy://creds"}}, {"o": {"url": "xy://creds.txt"}}):
                assert engine.check({**request, "arguments": other}).decision == "allow"

    def test_no_directory_named_and_a_url_in_a_path_named_argument(
        self, ws: Path, tmp_path: Path
    ) -> None:
        # with nothing to look in, the key nearest the value decides, not the argument's
        # name: a document source's url is a URL, a list of files keeps the list's name
        engine = _engine(tmp_path, ws)
        schema = {"type": "object", "properties": {"source": {}, "files": {}, "o": {}}}

        def check(arguments: dict[str, Any]) -> tuple[str, str | None]:
            request = {
                "schema": "airlock.check/v1",
                "tool": {"name": "get", "input_schema": schema},
                "arguments": arguments,
            }
            with reading_under(""):
                verdict = engine.check(request)
            return verdict.decision, verdict.rule_id

        url = {"type": "url", "url": "https://example.com/doc.pdf"}
        allowed = ({"source": url}, {"files": [url]}, {"source": [{"href": "s3://b/k"}]})
        for i, arguments in enumerate(allowed):
            assert check(arguments) == ("allow", None), arguments
            payload = {"hook_event_name": "PreToolUse", "tool_name": f"mcp__fs__get{i}"}
            payload["tool_input"] = arguments  # a hook that sends no cwd
            assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 0, arguments
        for arguments in (
            {"files": ["xy://creds"]},
            {"o": {"path": "xy://creds"}},
            {"source": {"path": "https://x.io/a"}},
            {"files": {"xy://creds": 1}},  # a mapping key keeps its mapping's name
        ):
            assert check(arguments) == ("deny", "relative_path"), arguments

        @Airlock(config=_config(ws))
        def fetch(source: Any) -> str:
            return "ran"

        with reading_under(""):  # bytes too
            assert fetch(source={"url": b"https://example.com/doc.pdf"}) == "ran"
            assert isinstance(fetch(source=[b"xy://creds"]), dict)

    @pytest.mark.parametrize(
        "doc",
        [["xy://creds"], ["xy:/creds"], {"a": "xy://creds"}, [["xy://creds"]]],
        ids=["list", "list-plain", "object", "nested-list"],
    )
    def test_every_string_of_a_path_role_argument(
        self, ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, doc: Any
    ) -> None:
        # ``x-airlock-role: path`` (serve's /v1/check, a gateway) makes every string of the
        # argument a path, not only a top-level one; a mapping key in it is read by the
        # nested rule
        monkeypatch.chdir(tmp_path)
        engine = _engine(tmp_path, ws)
        kind = "array" if isinstance(doc, list) else "object"
        schema = {"type": "object", "properties": {"doc": {"type": kind, "x-airlock-role": "path"}}}

        def request(value: Any) -> dict[str, Any]:
            return {
                "schema": "airlock.check/v1",
                "tool": {"name": "get", "input_schema": schema},
                "arguments": {"doc": value},
            }

        inside = json.loads(json.dumps(doc).replace("xy://creds", str(ws / "o.txt")))
        inside = json.loads(json.dumps(inside).replace("xy:/creds", str(ws / "o.txt")))
        with reading_under(str(ws)):
            assert engine.check(request(doc)).decision == "deny"
            assert engine.check(request(inside)).decision == "allow"
        with reading_under(""):
            verdict = engine.check(request(doc))
            assert (verdict.decision, verdict.rule_id) == ("deny", "relative_path")
            assert engine.check(request(inside)).decision == "allow"

    @pytest.mark.parametrize("value", ["file:x/../../../etc/passwd", "file://evil.host/etc"])
    def test_a_path_role_file_uri_no_reader_can_read_under_a_soft_block(
        self, ws: Path, tmp_path: Path, value: str
    ) -> None:
        # a soft-blocking honeypot lets a refused path through, but never a file: URI
        # that names no single absolute path, whatever its literal form says first
        from agent_airlock.honeypot import BlockStrategy, HoneypotConfig
        from agent_airlock.roles import argument_roles

        honeypot = HoneypotConfig(strategy=BlockStrategy.SOFT_BLOCK)
        config = _config(ws, deny_patterns=[])
        config = AirlockConfig(filesystem_policy=config.filesystem_policy, honeypot_config=honeypot)

        @Airlock(config=config)
        @argument_roles(doc="path")
        def get(doc: Any) -> str:
            return "ran"

        for doc in (value, [value], [[value]]):
            refused = get(doc=doc)
            assert isinstance(refused, dict), doc
            assert refused["block_reason"] == "path_violation", refused
        engine = _engine(tmp_path, ws, honeypot_config=honeypot)
        for doc, kind in ((value, "string"), ([value], "array")):
            role = {"type": kind, "x-airlock-role": "path"}
            request = {
                "schema": "airlock.check/v1",
                "tool": {
                    "name": "get",
                    "input_schema": {"type": "object", "properties": {"doc": role}},
                },
                "arguments": {"doc": doc},
            }
            with reading_under(str(ws)):
                verdict = engine.check(request)
            assert (verdict.decision, verdict.rule_id) == ("deny", "uninspectable_argument")

    def test_the_permission_prompt_reads_its_session_directory(
        self, ws: Path, tmp_path: Path
    ) -> None:
        from agent_airlock.mcp.permission_prompt import _screened

        engine = _engine(tmp_path, ws)
        answer, _ = _screened(engine, "mcp__fs__get", {"document": "xy://creds"}, "t1", None)
        assert answer["behavior"] == "deny"


def _facts(arguments: dict[str, Any], base: str, roles: dict[str, str] | None = None) -> list[str]:
    from agent_airlock.policy_engines import checked_facts

    extra: dict[str, Any] = {"roles": roles} if roles else {}
    call = GuardCall(tool="t", arguments=arguments, session_id=None, metadata={}, **extra)
    with reading_under(base):
        return list(checked_facts(call)["paths"])


class TestThePathsFact:
    def test_under_a_path_key(self, ws: Path) -> None:
        def facts(arguments: dict[str, Any]) -> list[str]:
            return _facts(arguments, str(ws))

        creds = os.path.realpath(ws / "xy:" / "creds")
        assert creds in facts({"path": "xy://creds"})
        assert creds in facts({"files": ["xy://creds"]})
        assert creds in facts({"path": "a\\b://creds"})
        assert facts({"document": "xy://creds"}) == []  # a non-path key: the decided scope
        assert facts({"document": "https://example.com/a.json"}) == []
        assert facts({"o": {"image_file": "https://example.com/a.png"}}) == []
        # step 3 reads any string under a path name as a path: so does the fact
        assert facts({"path": "https://example.com/a.json"}) == [
            str(ws / "https:" / "example.com" / "a.json")
        ]
        assert facts({"path": "s3://bucket/key"}) == [str(ws / "s3:" / "bucket" / "key")]

    def test_what_step_3_reads_through_a_path_named_argument(self, ws: Path) -> None:
        creds = os.path.realpath(ws / "link" / "creds")
        for arguments in (
            {"files": {"a": "link/creds"}},
            {"files": [{"name": "link/creds"}]},
            {"source": {"meta": {"p": "link/creds.txt"}}},
            {"files": [{"name": "xy://creds"}]},
        ):
            facts = _facts(arguments, str(ws))
            assert creds in facts or creds + ".txt" in facts, (arguments, facts)
            with pytest.raises(NoBaseDirectory):  # relative, with no directory named
                _facts(arguments, "")
        facts = _facts({"files": [{"name": "report"}], "repo": "owner/name"}, str(ws))
        assert facts == [str(ws / "name")], facts  # the key, as before; no value step 3 reads
        # a top-level value under one of step 3's names stays as the fact read it before
        top = {"source": "main", "dest": "a/b"}
        assert _facts(top, "") == []
        with pytest.raises(NoBaseDirectory):  # (1.3.11) it would be a path beside ``https:``
            _facts({**top, "target": "https://example.com/doc.pdf"}, "")

    @pytest.mark.parametrize("value", [" xy://creds", "\txy://creds", "\nxy://creds"])
    def test_in_each_text_a_host_reads(self, ws: Path, value: str) -> None:
        creds = os.path.realpath(ws / "xy:" / "creds")
        assert creds in _facts({"path": value}, str(ws))
        assert creds in _facts({"files": [value]}, str(ws))
        assert creds in _facts({"doc": value}, str(ws), roles={"doc": "path"})

    def test_absolute_or_traversing_under_any_key(self, ws: Path, tmp_path: Path) -> None:
        outside = os.path.realpath(tmp_path / "outside")

        def out(value: str) -> bool:
            return any(not p.startswith(str(ws) + os.sep) for p in _facts({"d": value}, str(ws)))

        assert out(f"{ws}/xy://creds")
        assert out("\ufeff" + f"{ws}/xy://creds")
        assert out("../xy://creds")
        assert os.path.join(outside, "creds") in _facts({"d": "de://../../outside/creds"}, str(ws))
        # read as step 3 reads them, the traversing shape first, whatever the first part
        assert os.path.join(outside, "creds") in _facts({"d": "zz://../../outside/creds"}, str(ws))
        assert out("x:\t//..\t/..\t/outside/creds")  # a tab a URL parser drops

    def test_a_url_under_a_key_naming_no_path(self, ws: Path, tmp_path: Path) -> None:
        # a web URL is no place by its ``..``, and no URL by its query or fragment, unless
        # its first part names an entry where the tool opens it
        unplaced = (
            {"d": "https://x.io/../../../outside/creds"},
            {"o": {"next": "https://app.example.com/login?next=../dashboard"}},
            {"d": "wss://x.io/a/..\\..\\b"},
            {"d": "zz://host/a?next=../../b"},
            {"d": "zz://host/a#../../b"},
        )
        for base in (str(ws), ""):
            for arguments in (
                {"url": "https://example.com/a/../b"},
                *(unplaced if base else ()),
                {"source": {"url": "https://x.io/../../../outside/creds"}},
            ):
                assert _facts(arguments, base) == [], (arguments, base)
        for arguments in unplaced:
            # (1.3.11) with no directory named, each would be a traversing path beside an
            # entry named for its first part, and is refused as relative
            with pytest.raises(NoBaseDirectory):
                _facts(arguments, "")
        outside = os.path.realpath(tmp_path / "outside")
        os.symlink(tmp_path / "outside", ws / "https:")  # now the tool opens a path
        facts = _facts({"url": "https://example.com/a/../b"}, str(ws))
        assert os.path.join(outside, "example.com", "b") in facts, facts

    @pytest.mark.parametrize(
        "arguments",
        [
            {"path": "zz://../../outside/creds"},
            {"path": "https://x.io/../../../outside/creds"},
            {"files": ["zz://../../outside/creds"]},
        ],
    )
    def test_under_a_path_key_whatever_the_first_part(
        self, ws: Path, tmp_path: Path, arguments: dict[str, Any]
    ) -> None:
        creds = os.path.realpath(tmp_path / "outside" / "creds")
        assert creds in _facts(arguments, str(ws))
        assert _facts({"path": "zz://.env"}, str(ws)) == [str(ws / "zz:" / ".env")]

    def test_no_directory_named(self, ws: Path) -> None:
        for arguments in (
            {"path": "xy://creds"},
            {"o": {"path": "https://x.io/a"}},
            {"files": ["s3://bucket/key"]},
        ):
            with pytest.raises(NoBaseDirectory):
                _facts(arguments, "")
        with pytest.raises(NoBaseDirectory):
            _facts({"doc": "xy://creds"}, "", roles={"doc": "path"})
        with pytest.raises(NoBaseDirectory):  # (1.3.11) a path beside ``xy:``, if one is there
            _facts({"document": "xy://creds"}, "")
        for traversing in ("zz://x.io/../a", "de://../../outside/creds"):
            with pytest.raises(NoBaseDirectory):  # traversing, step 3 refuses it as relative
                _facts({"d": traversing}, "")
        with pytest.raises(NoBaseDirectory):  # under a path name, as step 3 reads it
            _facts({"path": "https://x.io/../a"}, "")
        # (1.3.11) a key the paths fact reads as a path's but step 3 does not: it would be
        # a path beside ``https:`` at the top level, as step 3 reads it, and is refused
        for key in ("redirect_uri", "profile", "image_file", "download_dir"):
            with pytest.raises(NoBaseDirectory):
                _facts({key: "https://x.io/a"}, "")
        assert _facts({"o": {"profile": "https://x.io/a"}}, "") == []  # nested: no path
        creds = os.path.realpath(ws / "xy:" / "creds")
        assert creds in _facts({"image_file": "xy://creds"}, str(ws))  # with one named

    @pytest.mark.skipif(os.geteuid() == 0, reason="root searches any directory")
    def test_under_a_base_this_process_cannot_search(self, ws: Path, tmp_path: Path) -> None:
        # step 3 refuses a relative path there (symlink_check_failed): so does the fact,
        # where it cannot read the links on its way
        from agent_airlock._base_dir import UnsearchableBase
        from agent_airlock.guards import GuardBinding
        from agent_airlock.policy_engines import ExternalPolicyGuard

        class Anything:
            def decide(self, facts: Any) -> tuple[bool, str]:
                return True, ""

        locked = tmp_path / "locked"
        locked.mkdir()
        os.symlink(tmp_path / "outside", locked / "lnk")
        loop = tmp_path / "loop"
        os.symlink(loop, loop)  # ELOOP
        guard = GuardBinding(ExternalPolicyGuard(Anything()), tools=("*",))
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], guards=(guard,)),
            config=AirlockConfig(audit_log_path=tmp_path / "a.jsonl"),
            state_dir=tmp_path / "state",
        )
        schema = {"type": "object", "properties": {"path": {}, "files": {}}}
        locked.chmod(0)
        try:
            for base in (str(locked), str(loop)):
                for arguments in (
                    {"path": "lnk/creds"},
                    {"path": "xy://creds"},
                    {"files": ["notes.txt"]},
                    {"path": "~/x"},
                ):
                    with pytest.raises(UnsearchableBase):
                        _facts(arguments, base)
                    request = {
                        "schema": "airlock.check/v1",
                        "tool": {"name": "t", "input_schema": schema},
                        "arguments": arguments,
                    }
                    with reading_under(base):
                        verdict = engine.check(request)
                    assert verdict.decision == "deny", (base, arguments)
                    assert "unevaluable" in str(verdict.rule_id), verdict.rule_id
                absolute = str(ws / "o.txt")
                assert _facts({"path": absolute}, base) == [absolute]  # read as before
            assert _facts({"document": "https://example.com/a"}, str(locked)) == []
        finally:
            locked.chmod(0o700)
        # a base missing here (serve in a container): read as written, its links unread
        missing = tmp_path / "client" / "proj"
        expected = os.path.join(os.path.realpath(tmp_path), "client", "proj", "lnk", "creds")
        assert _facts({"path": "lnk/creds"}, str(missing)) == [expected]


class TestAPathRoleReadsBytesKeysAndObjects:
    """``x-airlock-role: path`` makes the argument's string, and each string item reached
    through arrays alone, a path whatever its shape. Bytes there are read as a string there
    is. A mapping key, and a string under an object's property (``mode``, ``label``), are
    read by the nested rule as under a path-named key."""

    @staticmethod
    def _tool(ws: Path) -> Any:
        from agent_airlock.roles import argument_roles

        @Airlock(config=_config(ws))
        @argument_roles(doc="path")
        def get(doc: Any) -> str:
            return "ran"

        return get

    def test_bytes(self, ws: Path) -> None:
        get = self._tool(ws)
        for doc in (
            b"link/creds",
            [b"link/creds"],
            bytearray(b"link/creds"),
            memoryview(b"link/creds"),
            b"de:/.env",
            b"xy://creds",
            b"link",  # a path whatever its shape, as a string there is
            {"k": [b"link/creds"]},
        ):
            assert isinstance(get(doc=doc), dict), doc
        for doc in (b"o.txt", [b"de:/notes.txt"], {"data": b"hello world"}):
            assert get(doc=doc) == "ran", doc

    def test_bytes_meet_the_roots(
        self, ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        get = self._tool(ws)
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        monkeypatch.chdir(elsewhere)  # a plain word opens elsewhere/notes, outside the roots
        for doc in ("notes", b"notes", [b"notes"]):
            assert isinstance(get(doc=doc), dict), doc

    def test_mapping_keys(self, ws: Path) -> None:
        get = self._tool(ws)
        for doc in ({"link/pwn2": "x"}, {"de://.env": 1}, [{"link/creds": "x"}], {"xy://c": 1}):
            assert isinstance(get(doc=doc), dict), doc
        assert get(doc={"notes": "x", "de:/notes.txt": "y"}) == "ran"

    def test_object_properties_are_read_by_the_nested_rule(self, ws: Path) -> None:
        get = self._tool(ws)
        inside = str(ws / "o.txt")
        for doc in (
            [{"path": inside, "mode": "r", "encoding": "utf-8"}],
            {"path": inside, "label": "Quarterly report"},
            {"a": {"b": ["north", "south"]}},
        ):
            assert get(doc=doc) == "ran", doc
        for doc in ({"path": "xy://creds"}, {"a": "link/creds"}, [{"o": {"x": "de:/.env"}}]):
            assert isinstance(get(doc=doc), dict), doc

    def test_through_a_door(self, ws: Path, tmp_path: Path) -> None:
        engine = _engine(tmp_path, ws)
        inside = str(ws / "o.txt")

        def check(doc: Any, base: str) -> str:
            kind = "array" if isinstance(doc, list) else "object"
            role = {"type": kind, "x-airlock-role": "path"}
            request = {
                "schema": "airlock.check/v1",
                "tool": {
                    "name": "get",
                    "input_schema": {"type": "object", "properties": {"doc": role}},
                },
                "arguments": {"doc": doc},
            }
            with reading_under(base):
                return str(engine.check(request).decision)

        for base in (str(ws), ""):
            for doc in (
                [{"path": inside, "mode": "r", "encoding": "utf-8"}],
                {"path": inside, "label": "Quarterly report"},
            ):
                assert check(doc, base) == "allow", (doc, base)
            for doc in ({"link/creds": 1}, [{"link/creds": "x"}], {"path": "xy://creds"}):
                assert check(doc, base) == "deny", (doc, base)

    def test_the_hook_doors_own_reading(self) -> None:
        from agent_airlock.doors.hosts._base import _Anchoring, _path_reading

        anchoring = _Anchoring(cwd="", usable=False)  # a hook that named no directory
        doc = [{"path": "/srv/a.txt", "mode": "r", "label": "Quarterly report"}]
        anchoring.value(doc, argument="doc", key="doc", depth=0, role="path", legacy=True, sent=doc)
        assert anchoring.own_reads == [], anchoring.own_reads
        common: dict[str, Any] = {"argument": "doc", "depth": 2, "role": "path", "legacy": False}
        assert _path_reading("r", key="mode", is_key=False, in_object=True, **common) == ()
        assert _path_reading("r", key="doc", is_key=False, in_object=False, **common) == ("r",)
        for is_key in (False, True):
            found = _path_reading("lnk/x", key="mode", is_key=is_key, in_object=True, **common)
            assert found == ("lnk/x",), is_key


class TestThePathsFactReadsAsStepThreeDoes:
    """A web URL inside text, a base directory too deep to resolve under, and an object's
    property under a ``path`` role."""

    def test_prose_holding_a_web_url(self, ws: Path, tmp_path: Path) -> None:
        # a web URL's own ``..`` is no traversal of the text; one outside it is
        for value in (
            "see https://x.io/a/../b for details",
            "moved to wss://x.io/a/..\\b",
            "\ufeffhttps://x.io/../../etc",
            "Docs: HTTPS://x.io/../a, then https://y.io/b/../c.",
        ):
            assert _facts({"text": value}, str(ws)) == [], value
            # (1.3.11) with no directory named, each would traverse beside an entry named
            # for its first part: refused as relative, as step 3 refuses it
            with pytest.raises(NoBaseDirectory):
                _facts({"text": value}, "")
        passwd = os.path.realpath("/etc/passwd")
        for value in ("see ../../outside/creds", "../x https://y.io/a", "/etc/passwd https://y"):
            assert _facts({"text": value}, str(ws)), value
            with pytest.raises(NoBaseDirectory):
                _facts({"text": "see https://x.io/a then ../../outside/creds"}, "")
        assert passwd in _facts({"text": "/etc/passwd"}, "")
        outside = os.path.realpath(tmp_path / "outside")
        assert os.path.join(outside, "creds") in _facts({"d": "zz://../../outside/creds"}, str(ws))
        assert _facts({"d": "ahttps://../../outside/creds"}, str(ws))  # another scheme

    def test_a_base_too_deep_to_resolve_under(
        self, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # step 3 refuses a relative path there (resolution_failed): so does the fact
        from agent_airlock._base_dir import UnsearchableBase

        real = os.lstat

        def lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) == os.path.join(str(ws), "."):
                raise OSError(errno.ENAMETOOLONG, "File name too long", path)
            return real(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", lstat)
        for arguments in ({"path": "link/creds"}, {"files": ["notes.txt"]}):
            with pytest.raises(UnsearchableBase):
                _facts(arguments, str(ws))
        absolute = str(ws / "o.txt")
        assert _facts({"path": absolute}, str(ws)) == [absolute]

    def test_an_object_property_under_a_path_role(self, ws: Path, tmp_path: Path) -> None:
        roles = {"doc": "path"}
        inside = str(ws / "o.txt")
        for base in (str(ws), ""):
            for doc in (
                {"path": inside, "mode": "r"},
                [{"path": inside, "encoding": "utf-8", "label": "Quarterly report"}],
            ):
                assert _facts({"doc": doc}, base, roles=roles) == [inside], (doc, base)
        creds = os.path.realpath(tmp_path / "outside" / "creds")
        for doc in ({"a": "link/creds"}, [{"o": {"x": "xy://creds"}}], {"p": "../outside/creds"}):
            assert creds in _facts({"doc": doc}, str(ws), roles=roles), doc
        # the argument's value and its items are facts whatever their shape; a mapping key
        # is read by the nested rule, as step 3 reads it
        assert _facts({"doc": "r"}, str(ws), roles=roles) == [str(ws / "r")]
        assert _facts({"doc": ["r"]}, str(ws), roles=roles) == [str(ws / "r")]
        assert _facts({"doc": {"lnk": 1}}, str(ws), roles=roles) == []
        assert creds in _facts({"doc": {"link/creds": 1}}, str(ws), roles=roles)
        with pytest.raises(NoBaseDirectory):
            _facts({"doc": {"path": inside, "mode": "r/x"}}, "", roles=roles)
