"""1.3.11: a string holding ``://`` after a first part no URL has, that a door cannot place.

Since 1.3.10 a string holding ``://`` is a path when the text before its first ``/`` names
a directory or a link where the tool opens it (``xy://creds`` opens ``xy:/creds`` beside a
link ``xy:``), and a URL when it names none. A door that names no directory (LiteLLM,
ContextForge, agentgateway, Docker MCP Gateway without ``--cwd``, a hook payload with no
``cwd``, ``airlock serve`` with no ``X-Airlock-Cwd``) cannot look, and read every such
string as a URL; ``airlock permission-prompt`` looks in its own directory, which may not
be the tool's.

Where the text before the first ``://`` is one token that is no scheme word (``x_y``,
``1x``, ``xy:``, ``sub/xy``, ``link/a``, a leading space, a character outside ASCII), only
a path reads the string so. Such a door now refuses it as a relative path no working
directory was named for, at every place the path check would read it as a path if its
first part named an entry, unless (permission-prompt) a first part of it surely names a
directory or a link where the door looks. A scheme word (``xy``, ``https``, ``s3``,
``jdbc:postgresql``) and prose (``a b://``) keep the 1.3.10 reading everywhere, and so do
a URL-named argument or key and an argument with the ``url`` role. A door that knows its
directory keeps its 1.3.10 verdicts, and so does a system where no file name holds a colon
(Windows); a drive-rooted value (``C://Users/a.txt``) is never read by the new rule.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock._base_dir import NoBaseDirectory, reading_under, unplaceable
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.guards import GuardBinding, GuardCall

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no ':' in a Windows name")

#: Strings whose text before the first ``://`` is one token and no scheme word: each opens
#: a file beside an entry named for its first part, and nothing but a path reads it so.
_UNPLACED = [
    "x_y://creds",
    "1x://creds",
    "xy:://creds",
    "x\udcffy://creds",
    "\u00e91://creds",
    "sub/xy://creds",
    "link/a://creds",
    " xy://creds",
    "\txy://creds",
    "xy ://creds",
    "\ufeffhttps://creds",
    "://creds",
]

#: Strings led by a scheme word, or prose: each keeps its 1.3.10 reading in every door.
_KEPT = [
    "xy://creds",
    "XY://creds",
    "https://creds",
    "s3://bucket/key.json",
    "hf://datasets/org/name",
    "jdbc:postgresql://h/db",
    "duckdb:///data.db",
    "git+https://x/y.git",
    "a b://creds",
    "see https://x.io/a for details",
]

_SCHEMA = {
    "type": "object",
    "properties": {
        "document": {}, "dataset": {}, "dsn": {}, "object": {}, "config": {}, "documents": {},
        "url": {}, "link": {}, "options": {}, "doc": {"x-airlock-role": "url"},
        "note": {"x-airlock-role": "free_text"},
    },
}  # fmt: skip


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    """The tool's directory: ``xy:``, ``x_y:`` and ``link`` are links out of it, ``de:`` a
    directory in it holding a denied ``.env``; ``sub`` and ``elsewhere`` hold nothing."""
    ws = (tmp_path / "ws").resolve()
    outside = (tmp_path / "outside").resolve()
    (ws / "de:").mkdir(parents=True)
    (ws / "sub").mkdir()
    (tmp_path / "elsewhere").mkdir()
    outside.mkdir()
    (outside / "creds").write_text("s\n")
    (ws / "de:" / ".env").write_text("e\n")
    os.symlink(outside, ws / "xy:")
    os.symlink(outside, ws / "x_y:")
    os.symlink(outside, ws / "link")
    return ws


def _engine(tmp_path: Path, ws: Path, **settings: Any) -> DecisionEngine:
    fs = FilesystemPolicy(allowed_roots=[ws], deny_patterns=[".env"])
    return DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(filesystem_policy=fs, audit_log_path=tmp_path / "audit.jsonl"),
        state_dir=tmp_path / "state",
        **settings,
    )


def _check(engine: DecisionEngine, arguments: dict[str, Any], base: str) -> tuple[str, Any]:
    # every argument declared, the roles of _SCHEMA kept
    properties = {**{name: {} for name in arguments}, **_SCHEMA["properties"]}
    request = {
        "schema": "airlock.check/v1",
        "tool": {"name": "get", "input_schema": {"type": "object", "properties": properties}},
        "arguments": arguments,
    }
    with reading_under(base):
        verdict = engine.check(request)
    return str(verdict.decision), verdict.rule_id


def _hook(document: Any, cwd: Path | None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__fs__get",
        "tool_input": {"document": document},
    }
    if cwd is not None:
        payload["cwd"] = str(cwd)
    return json.loads(json.dumps(payload))  # as the host sends it


def _docker(document: Any) -> dict[str, Any]:
    params = {"name": "get", "arguments": {"document": document}}
    return json.loads(json.dumps({"Session": {}, "Params": params, "Extra": None}))


def _docker_refused(engine: DecisionEngine, document: Any, cwd: Path | None) -> bool:
    answer = decide_hook(engine, HOSTS["docker-mcp"], _docker(document),
                         cwd=None if cwd is None else str(cwd))  # fmt: skip
    return bool(answer.stdout) and bool(json.loads(answer.stdout).get("isError"))


class TestADoorThatNamesNoDirectory:
    @pytest.mark.parametrize("value", _UNPLACED)
    def test_serve_with_no_cwd_refuses_it_as_relative(
        self, tmp_path: Path, ws: Path, value: str
    ) -> None:
        engine = _engine(tmp_path, ws)
        assert _check(engine, {"document": value}, "") == ("deny", "relative_path")

    @pytest.mark.parametrize(
        "arguments",
        [
            {"dataset": "x_y://datasets/org/name"},
            {"dsn": "1x:///data.db"},
            {"object": "sub/r2://bucket/key.json"},
            {"config": {"source": "x_y://org/model/config.json"}},
            {"documents": ["x_y://b/k.json"]},
            {"options": {"note": "x_y://creds.txt"}},
            {"x_y://creds": 1},
        ],
    )
    def test_at_every_path_place(self, tmp_path: Path, ws: Path, arguments: dict[str, Any]) -> None:
        engine = _engine(tmp_path, ws)
        assert _check(engine, arguments, "") == ("deny", "relative_path")

    @pytest.mark.parametrize(
        "arguments",
        [
            {"url": "x_y://creds"},
            {"link": " https://creds"},
            {"options": {"url": "1x://bucket/key.json"}},
            {"config": {"url": "sub/xy://x.io/a/b.json"}},
            {"doc": "x_y://creds"},  # the url role
            {"note": "see x_y://creds in the notes"},  # the free_text role
            {"options": {"note": "x_y://creds"}},  # nested, and no path if x_y: were there
            {"documents": ["x_y://creds"]},  # an item with no extension: step 3 reads none
            {"document": "a sentence with no path"},
        ],
    )
    def test_a_url_place_and_free_text_keep_their_verdict(
        self, tmp_path: Path, ws: Path, arguments: dict[str, Any]
    ) -> None:
        engine = _engine(tmp_path, ws)
        assert _check(engine, arguments, "")[0] == "allow"

    @pytest.mark.parametrize("value", _KEPT)
    def test_a_scheme_word_or_prose_keeps_the_1_3_10_reading(
        self, tmp_path: Path, ws: Path, value: str
    ) -> None:
        # a URL under a key naming no path, a relative path under a path-named one
        engine = _engine(tmp_path, ws)
        assert _check(engine, {"document": value}, "") == ("allow", None)
        assert _check(engine, {"path": value}, "") == ("deny", "relative_path")
        assert decide_hook(engine, HOSTS["claude-code"], _hook(value, None)).exit_code == 0
        assert not _docker_refused(engine, value, None)
        with reading_under(""):
            assert not unplaceable(value)

    @pytest.mark.parametrize("value", ["x_y://creds", " https://creds", "link/a://creds"])
    def test_a_hook_payload_with_no_cwd(self, tmp_path: Path, ws: Path, value: str) -> None:
        engine = _engine(tmp_path, ws)
        assert decide_hook(engine, HOSTS["claude-code"], _hook(value, None)).exit_code == 2

    @pytest.mark.parametrize("host", ["claude-code", "docker-mcp"])
    def test_a_hook_refuses_it_by_the_relative_path_rule(
        self, tmp_path: Path, ws: Path, host: str
    ) -> None:
        # the rule and hint a hook with no working directory gives a plain relative path
        from agent_airlock.doors.hosts._base import hook_verdict

        engine, adapter = _engine(tmp_path, ws), HOSTS[host]
        for value in ("docs/a.txt", "x_y://creds", " https://creds", "sub/xy://creds"):
            payload = _hook(value, None) if host == "claude-code" else _docker(value)
            verdict = hook_verdict(engine, adapter, adapter.parse(payload))
            assert (verdict.decision, verdict.rule_id) == ("deny", "door_relative_path"), value
            assert verdict.fix_hints == ["Call the tool with an absolute path."]

    @pytest.mark.parametrize("value", ["x_y://creds", "\ufeffhttps://creds", "xy:://creds"])
    def test_docker_mcp_with_no_cwd(self, tmp_path: Path, ws: Path, value: str) -> None:
        engine = _engine(tmp_path, ws)
        assert _docker_refused(engine, value, None)

    @pytest.mark.parametrize("value", ["x_y://creds", "1x://creds", "sub/xy://creds"])
    def test_the_litellm_guardrail(self, tmp_path: Path, ws: Path, value: str) -> None:
        from agent_airlock.integrations.litellm_guardrail import AirlockGuardrail

        guardrail = SimpleNamespace(airlock_engine=_engine(tmp_path, ws))
        data = {"mcp_tool_name": "get", "mcp_arguments": {"document": value},
                "mcp_input_schema": _SCHEMA}  # fmt: skip
        verdict = AirlockGuardrail._verdict(guardrail, data)
        assert (verdict.decision, verdict.rule_id) == ("deny", "relative_path")
        url = {**data, "mcp_arguments": {"url": value}}
        assert AirlockGuardrail._verdict(guardrail, url).decision == "allow"
        kept = {**data, "mcp_arguments": {"document": "xy://creds"}}
        assert AirlockGuardrail._verdict(guardrail, kept).decision == "allow"  # as in 1.3.10

    @pytest.mark.parametrize("value", ["x_y://creds", " https://creds"])
    def test_contextforge(self, tmp_path: Path, ws: Path, value: str) -> None:
        from agent_airlock.doors.contextforge import invoke_hook

        context = {"state": {}, "global_context": {"request_id": "r", "user": "u",
                   "metadata": {"tool": {"name": "get", "input_schema": _SCHEMA}}}}  # fmt: skip
        engine = _engine(tmp_path, ws)

        def invoke(arguments: dict[str, Any]) -> dict[str, Any]:
            payload = {"name": "get", "args": arguments}
            return invoke_hook(engine, "tool_pre_invoke", "P", payload, context)["result"]

        assert invoke({"document": value})["continue_processing"] is False
        assert invoke({"url": value}) == {"continue_processing": True}

    @pytest.mark.parametrize("value", ["x_y://creds", " https://creds"])
    def test_agentgateway(self, tmp_path: Path, ws: Path, value: str) -> None:
        from agent_airlock.doors.ext_mcp import ExtMcpPolicy, _length_delimited, decode_result

        policy = ExtMcpPolicy(_engine(tmp_path, ws, defer_to_host=False))

        def call(arguments: dict[str, Any]) -> dict[str, Any]:
            name = "get_" + "_".join(arguments)  # one tool per shape: each is pinned
            body = json.dumps({"name": name, "arguments": arguments}).encode()
            raw = (
                _length_delimited(1, b"s") + _length_delimited(2, b"tools/call")
                + _length_delimited(4, body)
            )  # fmt: skip
            return decode_result(policy.check_request(raw))

        assert "error" in call({"document": value})
        assert call({"url": value}) == {"pass": True}

    def test_a_policy_engine_reads_it_as_relative_too(self, tmp_path: Path, ws: Path) -> None:
        # with no FilesystemPolicy, a Cedar / Rego / CEL policy over the paths fact is the
        # only reader of paths: it is refused there as relative too
        from agent_airlock.policy_engines import ExternalPolicyGuard, checked_facts

        class _Any:
            def decide(self, facts: Any) -> tuple[bool, str]:
                return True, ""

        binding = GuardBinding(ExternalPolicyGuard(_Any()), tools=("*",))
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], guards=(binding,)),
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            state_dir=tmp_path / "state",
        )
        decision, rule = _check(engine, {"document": "x_y://creds"}, "")
        assert decision == "deny" and "relative_path" in str(rule)
        assert _check(engine, {"document": "https://creds"}, "")[0] == "allow"  # as in 1.3.10
        assert _check(engine, {"url": "x_y://creds"}, "")[0] == "allow"
        assert _check(engine, {"note": "see x_y://creds in the notes"}, "")[0] == "allow"
        call = GuardCall(tool="t", arguments={"dsn": "x_y://creds"}, session_id=None, metadata={})
        with reading_under(""), pytest.raises(NoBaseDirectory):
            checked_facts(call)


class TestADoorThatKnowsItsDirectory:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("xy://creds", "deny"),  # beside the link xy: (1.3.10)
            ("x_y://creds", "deny"),
            ("de://.env", "deny"),
            ("qq://creds", "allow"),  # names nothing there: a URL
            ("1x://creds", "allow"),
            ("https://example.com/a.json", "allow"),
            ("a b://creds", "allow"),
            (" xy://creds", "deny"),  # trimmed, as a host may read it: beside xy:
            ("link/a://creds", "deny"),  # through the link ``link`` (1.3.10)
            ("zz/a://creds", "allow"),
        ],
    )
    def test_its_1_3_10_verdicts_stand(
        self, tmp_path: Path, ws: Path, value: str, expected: str
    ) -> None:
        engine = _engine(tmp_path, ws)
        assert _check(engine, {"document": value}, str(ws))[0] == expected
        code = decide_hook(engine, HOSTS["claude-code"], _hook(value, ws)).exit_code
        assert (code == 0) is (expected == "allow"), value
        assert _docker_refused(engine, value, ws) is (expected == "deny"), value


class TestWhereTheRuleDoesNotApply:
    def test_where_no_name_holds_a_colon(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock import _base_dir

        monkeypatch.setattr(_base_dir, "_COLONS_IN_NAMES", False)  # as on Windows
        engine = _engine(tmp_path, ws)
        assert _check(engine, {"document": "x_y://creds"}, "")[0] == "allow"
        with reading_under(""):
            assert not unplaceable("x_y://creds")

    @pytest.mark.parametrize(
        "value", ["C://Users/a.txt", "c:/Users/a.txt", "C:\\\\Users\\a", " C://Users/a.txt"]
    )
    def test_a_drive_rooted_value(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch, value: str
    ) -> None:
        from agent_airlock import _base_dir

        engine = _engine(tmp_path, ws)
        with reading_under(""):
            assert not unplaceable(value)
        verdicts = [_check(engine, {"document": value}, base) for base in ("", str(ws))]
        monkeypatch.setattr(_base_dir, "_COLONS_IN_NAMES", False)  # the rule off
        assert verdicts == [_check(engine, {"document": value}, base) for base in ("", str(ws))]

    def test_in_process_and_absolute(self, ws: Path) -> None:
        assert not unplaceable("x_y://creds")  # no door: the process reads its own directory
        with reading_under(str(ws)):
            assert not unplaceable("q_q://creds")  # a directory the host named
        with reading_under(""):
            assert not unplaceable(f"{ws}/x_y://creds")
            assert not unplaceable("docs/a.txt")  # no ://: the relative-path rule's
            assert unplaceable("x_y://creds")

    @pytest.mark.parametrize("value", _UNPLACED)
    def test_one_token_that_is_no_scheme_word(self, value: str) -> None:
        with reading_under(""):
            assert unplaceable(value)

    def test_prose_is_read_as_in_1_3_10(self) -> None:
        # two words or more before the first ``://``; one word and a space is one token
        with reading_under(""):
            for value in ("see x_y://creds", "a b://creds", "x\ty://creds", "1 x_y://c"):
                assert not unplaceable(value), value
            for value in ("see ://creds", " x_y://creds", "x_y \n://creds"):
                assert unplaceable(value), value
            # only ASCII whitespace parts two words: U+00A0 or U+001C joins one token
            for value in ("see\u00a0https://x.io/a", "a\x1cb://creds"):
                assert unplaceable(value), value

    def test_the_first_double_slash_decides(self) -> None:
        with reading_under(""):
            assert not unplaceable("xy://x_y://creds")  # beside ``xy:``: a scheme word
            assert unplaceable("x_y://https://creds")


class TestTheServersOwnDirectory:
    """``airlock permission-prompt``: the door reads under its own directory, assumed."""

    @pytest.mark.parametrize("where", ["ws", "sub", "elsewhere"])
    def test_a_first_part_it_holds_as_a_directory_or_link(
        self, tmp_path: Path, ws: Path, where: str
    ) -> None:
        directory = {"ws": ws, "sub": ws / "sub", "elsewhere": tmp_path / "elsewhere"}[where]
        with reading_under(str(directory), assumed=True):
            assert unplaceable("x_y://creds") is (where != "ws")
            assert unplaceable("link/a://creds") is (where != "ws")
            assert unplaceable("q_q://creds")
            # a scheme word is read as in 1.3.10, whatever the directory holds
            assert not unplaceable("xy://creds")
            assert not unplaceable("https://creds")

    def test_a_first_part_that_is_a_plain_file_places_nothing(
        self, tmp_path: Path, ws: Path
    ) -> None:
        (ws / "sub" / "q_q:").write_text("x\n")
        os.symlink(ws / "missing", ws / "sub" / "d_l:")
        with reading_under(str(ws / "sub"), assumed=True):
            assert unplaceable("q_q://creds")
            assert not unplaceable("d_l://creds")  # a dangling link: the tool may follow it
            # a lookup that failed for another reason than absence is no proof either
            assert unplaceable("x_" * 150 + "://creds")
            assert unplaceable("x\x00y://creds")

    def test_the_paths_fact_refuses_it_as_relative(self, tmp_path: Path, ws: Path) -> None:
        from agent_airlock.policy_engines import checked_facts

        def facts(arguments: dict[str, Any], directory: Path) -> list[str]:
            call = GuardCall(tool="t", arguments=arguments, session_id=None, metadata={})
            with reading_under(str(directory), assumed=True):
                return list(checked_facts(call)["paths"])

        for arguments in ({"document": "x_y://creds"}, {"path": "1x://x.io/a"}):
            with pytest.raises(NoBaseDirectory):
                facts(arguments, tmp_path / "elsewhere")
        creds = os.path.realpath(ws / "x_y:" / "creds")
        assert creds in facts({"path": "x_y://creds"}, ws)  # its first part is there
        assert facts({"url": "x_y://creds"}, tmp_path / "elsewhere") == []
        assert facts({"document": "xy://creds"}, tmp_path / "elsewhere") == []  # 1.3.10

    def test_the_prompt_refuses_it(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.mcp.permission_prompt import decide

        monkeypatch.chdir(tmp_path / "elsewhere")
        engine = _engine(tmp_path, ws)
        policy = SecurityPolicy(allowed_tools=["*"])
        for tool, arguments in (("mcp__fs__get", {"document": "x_y://creds"}),
                                ("mcp__fs__name", {"x_y://creds": 1})):  # fmt: skip
            answer = asyncio.run(decide(policy, tool, arguments, "toolu_1", engine=engine))
            assert answer["behavior"] == "deny", arguments
        # a scheme word keeps the 1.3.10 reading: nothing named xy: here, so a URL
        kept = asyncio.run(decide(policy, "mcp__fs__get", {"document": "xy://creds"}, "t2",
                                  engine=engine))  # fmt: skip
        assert kept["behavior"] == "allow"
