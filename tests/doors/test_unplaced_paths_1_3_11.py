"""1.3.11: a string holding ``://`` that a door cannot place.

Since 1.3.10 a string holding ``://`` is a path when the text before its first ``/`` names
a directory or a link where the tool opens it (``xy://creds`` opens ``xy:/creds`` beside a
link ``xy:``), and a URL when it names none. A door that names no directory (LiteLLM,
ContextForge, agentgateway, Docker MCP Gateway without ``--cwd``, a hook payload with no
``cwd``, ``airlock serve`` with no ``X-Airlock-Cwd``) cannot look, and read every such
string as a URL; ``airlock permission-prompt`` looks in its own directory, which may not
be the tool's.

Such a door now refuses it as a relative path no working directory was named for, at
every place the path check would read it as a path if its first part named an entry,
whatever that first part says (``https:``, ``s3:``, ``x_y:``, ``a b:``, ``sub/xy:``) and
however it is spelled, unless (permission-prompt) a first part of it surely names a
directory or a link where the door looks. A URL-named argument or key and an argument
with the ``url`` role keep the 1.3.10 reading. A door that knows its directory keeps its
1.3.10 verdicts, and so does a system where no file name holds a colon (Windows); a
drive-rooted value (``C://Users/a.txt``) is never read by the new rule.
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

#: Strings that open a file outside the roots beside an entry named for their first part.
_UNPLACED = [
    "xy://creds",
    "x_y://creds",
    "1x://creds",
    "xy:://creds",
    "a b://creds",
    "x\udcffy://creds",
    "sub/xy://creds",
    "link/a://creds",
    "https://creds",
    "s3://bucket/key.json",
    " xy://creds",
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
    """The tool's directory: ``xy:`` and ``link`` are links out of it, ``de:`` a directory
    in it holding a denied ``.env``; ``sub`` and ``elsewhere`` hold nothing."""
    ws = (tmp_path / "ws").resolve()
    outside = (tmp_path / "outside").resolve()
    (ws / "de:").mkdir(parents=True)
    (ws / "sub").mkdir()
    (tmp_path / "elsewhere").mkdir()
    outside.mkdir()
    (outside / "creds").write_text("s\n")
    (ws / "de:" / ".env").write_text("e\n")
    os.symlink(outside, ws / "xy:")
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
    request = {
        "schema": "airlock.check/v1",
        "tool": {"name": "get", "input_schema": _SCHEMA},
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
            {"dataset": "hf://datasets/org/name"},
            {"dsn": "duckdb:///data.db"},
            {"object": "r2://bucket/key.json"},
            {"config": {"source": "hf://org/model/config.json"}},
            {"documents": ["s3://b/k.json"]},
            {"document": "file:///srv/a.txt"},
            {"options": {"note": "xy://creds.txt"}},
        ],
    )
    def test_a_custom_uri_at_a_path_place_is_refused(
        self, tmp_path: Path, ws: Path, arguments: dict[str, Any]
    ) -> None:
        engine = _engine(tmp_path, ws)
        assert _check(engine, arguments, "") == ("deny", "relative_path")

    @pytest.mark.parametrize(
        "arguments",
        [
            {"url": "xy://creds"},
            {"link": "https://creds"},
            {"options": {"url": "s3://bucket/key.json"}},
            {"config": {"url": "https://x.io/a/b.json"}},
            {"doc": "xy://creds"},  # the url role
            {"note": "see xy://creds in the notes"},  # the free_text role
            {"options": {"note": "xy://creds"}},  # nested, and no path if xy: were there
            {"document": "a sentence with no path"},
        ],
    )
    def test_a_url_place_and_free_text_keep_their_verdict(
        self, tmp_path: Path, ws: Path, arguments: dict[str, Any]
    ) -> None:
        engine = _engine(tmp_path, ws)
        assert _check(engine, arguments, "")[0] == "allow"

    @pytest.mark.parametrize("value", ["xy://creds", "https://creds", "link/a://creds"])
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
        for value in ("docs/a.txt", "xy://creds", "https://creds", "x_y://creds"):
            payload = _hook(value, None) if host == "claude-code" else _docker(value)
            verdict = hook_verdict(engine, adapter, adapter.parse(payload))
            assert (verdict.decision, verdict.rule_id) == ("deny", "door_relative_path"), value
            assert verdict.fix_hints == ["Call the tool with an absolute path."]

    @pytest.mark.parametrize("value", ["xy://creds", "https://creds", "a b://creds"])
    def test_docker_mcp_with_no_cwd(self, tmp_path: Path, ws: Path, value: str) -> None:
        engine = _engine(tmp_path, ws)
        assert _docker_refused(engine, value, None)

    @pytest.mark.parametrize("value", ["xy://creds", "https://creds", "sub/xy://creds"])
    def test_the_litellm_guardrail(self, tmp_path: Path, ws: Path, value: str) -> None:
        from agent_airlock.integrations.litellm_guardrail import AirlockGuardrail

        guardrail = SimpleNamespace(airlock_engine=_engine(tmp_path, ws))
        data = {"mcp_tool_name": "get", "mcp_arguments": {"document": value},
                "mcp_input_schema": _SCHEMA}  # fmt: skip
        verdict = AirlockGuardrail._verdict(guardrail, data)
        assert (verdict.decision, verdict.rule_id) == ("deny", "relative_path")
        url = {**data, "mcp_arguments": {"url": value}}
        assert AirlockGuardrail._verdict(guardrail, url).decision == "allow"

    @pytest.mark.parametrize("value", ["xy://creds", "https://creds"])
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

    @pytest.mark.parametrize("value", ["xy://creds", "https://creds"])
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
        decision, rule = _check(engine, {"document": "https://creds"}, "")
        assert decision == "deny" and "relative_path" in str(rule)
        assert _check(engine, {"url": "https://creds"}, "")[0] == "allow"
        assert _check(engine, {"note": "see xy://creds in the notes"}, "")[0] == "allow"
        call = GuardCall(tool="t", arguments={"dsn": "x_y://creds"}, session_id=None, metadata={})
        with reading_under(""), pytest.raises(NoBaseDirectory):
            checked_facts(call)


class TestADoorThatKnowsItsDirectory:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("xy://creds", "deny"),  # beside the link xy: (1.3.10)
            ("de://.env", "deny"),
            ("qq://creds", "allow"),  # names nothing there: a URL
            ("https://example.com/a.json", "allow"),
            ("a b://creds", "allow"),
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
        assert _check(engine, {"document": "xy://creds"}, "")[0] == "allow"
        with reading_under(""):
            assert not unplaceable("xy://creds")

    @pytest.mark.parametrize("value", ["C://Users/a.txt", "c:/Users/a.txt", "C:\\\\Users\\a"])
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
        assert not unplaceable("xy://creds")  # no door: the process reads its own directory
        with reading_under(str(ws)):
            assert not unplaceable("qq://creds")  # a directory the host named
        with reading_under(""):
            assert not unplaceable(f"{ws}/xy://creds")
            assert not unplaceable("docs/a.txt")  # no ://: the relative-path rule's
            assert unplaceable("xy://creds")


class TestTheServersOwnDirectory:
    """``airlock permission-prompt``: the door reads under its own directory, assumed."""

    @pytest.mark.parametrize("where", ["ws", "sub", "elsewhere"])
    def test_a_first_part_it_holds_as_a_directory_or_link(
        self, tmp_path: Path, ws: Path, where: str
    ) -> None:
        directory = {"ws": ws, "sub": ws / "sub", "elsewhere": tmp_path / "elsewhere"}[where]
        with reading_under(str(directory), assumed=True):
            assert unplaceable("xy://creds") is (where != "ws")
            assert unplaceable("link/a://creds") is (where != "ws")
            assert unplaceable("qq://creds")
            assert unplaceable("https://creds")

    def test_a_first_part_that_is_a_plain_file_places_nothing(
        self, tmp_path: Path, ws: Path
    ) -> None:
        (ws / "sub" / "qq:").write_text("x\n")
        os.symlink(ws / "missing", ws / "sub" / "dl:")
        with reading_under(str(ws / "sub"), assumed=True):
            assert unplaceable("qq://creds")
            assert not unplaceable("dl://creds")  # a dangling link: the tool may follow it
            # a lookup that failed for another reason than absence is no proof either
            assert unplaceable("x" * 300 + "://creds")
            assert unplaceable("x\x00y://creds")

    def test_the_paths_fact_refuses_it_as_relative(self, tmp_path: Path, ws: Path) -> None:
        from agent_airlock.policy_engines import checked_facts

        def facts(arguments: dict[str, Any], directory: Path) -> list[str]:
            call = GuardCall(tool="t", arguments=arguments, session_id=None, metadata={})
            with reading_under(str(directory), assumed=True):
                return list(checked_facts(call)["paths"])

        for arguments in ({"document": "xy://creds"}, {"path": "https://x.io/a"}):
            with pytest.raises(NoBaseDirectory):
                facts(arguments, tmp_path / "elsewhere")
        creds = os.path.realpath(ws / "xy:" / "creds")
        assert creds in facts({"path": "xy://creds"}, ws)  # its first part is there
        assert facts({"url": "xy://creds"}, tmp_path / "elsewhere") == []

    def test_the_prompt_refuses_it(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.mcp.permission_prompt import decide

        monkeypatch.chdir(tmp_path / "elsewhere")
        engine = _engine(tmp_path, ws)
        policy = SecurityPolicy(allowed_tools=["*"])
        for tool, arguments in (("mcp__fs__get", {"document": "https://creds"}),
                                ("mcp__fs__name", {"x_y://creds": 1})):  # fmt: skip
            answer = asyncio.run(decide(policy, tool, arguments, "toolu_1", engine=engine))
            assert answer["behavior"] == "deny", arguments
