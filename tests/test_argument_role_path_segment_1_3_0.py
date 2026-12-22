"""The ``path_segment`` argument role (1.3.0): an ID a tool puts into a URL path.

NVD published this class on 2026-12-15 for mcp-atlassian: CVE-2026-152952 (CVSS 4.0 9.3),
"path injection and SSRF ... by supplying an unvalidated attachment_id to
confluence_download_attachment. Attackers can use ../ sequences to read arbitrary
Confluence REST paths" (https://nvd.nist.gov/vuln/detail/CVE-2026-152952), with
CVE-2026-152949 and CVE-2026-152977 (``jira_remove_issue_link``'s ``link_id``) beside it.

Measured at 1dc6249 (1.2.1): ``@Airlock()`` on ``confluence_download_attachment(attachment_id:
str)`` and ``jira_remove_issue_link(link_id: str)`` ran for every one of
``../../rest/api/content/123``, ``att123/../../../rest/api/space``,
``..%2f..%2frest%2fapi%2fspace``, ``.%2e/.%2e/rest/api/space``, ``%2e%2e%2f%2e%2e%2fadmin``
and ``..\\..\\rest``: nothing on the call path read an ID as a path segment.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy, argument_roles
from agent_airlock._path_segment import segment_problem
from agent_airlock.doors.contract import ToolContract
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.red_team import _HINTS, _RULES, _role, attacks_for
from agent_airlock.roles import ROLES

WHY = [
    "../../rest/api/content/123",
    "att123/../../../rest/api/space",
    "..%2f..%2frest%2fapi%2fspace",
    ".%2e/.%2e/rest/api/space",
    "%2e%2e%2f%2e%2e%2fadmin",
    "..\\..\\rest",
]
MORE = [
    "／rest",  # fullwidth solidus, NFKC-folded to /
    "%252e%252e%252f",  # double-encoded ../
    "a?b",
    "a#b",
    "",
    "a\x00",
    "..",
    ".",
    "%2E%2E",
    "..;jsessionid=x",  # a servlet path parameter hides `..` (Tomcat, Jetty)
    "．．",  # fullwidth full stops, NFKC `..`
    "a%0ab",  # a decoded control character
    "%2525252525252f",  # encoded deeper than the check reads
]
PLAIN = ["123456", "att-123", "PROJ-1", "10001", "my page", "v1.2", "100%"]


def _download() -> Any:
    @Airlock(config=AirlockConfig(enable_audit_log=False))
    @argument_roles(attachment_id="path_segment")
    def confluence_download_attachment(attachment_id: str) -> str:
        return "ran"

    return confluence_download_attachment


def _reason(result: Any) -> str | None:
    return None if result == "ran" else result["block_reason"]


class TestTheRole:
    def test_it_is_a_role(self) -> None:
        assert "path_segment" in ROLES

    @pytest.mark.parametrize("value", WHY + MORE)
    def test_a_value_that_leaves_its_segment_is_refused(self, value: str) -> None:
        assert _reason(_download()(attachment_id=value)) == "path_segment_escape"

    @pytest.mark.parametrize("value", PLAIN)
    def test_a_plain_id_runs(self, value: str) -> None:
        assert _download()(attachment_id=value) == "ran"

    @pytest.mark.parametrize("value", WHY)
    def test_an_argument_without_the_role_is_read_as_before(self, value: str) -> None:
        @Airlock(config=AirlockConfig(enable_audit_log=False))
        def jira_remove_issue_link(link_id: str) -> str:
            return "ran"

        assert jira_remove_issue_link(link_id=value) == "ran"

    def test_a_positional_id_is_read(self) -> None:
        assert _reason(_download()("../../rest/api/space")) == "path_segment_escape"

    def test_each_item_of_a_list_is_read(self) -> None:
        @Airlock(config=AirlockConfig(enable_audit_log=False))
        @argument_roles(ids="path_segment")
        def tool(ids: list[str]) -> str:
            return "ran"

        assert tool(ids=["1", "2"]) == "ran"
        assert _reason(tool(ids=["1", "../admin"])) == "path_segment_escape"
        mixed: Any = ["1", 2]
        assert _reason(tool(ids=mixed)) == "path_segment_escape"

    def test_a_value_that_is_not_text_is_refused(self) -> None:
        @Airlock(config=AirlockConfig(enable_audit_log=False))
        @argument_roles(key="path_segment")
        def tool(key: Any) -> str:
            return "ran"

        assert _reason(tool(key={"a": "b"})) == "path_segment_escape"

    def test_the_refusal_names_the_argument_and_never_the_value(self) -> None:
        result = _download()(attachment_id="../../rest/api/space")
        assert result["metadata"]["argument"] == "attachment_id"
        assert "rest/api" not in result["error"] and "rest/api" not in json.dumps(
            result["fix_hints"]
        )
        assert result["retryable"] is True

    def test_it_runs_under_a_policy_too(self) -> None:
        @Airlock(
            policy=SecurityPolicy(allowed_tools=["*"]),
            config=AirlockConfig(enable_audit_log=False),
        )
        @argument_roles(attachment_id="path_segment")
        def tool(attachment_id: str) -> str:
            return "ran"

        assert _reason(tool(attachment_id="../x")) == "path_segment_escape"
        assert tool(attachment_id="123") == "ran"

    def test_shadow_mode_records_instead_of_refusing(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"

        @Airlock(
            policy=SecurityPolicy(allowed_tools=["*"], enforcement="shadow"),
            config=AirlockConfig(audit_log_path=audit),
        )
        @argument_roles(attachment_id="path_segment")
        def tool(attachment_id: str) -> str:
            return "ran"

        assert tool(attachment_id="../../rest/api/space") == "ran"
        records = [
            json.loads(line) for line in audit.read_text().splitlines() if line.startswith("{")
        ]
        (entry,) = records[0]["shadow_refusals"]
        assert (entry["layer"], entry["block_reason"]) == (
            "2.74:path_segment",
            "path_segment_escape",
        )


class TestTheReader:
    @pytest.mark.parametrize("value", WHY + MORE)
    def test_each_value_has_a_problem(self, value: str) -> None:
        assert segment_problem(value) is not None

    @pytest.mark.parametrize("value", PLAIN)
    def test_a_plain_id_has_none(self, value: str) -> None:
        assert segment_problem(value) is None

    @pytest.mark.timing
    def test_a_long_value_is_read_in_linear_time(self) -> None:
        """Best of three at n and 4n: linear is about 4x; a quadratic reading about 16x."""
        import time

        def best(n: int) -> float:
            runs = []
            for _ in range(3):
                start = time.perf_counter()
                assert segment_problem("%2e%41" * n + "x") is None
                runs.append(time.perf_counter() - start)
            return min(runs)

        small, large = best(20_000), best(80_000)
        assert large < max(small * 10, 0.05), (small, large)


class TestADoor:
    SCHEMA = {
        "type": "object",
        "properties": {"attachment_id": {"type": "string", "x-airlock-role": "path_segment"}},
        "required": ["attachment_id"],
    }

    def test_the_schema_role_loads(self) -> None:
        contract = ToolContract.from_json_schema("confluence_download_attachment", self.SCHEMA)
        assert dict(contract.roles) == {"attachment_id": "path_segment"}

    def test_a_door_refuses_the_same(self, tmp_path: Path) -> None:
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path)

        def check(value: str) -> tuple[str, str | None]:
            verdict = engine.check(
                {
                    "schema": "airlock.check/v1",
                    "tool": {"name": "confluence_download_attachment", "input_schema": self.SCHEMA},
                    "arguments": {"attachment_id": value},
                }
            )
            return verdict.decision, verdict.block_reason

        assert check("../../rest/api/space") == ("deny", "path_segment_escape")
        assert check("..%2f..%2fadmin") == ("deny", "path_segment_escape")
        assert check("123456")[0] == "allow"


class TestTheRedTeamHint:
    @pytest.mark.parametrize(
        "name", ["id", "attachment_id", "link_id", "issue_key", "page_slug", "object_key"]
    )
    def test_an_id_named_string_gets_the_segment_attacks(self, name: str) -> None:
        schema = {"type": "object", "properties": {name: {"type": "string"}}}
        assert "path_segment" in {attack.family for attack in attacks_for(schema)}

    @pytest.mark.parametrize(
        ("name", "family"),
        [("file_id", "path"), ("webhook_id", "url"), ("script_id", "command")],
    )
    def test_beside_the_name_s_own_family_not_instead(self, name: str, family: str) -> None:
        """Round 1 of both reviews: 1.2.1 attacked these as paths, URLs or commands."""
        schema = {"type": "object", "properties": {name: {"type": "string"}}}
        families = {attack.family for attack in attacks_for(schema)}
        assert {family, "path_segment"} <= families

    @pytest.mark.parametrize("name", ["api_key", "secret_key", "access_key"])
    def test_a_credential_name_is_not_a_segment(self, name: str) -> None:
        schema = {"type": "object", "properties": {name: {"type": "string"}}}
        assert "path_segment" not in {attack.family for attack in attacks_for(schema)}

    def test_a_declared_role_wins(self) -> None:
        assert _role("attachment_id", {"x-airlock-role": "free_text"}) == "free_text"
        schema = {
            "type": "object",
            "properties": {"attachment_id": {"type": "string", "x-airlock-role": "free_text"}},
        }
        assert "path_segment" not in {attack.family for attack in attacks_for(schema)}

    def test_the_gap_names_the_role(self) -> None:
        assert "x-airlock-role: path_segment" in _HINTS["path_segment"]
        assert _RULES["path_segment"][0] == "RT008"


BAD = "../../rest/api/space"


class TestTheFirstReview:
    """Round 1 of both reviews (2026-12-16), against eb53c56e: where the role was dropped
    and what the reader missed."""

    def test_roles_above_airlock_count(self) -> None:
        @argument_roles(attachment_id="path_segment")
        @Airlock(config=AirlockConfig(enable_audit_log=False))
        def tool(attachment_id: str) -> str:
            return "ran"

        assert _reason(tool(attachment_id=BAD)) == "path_segment_escape"
        assert tool(attachment_id="123") == "ran"

    def test_roles_under_a_decorator_that_copies_no_attributes_count(self) -> None:
        def plain(func: Any) -> Any:
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                return func(*args, **kwargs)

            wrapper.__wrapped__ = func  # type: ignore[attr-defined]
            wrapper.__annotations__ = func.__annotations__
            return wrapper

        @Airlock(config=AirlockConfig(enable_audit_log=False))
        @plain
        @argument_roles(attachment_id="path_segment")
        def tool(attachment_id: str) -> str:
            return "ran"

        assert _reason(tool(attachment_id=BAD)) == "path_segment_escape"

    def test_a_role_on_kwargs_covers_every_item(self) -> None:
        @Airlock(config=AirlockConfig(enable_audit_log=False))
        @argument_roles(path_params="path_segment")
        def tool(**path_params: str) -> str:
            return "ran"

        assert tool(space="DOC", page="12") == "ran"
        assert _reason(tool(space="DOC", page=BAD)) == "path_segment_escape"

    def test_a_role_naming_no_parameter_warns(self) -> None:
        with pytest.warns(UserWarning, match="has no parameter"):

            @argument_roles(attachment_ID="path_segment")
            def tool(attachment_id: str) -> str:
                return "ran"

    def test_a_segment_is_never_rebound_to_a_path(self, tmp_path: Path) -> None:
        import os

        from agent_airlock.filesystem import FilesystemPolicy

        root = tmp_path.resolve()
        policy = FilesystemPolicy(allowed_roots=[root], bind_resolved_paths=True)

        @Airlock(config=AirlockConfig(enable_audit_log=False, filesystem_policy=policy))
        @argument_roles(attachment_id="path_segment")
        def tool(attachment_id: str) -> str:
            return attachment_id

        before = os.getcwd()
        os.chdir(root)
        try:
            assert tool(attachment_id="data.json") == "data.json"
        finally:
            os.chdir(before)

    def test_named_tool_proxy_carries_the_role(self) -> None:
        from agent_airlock.integrations._tool_proxy import named_tool_proxy

        @argument_roles(attachment_id="path_segment")
        def download(attachment_id: str) -> str:
            return "ran"

        guarded = Airlock(config=AirlockConfig(enable_audit_log=False))(
            named_tool_proxy(download, name="download")
        )
        assert _reason(guarded(attachment_id=BAD)) == "path_segment_escape"

    def test_the_adk_shim_carries_the_role(self) -> None:
        from agent_airlock.integrations.google_adk import _relax_injected_params
        from agent_airlock.roles import roles_of

        @argument_roles(attachment_id="path_segment")
        def download(attachment_id: str, tool_context: Any = None) -> str:
            return "ran"

        assert roles_of(_relax_injected_params(download)) == {"attachment_id": "path_segment"}

    def test_a_langgraph_tool_s_function_roles_are_read(self) -> None:
        from agent_airlock.integrations.langgraph import _Gate
        from agent_airlock.roles import roles_of

        @argument_roles(attachment_id="path_segment")
        def download(attachment_id: str) -> str:
            return "ran"

        class Tool:
            func = download
            coroutine = None

        gate = _Gate(SecurityPolicy(allowed_tools=["*"]), None, None)
        guarded, _ = gate._guarded(Tool(), "download", is_async=False)
        assert roles_of(guarded) == {"attachment_id": "path_segment"}

    @pytest.mark.parametrize(
        "value",
        [
            ";x",  # Tomcat drops the parameter: an empty segment
            ";..",
            "%252525EF%252525BC%2525258E%252525EF%252525BC%2525258E",  # 4 decodes, then NFKC
            "%u002e%u002e",  # IIS
            "%c0%ae%c0%ae",  # overlong UTF-8
            "..\u2215admin",  # division slash
            "..\u00a5admin",  # yen, Windows best-fit backslash
            "..\u20a9admin",  # won
            " ..",
            "..\xa0",
        ],
    )
    def test_spellings_the_reader_missed(self, value: str) -> None:
        assert segment_problem(value) is not None

    def test_a_semicolon_inside_a_segment_still_passes(self) -> None:
        assert segment_problem("x;y") is None


class TestDoorSchemasOnTheFirstReview:
    def _check(self, schema: dict, value: str, tmp_path: Path) -> tuple[str, str | None]:
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path)
        verdict = engine.check(
            {
                "schema": "airlock.check/v1",
                "tool": {"name": "t", "input_schema": schema},
                "arguments": {"attachment_id": value},
            }
        )
        return verdict.decision, verdict.block_reason

    def test_a_role_behind_ref_applies(self, tmp_path: Path) -> None:
        schema = {
            "type": "object",
            "properties": {"attachment_id": {"$ref": "#/$defs/Id"}},
            "$defs": {"Id": {"type": "string", "x-airlock-role": "path_segment"}},
        }
        assert self._check(schema, BAD, tmp_path) == ("deny", "path_segment_escape")
        assert self._check(schema, "12", tmp_path)[0] == "allow"

    def test_a_role_on_array_items_applies(self, tmp_path: Path) -> None:
        schema = {
            "type": "object",
            "properties": {
                "attachment_id": {
                    "type": "array",
                    "items": {"type": "string", "x-airlock-role": "path_segment"},
                }
            },
        }
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path)
        verdict = engine.check(
            {
                "schema": "airlock.check/v1",
                "tool": {"name": "t", "input_schema": schema},
                "arguments": {"attachment_id": ["12", BAD]},
            }
        )
        assert (verdict.decision, verdict.block_reason) == ("deny", "path_segment_escape")

    @pytest.mark.parametrize(
        "prop",
        [
            {
                "type": "object",
                "properties": {"id": {"type": "string", "x-airlock-role": "path_segment"}},
            },
            {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {"id": {"type": "string", "x-airlock-role": "path_segment"}},
                },
            },
        ],
    )
    def test_a_role_no_check_reads_is_refused(self, prop: dict) -> None:
        from agent_airlock.doors.contract import ContractError

        with pytest.raises(ContractError, match="no check reads"):
            ToolContract.from_json_schema(
                "t", {"type": "object", "properties": {"attachment_id": prop}}
            )


_ID = {"type": "string", "x-airlock-role": "path_segment"}


def _door_check(tmp_path: Path, schema: dict, arguments: dict) -> Any:
    engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path)
    return engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": "t", "input_schema": {"type": "object", **schema}},
            "arguments": arguments,
        }
    )


class TestTheSecondReview:
    """Round 2 of the two reviews of the 1.3.0 change (on 004a420a)."""

    # door contracts: a position is a node together with the property it belongs to

    def test_a_def_shared_with_a_nested_property_is_refused(self) -> None:
        from agent_airlock.doors.contract import ContractError

        schema = {
            "type": "object",
            "properties": {
                "attachment_id": {"$ref": "#/$defs/Id"},
                "req": {"type": "object", "properties": {"other_id": {"$ref": "#/$defs/Id"}}},
            },
            "$defs": {"Id": _ID},
        }
        with pytest.raises(ContractError, match="no check reads"):
            ToolContract.from_json_schema("t", schema)

    @pytest.mark.parametrize(
        ("prop", "value"),
        [
            ({"anyOf": [_ID, {"type": "null"}]}, BAD),  # Optional[str]
            ({"type": "array", "items": {"type": "array", "items": _ID}}, [["12", BAD]]),
            ({"oneOf": [{"$ref": "#/$defs/Id"}]}, BAD),
        ],
    )
    def test_a_role_on_the_value_itself_is_applied(
        self, tmp_path: Path, prop: dict, value: Any
    ) -> None:
        verdict = _door_check(
            tmp_path,
            {"properties": {"attachment_id": prop}, "$defs": {"Id": _ID}},
            {"attachment_id": value},
        )
        assert (verdict.decision, verdict.block_reason) == ("deny", "path_segment_escape")

    @pytest.mark.parametrize(
        "schema",
        [
            # 1.2.1 accepted each of these; round 1 refused them
            {
                "properties": {
                    "rows": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "note": {"type": "string", "x-airlock-role": "free_text"}
                            },
                        },
                    }
                }
            },
            {
                "properties": {
                    "q": {"type": "string", "examples": [{"x-airlock-role": "path_segment"}]}
                }
            },
            {"properties": {"x-airlock-role": {"type": "string"}}},
        ],
    )
    def test_a_schema_with_no_unread_segment_role_is_accepted(self, schema: dict) -> None:
        ToolContract.from_json_schema("t", {"type": "object", **schema})

    # step 3 never rebinds a segment collected by **kwargs

    def test_a_kwargs_segment_is_never_rebound(self, tmp_path: Path) -> None:
        import os

        from agent_airlock.filesystem import FilesystemPolicy

        root = tmp_path.resolve()
        policy = FilesystemPolicy(allowed_roots=[root], bind_resolved_paths=True)

        @Airlock(config=AirlockConfig(enable_audit_log=False, filesystem_policy=policy))
        @argument_roles(kw="path_segment")
        def tool(**kw: Any) -> Any:
            return kw

        before = os.getcwd()
        os.chdir(root)
        try:
            assert tool(attachment_id="notes.txt") == {"attachment_id": "notes.txt"}
        finally:
            os.chdir(before)

    # roles reach the @Airlock wrapper however they are stacked, and are read per call

    def test_roles_above_a_wraps_decorator_above_airlock(self) -> None:
        import functools

        def logged(f: Any) -> Any:
            @functools.wraps(f)
            def inner(*a: Any, **k: Any) -> Any:
                return f(*a, **k)

            return inner

        @argument_roles(attachment_id="path_segment")
        @logged
        @Airlock(config=AirlockConfig(enable_audit_log=False))
        def tool(attachment_id: str) -> str:
            return "ran"

        assert _reason(tool(attachment_id=BAD)) == "path_segment_escape"
        assert tool(attachment_id="123") == "ran"

    def test_an_outer_role_cannot_drop_a_segment_role(self) -> None:
        @argument_roles(attachment_id="free_text")
        @Airlock(config=AirlockConfig(enable_audit_log=False))
        @argument_roles(attachment_id="path_segment")
        def tool(attachment_id: str) -> str:
            return "ran"

        assert _reason(tool(attachment_id=BAD)) == "path_segment_escape"

    def test_a_role_set_after_decoration_counts(self) -> None:
        from agent_airlock.roles import ROLES_ATTRIBUTE

        @Airlock(config=AirlockConfig(enable_audit_log=False))
        def inner_set(attachment_id: str) -> str:
            return "ran"

        assert inner_set(attachment_id=BAD) == "ran"
        setattr(inner_set.__wrapped__, ROLES_ATTRIBUTE, {"attachment_id": "path_segment"})
        assert _reason(inner_set(attachment_id=BAD)) == "path_segment_escape"

        @argument_roles(attachment_id="free_text")
        @Airlock(config=AirlockConfig(enable_audit_log=False))
        def changed(attachment_id: str) -> str:
            return "ran"

        getattr(changed, ROLES_ATTRIBUTE)["attachment_id"] = "path_segment"
        assert _reason(changed(attachment_id=BAD)) == "path_segment_escape"

    def test_roles_above_mcp_airlock(self) -> None:
        from fastmcp.exceptions import ToolError  # CI's test job installs [mcp]

        from agent_airlock.mcp import MCPAirlock

        @argument_roles(attachment_id="path_segment")
        @MCPAirlock(config=AirlockConfig(enable_audit_log=False))
        def tool(attachment_id: str) -> str:
            return "ran"

        with pytest.raises(ToolError, match="one URL path segment"):
            tool(attachment_id=BAD)
        assert tool(attachment_id="123") == "ran"

    # the adapters that build a signature from a schema read its roles

    def test_a_claude_sdk_input_schema_role_is_applied(self) -> None:
        import asyncio
        from types import SimpleNamespace

        from agent_airlock.integrations._claude_sdk_tools import guard_sdk_tool

        async def handler(args: Any) -> Any:
            return {"content": [{"type": "text", "text": "ran"}]}

        schema = {
            "type": "object",
            "properties": {"attachment_id": _ID},
            "required": ["attachment_id"],
        }
        tool = SimpleNamespace(
            name="get_attachment", description="", input_schema=schema, handler=handler
        )
        guarded = guard_sdk_tool(tool)
        refused = asyncio.run(guarded.handler({"attachment_id": BAD}))
        assert refused.get("is_error") is True
        assert "one URL path segment" in refused["content"][0]["text"]
        ran = asyncio.run(guarded.handler({"attachment_id": "123"}))
        assert ran["content"][0]["text"] == "ran"

    def test_a_langgraph_schema_role_is_applied(self) -> None:
        from agent_airlock.integrations.langgraph import _Gate
        from agent_airlock.roles import roles_of

        class Tool:
            name = "get_attachment"
            tool_call_schema = {"type": "object", "properties": {"attachment_id": _ID}}
            func = None
            coroutine = None

        guarded, _ = _Gate(policy=None, config=None, approvals=None)._guarded(
            Tool(), "get_attachment", is_async=False
        )
        assert roles_of(guarded) == {"attachment_id": "path_segment"}

    # the reader

    @pytest.mark.parametrize(
        "value",
        [
            "%f0%80%80%ae%f0%80%80%ae",  # 4-byte overlong `..`
            "..%f0%80%80%afadmin",  # 4-byte overlong `/`
            "%U002E%U002E",  # IIS escape, upper case
            "%fc%80%80%80%80%ae.",  # 6-byte overlong `.`
        ],
    )
    def test_longer_overlong_and_upper_case_escapes(self, value: str) -> None:
        assert segment_problem(value) is not None
        assert segment_problem("caf%c3%a9") is None

    # the red team

    @pytest.mark.parametrize(
        "name",
        [
            "ssh_key",
            "encryption_key",
            "gpg_key",
            "master_key",
            "stripe_key",
            "public_key",
            "license_key",
        ],
    )
    def test_a_key_named_like_a_credential_gets_no_segment_attacks(self, name: str) -> None:
        from agent_airlock.red_team import _segment_named

        assert not _segment_named(name, {"type": "string"})

    @pytest.mark.parametrize("name", ["ids", "attachment_ids", "issue_keys", "slug"])
    def test_plural_ids_get_segment_attacks(self, name: str) -> None:
        from agent_airlock.red_team import _segment_named

        assert _segment_named(name, {"type": "string"})


class TestTheThirdReview:
    """Round 3 of the two reviews (on b9e8e63d). These fixes were not reviewed again: three
    rounds is where review stops."""

    @pytest.mark.parametrize(
        "extra",
        [
            {"properties": {"q": {"type": "string"}}, "patternProperties": {"^a": _ID}},
            {
                "properties": {"q": {"type": "string"}},
                "dependentSchemas": {"q": {"properties": {"attachment_id": _ID}}},
            },
            {
                "properties": {"q": {"type": "string"}},
                "dependencies": {"q": {"properties": {"attachment_id": _ID}}},
            },
            {"allOf": [{"properties": {"attachment_id": _ID}}]},
            {
                "properties": {"attachment_id": {"$dynamicRef": "#meta"}},
                "$defs": {"Id": {"$dynamicAnchor": "meta", **_ID}},
            },
            # a role nothing names is one no check reads
            {"properties": {"q": {"type": "string"}}, "$defs": {"Unused": _ID}},
        ],
    )
    def test_a_segment_role_the_walk_does_not_reach_is_refused(self, extra: dict) -> None:
        from agent_airlock.doors.contract import ContractError, schema_roles

        with pytest.raises(ContractError, match="no check reads"):
            schema_roles("t", {"type": "object", **extra})

    def test_a_local_dynamic_ref_is_followed(self) -> None:
        from agent_airlock.doors.contract import schema_roles

        schema = {
            "type": "object",
            "properties": {"attachment_id": {"$dynamicRef": "#/$defs/Id"}},
            "$defs": {"Id": _ID},
        }
        assert schema_roles("t", schema) == {"attachment_id": "path_segment"}

    def test_a_value_under_default_is_no_role(self) -> None:
        from agent_airlock.doors.contract import schema_roles

        schema = {
            "type": "object",
            "properties": {"q": {"type": "object", "default": {"x-airlock-role": "path_segment"}}},
        }
        assert schema_roles("t", schema) == {}

    def test_roles_above_secure_tool(self) -> None:
        import asyncio

        from fastmcp import Client, FastMCP

        from agent_airlock.mcp import secure_tool

        mcp = FastMCP("t")

        @argument_roles(attachment_id="path_segment")
        @secure_tool(mcp, config=AirlockConfig(enable_audit_log=False))
        def download(attachment_id: str) -> str:
            return "ran"

        async def call(value: str) -> str:
            async with Client(mcp) as client:
                result = await client.call_tool(
                    "download", {"attachment_id": value}, raise_on_error=False
                )
                return str(result.content[0].text)

        assert "one URL path segment" in asyncio.run(call(BAD))
        assert asyncio.run(call("123")) == "ran"

    def test_roles_above_a_tool_object_holding_the_function(self) -> None:
        """FastMCP 2.x's ``@mcp.tool()`` returns a ``FunctionTool`` keeping the function at
        ``.fn`` (newer releases return the function): the roles reach the ``@Airlock``
        wrapper through it."""
        from agent_airlock.mcp import MCPAirlock

        def function(attachment_id: str) -> str:
            return "ran"

        guarded = MCPAirlock(config=AirlockConfig(enable_audit_log=False))(function)

        class FunctionTool:
            fn = guarded

        argument_roles(attachment_id="path_segment")(FunctionTool())
        from fastmcp.exceptions import ToolError

        with pytest.raises(ToolError, match="one URL path segment"):
            guarded(attachment_id=BAD)

    def test_roles_on_something_no_airlock_reads_warn(self) -> None:
        class Callable:
            def __call__(self, attachment_id: str) -> str:
                return "ran"

        with pytest.warns(UserWarning, match="not a function"):
            argument_roles(attachment_id="path_segment")(Callable())

    @pytest.mark.parametrize(
        "value",
        [
            "..%c0%af%80admin",  # an overlong `/`, then a stray continuation byte
            "..%c0%af%80%80admin",
            "..%e0%80%af%bfadmin",
            "%c0%ae%c0%ae%80",  # `..` once the stray byte is dropped
            "..%80",
        ],
    )
    def test_an_overlong_form_with_a_stray_byte(self, value: str) -> None:
        assert segment_problem(value) is not None
