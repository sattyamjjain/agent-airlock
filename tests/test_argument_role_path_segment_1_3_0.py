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
    @pytest.mark.parametrize("name", ["id", "attachment_id", "link_id", "issue_key", "page_slug"])
    def test_an_id_named_string_is_read_as_a_segment(self, name: str) -> None:
        assert _role(name, {"type": "string"}) == "path_segment"

    def test_a_declared_role_wins(self) -> None:
        assert _role("attachment_id", {"x-airlock-role": "free_text"}) == "free_text"

    def test_it_is_attacked_and_the_gap_names_the_role(self) -> None:
        schema = {"type": "object", "properties": {"attachment_id": {"type": "string"}}}
        families = {attack.family for attack in attacks_for(schema)}
        assert "path_segment" in families
        assert "x-airlock-role: path_segment" in _HINTS["path_segment"]
        assert _RULES["path_segment"][0] == "RT008"
