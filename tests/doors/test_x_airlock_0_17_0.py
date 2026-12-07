"""The ``x-airlock`` schema keyword: built into the contract, enforced before any gate."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_airlock.doors.contract import ContractError, ToolContract
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.policy import SecurityPolicy


def _schema(**extension: Any) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {"url": {"type": "string", "x-airlock": extension}, "n": {"type": "integer"}},
        "required": ["url"],
    }


def _check(tmp_path: Path, schema: dict[str, Any], arguments: dict[str, Any]) -> Any:
    engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path)
    return engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": "fetch", "input_schema": schema},
            "arguments": arguments,
        }
    )


class TestBuilding:
    def test_a_role_in_x_airlock_is_a_role(self) -> None:
        contract = ToolContract.from_json_schema("fetch", _schema(role="url"))
        assert contract.roles["url"] == "url"

    @pytest.mark.parametrize(
        "extension",
        [
            {"rolle": "url"},
            {"role": "nope"},
            {"max_bytes": 0},
            {"max_bytes": True},
            {"max_bytes": "10"},
            {"allow_hosts": []},
            {"allow_hosts": ["*."]},
            {"allow_hosts": "api.example.com"},
        ],
    )
    def test_an_extension_the_contract_cannot_enforce_is_refused(
        self, extension: dict[str, Any]
    ) -> None:
        with pytest.raises(ContractError):
            ToolContract.from_json_schema("fetch", _schema(**extension))

    def test_two_different_roles_are_refused(self) -> None:
        schema = _schema(role="url")
        schema["properties"]["url"]["x-airlock-role"] = "path"
        with pytest.raises(ContractError, match="two different roles"):
            ToolContract.from_json_schema("fetch", schema)

    def test_a_limit_on_a_nested_property_is_refused(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "opts": {
                    "type": "object",
                    "properties": {"u": {"type": "string", "x-airlock": {"max_bytes": 5}}},
                }
            },
        }
        with pytest.raises(ContractError, match="nested property"):
            ToolContract.from_json_schema("fetch", schema)


class TestEnforcing:
    def test_max_bytes(self, tmp_path: Path) -> None:
        schema = _schema(max_bytes=40)
        assert _check(tmp_path, schema, {"url": "https://a.test/x"}).decision == "allow"
        refused = _check(tmp_path, schema, {"url": "https://a.test/" + "x" * 64})
        assert refused.decision == "deny"
        assert refused.rule_id == "x-airlock"
        assert "bytes" in (refused.reason or "")

    def test_max_bytes_counts_utf8_not_characters(self, tmp_path: Path) -> None:
        schema = _schema(max_bytes=12)
        assert _check(tmp_path, schema, {"url": "éééééé"}).decision == "deny"  # 14 bytes

    @pytest.mark.parametrize(
        ("url", "decision"),
        [
            ("https://api.example.com/v1", "allow"),
            ("https://eu.api.example.com/v1", "allow"),
            ("https://api.example.com.evil.test/", "deny"),
            ("https://evil.test/api.example.com", "deny"),
            ("ftp://api.example.com/", "deny"),
            ("api.example.com", "deny"),
            # Review finding: Python reads these as api.example.com, a WHATWG client
            # (Node, a browser) connects to evil.test.
            ("https://evil.test\\@api.example.com/", "deny"),
            ("https://evil.test%5C@api.example.com/", "deny"),
            ("https://user@api.example.com/", "deny"),
        ],
    )
    def test_allow_hosts(self, tmp_path: Path, url: str, decision: str) -> None:
        schema = _schema(allow_hosts=["api.example.com", "*.api.example.com"])
        assert _check(tmp_path, schema, {"url": url}).decision == decision

    def test_a_refusal_is_audited_and_spends_no_rate_token(self, tmp_path: Path) -> None:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], rate_limits={"fetch": "1/hour"}),
            state_dir=tmp_path,
        )
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "fetch", "input_schema": _schema(max_bytes=10)},
            "arguments": {"url": "https://a.test/long-enough"},
        }
        assert engine.check(request).decision == "deny"
        request["arguments"] = {"url": "x"}
        assert engine.check(request).decision == "allow"  # the token was still there
        audit = Path(engine.config.audit_log_path).read_text(encoding="utf-8")
        assert audit.count('"x-airlock"') >= 1
