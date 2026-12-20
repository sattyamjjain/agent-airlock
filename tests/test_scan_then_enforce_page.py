"""``docs/guide/scan-then-enforce.md``: the starter policy it prints, and the flow it describes.

The page tells a reader to write a starter policy file, check it, run it in shadow mode, read
the refusals and then enforce. Each step is run here against the file exactly as the page
prints it, so a page that drifts from the loader, the schema or shadow mode fails.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tomllib
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from agent_airlock import Airlock, load_policy_file
from agent_airlock.cli import policy as policy_cli

_PAGE = Path(__file__).resolve().parents[1] / "docs/guide/scan-then-enforce.md"


def _starter_policy() -> str:
    blocks = re.findall(r"```toml\n(.*?)```", _PAGE.read_text(encoding="utf-8"), re.DOTALL)
    assert len(blocks) == 1, "the page prints one policy file"
    return str(blocks[0])


@pytest.fixture
def policy_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The page's file, written owner-only (the loader refuses a group-writable one), in a
    directory that is also the cwd, so its relative ``audit_log_path`` lands in tmp."""
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "policy.toml"
    path.write_text(_starter_policy(), encoding="utf-8")
    path.chmod(0o600)
    return path


def _records(log: Path) -> list[dict[str, Any]]:
    """The log's records: JSON Lines under ``#`` header lines."""
    lines = log.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line and not line.startswith("#")]


def _page_command(prefix: str) -> str:
    """The shell line the page prints after ``$ `` that starts with ``prefix``."""
    lines = _PAGE.read_text(encoding="utf-8").splitlines()
    found = [line[2:] for line in lines if line.startswith(f"$ {prefix}")]
    assert len(found) == 1, f"the page prints one line starting {prefix!r}"
    return found[0]


class TestTheStarterPolicy:
    def test_it_validates_against_the_shipped_schema(self) -> None:
        schema_file = resources.files("agent_airlock").joinpath("schemas/policy_v1.json")
        schema = json.loads(schema_file.read_text(encoding="utf-8"))
        jsonschema.validate(tomllib.loads(_starter_policy()), schema)

    def test_it_only_refuses_or_tightens(self, policy_path: Path) -> None:
        policy = load_policy_file(policy_path).policy
        assert policy.enforcement == "shadow"
        assert list(policy.allowed_tools) == []
        assert policy.default_deny is True
        assert "run_shell" in policy.denied_tools
        assert [binding.tools for binding in policy.guards] == [("fetch_url",)]

    def test_airlock_policy_check_accepts_it(
        self, policy_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert policy_cli.main(["check", str(policy_path)]) == 0
        assert capsys.readouterr().out.startswith(f"OK {policy_path}")


class TestTheFlow:
    def test_shadow_runs_the_call_and_records_the_refusal(self, policy_path: Path) -> None:
        loaded = load_policy_file(policy_path)

        @Airlock(policy=loaded.policy, config=loaded.config)
        def search(query: str) -> str:
            return f"results for {query}"

        assert search(query="release notes") == "results for release notes"
        records = _records(policy_path.parent / "airlock_audit.json")
        shadowed = [r for r in records if r.get("shadow_refusals")]
        # What the page's jq line prints: the tools behind the shadow refusals.
        assert [r["tool_name"] for r in shadowed] == ["search"]
        assert shadowed[0]["blocked"] is False
        rules = {entry["rule_id"] for entry in shadowed[0]["shadow_refusals"]}
        assert rules == {"empty_allowlist"}

    @pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not on PATH")
    def test_the_pages_jq_line_lists_the_refused_tools(self, policy_path: Path) -> None:
        """GitHub's Ubuntu runners carry jq, so CI runs this."""
        loaded = load_policy_file(policy_path)

        @Airlock(policy=loaded.policy, config=loaded.config)
        def search(query: str) -> str:
            return f"results for {query}"

        search(query="a")
        search(query="b")
        out = subprocess.run(  # noqa: S602 - the page's own pipeline, fixed text
            _page_command("grep -v"),
            shell=True,
            cwd=policy_path.parent,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert out.split() == ["2", "search"]

    def test_a_tool_left_out_of_a_named_allowlist_is_tool_not_allowed(
        self, policy_path: Path
    ) -> None:
        text = policy_path.read_text(encoding="utf-8")
        policy_path.write_text(
            text.replace("allowed_tools = []", 'allowed_tools = ["fetch_url"]'), encoding="utf-8"
        )
        loaded = load_policy_file(policy_path)

        @Airlock(policy=loaded.policy, config=loaded.config)
        def search(query: str) -> str:
            return f"results for {query}"

        search(query="a")
        (record,) = _records(policy_path.parent / "airlock_audit.json")
        assert {e["rule_id"] for e in record["shadow_refusals"]} == {"tool_not_allowed"}

    def test_deleting_the_enforcement_line_enforces(self, policy_path: Path) -> None:
        text = policy_path.read_text(encoding="utf-8")
        policy_path.write_text(text.replace('enforcement = "shadow"\n', ""), encoding="utf-8")
        loaded = load_policy_file(policy_path)
        assert loaded.policy.enforcement == "enforce"

        @Airlock(policy=loaded.policy, config=loaded.config)
        def search(query: str) -> str:
            return f"results for {query}"

        result = search(query="release notes")
        assert isinstance(result, dict)
        assert result["success"] is False


_AAK_EXAMPLE = Path(__file__).resolve().parent / "fixtures/agent_audit_kit/starter_policy.toml"


@pytest.fixture
def aak_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """agent-audit-kit's documented export, written owner-only into a tmp cwd."""
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "airlock-policy.toml"
    shutil.copyfile(_AAK_EXAMPLE, path)
    path.chmod(0o600)
    return path


class TestTheAgentAuditKitExport:
    """The starter policy agent-audit-kit's exporter writes (its documented example, vendored
    in ``tests/fixtures/agent_audit_kit/``): Airlock's own check accepts it, and it refuses the
    flagged tool and every tool not yet allowed."""

    def test_it_validates_against_the_shipped_schema(self) -> None:
        schema_file = resources.files("agent_airlock").joinpath("schemas/policy_v1.json")
        schema = json.loads(schema_file.read_text(encoding="utf-8"))
        jsonschema.validate(tomllib.loads(_AAK_EXAMPLE.read_text(encoding="utf-8")), schema)

    def test_airlock_policy_check_accepts_it(
        self, aak_policy: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert policy_cli.main(["check", str(aak_policy)]) == 0
        assert capsys.readouterr().out.startswith(f"OK {aak_policy}")

    def test_it_only_refuses_or_tightens(self, aak_policy: Path) -> None:
        policy = load_policy_file(aak_policy).policy
        assert policy.default_deny is True
        assert list(policy.allowed_tools) == []
        assert list(policy.denied_tools) == ["search_notes"]
        assert policy.capability_policy is not None
        assert {c.name for c in policy.capability_policy.denied} >= {
            "NETWORK_ARBITRARY",
            "NETWORK_HTTP",
            "PROCESS_SHELL",
        }
        assert policy.shell_command_policy is not None
        assert policy.shell_command_policy.default == "deny"

    def test_the_flagged_tool_and_unlisted_tools_are_refused(self, aak_policy: Path) -> None:
        policy = load_policy_file(aak_policy).policy

        @Airlock(policy=policy)
        def search_notes(query: str) -> str:
            return "ran"

        @Airlock(policy=policy)
        def read_file(path: str) -> str:
            return "ran"

        for tool in (search_notes, read_file):
            result = tool("x")
            assert isinstance(result, dict), tool.__name__
            assert result["success"] is False
            assert result["block_reason"] == "policy_violation"
