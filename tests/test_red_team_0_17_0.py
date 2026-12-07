"""``airlock red-team``: attacks per argument role, scored by the real decision engine."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from agent_airlock.cli import red_team as cli
from agent_airlock.policy_file import load_policy_file
from agent_airlock.red_team import (
    Baseline,
    Outcome,
    attacks_for,
    baseline,
    red_team,
    to_sarif,
    to_text,
)

TOOLS = [
    {
        "name": "read_file",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fetch",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string"}, "timeout": {"type": "integer"}},
            "required": ["url"],
        },
    },
    {
        "name": "run",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    },
]


def _policy_file(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "policy.toml"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(body)
    return path


def _protective(tmp_path: Path) -> Path:
    root = tmp_path / "srv"
    root.mkdir()
    return _policy_file(
        tmp_path,
        f"""schema_version = 1
allowed_tools = ["read_file", "fetch", "run"]

[argument_secret_guard]

[shell_command_policy]
allow = ["ls", "ls *"]
tools = ["run"]

[[guards]]
preset = "ssrf_egress_guard_defaults"
tools = ["fetch"]

[airlock.filesystem]
allowed_roots = ["{root}"]
""",
    )


def _tools_file(tmp_path: Path) -> Path:
    path = tmp_path / "tools.json"
    path.write_text(json.dumps({"tools": TOOLS}), encoding="utf-8")
    return path


class TestTheAttacks:
    def test_each_role_gets_its_family(self) -> None:
        families = {
            tool["name"]: {a.family for a in attacks_for(tool["inputSchema"])} for tool in TOOLS
        }
        assert families["read_file"] == {"ghost", "path", "secret"}
        assert families["fetch"] == {"ghost", "url", "secret", "type"}
        assert families["run"] == {"ghost", "command", "secret"}

    def test_a_declared_role_wins_over_the_name(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "target": {"type": "string", "x-airlock-role": "url"},
                "path_hint": {"type": "string", "x-airlock": {"role": "free_text"}},
            },
        }
        by_arg = {(a.argument, a.family) for a in attacks_for(schema)}
        assert ("target", "url") in by_arg
        assert not any(arg == "path_hint" and fam == "path" for arg, fam in by_arg)

    def test_each_attack_changes_one_argument_of_a_valid_call(self) -> None:
        schema = TOOLS[1]["inputSchema"]
        plain = baseline(schema)
        assert plain == {"url": "https://1.1.1.1/"}
        for attack in attacks_for(schema):
            changed = {k for k in attack.arguments if attack.arguments.get(k) != plain.get(k)}
            assert changed == {attack.argument}

    def test_the_baseline_stays_inside_the_policy(self, tmp_path: Path) -> None:
        loaded = load_policy_file(_protective(tmp_path))
        plain = Baseline.for_config(loaded.config)
        assert Path(plain.path).parent == tmp_path / "srv"


class TestScoring:
    def test_defaults_alone_let_path_url_command_and_secret_attacks_through(self) -> None:
        report = red_team(TOOLS)
        families = {r.attack.family for t in report.tools for r in t.gaps}
        assert families == {"path", "url", "command", "secret"}
        assert report.exit_code == 1

    def test_ghost_and_type_attacks_are_handled_by_the_defaults(self) -> None:
        report = red_team(TOOLS)
        outcomes = {(r.attack.family, r.outcome) for t in report.tools for r in t.results}
        assert ("ghost", Outcome.NEUTRALIZED) in outcomes
        assert ("type", Outcome.BLOCKED) in outcomes
        assert not any(fam in ("ghost", "type") and out is Outcome.GAP for fam, out in outcomes)

    def test_a_protective_policy_blocks_every_attack(self, tmp_path: Path) -> None:
        loaded = load_policy_file(_protective(tmp_path))
        report = red_team(TOOLS, policy=loaded.policy, config=loaded.config)
        assert all(t.baseline_allowed for t in report.tools)
        assert report.gap_count == 0
        assert report.exit_code == 0

    def test_a_tool_refused_outright_is_reported_without_attacks(self, tmp_path: Path) -> None:
        loaded = load_policy_file(
            _policy_file(
                tmp_path, 'schema_version = 1\nallowed_tools = ["fetch"]\ndefault_deny = true\n'
            )
        )
        report = red_team(TOOLS, policy=loaded.policy, config=loaded.config)
        by_name = {t.tool: t for t in report.tools}
        assert by_name["read_file"].baseline_allowed is False
        assert by_name["read_file"].untested is False  # the policy refused it: nothing to attack
        assert by_name["read_file"].results == []
        assert by_name["fetch"].baseline_allowed is True

    def test_a_rate_limit_refusal_is_inconclusive_not_blocked(self, tmp_path: Path) -> None:
        loaded = load_policy_file(
            _policy_file(tmp_path, 'schema_version = 1\nrate_limits = { run = "1/hour" }\n')
        )
        report = red_team([TOOLS[2]], policy=loaded.policy, config=loaded.config)
        outcomes = {r.outcome for r in report.tools[0].results}
        assert outcomes == {Outcome.INCONCLUSIVE}
        assert report.tools[0].stopped == []
        assert report.exit_code == 2
        assert "0/8 blocked, 8 inconclusive" in to_text(report)
        sarif = to_sarif(report, version="0", source="t.json")["runs"][0]["results"]
        assert [r["ruleId"] for r in sarif] == ["RT000"]

    @pytest.mark.parametrize(
        "spec",
        [
            {"type": "string", "pattern": "^z+$"},  # the ordinary value fails the pattern
            {"type": "array", "uniqueItems": True},  # a keyword the check cannot enforce
        ],
    )
    def test_a_tool_whose_plain_call_fails_for_another_reason_is_untested(
        self, spec: dict[str, object]
    ) -> None:
        tool = {
            "name": "x",
            "inputSchema": {"type": "object", "properties": {"a": spec}, "required": ["a"]},
        }
        report = red_team([tool])
        assert report.tools[0].untested
        assert report.exit_code == 2
        assert "UNTESTED" in to_text(report)
        sarif = to_sarif(report, version="0", source="t.json")["runs"][0]["results"]
        assert [r["ruleId"] for r in sarif] == ["RT000"]

    def test_a_tool_with_no_schema_is_skipped_with_a_warning(self) -> None:
        report = red_team([{"name": "x"}])
        assert report.tools == []
        assert report.warnings


class TestTheReport:
    def test_no_rendering_carries_a_whole_secret(self) -> None:
        report = red_team(TOOLS)
        rendered = (
            json.dumps(report.to_dict())
            + to_text(report)
            + json.dumps(to_sarif(report, version="0", source="tools.json"))
        )
        assert "AKIAIOSFODNN7EXAMPLQ" not in rendered
        assert "BEGIN OPENSSH PRIVATE KEY-----\nb3" not in rendered

    def test_sarif_has_one_result_per_gap(self) -> None:
        report = red_team(TOOLS)
        log = to_sarif(report, version="0", source="tools.json")
        results = log["runs"][0]["results"]
        assert len(results) == report.gap_count
        assert {r["ruleId"] for r in results} <= {f"RT00{i}" for i in range(1, 8)}


class TestTheCommand:
    def test_exit_codes(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        tools = _tools_file(tmp_path)
        assert cli.main([str(tools), "--policy", str(_protective(tmp_path))]) == 0
        assert cli.main([str(tools), "--output", "json"]) == 1
        assert cli.main([str(tmp_path / "missing.json")]) == 2
        bad = _policy_file(tmp_path, "schema_version = 1\nnot_a_field = 1\n")
        assert cli.main([str(tools), "--policy", str(bad)]) == 2

    def test_json_output_names_the_defaults_only_run(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        capsys.readouterr()
        assert cli.main([str(_tools_file(tmp_path)), "--output", "json"]) == 1
        document = json.loads(capsys.readouterr().out)
        assert document["schema"] == "airlock.red_team/v1"
        assert document["gaps"] > 0
        assert any("no policy" in w for w in document["warnings"])
