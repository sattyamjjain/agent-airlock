"""The ``actions/scan`` composite action (0.18.0): its metadata, its pins, and the airlock
commands it runs, held to the real CLI.

The action's steps run ``actions/scan/airlock_action.py``, which builds every ``airlock``
command line; each one is checked here against the subcommand's own argparse, and the
``scan`` step is run end to end against this checkout's agent-airlock.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from agent_airlock.cli import __main__ as dispatcher
from agent_airlock.scan import POLICY_CHOICES

_ROOT = Path(__file__).resolve().parents[1]
_ACTION_DIR = _ROOT / "actions" / "scan"
_ACTION_YML = _ACTION_DIR / "action.yml"
_SHA_PIN = re.compile(r"^[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}$")


def _helper() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "airlock_action", _ACTION_DIR / "airlock_action.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["airlock_action"] = module  # dataclasses resolve annotations through it
    spec.loader.exec_module(module)
    return module


helper = _helper()


def _action() -> dict[str, Any]:
    document = yaml.safe_load(_ACTION_YML.read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def _steps() -> list[dict[str, Any]]:
    return list(_action()["runs"]["steps"])


def _help_text(argv: list[str]) -> str:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        with contextlib.suppress(SystemExit):
            dispatcher.main([*argv, "--help"])
    return buf.getvalue()


class TestTheMetadata:
    def test_it_is_a_composite_action(self) -> None:
        action = _action()
        assert action["runs"]["using"] == "composite"
        assert action["name"] and action["description"]

    def test_the_inputs(self) -> None:
        inputs = _action()["inputs"]
        assert set(inputs) == {
            "version",
            "paths",
            "scan-policy",
            "trust-servers",
            "policy-file",
            "skills-paths",
            "fail-on",
            "sarif-file",
            "upload-sarif",
            "category",
            "python-version",
        }
        for name, spec in inputs.items():
            assert spec.get("description"), name
            assert spec.get("required") is False, name
        assert inputs["version"]["default"] == ""
        assert inputs["fail-on"]["default"] == "fail"
        assert inputs["scan-policy"]["default"] == "strict"

    def test_the_outputs_map_to_steps(self) -> None:
        outputs = _action()["outputs"]
        assert set(outputs) == {"outcome", "sarif-file", "version"}
        step_ids = {step.get("id") for step in _steps()}
        for name, spec in outputs.items():
            assert spec.get("description"), name
            match = re.fullmatch(r"\$\{\{ steps\.([\w-]+)\.outputs\.([\w-]+) \}\}", spec["value"])
            assert match, spec["value"]
            assert match.group(1) in step_ids

    def test_the_scan_policies_are_scan_tools_own(self) -> None:
        assert tuple(helper.SCAN_POLICIES) == tuple(POLICY_CHOICES)


class TestThePins:
    def test_every_uses_is_pinned_to_a_commit_sha(self) -> None:
        uses = [step["uses"] for step in _steps() if "uses" in step]
        assert uses, "the action runs no other action"
        for ref in uses:
            assert _SHA_PIN.match(ref), f"{ref} is not pinned to a full commit SHA"

    def test_every_pin_names_its_tag(self) -> None:
        lines = [
            line.strip()
            for line in _ACTION_YML.read_text("utf-8").splitlines()
            if re.match(r"\s*(- )?uses:", line)
        ]
        assert lines
        for line in lines:
            assert re.search(r"@[0-9a-f]{40} # v\d+(\.\d+)*$", line.strip()), line

    def test_inputs_reach_scripts_only_through_env(self) -> None:
        for step in _steps():
            if "run" in step:
                assert "${{" not in step["run"], step["run"]
                assert step.get("shell") == "bash"


class TestTheCommandsItRuns:
    def test_each_step_runs_a_helper_step_that_exists(self) -> None:
        runs = [step["run"] for step in _steps() if "run" in step]
        assert len(runs) == 3
        for run in runs:
            match = re.search(r"airlock_action\.py\"? (\w+)'?$", run.strip())
            assert match, run
            assert match.group(1) in ("install", "scan", "gate")

    @pytest.mark.parametrize(
        "argv",
        [
            helper.scan_tools_argv("tools.json", "strict", ["github"]),
            helper.scan_skills_argv("skills"),
            helper.policy_check_argv("policy.toml"),
        ],
        ids=["scan-tools", "scan-skills", "policy-check"],
    )
    def test_every_subcommand_and_flag_exists(self, argv: list[str]) -> None:
        assert argv[0] in dispatcher._COMMANDS
        command = argv[:2] if argv[0] == "policy" else argv[:1]
        text = _help_text(command)
        assert "usage:" in text
        for flag in (token for token in argv if token.startswith("--")):
            assert re.search(rf"{re.escape(flag)}\b", text), f"{flag} not in {command} --help"
        if "--output" in argv:
            value = argv[argv.index("--output") + 1]
            assert value in text, f"--output {value} not a choice of {command}"
        if "--policy" in argv:
            assert argv[argv.index("--policy") + 1] in text


class TestTheVersion:
    def test_empty_means_this_actions_own_release(self) -> None:
        pyproject = tomllib.loads((_ROOT / "pyproject.toml").read_text("utf-8"))
        assert helper.resolve_version("", _ACTION_DIR) == pyproject["project"]["version"]

    def test_an_exact_version_is_kept(self) -> None:
        assert helper.resolve_version(" 0.17.0 ", _ACTION_DIR) == "0.17.0"
        assert helper.resolve_version("0.18.0rc1", _ACTION_DIR) == "0.18.0rc1"

    @pytest.mark.parametrize(
        "requested", [">=0.17", "0.17.*", "latest", "0.17.0; echo", "https://x/a.whl", "v0.17.0"]
    )
    def test_anything_but_one_release_is_refused(self, requested: str) -> None:
        with pytest.raises(helper.ActionError):
            helper.resolve_version(requested, _ACTION_DIR)


_TOOL = {
    "name": "read_record",
    "description": "Read a single record by id.",
    "inputSchema": {
        "type": "object",
        "properties": {"id": {"type": "string", "maxLength": 64}},
        "additionalProperties": False,
    },
}
_OPEN_TOOL = {
    "name": "delete_records",
    "description": "Delete records from the datastore.",
    "inputSchema": {
        "type": "object",
        "properties": {"table": {"type": "string"}},
        "additionalProperties": True,
    },
}
_SKILL = "---\nname: pdf-tables\ndescription: Extract tables from PDF files.\n---\n\n# Use\n"


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AIRLOCK_AUDIT_LOG_PATH", str(tmp_path / "audit.json"))
    (tmp_path / "tools.json").write_text(json.dumps({"tools": [_TOOL]}), encoding="utf-8")
    (tmp_path / "open.json").write_text(json.dumps({"tools": [_OPEN_TOOL]}), encoding="utf-8")
    (tmp_path / "policy.toml").write_text("schema_version = 1\n", encoding="utf-8")
    (tmp_path / "bad.toml").write_text("schema_version = 1\nfreeze = 3\n", encoding="utf-8")
    skill = tmp_path / "skills" / "pdf-tables"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(_SKILL, encoding="utf-8")
    return tmp_path


class TestTheScanStep:
    def _scan(
        self, workspace: Path, monkeypatch: pytest.MonkeyPatch, **inputs: str
    ) -> dict[str, str]:
        output = workspace / "github_output"
        output.write_text("", encoding="utf-8")
        monkeypatch.setenv("GITHUB_OUTPUT", str(output))
        monkeypatch.setenv("AIRLOCK_PYTHON", sys.executable)
        for name in (
            "PATHS",
            "POLICY_FILE",
            "SKILLS_PATHS",
            "SARIF_FILE",
            "SCAN_POLICY",
            "TRUST_SERVERS",
        ):
            monkeypatch.delenv(f"INPUT_{name}", raising=False)
        for name, value in inputs.items():
            monkeypatch.setenv(f"INPUT_{name.upper()}", value)
        assert helper.main(["scan"]) == 0
        lines = output.read_text("utf-8").splitlines()
        return dict(line.split("=", 1) for line in lines)

    def test_every_check_passes(self, workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        outputs = self._scan(
            workspace,
            monkeypatch,
            paths="tools.json",
            scan_policy="permissive",
            policy_file="policy.toml",
            skills_paths="skills",
        )
        assert outputs["outcome"] == "pass"
        sarif = json.loads((workspace / outputs["sarif-file"]).read_text("utf-8"))
        assert sarif["version"] == "2.1.0" and len(sarif["runs"]) == 1
        assert sarif["runs"][0]["tool"]["driver"]["name"] == "agent-airlock"

    def test_a_failure_is_reported(
        self, workspace: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        outputs = self._scan(
            workspace, monkeypatch, paths="tools.json\nopen.json\n", scan_policy="permissive"
        )
        assert outputs["outcome"] == "fail"
        sarif = json.loads((workspace / outputs["sarif-file"]).read_text("utf-8"))
        run = sarif["runs"][0]
        assert "SCAN003" in {result["ruleId"] for result in run["results"]}
        rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
        assert len(rule_ids) == len(set(rule_ids))
        assert {result["ruleId"] for result in run["results"]} <= set(rule_ids)
        outputs = self._scan(workspace, monkeypatch, policy_file="bad.toml")
        assert outputs == {"outcome": "fail", "sarif-file": ""}
        assert "::error file=bad.toml::" in capsys.readouterr().out

    def test_a_trusted_servers_annotations_are_used(
        self, workspace: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        tool = {**_TOOL, "annotations": {"readOnlyHint": True, "openWorldHint": False}}
        config = {"mcpServers": {"db": {"tools": [tool]}}}
        (workspace / "mcp.json").write_text(json.dumps(config), encoding="utf-8")
        assert self._scan(workspace, monkeypatch, paths="mcp.json")["outcome"] == "fail"
        trusted = self._scan(workspace, monkeypatch, paths="mcp.json", trust_servers="db")
        assert trusted["outcome"] == "pass"

    def test_a_path_that_cannot_be_read_fails(
        self, workspace: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert self._scan(workspace, monkeypatch, paths="absent.json")["outcome"] == "fail"
        assert self._scan(workspace, monkeypatch, skills_paths="tools.json")["outcome"] == "fail"

    def test_a_path_with_no_tool_fails_and_says_why(
        self, workspace: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """0.18.0: a commands-only mcp.json scanned nothing, and the action passed it."""
        config = {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "server"]}}}
        (workspace / "mcp.json").write_text(json.dumps(config), encoding="utf-8")
        capsys.readouterr()
        outputs = self._scan(workspace, monkeypatch, paths="mcp.json", scan_policy="permissive")
        assert outputs["outcome"] == "fail"
        out = capsys.readouterr().out
        assert "::warning file=mcp.json::mcp.json: no tool declarations found" in out
        assert "::error file=mcp.json::scanned nothing" in out

    def test_an_unreadable_file_fails_with_an_annotation(
        self, workspace: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (workspace / "bad.json").write_bytes(b"\xff\xfe{}")
        capsys.readouterr()
        outputs = self._scan(workspace, monkeypatch, paths="tools.json\nbad.json")
        assert outputs["outcome"] == "fail"
        out = capsys.readouterr().out
        assert "::error file=bad.json::bad.json: could not parse JSON (not UTF-8 text)" in out
        sarif = json.loads((workspace / outputs["sarif-file"]).read_text("utf-8"))
        (invocation,) = sarif["runs"][0]["invocations"]
        assert invocation["executionSuccessful"] is False
        assert any(
            "not UTF-8" in note["message"]["text"]
            for note in invocation["toolExecutionNotifications"]
        )

    def test_checking_nothing_fails(self, workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_PYTHON", sys.executable)
        for name in ("PATHS", "POLICY_FILE", "SKILLS_PATHS"):
            monkeypatch.setenv(f"INPUT_{name}", "")
        assert helper.main(["scan"]) == 1
        monkeypatch.setenv("INPUT_PATHS", "tools.json")
        monkeypatch.setenv("INPUT_SCAN_POLICY", "lenient")
        assert helper.main(["scan"]) == 1


def _sarif_log(results: int = 0, **run: Any) -> str:
    body = {
        "tool": {"driver": {"name": "agent-airlock scan-tools", "rules": []}},
        "results": [{"ruleId": "SCAN004"}] * results,
        **run,
    }
    return json.dumps({"$schema": "s", "version": "2.1.0", "runs": [body]})


class TestWhatAScanCountsAs:
    """``_scan`` against a scan's raw output (0.18.0). The ``version`` input can install a
    release before 0.18.0, whose scan-tools exits 0 on a path with no tool and writes neither
    ``toolsScanned`` nor ``invocations``; a crash exits 1, which read as a warning."""

    def _check(
        self, monkeypatch: pytest.MonkeyPatch, code: int, stdout: str, stderr: str = ""
    ) -> Any:
        def run(python: str, argv: Any, cwd: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess([python, *argv], code, stdout, stderr)

        monkeypatch.setattr(helper, "_run", run)
        return helper._scan("python", helper.scan_tools_argv("x.json", "strict"), None)

    @pytest.mark.parametrize(
        ("code", "stdout", "outcome"),
        [
            (0, _sarif_log(properties={"toolsScanned": 2}), "pass"),
            (0, _sarif_log(artifacts=[{"location": {"uri": "x.json"}}]), "pass"),
            (1, _sarif_log(1, properties={"toolsScanned": 1}), "warn"),
            (0, _sarif_log(properties={"toolsScanned": 0}), "fail"),
            (0, _sarif_log(), "fail"),  # before 0.18.0: no result, no artifact, no count
            (0, _sarif_log(properties={"toolsScanned": True}), "fail"),
            (1, "", "fail"),  # a traceback: no SARIF at all
            (0, "{}", "fail"),
            (0, '{"runs": [{"results": []}]}', "fail"),
            (0, "[1, 2]", "fail"),
        ],
        ids=[
            "tools-passed",
            "pre-0.18-artifacts",
            "warnings",
            "zero-scanned",
            "pre-0.18-empty",
            "bool-count",
            "crash",
            "not-sarif",
            "no-driver",
            "a-list",
        ],
    )
    def test_outcomes(
        self, monkeypatch: pytest.MonkeyPatch, code: int, stdout: str, outcome: str
    ) -> None:
        assert self._check(monkeypatch, code, stdout).outcome == outcome

    def test_a_crash_names_its_last_stderr_line(self, monkeypatch: pytest.MonkeyPatch) -> None:
        check = self._check(monkeypatch, 1, "", "Traceback ...\nUnicodeDecodeError: bad byte")
        assert check.errors == ["printed no SARIF (exit 1): UnicodeDecodeError: bad byte"]

    def test_an_unsuccessful_run_fails_and_keeps_its_notifications(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        note = {
            "level": "error",
            "message": {"text": "x.json: could not parse JSON"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "x.json"}}}],
        }
        invocation = {"executionSuccessful": False, "toolExecutionNotifications": [note]}
        log = _sarif_log(properties={"toolsScanned": 1}, invocations=[invocation])
        check = self._check(monkeypatch, 0, log)
        assert check.outcome == "fail"
        assert check.notes == [("error", "x.json", "x.json: could not parse JSON")]
        assert any("did not complete" in error for error in check.errors)

    def test_an_invocation_without_its_required_flag_fails(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        log = _sarif_log(properties={"toolsScanned": 1}, invocations=[{}])
        assert self._check(monkeypatch, 0, log).outcome == "fail"


class TestTheMerge:
    def test_runs_merge_with_each_rule_once(self) -> None:
        def log(rule: str, n: int) -> dict[str, Any]:
            run = {
                "tool": {"driver": {"name": "x", "rules": [{"id": rule}, {"id": "SCAN004"}]}},
                "results": [{"ruleId": rule}] * n,
                "artifacts": [{"location": {"uri": f"{rule}.json"}}],
            }
            return {"$schema": "s", "version": "2.1.0", "runs": [run]}

        merged = helper.merge_sarif([log("SCAN001", 2), log("SCAN012", 1)])
        (run,) = merged["runs"]
        assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == [
            "SCAN001",
            "SCAN004",
            "SCAN012",
        ]
        assert len(run["results"]) == 3 and len(run["artifacts"]) == 2

    def test_invocations_merge_into_one(self) -> None:
        def log(successful: bool, text: str) -> dict[str, Any]:
            note = {"level": "warning", "message": {"text": text}}
            invocation = {"executionSuccessful": successful, "toolExecutionNotifications": [note]}
            run = {"tool": {"driver": {"name": "x"}}, "results": [], "invocations": [invocation]}
            return {"$schema": "s", "version": "2.1.0", "runs": [run]}

        (run,) = helper.merge_sarif([log(True, "a"), log(False, "b")])["runs"]
        (invocation,) = run["invocations"]
        assert invocation["executionSuccessful"] is False
        texts = [n["message"]["text"] for n in invocation["toolExecutionNotifications"]]
        assert texts == ["a", "b"]
        (run,) = helper.merge_sarif([log(True, "a")])["runs"]
        assert run["invocations"][0]["executionSuccessful"] is True

    def test_nothing_to_merge_is_an_error(self) -> None:
        with pytest.raises(helper.ActionError):
            helper.merge_sarif([])


class TestTheGate:
    @pytest.mark.parametrize(
        ("outcome", "fail_on", "code"),
        [
            ("pass", "fail", 0),
            ("warn", "fail", 0),
            ("fail", "fail", 1),
            ("pass", "warn", 0),
            ("warn", "warn", 1),
            ("fail", "warn", 1),
            ("", "fail", 1),
            ("pass", "error", 1),
        ],
    )
    def test_fail_on(
        self, monkeypatch: pytest.MonkeyPatch, outcome: str, fail_on: str, code: int
    ) -> None:
        monkeypatch.setenv("AIRLOCK_OUTCOME", outcome)
        monkeypatch.setenv("INPUT_FAIL_ON", fail_on)
        assert helper.main(["gate"]) == code

    def test_an_unknown_step_is_a_usage_error(self) -> None:
        assert helper.main(["deploy"]) == 2
