"""The steps of the ``agent-airlock scan`` composite action (``action.yml`` beside this file).

Standard library only: it runs under the Python ``actions/setup-python`` provides (3.11
or later: it imports ``tomllib``), before agent-airlock is installed, and drives the
installed ``airlock`` CLI as a subprocess.

* ``install`` installs ``agent-airlock==VERSION`` from PyPI into a fresh virtualenv (wheels
  only) and checks the version it got. VERSION is the ``version`` input, or, when that is
  empty, the version in this action's own ``pyproject.toml``: at a release tag, that release.
* ``scan`` runs ``airlock scan-tools`` on each path, ``airlock policy check`` on each policy
  file and ``airlock scan-skills`` on each skills path, writes one SARIF file of the scans'
  results, and reports ``pass``, ``warn`` or ``fail``. A scan that printed no SARIF, whose
  SARIF says it did not complete, or that scanned nothing fails whatever its exit code
  (0.18.0), and its SARIF notifications are printed as workflow annotations.
* ``gate`` fails the step when the outcome reaches ``fail-on``.

Inputs arrive as environment variables (``INPUT_*``), never spliced into a shell script.
"""

from __future__ import annotations

import json
import os
import re
import subprocess  # nosec B404 - runs the airlock CLI and pip, argv lists, no shell
import sys
import tomllib
import venv
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "OUTCOMES",
    "Check",
    "merge_sarif",
    "policy_check_argv",
    "resolve_version",
    "scan_skills_argv",
    "scan_tools_argv",
]

#: Worst last: an outcome's index is its severity.
OUTCOMES = ("pass", "warn", "fail")
SCAN_POLICIES = ("permissive", "read-only", "strict", "deny-by-default")
#: An exact PEP 440 release (pre, post and dev parts allowed); never a range or a URL.
_VERSION = re.compile(r"^\d+(\.\d+)*((a|b|rc)\d+)?(\.post\d+)?(\.dev\d+)?$")


class ActionError(Exception):
    """An input the action will not run with; the message says which and why."""


def scan_tools_argv(path: str, policy: str, trusted: Sequence[str] = ()) -> list[str]:
    """``airlock`` arguments for one ``scan-tools`` run that prints SARIF.

    Each ``trusted`` server's MCP annotations may lower its tools' inferred risk
    (``--trust-server``); every other tool is read at the spec defaults.
    """
    trust = [word for name in trusted for word in ("--trust-server", name)]
    return ["scan-tools", path, "--policy", policy, *trust, "--output", "sarif"]


def scan_skills_argv(path: str) -> list[str]:
    """``airlock`` arguments for one ``scan-skills`` run that prints SARIF."""
    return ["scan-skills", path, "--output", "sarif"]


def policy_check_argv(path: str) -> list[str]:
    """``airlock`` arguments for one ``policy check`` that prints JSON."""
    return ["policy", "check", path, "--json"]


def resolve_version(requested: str, action_path: Path) -> str:
    """The exact agent-airlock version to install.

    Args:
        requested: The ``version`` input; empty means this action's own release.
        action_path: This action's directory (``$GITHUB_ACTION_PATH``).

    Raises:
        ActionError: The version is not an exact release, or none can be read.
    """
    version = requested.strip()
    if not version:
        pyproject = action_path.parent.parent / "pyproject.toml"
        try:
            project = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]
            version = str(project["version"])
        except (OSError, KeyError, tomllib.TOMLDecodeError) as exc:
            raise ActionError(f"cannot read this action's version from {pyproject}") from exc
    if not _VERSION.match(version):
        raise ActionError(f"version {version!r} is not one exact release such as 0.17.0")
    return version


def _lines(value: str) -> list[str]:
    return [line.strip() for line in value.splitlines() if line.strip()]


@dataclass
class Check:
    """One airlock run: what it ran, how it ended, and the SARIF it printed, if any."""

    argv: list[str]
    outcome: str
    sarif: dict[str, Any] | None = None
    errors: list[str] = field(default_factory=list)
    #: The SARIF ``toolExecutionNotifications`` it printed: (level, file or "", text).
    notes: list[tuple[str, str, str]] = field(default_factory=list)


def _run(python: str, argv: Sequence[str], cwd: str | None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603 - fixed argv, no shell
        [python, "-m", "agent_airlock.cli", *argv],
        capture_output=True,
        text=True,
        cwd=cwd,
        check=False,
    )


def _scan(python: str, argv: list[str], cwd: str | None) -> Check:
    """A scan: exit 0 pass, 1 warnings only, 2 a failure or a path it could not read.

    It fails too, whatever its exit code, when it printed no SARIF log (a crash exits 1,
    which read as a warning until 0.18.0), when its SARIF says the run did not complete
    (``executionSuccessful`` false), or when it scanned nothing (:func:`_scanned_nothing`).
    """
    done = _run(python, argv, cwd)
    outcome = {0: "pass", 1: "warn"}.get(done.returncode, "fail")
    check = Check(argv, outcome)
    try:
        sarif = json.loads(done.stdout) if done.stdout.strip() else None
    except json.JSONDecodeError:
        sarif = None
    runs = _sarif_runs(sarif)
    if runs is None:
        check.outcome = "fail"
        stderr = done.stderr.strip().splitlines()
        check.errors.append(
            f"printed no SARIF (exit {done.returncode})" + (f": {stderr[-1]}" if stderr else "")
        )
        return check
    check.sarif = sarif
    for run in runs:
        for invocation in run.get("invocations") or []:
            check.notes.extend(_notifications(invocation))
            if invocation.get("executionSuccessful") is not True:
                check.outcome = "fail"
                check.errors.append("the scan did not complete: an input could not be read")
        if _scanned_nothing(run):
            check.outcome = "fail"
            check.errors.append("scanned nothing: no tool or skill was found to check")
    return check


def _sarif_runs(log: Any) -> list[dict[str, Any]] | None:
    """The runs of a SARIF log, or None when ``log`` is not one this action can merge."""
    if not isinstance(log, dict) or not isinstance(log.get("runs"), list) or not log["runs"]:
        return None
    runs: list[dict[str, Any]] = log["runs"]
    for run in runs:
        tool = run.get("tool") if isinstance(run, dict) else None
        if not isinstance(tool, dict) or not isinstance(tool.get("driver"), dict):
            return None
        if not isinstance(run.get("results", []), list):
            return None
        if not isinstance(run.get("invocations", []), list):
            return None
    return runs


def _scanned_nothing(run: Mapping[str, Any]) -> bool:
    """Whether a scan's run graded nothing: ``properties.toolsScanned`` is 0, or, from a
    release before 0.18.0 that does not write it, the run has no result and no artifact
    (scan-tools lists each file it loaded a tool from as an artifact)."""
    if run.get("results"):
        return False
    properties = run.get("properties")
    scanned = properties.get("toolsScanned") if isinstance(properties, dict) else None
    if isinstance(scanned, int) and not isinstance(scanned, bool):
        return scanned == 0
    return not run.get("artifacts")


def _notifications(invocation: Any) -> list[tuple[str, str, str]]:
    """(level, file or "", text) of each ``toolExecutionNotifications`` entry."""
    if not isinstance(invocation, dict):
        return []
    notes: list[tuple[str, str, str]] = []
    for entry in invocation.get("toolExecutionNotifications") or []:
        if not isinstance(entry, dict):
            continue
        message = entry.get("message")
        text = message.get("text") if isinstance(message, dict) else None
        if not isinstance(text, str):
            continue
        uri = ""
        for location in entry.get("locations") or []:
            try:
                uri = str(location["physicalLocation"]["artifactLocation"]["uri"])
            except (KeyError, TypeError):
                continue
            break
        level = entry.get("level", "warning")
        notes.append((level if isinstance(level, str) else "warning", uri, text))
    return notes


def _policy_check(python: str, argv: list[str], cwd: str | None) -> Check:
    """``policy check``: exit 0 valid, anything else a failure."""
    done = _run(python, argv, cwd)
    check = Check(argv, "pass" if done.returncode == 0 else "fail")
    if done.returncode != 0:
        try:
            check.errors.extend(str(e) for e in json.loads(done.stdout)["errors"])
        except (json.JSONDecodeError, KeyError, TypeError):
            check.errors.append(done.stderr.strip() or f"exited {done.returncode}")
    return check


def merge_sarif(logs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Every run of ``logs`` as one run of one SARIF log, so one upload carries them all.

    The scans share one rule catalogue and name results by ``ruleId`` alone, so the runs
    merge by joining their results and artifacts and keeping each rule once.
    """
    runs = [run for log in logs for run in log.get("runs", [])]
    if not runs:
        raise ActionError("no SARIF run to merge")
    driver = dict(runs[0]["tool"]["driver"])
    rules: dict[str, Any] = {}
    results: list[Any] = []
    artifacts: dict[str, Any] = {}
    invocations: list[Any] = []
    for run in runs:
        for rule in run["tool"]["driver"].get("rules", []):
            rules.setdefault(rule["id"], rule)
        results.extend(run.get("results", []))
        for artifact in run.get("artifacts", []):
            artifacts.setdefault(json.dumps(artifact, sort_keys=True), artifact)
        invocations.extend(run.get("invocations", []))
    driver["name"] = "agent-airlock"
    driver["rules"] = list(rules.values())
    merged: dict[str, Any] = {"tool": {"driver": driver}, "results": results}
    if artifacts:
        merged["artifacts"] = list(artifacts.values())
    if invocations:
        merged["invocations"] = [_merge_invocations(invocations)]
    return {"$schema": logs[0].get("$schema"), "version": "2.1.0", "runs": [merged]}


def _merge_invocations(invocations: Sequence[Any]) -> dict[str, Any]:
    """One SARIF ``invocation`` for the merged run: successful only when every scan's was,
    carrying every scan's notifications."""
    successful = all(
        isinstance(inv, dict) and inv.get("executionSuccessful") is True for inv in invocations
    )
    notifications = [
        note
        for inv in invocations
        if isinstance(inv, dict)
        for note in inv.get("toolExecutionNotifications") or []
    ]
    merged: dict[str, Any] = {"executionSuccessful": successful}
    if notifications:
        merged["toolExecutionNotifications"] = notifications
    return merged


#: SARIF notification level to workflow command: an unreadable input is an error.
_ANNOTATION = {"error": "error", "warning": "warning"}


def _escape(text: str, *, prop: bool = False) -> str:
    """A value for a workflow command (``::error file=...::message``)."""
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if prop else text


def _write_outputs(values: Mapping[str, str]) -> None:
    target = os.environ.get("GITHUB_OUTPUT")
    lines = "".join(f"{key}={value}\n" for key, value in values.items())
    if target:
        with open(target, "a", encoding="utf-8") as stream:
            stream.write(lines)
    else:
        sys.stdout.write(lines)


def run_checks(env: Mapping[str, str], python: str, cwd: str | None = None) -> list[Check]:
    """Run every check the inputs ask for.

    Raises:
        ActionError: No check was asked for, or the scan policy is not one scan-tools has.
    """
    paths = _lines(env.get("INPUT_PATHS", ""))
    policy_files = _lines(env.get("INPUT_POLICY_FILE", ""))
    skills = _lines(env.get("INPUT_SKILLS_PATHS", ""))
    scan_policy = env.get("INPUT_SCAN_POLICY", "strict").strip() or "strict"
    trusted = _lines(env.get("INPUT_TRUST_SERVERS", ""))
    if not (paths or policy_files or skills):
        raise ActionError("nothing to check: set paths, policy-file or skills-paths")
    if scan_policy not in SCAN_POLICIES:
        raise ActionError(f"scan-policy {scan_policy!r} is not one of {', '.join(SCAN_POLICIES)}")
    checks = [_scan(python, scan_tools_argv(p, scan_policy, trusted), cwd) for p in paths]
    checks += [_policy_check(python, policy_check_argv(path), cwd) for path in policy_files]
    checks += [_scan(python, scan_skills_argv(path), cwd) for path in skills]
    return checks


def worst(checks: Sequence[Check]) -> str:
    return max((check.outcome for check in checks), key=OUTCOMES.index, default="pass")


def _scan_step(env: Mapping[str, str]) -> int:
    python = env.get("AIRLOCK_PYTHON", "")
    if not python:
        raise ActionError("AIRLOCK_PYTHON is not set: run the install step first")
    checks = run_checks(env, python)
    logs = [check.sarif for check in checks if check.sarif is not None]
    sarif_path = ""
    if logs:
        sarif_path = env.get("INPUT_SARIF_FILE", "").strip() or "airlock-results.sarif"
        Path(sarif_path).parent.mkdir(parents=True, exist_ok=True)
        Path(sarif_path).write_text(json.dumps(merge_sarif(logs), indent=2), encoding="utf-8")
    outcome = worst(checks)
    for check in checks:
        command = "airlock " + " ".join(check.argv)
        print(f"{check.outcome.upper():<4}  {command}")
        level = "error" if check.outcome == "fail" else "warning"
        subject = check.argv[2] if check.argv[0] == "policy" else check.argv[1]
        for error in check.errors:
            print(f"::{level} file={_escape(subject, prop=True)}::{_escape(error)}")
        for note_level, note_file, text in check.notes:
            command_name = _ANNOTATION.get(note_level, "notice")
            where = _escape(note_file or subject, prop=True)
            print(f"::{command_name} file={where}::{_escape(text)}")
    print(f"outcome: {outcome}" + (f", SARIF in {sarif_path}" if sarif_path else ""))
    _write_outputs({"outcome": outcome, "sarif-file": sarif_path})
    return 0


def _install_step(env: Mapping[str, str]) -> int:
    version = resolve_version(env.get("INPUT_VERSION", ""), Path(env["GITHUB_ACTION_PATH"]))
    root = Path(env.get("RUNNER_TEMP") or ".") / "agent-airlock-venv"
    venv.create(root, with_pip=True, clear=True)
    bin_dir = root / ("Scripts" if os.name == "nt" else "bin")
    python = str(bin_dir / ("python.exe" if os.name == "nt" else "python"))
    pip = [python, "-m", "pip", "install", "--disable-pip-version-check", "--no-input"]
    subprocess.run(  # nosec B603 - fixed argv, no shell
        [*pip, "--only-binary=:all:", f"agent-airlock=={version}"], check=True
    )
    got = subprocess.run(  # nosec B603 - fixed argv, no shell
        [python, "-c", "import agent_airlock; print(agent_airlock.__version__)"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if got != version:
        raise ActionError(f"installed agent-airlock {got}, not {version}")
    print(f"agent-airlock {version} in {root}")
    _write_outputs({"python": python, "version": version})
    return 0


def _gate_step(env: Mapping[str, str]) -> int:
    fail_on = env.get("INPUT_FAIL_ON", "fail").strip() or "fail"
    if fail_on not in ("warn", "fail"):
        raise ActionError(f"fail-on {fail_on!r} is neither warn nor fail")
    outcome = env.get("AIRLOCK_OUTCOME", "")
    if outcome not in OUTCOMES:
        raise ActionError(f"the scan step reported no outcome ({outcome!r})")
    if OUTCOMES.index(outcome) >= OUTCOMES.index(fail_on):
        print(f"::error::agent-airlock: outcome {outcome} (fail-on: {fail_on})")
        return 1
    print(f"agent-airlock: outcome {outcome} (fail-on: {fail_on})")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run one step: ``install``, ``scan`` or ``gate``."""
    args = list(sys.argv[1:] if argv is None else argv)
    steps = {"install": _install_step, "scan": _scan_step, "gate": _gate_step}
    if len(args) != 1 or args[0] not in steps:
        print(f"usage: airlock_action.py {{{','.join(steps)}}}", file=sys.stderr)
        return 2
    try:
        return steps[args[0]](os.environ)
    except (ActionError, subprocess.CalledProcessError) as exc:
        print(f"::error::agent-airlock: {_escape(str(exc))}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
