"""``airlock hook-lint`` (0.18.0): an Airlock hook a failure or a timeout would let past.

Every rule is held to the host contracts ``docs/doors/hooks.md`` records, and the shipped
configuration is held to the lint: every plugin bundle's hook file and every snippet in
``docs/doors/managed-settings.md`` and the 0.18.0 hosts' pages must lint clean, so a bundle
or a snippet that stops failing closed fails here.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.cli.hook_lint import (
    _EXIT_2_HOSTS,
    _FAILED,
    PRE_TOOL_EVENTS,
    _final_statuses,
    _parse,
    _scan,
    _status,
    lint_config,
    lint_file,
    main,
)

_ROOT = Path(__file__).resolve().parents[1]
_BUNDLE_HOOK_FILES = (
    "plugins/agent-airlock/hooks/hooks.json",
    "plugins/agent-airlock-codex/hooks/hooks.json",
    "plugins/agent-airlock-gemini/hooks/hooks.json",
    "plugins/agent-airlock-copilot/com.github.copilot/hooks/hooks.json",
)
_LAUNCHER = _ROOT / "plugins" / "agent-airlock" / "hooks" / "airlock-pre-tool-use.sh"


def _rules(document: Any, **options: Any) -> list[str]:
    result = lint_config(document, **options)
    assert result.error is None, result.error
    return [finding.rule for finding in result.findings]


def _nested(event: str, handler: dict[str, Any], matcher: str = "*") -> dict[str, Any]:
    """Claude Code, Codex and Gemini: matcher groups holding handlers."""
    return {"hooks": {event: [{"matcher": matcher, "hooks": [handler]}]}}


def _flat(event: str, entry: dict[str, Any]) -> dict[str, Any]:
    """Copilot and Cursor: entries straight under the event."""
    return {"version": 1, "hooks": {event: [entry]}}


def _claude(**extra: Any) -> dict[str, Any]:
    handler = {"type": "command", "command": "airlock-hook --host claude-code", **extra}
    return _nested("PreToolUse", handler)


def _command(command: str, event: str = "PreToolUse", **extra: Any) -> dict[str, Any]:
    return _nested(event, {"type": "command", "command": command, **extra})


def _kiro(command: str = "airlock-hook --host kiro || exit 2", **entry: Any) -> dict[str, Any]:
    hook = {
        "name": "agent-airlock",
        "trigger": "PreToolUse",
        "action": {"type": "command", "command": command},
        **entry,
    }
    return {"version": "v1", "hooks": [hook]}


def _snippets(page: str) -> list[Any]:
    text = (_ROOT / "docs" / "doors" / page).read_text(encoding="utf-8")
    found = re.findall(r"```json\n(.*?)```", text, re.DOTALL)
    return [json.loads(snippet) for snippet in found if "--host" in snippet]


class TestTheShippedConfiguration:
    @pytest.mark.parametrize("relative", _BUNDLE_HOOK_FILES)
    def test_every_plugin_bundle_lints_clean(self, relative: str) -> None:
        result = lint_file(_ROOT / relative)
        assert result.error is None
        assert result.findings == []
        assert result.airlock_hooks == 1

    def test_every_managed_settings_snippet_lints_clean(self) -> None:
        """Each snippet for a host the lint has rules for passes; a snippet for a host it has
        none for is reported as such, never passed unread."""
        text = (_ROOT / "docs/doors/managed-settings.md").read_text(encoding="utf-8")
        snippets = re.findall(r"```json\n(.*?)```", text, re.DOTALL)
        linted = set()
        for snippet in snippets:
            (host,) = set(re.findall(r"--host ([a-z-]+)", snippet))
            result = lint_config(json.loads(snippet))
            assert result.error is None and result.airlock_hooks == 1
            rules = [finding.rule for finding in result.findings]
            if host in PRE_TOOL_EVENTS:
                assert rules == [], snippet
                linted.add(host)
            else:
                assert rules == ["unknown-host"], snippet
        # Every original host has a snippet there; 0.18.0's are on their own doors pages.
        assert {"claude-code", "codex", "copilot", "cursor", "gemini"} <= linted

    @pytest.mark.parametrize("page", ["droid.md", "augment.md", "devin.md", "kiro.md"])
    def test_the_0_18_0_hosts_snippets_lint_clean_as_written(self, page: str) -> None:
        """Read as the host reads the file: Devin's and Droid's hooks.json without a
        ``hooks`` wrapper, Kiro's as a V3 hooks list."""
        snippets = _snippets(page)
        assert snippets
        for document in snippets:
            result = lint_config(document)
            assert result.error is None and result.airlock_hooks == 1, document
            assert result.findings == [], document


class TestClaudeCode:
    def test_a_hook_without_on_failure_block_is_a_finding(self) -> None:
        assert _rules(_claude()) == ["claude-code-on-failure"]
        assert _rules(_claude(onFailure="continue")) == ["claude-code-on-failure"]

    def test_on_failure_block_passes(self) -> None:
        assert _rules(_claude(onFailure="block", timeout=30)) == []

    @pytest.mark.parametrize("flag", ["async", "asyncRewake"])
    def test_a_background_hook_cannot_block(self, flag: str) -> None:
        assert _rules(_claude(onFailure="block", **{flag: True})) == ["claude-code-async"]

    def test_the_exec_form_is_read_from_args(self) -> None:
        handler = {
            "type": "command",
            "command": "airlock-hook",
            "args": ["--host", "claude-code"],
        }
        assert _rules(_nested("PreToolUse", handler)) == ["claude-code-on-failure"]
        handler["onFailure"] = "block"
        assert _rules(_nested("PreToolUse", handler)) == []

    def test_other_hooks_are_not_read(self) -> None:
        document = _nested("PreToolUse", {"type": "command", "command": "./format.sh"})
        result = lint_config(document, allow_none=True)
        assert result.findings == [] and result.airlock_hooks == 0

    @pytest.mark.parametrize("kind", ["http", "prompt", "agent", "mcp_tool"])
    def test_a_hook_that_runs_no_command_is_not_an_airlock_hook(self, kind: str) -> None:
        """Claude Code runs an http hook's url, not a stray `command` beside it."""
        handler = {"type": kind, "command": "airlock-hook --host claude-code", "onFailure": "block"}
        result = lint_config(_nested("PreToolUse", handler))
        assert result.airlock_hooks == 0
        assert [f.rule for f in result.findings] == ["no-airlock-hook"]

    def test_a_pins_command_is_not_a_hook(self) -> None:
        document = _nested("PreToolUse", {"type": "command", "command": "airlock hook pins list"})
        assert lint_config(document).airlock_hooks == 0


class TestCodexAndGemini:
    @pytest.mark.parametrize(
        ("event", "host", "matcher"), [("PreToolUse", "codex", "*"), ("BeforeTool", "gemini", ".*")]
    )
    def test_only_exit_2_blocks(self, event: str, host: str, matcher: str) -> None:
        def rules(command: str) -> list[str]:
            handler = {"type": "command", "command": command}
            return _rules(_nested(event, handler, matcher))

        assert rules(f"airlock-hook --host {host}") == ["exit-2-on-failure"]
        assert rules(f"exec airlock-hook --host {host}") == ["exit-2-on-failure"]
        assert rules(f"airlock-hook --host {host} || exit 1") == ["exit-2-on-failure"]
        assert rules(f"airlock-hook --host {host} || true") == ["exit-2-on-failure"]
        assert rules(f"airlock-hook --host {host} || exit 2") == []
        assert rules(f"airlock-hook --host={host} || exit 2;") == []
        assert rules(f"airlock hook --host {host} --policy p.toml || exit 2") == []

    def test_the_bundled_launcher_needs_or_exit_2_too(self) -> None:
        """0.18.0 review: the launcher passed whatever followed it, and with nothing after
        it a launcher `sh` could not open (exit 127) let a Codex call run."""
        command = 'sh "${PLUGIN_ROOT}/hooks/airlock-pre-tool-use.sh" codex'
        assert _rules(_command(command)) == ["exit-2-on-failure"]
        assert _rules(_command(command + " || exit 2")) == []

    def test_the_finding_names_the_host(self) -> None:
        handler = {"type": "command", "command": "airlock-hook --host gemini"}
        (finding,) = lint_config(_nested("BeforeTool", handler, ".*")).findings
        assert finding.host == "gemini" and "Gemini CLI" in finding.message

    def test_the_launcher_the_finding_names_runs_every_exit_2_host(self) -> None:
        """The exit-2 message sends Augment and Devin users to the launcher, so the
        launcher must accept them (0.18.0 review: it accepted five hosts only)."""
        (finding,) = lint_config(_command("airlock-hook --host devin")).findings
        assert "airlock-pre-tool-use.sh launcher" in finding.message
        text = _LAUNCHER.read_text(encoding="utf-8")
        (accepted,) = re.findall(r"^\s+(claude-code \|[^)]*)\) ;;$", text, re.MULTILINE)
        assert set(_EXIT_2_HOSTS) <= {host.strip() for host in accepted.split("|")}


class TestExitStatusMasking:
    """0.18.0 review: `_ends_in_exit_2` read only the last words and the launcher passed
    whatever followed it, so each of these passed although the hook could exit 0 on a
    refusal or a failure and let the call run."""

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            ("airlock-hook --host codex || exit 2 &", "exit-2-on-failure"),
            ("airlock-hook --host codex; true || exit 2", "exit-2-on-failure"),
            ("airlock-hook --host augment | tee log || exit 2", "exit-2-on-failure"),
            ('sh "$ROOT/hooks/airlock-pre-tool-use.sh" codex || true', "exit-2-on-failure"),
            ("sh -c 'airlock-hook --host codex || true' || exit 2", "exit-2-on-failure"),
            ("airlock-hook --host devin || exit 0", "exit-2-on-failure"),
            ("airlock-hook --host devin || :", "exit-2-on-failure"),
            # zsh runs a pipe's last part, and all but the last pipe of `a && b &`, in the
            # shell itself, so each `exit 0` here ends a zsh hook before Airlock runs.
            ("true | exit 0\nairlock-hook --host codex || exit 2", "exit-2-on-failure"),
            ("exit 0 && true &\nairlock-hook --host codex || exit 2", "exit-2-on-failure"),
        ],
    )
    def test_a_masked_exit_2_host_is_a_finding(self, command: str, rule: str) -> None:
        assert _rules(_command(command)) == [rule]

    @pytest.mark.parametrize(
        "command",
        [
            "airlock-hook --host claude-code || true",
            "airlock-hook --host claude-code; exit 0",
            "airlock-hook --host claude-code | tee /tmp/airlock.log",
            "airlock-hook --host claude-code &",
            "airlock-hook --host claude-code\nexit 0",
            "true || airlock-hook --host claude-code",
            "! airlock-hook --host claude-code",
            "echo airlock-hook --host claude-code",
            'if [ -n "$X" ]; then airlock-hook --host claude-code; fi',
            'if [ -n "$X" ]; then airlock-hook --host claude-code; else true; fi',
            "command -v airlock-hook >/dev/null || exit 0; airlock-hook --host claude-code",
            "airlock-hook --host claude-code || return 2; exit 0",  # bash goes on past it
        ],
    )
    def test_on_failure_block_does_not_save_a_masked_status(self, command: str) -> None:
        """The hook exits 0 on a refusal, so onFailure never sees a failure."""
        document = _command(command, onFailure="block")
        assert _rules(document) == ["exit-status-masked"]

    def test_exec_hides_or_exit_2_from_a_missing_command(self) -> None:
        """A failed `exec` exits the shell with 127 before `|| exit 2` runs, in sh, bash,
        dash and zsh alike."""
        assert _rules(_command("exec airlock-hook --host codex || exit 2")) == ["exit-2-on-failure"]

    def test_a_quoted_operator_is_a_word(self) -> None:
        """shlex read `'||'` as the operator: the command looked closed but passed
        `|| exit 2` to airlock-hook as arguments."""
        assert _rules(_command("airlock-hook --host codex '||' exit 2")) == ["exit-2-on-failure"]

    def test_an_exec_form_command_runs_no_shell(self) -> None:
        handler = {
            "type": "command",
            "command": "airlock-hook",
            "args": ["--host", "codex", "||", "exit", "2"],
        }
        assert _rules(_nested("PreToolUse", handler)) == ["exit-2-on-failure"]
        script = {
            "type": "command",
            "command": "sh",
            "args": ["-c", "airlock-hook --host codex || exit 2"],
        }
        assert _rules(_nested("PreToolUse", script)) == []

    def test_the_other_hosts_are_held_to_the_same_walk(self) -> None:
        masked = "airlock-hook --host {host} || true"
        cursor = _flat("preToolUse", {"command": masked.format(host="cursor"), "failClosed": True})
        copilot = _flat("preToolUse", {"bash": masked.format(host="copilot")})
        droid = _command(masked.format(host="droid"), onFailure="block")
        for document in (cursor, copilot, droid, _kiro(masked.format(host="kiro"))):
            assert _rules(document) == ["exit-status-masked"]

    @pytest.mark.parametrize(
        "command",
        [
            "airlock-hook --host codex 2>/dev/null || exit 2",
            "(airlock-hook --host codex) || exit 2",
            "{ airlock-hook --host codex; } || exit 2",
            'cd "$PROJECT" && airlock-hook --host codex || exit 2',
            "env AIRLOCK_SERVE_URL=http://127.0.0.1:8765 airlock-hook --host codex || exit 2",
            "AIRLOCK_HOOK_TIMEOUT=5 timeout 20 airlock-hook --host codex || exit 2",
            "bash -ec 'airlock-hook --host codex' || exit 2",
            "python3 -I -m airlock_hook_client --host codex || exit 2",
            "airlock-hook --host codex || exit 2 # refuse on any failure",
            "airlock-hook --host codex \\\n  --timeout 10 || exit 2",
            'if [ -n "$X" ]; then airlock-hook --host codex || exit 2; else exit 2; fi',
            # A refusal and a failure still reach `exit 2`: only an allowed call runs echo.
            "airlock-hook --host codex && echo ok || exit 2",
            # `exit 2` ends the shell first; only an allowed call reaches `exit 0`.
            "airlock-hook --host codex || exit 2; exit 0",
        ],
    )
    def test_a_closed_command_passes(self, command: str) -> None:
        assert _rules(_command(command)) == []

    def test_bash_s_and_redirection_is_a_background_job_to_sh(self) -> None:
        """`&>` is bash's; sh (dash) runs `cmd &` then `>/dev/null`, so the hook exits 0."""
        assert _rules(_command("airlock-hook --host codex &>/dev/null || exit 2")) == [
            "exit-2-on-failure"
        ]

    def test_the_shipped_copilot_conditional_passes(self) -> None:
        """Both branches exec Airlock; an `if` without that else would be a finding."""
        command = (
            'if [ -n "${AIRLOCK_SERVE_URL:-}" ]; then exec airlock-hook --host copilot; '
            "else exec airlock hook --host copilot; fi"
        )
        assert _rules(_flat("preToolUse", {"bash": command})) == []


class TestAPathThatNeverRunsAirlock:
    """A path that skips Airlock is judged as a failure: on Claude Code a `cd` that fails
    exits 1 and onFailure blocks, but Codex runs the call on any exit but 2."""

    def test_a_failed_step_before_airlock_counts_as_a_failure(self) -> None:
        command = 'cd "$PROJECT" && airlock-hook --host {host}'
        assert _rules(_command(command.format(host="claude-code"), onFailure="block")) == []
        assert _rules(_command(command.format(host="codex"))) == ["exit-2-on-failure"]

    def test_wrappers_that_pass_the_status_on(self) -> None:
        for command in (
            "time airlock-hook --host codex || exit 2",
            "nice -n 5 airlock-hook --host codex || exit 2",
            "command airlock-hook --host codex || exit 2",
        ):
            assert _rules(_command(command)) == [], command


_SHELL_CORPUS = (
    "airlock-hook --host codex",
    "airlock-hook --host codex || exit 2",
    "exec airlock-hook --host codex || exit 2",
    "airlock-hook --host codex || true",
    "airlock-hook --host codex; true",
    "airlock-hook --host codex | cat",
    "! airlock-hook --host codex",
    "(airlock-hook --host codex) || exit 2",
    "{ airlock-hook --host codex; } || exit 2",
    "if airlock-hook --host codex; then exit 0; else exit 2; fi",
    "if true; then airlock-hook --host codex; fi",
    "if false; then airlock-hook --host codex; fi",
    "if false; then :; elif airlock-hook --host codex; then exit 3; fi",
    "sh -c 'airlock-hook --host codex || exit 2'",
    "sh -c 'exec airlock-hook --host codex' || exit 2",
    "airlock-hook --host codex && false || exit 2",
    "true && airlock-hook --host codex",
    "false || airlock-hook --host codex",
    "test -d /nonexistent-airlock-dir && airlock-hook --host codex",
    "airlock-hook --host codex || exit 2; exit 0",
    "airlock-hook --host codex; exit",
    "airlock-hook --host codex; exit $?",
    "airlock-hook --host codex\nexit 0",
    "airlock-hook --host codex >/dev/null 2>&1 || exit 2",
    "airlock-hook --host codex &",
    "airlock-hook --host codex || exit 2 &",
    "exec airlock-hook --host codex",
    "airlock-hook --host codex || { exit 2; }",
    "( exit 2 ); airlock-hook --host codex",
    "airlock-hook --host codex || (exit 0); exit 2",
    "x=1 airlock-hook --host codex || exit 2",
    "env X=1 airlock-hook --host codex || exit 2",
    "airlock-hook --host codex || exit 258",
    "false; airlock-hook --host codex || exit 2; :",
    "true | exit 0\nairlock-hook --host codex || exit 2",  # zsh: the pipe's exit ends it
    "exit 0 && true &\nairlock-hook --host codex || exit 2",  # zsh: `exit 0` runs in front
)


@pytest.mark.skipif(not Path("/bin/sh").exists(), reason="needs a POSIX shell")
class TestTheWalkAgreesWithTheShell:
    """Each command runs under /bin/sh (and dash and zsh where installed) with a stub
    airlock-hook that exits 0 or 2, and with none (exit 127); the status the shell ends with
    must be one the walk predicts, or the lint could pass a hook that exits 0 on a refusal."""

    def test_every_real_status_is_predicted(self, tmp_path: Path) -> None:
        stub_dir, empty = tmp_path / "with", tmp_path / "without"
        stub_dir.mkdir()
        empty.mkdir()
        stub = stub_dir / "airlock-hook"
        stub.write_text('#!/bin/sh\nexit "$AIRLOCK_TEST_OUTCOME"\n', encoding="utf-8")
        stub.chmod(0o755)
        shells = [
            shell for shell in ("/bin/sh", shutil.which("dash"), shutil.which("zsh")) if shell
        ]
        missed = []
        for command in _SHELL_CORPUS:
            walked = _parse(_scan(command, posix=True))
            for outcome in (0, 2, _FAILED):
                predicted = _final_statuses(walked, outcome)
                path = f"{empty if outcome == _FAILED else stub_dir}:/usr/bin:/bin"
                env = {"PATH": path, "AIRLOCK_TEST_OUTCOME": str(outcome)}
                for shell in shells:
                    done = subprocess.run(  # a fixed corpus and a stub, no shell=True
                        [shell, "-c", command],
                        capture_output=True,
                        env=env,
                        timeout=10,
                        check=False,
                    )
                    if _status(done.returncode) not in predicted:
                        missed.append((command, shell, outcome, done.returncode))
        assert missed == []


class TestUnreadableCommands:
    @pytest.mark.parametrize(
        ("command", "why"),
        [
            ('airlock-hook --host "claude-code', "an unbalanced quote"),
            ("while true; do airlock-hook --host claude-code; done", "a loop"),
            ("airlock-hook --host claude-code <<EOF\n{}\nEOF", "a here-document"),
            ('out="$(airlock-hook --host claude-code)"; exit 0', "command substitution"),
            ("echo `airlock-hook --host claude-code`", "command substitution"),
            ('case "$X" in a) airlock-hook --host claude-code;; esac', "a case statement"),
            ("trap 'exit 0' EXIT; airlock-hook --host claude-code", "a trap"),
            ("alias airlock-hook=true\nairlock-hook --host claude-code", "an alias"),
            ("eval airlock-hook --host claude-code", "eval"),
            (". ./env.sh; airlock-hook --host claude-code", "a sourced file"),
            ("hash -p /bin/true airlock-hook; airlock-hook --host claude-code", "hash -p"),
            ("airlock-hook --host claude-code --policy /etc/airlock/*.toml", "unquoted glob"),
        ],
    )
    def test_a_command_this_lint_cannot_walk_is_a_finding(self, command: str, why: str) -> None:
        result = lint_config(_command(command, onFailure="block"))
        assert result.airlock_hooks == 1
        (finding,) = [f for f in result.findings if f.rule == "unreadable-command"]
        assert why in finding.message

    def test_nesting_too_deep_is_a_finding(self) -> None:
        command = "(" * 40 + "airlock-hook --host claude-code" + ")" * 40
        assert "unreadable-command" in _rules(_command(command, onFailure="block"))


class TestCursor:
    @pytest.mark.parametrize("value", [None, False, "true", 1])
    def test_without_fail_closed_true_is_a_finding(self, value: object) -> None:
        entry: dict[str, Any] = {"command": "airlock-hook --host cursor", "timeout": 30}
        if value is not None:
            entry["failClosed"] = value
        assert _rules(_flat("preToolUse", entry)) == ["cursor-fail-closed"]

    @pytest.mark.parametrize("event", ["preToolUse", "beforeShellExecution", "beforeMCPExecution"])
    def test_fail_closed_passes_on_every_pre_tool_event(self, event: str) -> None:
        entry = {"command": "airlock-hook --host cursor", "failClosed": True}
        assert _rules(_flat(event, entry)) == []


class TestCopilot:
    def _entry(self, command: str = "airlock-hook --host copilot", **extra: Any) -> Any:
        return _flat("preToolUse", {"type": "command", "bash": command, **extra})

    def test_any_non_zero_exit_denies_so_the_default_timeout_passes(self) -> None:
        assert _rules(self._entry()) == []  # Copilot's default timeoutSec is 30

    def test_a_timeout_not_above_airlocks_deadline_is_a_finding(self) -> None:
        assert _rules(self._entry(timeoutSec=20)) == ["copilot-timeout"]
        assert _rules(self._entry(timeoutSec=25)) == ["copilot-timeout"]
        assert _rules(self._entry(timeout=20)) == ["copilot-timeout"]  # the alias

    @pytest.mark.parametrize("timeout", [2147484, 9007199254740993, 1e23])
    def test_a_timeout_past_a_javascript_timer_is_a_finding(self, timeout: float) -> None:
        assert _rules(self._entry(timeoutSec=timeout)) == ["copilot-timeout"]
        assert _rules(self._entry(timeoutSec=2147483)) == []

    def test_a_timeout_past_a_double_is_a_finding(self) -> None:
        text = '{"version": 1, "hooks": {"preToolUse": [{"type": "command", '
        text += '"bash": "airlock-hook --host copilot", "timeoutSec": 1e400}]}}'
        result = lint_config(json.loads(text))
        assert [finding.rule for finding in result.findings] == ["copilot-timeout"]

    @pytest.mark.parametrize("timeout", [10**309, 10**400])
    def test_an_integer_timeout_past_a_double_is_a_finding(self, timeout: int) -> None:
        assert _rules(self._entry(timeoutSec=timeout)) == ["copilot-timeout"]

    def test_an_integer_timeout_past_a_double_in_a_file_is_a_finding(self, tmp_path: Path) -> None:
        path = tmp_path / "hooks.json"
        path.write_text(
            '{"version": 1, "hooks": {"preToolUse": [{"type": "command", '
            '"bash": "airlock-hook --host copilot", "timeoutSec": 1' + "0" * 400 + "}]}}"
        )
        result = lint_file(path)
        assert result.error is None
        assert [finding.rule for finding in result.findings] == ["copilot-timeout"]

    def test_a_stated_deadline_is_read(self) -> None:
        command = "airlock-hook --host copilot --timeout 10"
        assert _rules(self._entry(command, timeoutSec=20)) == []
        assert _rules(self._entry(command, timeoutSec=10)) == ["copilot-timeout"]
        env = {"AIRLOCK_HOOK_TIMEOUT": "5"}
        assert _rules(self._entry(timeoutSec=8, env=env)) == []

    def test_timeout_sec_wins_over_the_alias(self) -> None:
        assert _rules(self._entry(timeoutSec=30, timeout=5)) == []

    def test_a_windows_path_in_powershell_is_read(self) -> None:
        entry = {"powershell": r"C:\tools\airlock-hook.exe --host copilot", "timeoutSec": 20}
        result = lint_config(_flat("preToolUse", entry))
        assert result.airlock_hooks == 1
        assert [f.rule for f in result.findings] == ["copilot-timeout"]

    def test_powershells_call_operator_is_not_a_background_job(self) -> None:
        entry = {"powershell": r'& "C:\Program Files\airlock\airlock-hook.exe" --host copilot'}
        assert _rules(_flat("preToolUse", entry)) == []

    def test_the_exec_form_is_read(self) -> None:
        entry = {"exec": "airlock-hook", "args": ["--host", "copilot"], "timeoutSec": 5}
        assert _rules(_flat("preToolUse", entry)) == ["copilot-timeout"]

    def test_the_shipped_inline_command_names_one_host(self) -> None:
        command = (
            'if [ -n "${AIRLOCK_SERVE_URL:-}" ]; then exec airlock-hook --host copilot; '
            "else exec airlock hook --host copilot; fi"
        )
        result = lint_config(self._entry(command, timeoutSec=20))
        assert [f.rule for f in result.findings] == ["copilot-timeout"]

    def test_the_claude_compatible_event_name_is_read(self) -> None:
        assert _rules(_flat("PreToolUse", {"bash": "airlock-hook --host copilot"})) == []

    def test_a_timeout_that_is_not_a_number_cannot_be_read(self) -> None:
        result = lint_config(self._entry(timeoutSec="30"))
        assert result.exit_code == 2 and "timeoutSec" in (result.error or "")


class TestEventsAndHosts:
    def test_a_hook_after_the_tool_cannot_refuse_it(self) -> None:
        handler = {"type": "command", "command": "airlock-hook --host claude-code"}
        assert _rules(_nested("PostToolUse", handler)) == ["not-pre-tool-event"]

    def test_a_host_on_another_hosts_event_is_a_finding(self) -> None:
        handler = {"type": "command", "command": "airlock-hook --host codex || exit 2"}
        (finding,) = lint_config(_nested("BeforeTool", handler, ".*")).findings
        assert finding.rule == "not-pre-tool-event" and finding.host == "codex"

    @pytest.mark.parametrize(
        "command",
        [
            "airlock-hook",
            "airlock-hook --host docker-mcp",
            'sh "$ROOT/airlock-pre-tool-use.sh"',
            "airlock-hook; other --host claude-code",
        ],
    )
    def test_a_hook_naming_no_known_host_is_a_finding(self, command: str) -> None:
        handler = {"command": command, "onFailure": "block"}
        (finding,) = lint_config(_nested("PreToolUse", handler)).findings
        assert finding.rule == "unknown-host"
        named = "docker-mcp" in command
        assert ("names host 'docker-mcp'" if named else "names no host") in finding.message

    def test_python_module_invocations_are_hooks(self) -> None:
        for command in (
            "python -m airlock_hook_client --host claude-code",
            "python3 -m agent_airlock.cli hook --host claude-code",
            "python -m agent_airlock.cli.hook --host claude-code",
        ):
            assert _rules(_nested("PreToolUse", {"command": command})) == ["claude-code-on-failure"]

    def test_a_command_that_cannot_be_split_is_a_finding(self) -> None:
        handler = {"command": 'airlock-hook --host "claude-code', "onFailure": "block"}
        assert _rules(_nested("PreToolUse", handler)) == ["unreadable-command"]


class TestUnreadableFiles:
    @pytest.mark.parametrize(
        ("body", "why"),
        [
            ("{", "not JSON"),
            ("[]", "not a JSON object"),
            ('{"hooks": "x"}', "hooks is neither an object nor a list"),
            ('{"hooks": {"PreToolUse": {}}}', "not a list"),
            ('{"hooks": {"PreToolUse": ["x"]}}', "not an object"),
            ('{"hooks": {"PreToolUse": [{"hooks": {}}]}}', "not a list"),
            ('{"hooks": {"PreToolUse": [{"hooks": [{"command": 1}]}]}}', "not a string"),
            ('{"hooks": {"PreToolUse": [{"hooks": [{"command": "x", "args": [1]}]}]}}', "args"),
            ('{"a": 1, "a": 2}', "repeats"),
            ('{"disableAllHooks": "yes", "hooks": {}}', "disableAllHooks is not a boolean"),
            ('{"hooksConfig": []}', "hooksConfig is not an object"),
            ('{"hooksConfig": {"disabled": "x"}}', "not a list of strings"),
        ],
    )
    def test_a_file_that_cannot_be_read_exits_2(self, tmp_path: Path, body: str, why: str) -> None:
        target = tmp_path / "settings.json"
        target.write_text(body, encoding="utf-8")
        result = lint_file(target)
        assert result.exit_code == 2
        assert why in (result.error or "")

    def test_a_missing_file_exits_2(self, tmp_path: Path) -> None:
        assert lint_file(tmp_path / "absent.json").exit_code == 2

    def test_a_file_over_the_size_limit_exits_2(self, tmp_path: Path) -> None:
        target = tmp_path / "hooks.json"
        target.write_text('{"x": "' + "a" * 1_100_000 + '"}', encoding="utf-8")
        assert lint_file(target).exit_code == 2

    def test_a_setting_that_is_no_event_list_is_left_alone(self) -> None:
        document = {"hooks": {"disabled": ["agent-airlock"], "enabled": True}}
        result = lint_config(document, allow_none=True)
        assert result.exit_code == 0 and result.airlock_hooks == 0

    @pytest.mark.parametrize("document", [{}, {"permissions": {"allow": []}}, {"Stop": []}])
    def test_a_file_with_no_hooks_section_it_knows_is_an_unknown_format(
        self, document: dict[str, Any]
    ) -> None:
        """0.18.0 review: a file with no `hooks` key read as an empty one and passed, so
        Devin's and Droid's unwrapped hooks.json were never linted."""
        for allow_none in (False, True):
            result = lint_config(document, allow_none=allow_none)
            assert result.exit_code == 2 and "unknown format" in (result.error or "")


class TestUnwrappedHookFiles:
    """Devin's `.devin/hooks.v1.json` and Droid's `.factory/hooks.json` are the hooks object
    itself (docs/doors/devin.md, droid.md); until 0.18.0's review each read as empty."""

    def test_devin_without_or_exit_2_is_a_finding(self, tmp_path: Path) -> None:
        target = tmp_path / ".devin" / "hooks.v1.json"
        target.parent.mkdir()
        handler = {"type": "command", "command": "airlock-hook --host devin", "timeout": 30}
        target.write_text(json.dumps({"PreToolUse": [{"matcher": "", "hooks": [handler]}]}))
        result = lint_file(target)
        assert result.airlock_hooks == 1
        (finding,) = result.findings
        assert finding.rule == "exit-2-on-failure"
        assert finding.location == "PreToolUse[0].hooks[0]"
        assert main([str(target)]) == 1

    def test_droid_needs_on_failure_block(self) -> None:
        handler = {"type": "command", "command": "airlock-hook --host droid", "timeout": 30}
        document: dict[str, Any] = {"PreToolUse": [{"matcher": "*", "hooks": [handler]}]}
        assert _rules(document) == ["droid-on-failure"]
        handler["onFailure"] = "block"
        assert _rules(document) == []

    def test_events_beside_a_hooks_key_are_read_too(self) -> None:
        """Devin runs a hooks.v1.json's top-level events, so a `hooks` key beside them must
        not hide one that fails open."""
        good = {"type": "command", "command": "airlock-hook --host devin || exit 2"}
        bad = {"type": "command", "command": "airlock-hook --host devin"}
        document = {"hooks": {"PreToolUse": [{"hooks": [good]}]}, "PreToolUse": [{"hooks": [bad]}]}
        (finding,) = lint_config(document).findings
        assert finding.rule == "exit-2-on-failure" and finding.location == "PreToolUse[0].hooks[0]"

    def test_a_hook_on_another_event_is_still_read(self) -> None:
        handler = {"type": "command", "command": "airlock-hook --host devin || exit 2"}
        document = {"PreToolUse": [], "PostToolUse": [{"hooks": [handler]}]}
        assert _rules(document) == ["not-pre-tool-event"]


class TestNoAirlockHook:
    """0.18.0 review: a file that runs no Airlock hook printed OK and exited 0."""

    def test_a_file_without_an_airlock_hook_is_a_finding(self) -> None:
        document = _nested("PreToolUse", {"type": "command", "command": "./format.sh"})
        result = lint_config(document)
        assert [(f.rule, f.location) for f in result.findings] == [("no-airlock-hook", "(file)")]
        assert result.exit_code == 1
        assert lint_config({"hooks": {}}).exit_code == 1

    def test_allow_none_accepts_it(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        target = tmp_path / "settings.json"
        target.write_text(json.dumps({"hooks": {}}), encoding="utf-8")
        assert main([str(target)]) == 1
        assert "no-airlock-hook" in capsys.readouterr().out
        assert main([str(target), "--allow-none"]) == 0
        assert "(no Airlock hook)" in capsys.readouterr().out


class TestHooksSwitchedOff:
    """A switch that turns hooks off stops the Airlock hook as surely as deleting it."""

    def test_disable_all_hooks_is_a_finding(self) -> None:
        document = {**_claude(onFailure="block"), "disableAllHooks": True}
        result = lint_config(document)
        assert [(f.rule, f.location) for f in result.findings] == [
            ("hooks-disabled", "disableAllHooks")
        ]
        assert _rules({**_claude(onFailure="block"), "disableAllHooks": False}) == []

    def test_a_settings_file_that_only_disables_hooks_is_read(self) -> None:
        """`{"disableAllHooks": true}` in `.claude/settings.local.json` turns off the hooks
        every other file adds."""
        assert _rules({"disableAllHooks": True}) == ["hooks-disabled", "no-airlock-hook"]
        assert _rules({"disableAllHooks": True}, allow_none=True) == ["hooks-disabled"]

    def test_copilots_hook_file_switch_is_the_same_key(self) -> None:
        document = {**_flat("preToolUse", {"bash": "airlock-hook --host copilot"})}
        document["disableAllHooks"] = True
        assert _rules(document) == ["hooks-disabled"]

    def test_droids_hooks_disabled(self) -> None:
        handler = {"type": "command", "command": "airlock-hook --host droid", "onFailure": "block"}
        unwrapped = {"hooksDisabled": True, "PreToolUse": [{"hooks": [handler]}]}
        wrapped = {"hooks": {"hooksDisabled": True, "PreToolUse": [{"hooks": [handler]}]}}
        assert [(f.rule, f.host) for f in lint_config(unwrapped).findings] == [
            ("hooks-disabled", "droid")
        ]
        assert [f.location for f in lint_config(wrapped).findings] == ["hooks.hooksDisabled"]

    def test_geminis_hooks_config(self) -> None:
        handler = {
            "type": "command",
            "name": "agent-airlock",
            "command": "airlock-hook --host gemini || exit 2",
        }
        document: dict[str, Any] = _nested("BeforeTool", handler, ".*")
        assert _rules({**document, "hooksConfig": {"enabled": False}}) == ["hooks-disabled"]
        assert _rules({**document, "hooksConfig": {"enabled": True}}) == []
        by_name = {**document, "hooksConfig": {"disabled": ["agent-airlock"]}}
        (finding,) = lint_config(by_name).findings
        assert finding.location == "hooks.BeforeTool[0].hooks[0]" and finding.host == "gemini"
        by_command = {**document, "hooksConfig": {"disabled": [handler["command"]]}}
        assert _rules(by_command) == ["hooks-disabled"]
        assert _rules({**document, "hooksConfig": {"disabled": ["other"]}}) == []

    def test_kiros_enabled_false(self) -> None:
        assert _rules(_kiro(enabled=False)) == ["hooks-disabled"]
        assert _rules(_kiro(enabled=True)) == []


class TestKiro:
    """0.18.0 review: a Kiro V3 hook file (a hooks list) could not be read at all."""

    def test_the_v3_file_is_read(self) -> None:
        result = lint_config(_kiro())
        assert result.airlock_hooks == 1 and result.findings == []
        assert _rules(_kiro("airlock-hook --host kiro")) == []  # any non-zero exit blocks

    def test_an_agent_profiles_camel_case_trigger_is_read(self) -> None:
        document = _kiro(trigger="preToolUse")
        document.pop("version")
        assert _rules(document) == []

    def test_another_trigger_cannot_refuse_the_call(self) -> None:
        (finding,) = lint_config(_kiro(trigger="PostToolUse")).findings
        assert finding.rule == "not-pre-tool-event" and finding.location == "hooks[0]"

    def test_the_timeout_must_outlast_airlocks_deadline(self) -> None:
        assert _rules(_kiro(timeout=20)) == ["kiro-timeout"]
        assert _rules(_kiro(timeout=3_000_000)) == ["kiro-timeout"]
        assert _rules(_kiro(timeout=10**400)) == ["kiro-timeout"]
        assert _rules(_kiro(timeout=-(10**400))) == ["kiro-timeout"]
        assert _rules(_kiro(timeout=30)) == []
        assert _rules(_kiro(timeout=0)) == []  # no timeout
        assert _rules(_kiro("airlock-hook --host kiro --timeout 5", timeout=10)) == []
        result = lint_config(_kiro(timeout="30"))
        assert result.exit_code == 2 and "timeout" in (result.error or "")

    def test_an_agent_prompt_runs_no_command(self) -> None:
        document = _kiro()
        document["hooks"][0]["action"] = {"type": "askAgent", "prompt": "airlock-hook"}
        assert lint_config(document).airlock_hooks == 0

    def test_the_host_must_be_kiro(self) -> None:
        (finding,) = lint_config(_kiro("airlock-hook --host claude-code")).findings
        assert finding.rule == "unknown-host" and "in a Kiro hook file" in finding.message
        (other,) = lint_config(_command("airlock-hook --host kiro || exit 2")).findings
        assert other.rule == "unknown-host" and "outside a Kiro V3 hook file" in other.message

    @pytest.mark.parametrize(
        ("entry", "why"),
        [
            (1, "hooks[0] is not an object"),
            ({"action": {}}, "trigger is not a string"),
            ({"trigger": "PreToolUse", "action": "x"}, "action is not an object"),
            (
                {"trigger": "PreToolUse", "action": {"type": "command"}, "enabled": "no"},
                "enabled is not a boolean",
            ),
        ],
    )
    def test_a_malformed_entry_cannot_be_read(self, entry: Any, why: str) -> None:
        result = lint_config({"version": "v1", "hooks": [entry]})
        assert result.exit_code == 2 and why in (result.error or "")


class TestTheCommandLine:
    def _write(self, tmp_path: Path, name: str, document: Any) -> str:
        target = tmp_path / name
        target.write_text(json.dumps(document), encoding="utf-8")
        return str(target)

    def test_exit_codes(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        clean = self._write(tmp_path, "clean.json", _claude(onFailure="block"))
        open_ = self._write(tmp_path, "open.json", _claude())
        broken = tmp_path / "broken.json"
        broken.write_text("{", encoding="utf-8")
        assert main([clean]) == 0
        assert main([clean, open_]) == 1
        assert main([open_, str(broken)]) == 2  # the worst file wins
        out = capsys.readouterr().out
        assert "claude-code-on-failure" in out and "ERROR" in out

    def test_json_output(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        open_ = self._write(tmp_path, "open.json", _claude())
        assert main([open_, "--output", "json"]) == 1
        body = json.loads(capsys.readouterr().out)
        assert body["exit_code"] == 1
        (entry,) = body["files"]
        assert entry["airlock_hooks"] == 1 and entry["error"] is None
        assert entry["findings"] == [
            {
                "rule": "claude-code-on-failure",
                "host": "claude-code",
                "location": "hooks.PreToolUse[0].hooks[0]",
                "message": entry["findings"][0]["message"],
            }
        ]

    def test_no_file_is_a_usage_error(self) -> None:
        with pytest.raises(SystemExit) as raised:
            main([])
        assert raised.value.code == 2


class TestTheClaudeShapedHosts:
    """0.18.0: Factory Droid needs onFailure block; Augment and Devin block only on exit 2."""

    def test_droid_without_on_failure_block_is_a_finding(self) -> None:
        handler = {"type": "command", "command": "airlock-hook --host droid", "timeout": 30}
        assert _rules(_nested("PreToolUse", handler)) == ["droid-on-failure"]
        assert _rules(_nested("PreToolUse", {**handler, "onFailure": "block"})) == []

    @pytest.mark.parametrize("host", ["augment", "devin"])
    def test_exit_2_hosts_need_or_exit_2(self, host: str) -> None:
        bare = {"type": "command", "command": f"airlock-hook --host {host}", "timeout": 30}
        assert _rules(_nested("PreToolUse", bare)) == ["exit-2-on-failure"]
        closed = {**bare, "command": f"airlock-hook --host {host} || exit 2"}
        assert _rules(_nested("PreToolUse", closed)) == []


class TestAHookInsideAShellScript:
    """0.18.0 review: `bash -c "airlock-hook --host codex"` read as one word, so the lint
    found no Airlock hook and passed the file."""

    def test_the_wrapped_hook_is_checked(self) -> None:
        bare = {"type": "command", "command": 'bash -c "airlock-hook --host codex"'}
        assert _rules(_nested("PreToolUse", bare)) == ["exit-2-on-failure"]

    def test_exit_2_inside_or_after_the_script_counts(self) -> None:
        inside = {"type": "command", "command": 'bash -c "airlock-hook --host codex || exit 2"'}
        after = {"type": "command", "command": 'bash -c "airlock-hook --host codex" || exit 2'}
        assert _rules(_nested("PreToolUse", inside)) == []
        assert _rules(_nested("PreToolUse", after)) == []
