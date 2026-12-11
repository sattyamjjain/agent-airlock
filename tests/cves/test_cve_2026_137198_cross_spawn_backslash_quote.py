"""CVE-2026-137198 — cross-spawn splits a Windows argument at backslashes before a quote.

Vulnerability (from the GitHub advisory, GHSA-m6qr-m48x-3xhh):
    On Windows a program gets one command-line string and splits it into
    arguments itself. When cross-spawn runs a command through ``cmd.exe`` it
    quotes each argument and has to double the backslashes before a double
    quote or the end of the argument. 7.0.4 doubled none of them, and 7.0.5,
    7.0.6 and 6.0.6 added one backslash per run, so an argument with two or more
    backslashes before a quote, or at its end, escaped its closing quote: it
    split into extra arguments (``spawn.sync('foo.cmd', ['x\\\\" --evil'])``
    reached ``foo`` as ``x\\`` and ``--evil``) or swallowed the ones after it
    (``C:\\some\\dir\\\\``). Every npm cmd-shim in ``node_modules/.bin`` runs
    through ``cmd.exe``. Fixed in cross-spawn 7.1.0 and 6.0.7.

Advisory: https://github.com/advisories/GHSA-m6qr-m48x-3xhh
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-137198
CVSS:     8.3 (HIGH) — CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:N/VI:H/VA:L/SC:N/SI:N/SA:N, CWE-88

Airlock fit: strong.
    The defect is in the launcher's quoting, which Airlock never sees; what it
    sees is the argv the launcher is handed. Since 0.19.0
    ``StdioCommandInjectionGuard`` and ``validate_stdio_command`` refuse an
    element with one or more backslashes right before a double quote when the
    command is a ``.cmd`` / ``.bat`` file or ``cmd`` (on any host), or when they
    evaluate for Windows (``windows=True``; ``None`` means a Windows host). For a
    batch target an element that ends in a backslash is refused too, and on Windows
    a command whose name ends in neither ``.exe`` nor ``.com`` is a batch target:
    cross-spawn resolves ``npx`` to ``npx.cmd`` and runs it through ``cmd.exe``. A launcher
    that quotes correctly gets a refusal it did not need, and that is the cost:
    whether the launcher in between is a patched cross-spawn is not something an
    argv check can know. Other platforms are not affected, and a POSIX host
    evaluating a non-batch command it runs itself keeps admitting the argument.
"""

from __future__ import annotations

import pytest

from agent_airlock.mcp_spec.stdio_command_injection_guard import (
    StdioCommandInjectionGuard,
    StdioCommandInjectionVerdict,
)
from agent_airlock.mcp_spec.stdio_guard import (
    StdioGuardConfig,
    StdioInjectionError,
    validate_stdio_command,
)

V = StdioCommandInjectionVerdict
WINDOWS = StdioCommandInjectionGuard(windows=True)
POSIX = StdioCommandInjectionGuard(windows=False)
CONFIG = StdioGuardConfig(
    allowed_binaries=frozenset(
        {"run.cmd", "server.cmd", "foo.cmd", "node", "node.exe", "npx", "pnpm", "yarn"}
    )
)


def _refused_rule(command: list[str], *, windows: bool) -> str | None:
    try:
        validate_stdio_command(command, CONFIG, windows=windows)
    except StdioInjectionError as error:
        return error.rule
    return None


class TestTheAdvisorysArguments:
    @pytest.mark.parametrize(
        ("command", "args"),
        [
            ("foo.cmd", ['x\\\\" --evil']),
            ("foo.cmd", ["C:\\some\\dir\\\\", "--check"]),
        ],
    )
    def test_refused_for_a_batch_target_on_any_host(self, command: str, args: list[str]) -> None:
        decision = POSIX.evaluate({"command": command, "args": args})
        assert decision.verdict is V.DENY_BACKSLASH_QUOTE
        assert not decision.allowed
        assert _refused_rule([command, *args], windows=False) == "backslash_quote"


class TestTheRowsThatAreRefused:
    @pytest.mark.parametrize(
        ("guard", "command", "args"),
        [
            (POSIX, "run.cmd", ['foo\\"']),
            (WINDOWS, "node.exe", ['a\\"', "--eval=x"]),
            (POSIX, "server.cmd", ['--name=a\\" --config=evil.json']),
            (WINDOWS, "node", ['--title=a\\\\\\"b']),
        ],
    )
    def test_the_guard(
        self, guard: StdioCommandInjectionGuard, command: str, args: list[str]
    ) -> None:
        decision = guard.evaluate({"command": command, "args": args})
        assert decision.verdict is V.DENY_BACKSLASH_QUOTE
        assert decision.matched_metachar == '\\"'
        assert "backslash right before a double quote" in decision.detail

    @pytest.mark.parametrize(
        ("command", "windows"),
        [
            (["run.cmd", 'foo\\"'], False),
            (["node.exe", 'a\\"', "--eval=x"], True),
            (["server.cmd", '--name=a\\" --config=evil.json'], False),
        ],
    )
    def test_validate_stdio_command(self, command: list[str], windows: bool) -> None:
        assert _refused_rule(command, windows=windows) == "backslash_quote"

    def test_a_metacharacter_still_reports_first(self) -> None:
        decision = POSIX.evaluate({"command": "run.cmd", "args": ['a\\" & calc']})
        assert decision.verdict is V.DENY_SHELL_METACHAR
        # validate_stdio_command's set has `&&` but not a lone `&`; `;` is in both.
        assert _refused_rule(["run.cmd", 'a\\" ; calc'], windows=False) == "shell_metachar"


class TestTheRowsThatPass:
    @pytest.mark.parametrize(
        ("guard", "command", "args"),
        [
            (WINDOWS, "node", ["plain"]),
            (WINDOWS, "node", ['say "hi"']),
            (WINDOWS, "node", ["C:\\dir\\file.js"]),
            (POSIX, "node", ['a\\"', "--eval=x"]),
            (POSIX, "node", ["C:\\dir\\"]),
            (POSIX, "run.cmd", ["C:\\dir\\file.txt"]),
        ],
    )
    def test_the_guard(
        self, guard: StdioCommandInjectionGuard, command: str, args: list[str]
    ) -> None:
        assert guard.evaluate({"command": command, "args": args}).allowed

    @pytest.mark.parametrize(
        ("command", "windows"),
        [
            (["node", "plain"], True),
            (["node", 'say "hi"'], True),
            (["node", "C:\\dir\\file.js"], True),
            (["node", 'a\\"', "--eval=x"], False),
        ],
    )
    def test_validate_stdio_command(self, command: list[str], windows: bool) -> None:
        assert _refused_rule(command, windows=windows) is None


class TestScopeBoundary:
    def test_a_trailing_backslash_is_refused_only_for_a_batch_target(self) -> None:
        """A program that splits its own command line reads ``C:\\dir\\`` as one argument
        when the launcher quoted it correctly; only ``cmd.exe`` was given the escaped quote."""
        assert WINDOWS.evaluate({"command": "node.exe", "args": ["C:\\dir\\"]}).allowed
        decision = WINDOWS.evaluate({"command": "run.cmd", "args": ["C:\\dir\\"]})
        assert decision.verdict is V.DENY_BACKSLASH_QUOTE
        assert decision.matched_metachar == "\\"

    @pytest.mark.parametrize("command", ["npx", "pnpm", "yarn"])
    def test_on_windows_an_extensionless_command_runs_through_cmd(self, command: str) -> None:
        # cross-spawn's isExecutableRegExp is /\.(?:com|exe)$/i: anything else goes to cmd.exe.
        decision = WINDOWS.evaluate({"command": command, "args": ["C:\\dir\\"]})
        assert decision.verdict is V.DENY_BACKSLASH_QUOTE
        assert _refused_rule([command, "C:\\dir\\"], windows=True) == "backslash_quote"
        assert POSIX.evaluate({"command": "npx", "args": ["C:\\dir\\"]}).allowed

    @pytest.mark.parametrize("command", ["node.exe", "NODE.EXE", "tool.com"])
    def test_on_windows_an_executable_is_not(self, command: str) -> None:
        assert WINDOWS.evaluate({"command": command, "args": ["C:\\dir\\"]}).allowed

    def test_on_windows_an_extensionless_command_meets_the_expansion_check(self) -> None:
        decision = WINDOWS.evaluate({"command": "npx", "args": ["-y", "x", "%PATH%"]})
        assert decision.verdict is V.DENY_BATCH_EXPANSION

    def test_the_program_path_is_not_the_split(self) -> None:
        decision = WINDOWS.evaluate({"command": "C:\\tools\\run.cmd", "args": ["plain"]})
        assert decision.allowed
