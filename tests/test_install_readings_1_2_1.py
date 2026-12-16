"""Regression tests for the 1.2.1 install readings: ``airlock run``, the installed-command
check and the publish-window guard read a server or install command strictly."""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from agent_airlock.cli import run as run_cli
from agent_airlock.mcp_spec.installed_command import installed_owners
from agent_airlock.mcp_spec.oidc_publish_window_guard import (
    OIDCPublishWindowGuard,
    OIDCPublishWindowVerdict,
)
from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import (
    ShellCommandPolicy,
    _innermost_argvs,
    _Unanalyzable,
)

#: Deny and ask rules over an open default: only the rules refuse.
ALLOW = ShellCommandPolicy(default="allow", deny=("rm -*[rR]*",), ask=("git push *",))
#: Every command admitted: only the read and URL checks refuse.
OPEN = ShellCommandPolicy(default="allow")
ASK = ShellCommandPolicy(default="ask", allow=("ls *", "cat *", "echo *"))
#: An allow list that names the programs whose text this release starts to read.
LIST = ShellCommandPolicy(
    default="deny",
    allow=(
        *("ls *", "cat *", "echo *", "printf *", "true", "eval *", "trap *", "alias *"),
        *("time *", "ksh93 *", "rbash *", "toybox *", "su *", "find *"),
    ),
    deny=("rm *",),
)
PRESET = shell_command_defaults()["shell_policy"]


def _verdict(policy: ShellCommandPolicy, line: str) -> str:
    return policy.decide(line).verdict


class TestTheInstallReadings:
    GUARD = OIDCPublishWindowGuard(
        blocked_packages=frozenset({("npm", "nothing-listed")}), installs_from="npm"
    )

    @pytest.mark.parametrize(
        "line",
        [
            "npm install left-pad; su -m root -c ls",
            "npm install left-pad; su -p --command=true",
            "npx evil-pkg; sh -c -x 'echo $(id)'",
        ],
    )
    def test_strict_raises_where_the_default_reading_keeps_going(self, line: str) -> None:
        leaves = [leaf for leaf, _fed in _innermost_argvs(line)]
        assert leaves  # the 1.2.0 best-effort contract stands
        with pytest.raises(_Unanalyzable):
            _innermost_argvs(line, strict=True)

    def test_the_guard_refuses_a_line_it_cannot_follow(self) -> None:
        decision = self.GUARD.evaluate({"command": "npm install left-pad; su -m root -c ls"})
        assert decision.verdict == OIDCPublishWindowVerdict.DENY_UNINSPECTABLE

    def _refusal(self, command: list[str]) -> str | None:
        return run_cli._package_refusal(argparse.Namespace(no_package_check=False), None, command)

    @pytest.mark.parametrize(
        "command",
        [
            ["sh", "-c", "npx evil-pkg@1.0.0 $(true)"],
            ["sh", "-c", "printf x | su root"],
            ["bash", "-c", "uvx evil; python -c 1"],
            ["env", "PATH=/tmp", "sh", "-c", "npx evil-pkg@1.0.0 $(true)"],
        ],
    )
    def test_airlock_run_refuses_a_server_command_it_cannot_follow(
        self, command: list[str]
    ) -> None:
        refusal = self._refusal(command)
        assert refusal is not None and "cannot follow" in refusal, refusal

    @pytest.mark.parametrize(
        "command",
        [
            ["python3", "-c", "print(1)"],
            ["node", "-e", "1"],
            [],
            ["env", "PATH=/tmp", "python3", "server.py"],
        ],
    )
    def test_airlock_run_reads_these_as_before(self, command: list[str]) -> None:
        assert self._refusal(command) is None

    def test_an_unreadable_line_is_an_unread_owner(self) -> None:
        owners = installed_owners(["sh", "-c", "zotero-mcp serve $(true)"], env={"PATH": ""})
        assert [owner.version for owner in owners] == [""]
        assert installed_owners(["python3", "-c", "1"], env={"PATH": ""}) == ()


class TestTheFailOpenReview:
    """Round 1 of the fail-open review (2026-12-15), against 4b523cc5. Each line was
    admitted there; real bash ran the `xargs` and value cases as described."""

    XARGS_POLICY = ShellCommandPolicy(
        allow=("printf *", "cat *", "xargs *", "sh *", "echo *", "find *"), default="deny"
    )

    def test_the_installed_check_reads_past_a_wrapper_it_does_not_know(
        self, tmp_path: Path
    ) -> None:
        from tests._installed_trees import python_prefix

        prefix = python_prefix(tmp_path)
        for wrappers in (["time"], ["xargs", "-a", "/dev/null"], ["nice", "time"]):
            argv = ["env", f"PATH={prefix / 'bin'}", *wrappers, "zotero-mcp", "serve"]
            owners = installed_owners(argv, env={"PATH": str(tmp_path / "elsewhere")})
            assert ("zotero-mcp-server", "0.18.1") in [(o.name, o.version) for o in owners]

    @pytest.mark.parametrize(
        "line",
        [
            "printf 'rm -rf ~' | su root -c 'su root'",
            "printf 'rm -rf ~' | su -c 'su root' root",
            "printf 'rm -rf ~' | runuser -u root -- su root",
            "printf 'rm -rf ~' | runuser -u root -- newgrp wheel",
            "printf 'rm -rf ~' | sh -c -- 'su root'",
            "su root -c 'su root' < cmds.txt",
            "printf 'rm -rf ~' | pkexec bash",
            "printf 'rm -rf ~' | ssh host bash",
        ],
    )
    def test_the_install_reading_refuses_a_shell_opened_inside_a_command(self, line: str) -> None:
        with pytest.raises(_Unanalyzable):
            _innermost_argvs(line.replace("rm -rf ~", "npx evil@1"), strict=True)


class TestTheBypassReview:
    """Round 1 of the bug and bypass review (2026-12-15), against 4b523cc5. The first three
    lists are verdicts 4b523cc5 lowered against main; the rest it admitted, as main did."""

    DENY_RM = ShellCommandPolicy(default="allow", deny=("rm -*[rR]*",))

    ASK_RM = ShellCommandPolicy(default="allow", deny=("rm *",), ask=("* --force",))

    def test_airlock_run_reads_a_shell_line_that_sets_path(self) -> None:
        """The install reading used to drop every assignment-shaped word, the whole
        ``bash -c`` line included, and found nothing to check. Now the line is unreadable,
        what the lenient reading finds is still handed to the checks, and the launch is
        refused."""
        command = ["bash", "-c", "PATH=/usr/bin:/bin npx evil-pkg@1.0.0", "x"]
        with pytest.raises(_Unanalyzable) as raised:
            run_cli._installs(command)
        assert any("evil-pkg" in str(spec) for spec in raised.value.specs)  # type: ignore[attr-defined]
        refusal = run_cli._package_refusal(
            argparse.Namespace(no_package_check=False), None, command
        )
        assert refusal is not None


class TestTheSecondRound:
    """Round 2 of both reviews (2026-12-15), against d8fc2e10: two verdicts it lowered
    against main, one false positive it added, and what still got through."""

    DENY_RM = ShellCommandPolicy(default="allow", deny=("rm -*[rR]*",))

    NO_READS = ShellCommandPolicy(default="allow", read_deny=())

    @pytest.mark.parametrize(
        "command",
        [
            ["watch", "-n", "1", "PATH=/tmp/bin:/usr/bin:/bin zotero-mcp serve"],
            ["time", "env", "PATH=/tmp/bin", "zotero-mcp", "serve"],
            ["nice", "time", "env", "PATH=/tmp/bin", "zotero-mcp", "serve"],
            ["xargs", "-a", "/dev/null", "env", "PATH=/tmp/bin", "zotero-mcp"],
            ["sh", "-c", "PATH=/tmp/evil:/usr/bin:/bin mcp-srv"],
            ["sh", "-c", "LD_PRELOAD=/tmp/evil.so mcp-srv"],
        ],
    )
    def test_airlock_run_refuses_a_path_change_it_cannot_follow(self, command: list[str]) -> None:
        refusal = run_cli._package_refusal(
            argparse.Namespace(no_package_check=False), None, command
        )
        assert refusal is not None, command

    def test_the_installed_check_reads_a_directory_change_behind_time(self, tmp_path: Path) -> None:
        from tests._installed_trees import python_prefix

        prefix = python_prefix(tmp_path)
        for argv in (
            ["time", "env", "-C", str(prefix / "bin"), "./zotero-mcp", "serve"],
            ["time", "sudo", "-D", str(prefix / "bin"), "./zotero-mcp", "serve"],
        ):
            owners = installed_owners(argv, env={"PATH": str(tmp_path / "elsewhere")})
            assert ("zotero-mcp-server", "0.18.1") in [(o.name, o.version) for o in owners], argv


class TestTheThirdRound:
    """Round 3, the last, of both reviews (2026-12-15), against 7474d1b7. These fixes came
    after it and were not reviewed again."""

    DENY_RM = ShellCommandPolicy(default="allow", deny=("rm -*[rR]*",))

    NO_READS = ShellCommandPolicy(default="allow", read_deny=())

    @pytest.mark.parametrize(
        "command",
        [
            ["xargs", "-a", "names.txt", "-I{}", "{}", "serve"],
            ["xargs", "-a", "names.txt", "env"],
            ["xargs", "-a", "names.txt", "nohup"],
            ["env", "LD_PRELOAD=/tmp/evil.so", "pip3", "--version"],
            ["env", "NODE_OPTIONS=--require=/tmp/x.js", "node", "srv.js"],
        ],
    )
    def test_airlock_run_refuses_what_its_checks_cannot_name(self, command: list[str]) -> None:
        refusal = run_cli._package_refusal(
            argparse.Namespace(no_package_check=False), None, command
        )
        assert refusal is not None, command

    def test_a_plain_xargs_server_still_launches(self) -> None:
        command = ["xargs", "-n1", "echo"]
        assert (
            run_cli._package_refusal(argparse.Namespace(no_package_check=False), None, command)
            is None
        )
