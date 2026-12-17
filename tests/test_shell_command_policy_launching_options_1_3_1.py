"""Options that start a program, prompt strings, and the shell escapes of trusted tools (1.3.1).

NVD, 2026-12-16, CVE-2026-152905 (CVSS 4.0 7.3), Kiro CLI before 2.18.1: "An omission in the
list of command options that always require approval ... might allow an actor who controls
input to the agent to run arbitrary commands as the local user without an approval prompt if
the tar command has been trusted" (https://nvd.nist.gov/vuln/detail/CVE-2026-152905).

NVD, 2026-12-16, CVE-2026-154171 (CVSS 4.0 6.9), Bashkit before 0.24.0: Bash::analyze() missed
commands hidden in "builtin eval, trap actions, aliases, prompt expansion, find -exec, xargs
or awk system()" (https://nvd.nist.gov/vuln/detail/CVE-2026-154171).

Measured at e54c126 (1.3.0) with ``shell_command_defaults(default="allow")["shell_policy"]``
and with a policy whose allow rules name each outer program (deny ``rm -*[rR]*`` and
``curl *``, default "ask"): tar's options were read already, but every line in ``WHY`` below
was allowed under both. With the preset's own default "ask" each was asked about, so the miss
was the trusted-program case the Kiro CVE describes.
"""

from __future__ import annotations

import pytest

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandPolicy

ALLOW = shell_command_defaults(default="allow")["shell_policy"]
ASK = shell_command_defaults(default="ask")["shell_policy"]

_PROGRAMS = (
    *("sort", "split", "sdiff", "diff3", "cpio", "dpkg", "apt-get", "strace", "systemctl"),
    *("bash", "set", "ls", "gdb", "mysql", "psql", "sqlite3", "rpm", "make", "export"),
    *("declare", "ltrace", "apt", "mariadb", "gsort"),
)
#: The trusted-program case: an allow rule names each outer program.
TRUSTED = ShellCommandPolicy(
    allow=(*(f"{program} *" for program in _PROGRAMS), *_PROGRAMS),
    deny=("rm -*[rR]*", "curl *"),
    default="ask",
)

#: Allowed at e54c126 under ALLOW and TRUSTED; each now meets the rm rule or is refused.
WHY = [
    "sort --compress-program='rm -rf /tmp/x' f",
    "split --filter='rm -rf /tmp/x' f",
    "sdiff --diff-program='rm -rf /tmp/x' a b",
    "dpkg -i --pre-invoke='rm -rf /tmp/x' a.deb",
    "apt-get update -o APT::Update::Pre-Invoke::='rm -rf /tmp/x'",
    "strace -o '|rm -rf /tmp/x' ls",
    "SYSTEMD_PAGER='rm -rf /tmp/x' systemctl status",
    "PS4='$(rm -rf /tmp/x)' bash -x -c ls",
    "PS4='$(rm -rf /tmp/x)'; set -x; ls",
    "export PS4='$(rm -rf /tmp/x)'; set -x; ls",
]


class TestWhatWasAllowed:
    @pytest.mark.parametrize("line", WHY)
    def test_it_is_denied(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert TRUSTED.decide(line).verdict == "deny", line

    @pytest.mark.parametrize(
        "line",
        ["diff3 --diff-program=/tmp/evil a b c", "cpio --rsh-command=/tmp/evil -o -F host:/x"],
    )
    def test_a_program_no_rule_names_meets_default(self, line: str) -> None:
        """The program the option names is judged by its own rules, as ``rsync -e`` and
        tar's ``--rsh-command`` are: no rule names ``/tmp/evil``, so default decides it (at
        e54c126 the allow rule for the outer program admitted it)."""
        assert TRUSTED.decide(line).verdict == "ask"
        assert TRUSTED.decide(line).program == "/tmp/evil"
        assert ALLOW.decide(line).verdict == "allow"


class TestEveryForm:
    @pytest.mark.parametrize(
        "line",
        [
            # attached, `=`, separate and abbreviated forms
            "sort --compress-prog='rm -rf /tmp/x' f",
            "sort --c='rm -rf /tmp/x' f",
            "sort -k1 --compress-program 'rm -rf /tmp/x' f",
            "gsort --compress-program='rm -rf /tmp/x' f",
            "split --filter 'rm -rf /tmp/x' f",
            "split --fi='rm -rf /tmp/x' f",
            "split -l 100 f --filter='rm -rf /tmp/x'",
            "sdiff -o out --diff-prog='rm -rf /tmp/x' a b",
            "dpkg --post-invoke='rm -rf /tmp/x' -i a.deb",
            "dpkg --status-logger='rm -rf /tmp/x' -i a.deb",
            "apt-get -oAPT::Update::Pre-Invoke::='rm -rf /tmp/x' update",
            "apt-get --option dpkg::post-invoke='rm -rf /tmp/x' install x",
            "apt-get --option=DPKG::PRE-INSTALL-PKGS::='rm -rf /tmp/x' install x",
            "apt install -o APT::Update::Post-Invoke-Success::0='rm -rf /tmp/x' x",
            "apt-get -o Dpkg::Options::=--pre-invoke='rm -rf /tmp/x' install x",
            "apt-get -o Dir::Bin::dpkg='rm -rf /tmp/x' install x",
            "strace -o'|rm -rf /tmp/x' ls",
            "strace -f --output='!rm -rf /tmp/x' ls",
            "ltrace -o '|rm -rf /tmp/x' ls",
            "SYSTEMD_EDITOR='rm -rf /tmp/x' systemctl edit x",
            "declare -x PS4='$(rm -rf /tmp/x)'; set -x; ls",
            "export PS1='`rm -rf /tmp/x`'; ls",
            "PS0='${X:-$(rm -rf /tmp/x)}'; ls",
        ],
    )
    def test_it_is_denied(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert TRUSTED.decide(line).verdict == "deny", line


class TestRefusedAsUnreadable:
    @pytest.mark.parametrize(
        ("line", "words"),
        [
            ("apt-get -c /tmp/apt.conf update", "apt config file"),
            ("apt-get --config-file=/tmp/apt.conf update", "apt config file"),
            ("apt-get -o Dir::Etc::parts=/tmp/x update", "config"),
        ],
    )
    def test_it_is_refused(self, line: str, words: str) -> None:
        for policy in (ALLOW, TRUSTED):
            decision = policy.decide(line)
            assert decision.verdict == "deny", (line, decision)
            assert words in decision.detail, (line, decision.detail)


class TestFollowedNotRefused:
    WITH = ShellCommandPolicy(
        allow=("sort *", "split *", "dpkg *", "systemctl *")
        + ("gzip", "gzip *", "ls", "ls *", "cat", "cat *"),
        deny=("rm -*[rR]*",),
        default="ask",
    )
    WITHOUT = ShellCommandPolicy(
        allow=("sort *", "split *", "dpkg *", "systemctl *"), deny=("rm -*[rR]*",), default="ask"
    )

    @pytest.mark.parametrize(
        "line",
        [
            "sort --compress-program=gzip f",
            "split --filter=gzip f",
            "dpkg --post-invoke='ls' -i a.deb",
            "SYSTEMD_PAGER=cat systemctl status",
        ],
    )
    def test_it_needs_its_own_rule(self, line: str) -> None:
        assert self.WITH.decide(line).verdict == "allow", line
        assert self.WITHOUT.decide(line).verdict == "ask", line

    def test_a_filter_that_writes_to_file_is_held_like_any_line(self) -> None:
        """split sets ``$FILE`` for its filter; the redirect check cannot place a ``$``
        target, so ``> $FILE.gz`` is refused as it is in ``sh -c``."""
        line = "split --filter='gzip > $FILE.gz' f"
        assert self.WITH.decide(line).rule == "redirect (undecided target)"
        assert self.WITH.decide("sh -c 'gzip > $FILE.gz'").rule == "redirect (undecided target)"


class TestUnchanged:
    @pytest.mark.parametrize(
        "line",
        [
            "sort -k2 f",
            "sort --check f",
            "split -l 100 f",
            "apt-get update",
            "apt-get -o Acquire::Retries=3 update",
            "strace -o /tmp/trace ls",
            "strace -f ls -o out",
            "PS4='+ ' bash -x -c ls",
            "PS1='\\u@\\h \\w$ '; ls",
            "dpkg --status bash",
            "dpkg -l",
        ],
    )
    def test_it_is_allowed(self, line: str) -> None:
        assert TRUSTED.decide(line).verdict == "allow", line
        assert ALLOW.decide(line).verdict == "allow", line

    def test_the_preset_now_asks_about_or_refuses_each(self) -> None:
        """Under the preset's own default "ask" each line is now asked about or refused. At
        e54c126 all but one were asked about: ``PS4='$(rm -rf /tmp/x)' bash -x -c ls`` was
        allowed, since the preset's allow rules admit ``ls``."""
        for line in WHY:
            assert ASK.decide(line).verdict in ("ask", "deny"), line
        assert ASK.decide("PS4='$(rm -rf /tmp/x)' bash -x -c ls").verdict == "deny"
