"""1.2.0: ShellCommandPolicy rules see what bash runs: ``$'...'`` words, and ``su -c``.

Measured at ce71675 (1.1.0 plus examples; pip install -e, Python 3.13, 2026-12-15 03:10-03:15
UTC) with ``shell_command_defaults(default="allow")``: ``rm -rf /tmp/x`` was denied by
``rm -*[rR]*``, while ``$'\\x72m' -rf /tmp/x``, ``$"rm" -rf /tmp/x`` and
``su root -c 'rm -rf /tmp/x'`` were allowed. Under the preset's ``default="ask"`` all three
went to the approver (rule ``default``). Bash reads ``$'\\x72m'`` and ``$"rm"`` as ``rm``,
and su hands its ``-c`` text to the target user's shell.

The same class is CVE-2026-151899 in BaaRai ARTEX (NVD, 2026-12-14: argv deny and ask rules
evaded with "ANSI-C quoting, globs, brace expansion ... or unlisted wrappers like su -c"):
https://nvd.nist.gov/vuln/detail/CVE-2026-151899

Since 1.2.0 a line holding a ``$'...'`` or ``$"..."`` word is judged a second time with each
such word read as bash gives it, and the worse verdict stands, so the reading only adds
refusals. su and runuser stay in ``_RUNS_ARGUMENTS_AS_SHELL`` (their words keep the
substitution refusal) and their ``-c`` line is followed through ``_LAUNCHING_OPTIONS``. A
word the shell decides when it runs (a ``$`` value, a glob, a brace expansion) still meets no
rule: ``default`` decides it, as docs/guide/shell-commands.md says.
"""

from __future__ import annotations

from typing import Literal

import pytest

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import (
    _LAUNCHING_OPTIONS,
    _RUNS_ARGUMENTS_AS_SHELL,
    _SU_PROGRAMS,
    ShellCommandPolicy,
    _innermost_argvs,
    _wrapper,
)


def _policy(default: Literal["allow", "ask"]) -> ShellCommandPolicy:
    policy = shell_command_defaults(default=default)["shell_policy"]
    assert isinstance(policy, ShellCommandPolicy)
    return policy


ALLOW = _policy("allow")
ASK = _policy("ask")


class TestDecodedCommandWords:
    @pytest.mark.parametrize(
        ("written", "plain"),
        [
            ("$'\\x72m' -rf /tmp/x", "rm -rf /tmp/x"),
            ('$"rm" -rf /tmp/x', "rm -rf /tmp/x"),
            ("$'rm' -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'\\162m' -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'\\x2fbin\\x2frm' -rf /tmp/x", "/bin/rm -rf /tmp/x"),
            ("$'git' push --force", "git push --force"),
            ("rm $'-rf' /tmp/x", "rm -rf /tmp/x"),
            ("sudo $'rm' -rf /tmp/x", "sudo rm -rf /tmp/x"),
            ("$'sh' -c 'rm -rf /tmp/x'", "sh -c 'rm -rf /tmp/x'"),
            ("ls; $'\\x72m' -rf /tmp/x", "ls; rm -rf /tmp/x"),
        ],
    )
    def test_denied_by_the_rule_the_plain_spelling_meets(self, written: str, plain: str) -> None:
        expected = ALLOW.decide(plain)
        assert expected.verdict == "deny"
        for policy in (ALLOW, ASK):
            decision = policy.decide(written)
            assert (decision.verdict, decision.rule) == ("deny", expected.rule), policy.default

    def test_an_allowed_program_stays_allowed(self) -> None:
        assert ALLOW.decide("$'ls' -la").verdict == "allow"

    def test_an_allow_rule_admits_the_decoded_word_only_when_the_written_one_agrees(
        self,
    ) -> None:
        """The second reading only adds refusals: under ``default="ask"`` the written
        ``$'ls'`` meets no rule, so the line still asks."""
        assert ASK.decide("$'ls' -la").verdict == "ask"

    @pytest.mark.parametrize("line", ["/bin/r? -rf /tmp/x", "{rm,-rf,/tmp/x}", "$rm -rf /tmp/x"])
    def test_a_word_the_shell_decides_still_meets_no_rule(self, line: str) -> None:
        assert (ASK.decide(line).verdict, ASK.decide(line).rule) == ("ask", "default")
        assert ALLOW.decide(line).verdict == "allow"

    def test_a_plain_variable_spelled_like_a_quoted_word_is_never_admitted_by_it(self) -> None:
        """``$"x"`` and the variable ``$x`` are both written ``$x`` in the decoded map; the
        second reading reads both as ``x``, but the first reading's ``default`` stands."""
        policy = ShellCommandPolicy(allow=("x", "echo"), default="ask")
        assert policy.decide('echo $"x"; $x -la').verdict == "ask"
        assert policy.decide("$x -la").verdict == "ask"

    def test_the_install_reading_sees_the_decoded_installer(self) -> None:
        leaves = [leaf for leaf, _fed in _innermost_argvs("$'npm' install left-pad")]
        assert ["npm", "install", "left-pad"] in leaves


SU_LINES = [
    "su root -c 'rm -rf /tmp/x'",
    "su -c 'rm -rf /tmp/x' root",
    "su -c'rm -rf /tmp/x'",
    "su -lc 'rm -rf /tmp/x'",
    "su - root -c 'rm -rf /tmp/x'",
    "su --command='rm -rf /tmp/x'",
    "su --command 'rm -rf /tmp/x'",
    "su --comm='rm -rf /tmp/x'",
    "su --session-command='rm -rf /tmp/x'",
    "su --sess 'rm -rf /tmp/x'",
    "su root -- -c 'rm -rf /tmp/x'",
    "su -s /bin/bash root -c 'rm -rf /tmp/x'",
    "su --shell=/bin/sh root -c 'rm -rf /tmp/x'",
    "su -g wheel root -c 'rm -rf /tmp/x'",
    "runuser x -c 'rm -rf /tmp/x'",
    "runuser -u x -- rm -rf /tmp/x",
    "runuser -u x rm -rf /tmp/x",
    "sudo su root -c 'rm -rf /tmp/x'",
]


class TestSuAndRunuser:
    @pytest.mark.parametrize("line", SU_LINES)
    def test_the_line_they_run_meets_the_rules(self, line: str) -> None:
        for policy in (ALLOW, ASK):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", "rm -*[rR]*"), policy.default

    @pytest.mark.parametrize(
        "line", ["su", "su - root", "su root", "su -l root", "su -x root", "runuser -u x"]
    )
    def test_without_a_command_the_verdict_is_unchanged(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "allow"
        assert (ASK.decide(line).verdict, ASK.decide(line).rule) == ("ask", "default")

    @pytest.mark.parametrize(
        "line",
        [
            "su -m root -c 'ls'",
            "su -p -c 'ls'",
            "su --preserve-environment -c 'ls'",
            "su -c",
            "su -c 'ls' -c 'id'",
            "su -x root -c 'ls'",
            "runuser -u x -c 'ls'",
            "su root -c 'echo $(id)'",
        ],
    )
    def test_what_it_cannot_follow_is_refused(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny"

    def test_a_shell_named_by_s_runs_the_line(self) -> None:
        """``-s`` names the program: a Python one gets inline code, which is refused."""
        assert ALLOW.decide("su -s /usr/bin/python3 root -c 'import os'").verdict == "deny"
        assert ALLOW.decide("su -s /bin/bash root -c 'ls'").verdict == "allow"

    def test_an_allowed_line_is_allowed(self) -> None:
        assert ALLOW.decide("su root -c 'ls -la'").verdict == "allow"

    def test_they_stay_leaves_that_refuse_substitution_in_their_words(self) -> None:
        """The walk reads su as before; ``decide`` judges what it runs on its own."""
        for program in ("su", "runuser"):
            assert program in _RUNS_ARGUMENTS_AS_SHELL
            assert _wrapper(program) is None
            assert program not in _LAUNCHING_OPTIONS
            assert program in _SU_PROGRAMS


NO_RULES = ShellCommandPolicy(default="allow")


class TestTheFailOpenReview:
    """Round 1 of the fail-open review (2026-12-15): a differential of 414,260 decisions
    against 9e787705 found 667 less strict, every one through su or runuser, while su's line
    was walked as part of the outer line. Each su line is now judged on its own."""

    @pytest.mark.parametrize(
        "line",
        ["su -c ~/.ssh/id_rsa", "su -c .env", "su --command=.env", "runuser -l root -c .env"],
    )
    def test_su_words_are_still_read_as_paths(self, line: str) -> None:
        for policy in (ALLOW, ASK, NO_RULES):
            assert policy.decide(line).verdict == "deny", policy.default

    @pytest.mark.parametrize(
        "line",
        [
            "su -c 'KUBECONFIG=/tmp/x'; cat \"$KUBECONFIG\"",
            "cat \"$F\"; su -c 'F=/tmp/ok'",
            "su -c 'D=/tmp'; cd \"$D\"; cat foo",
        ],
    )
    def test_an_assignment_in_su_does_not_lift_a_hold_outside_it(self, line: str) -> None:
        """su's assignment happens in a child shell; the outer variable keeps its value."""
        assert ALLOW.decide(line).verdict == "ask"
        assert NO_RULES.decide(line).verdict == "deny"

    @pytest.mark.parametrize(
        "line",
        [
            "su -c 'for f in src/*.py; do wc -l $f; done'",
            "su -c '$'\\''\\x72m'\\'' -rf /tmp/x'",
        ],
    )
    def test_su_lines_hold_what_they_held(self, line: str) -> None:
        parent_strictness = {"su -c 'for f in src/*.py; do wc -l $f; done'": "ask"}
        expected = parent_strictness.get(line, "deny")
        assert ALLOW.decide(line).verdict == expected

    @pytest.mark.parametrize(
        "line",
        [
            "su -c -- root 'git push --force'",
            "su -c -x root 'git push --force'",
            "su --command=-- root 'git push --force'",
            "runuser -l root -c -- 'git push --force'",
        ],
    )
    def test_an_option_shaped_command_runs_the_next_operand(self, line: str) -> None:
        """su hands ``sh -c -- 'git push --force'``; sh skips the options after -c."""
        decision = ALLOW.decide(line)
        assert (decision.verdict, decision.rule) == ("deny", "git push --force*")

    def test_the_install_reading_never_raises_on_what_the_first_reading_reads(self) -> None:
        leaves = _innermost_argvs("npm install left-pad; su -p --command=true")
        assert ["npm", "install", "left-pad"] in [leaf for leaf, _fed in leaves]

    def test_the_install_reading_stays_linear(self) -> None:
        import time

        def timed(count: int) -> float:
            line = "; ".join(f"$'ls' a{n}" for n in range(count))
            start = time.perf_counter()
            _innermost_argvs(line)
            return time.perf_counter() - start

        small, large = timed(2000), timed(4000)
        assert large < max(small * 4, 0.5)


class TestShellOptionsAfterC:
    """Found in the same review, on main: the shell runs the first operand after the
    options that follow -c, and the word after -c was read as the line."""

    @pytest.mark.parametrize(
        "line",
        [
            "sh -c -- 'rm -rf /tmp/x'",
            "sh -c -x 'rm -rf /tmp/x'",
            "sh -c +x 'rm -rf /tmp/x'",
            "bash -c -l 'rm -rf /tmp/x'",
            "bash -c -o pipefail 'rm -rf /tmp/x'",
            "env sh -c -- 'rm -rf /tmp/x'",
            "sh -c - 'rm -rf /tmp/x'",
        ],
    )
    def test_the_operand_meets_the_rules(self, line: str) -> None:
        for policy in (ALLOW, ASK):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", "rm -*[rR]*")

    def test_the_word_after_c_is_still_read_too(self) -> None:
        policy = ShellCommandPolicy(allow=("ls",), default="ask")
        assert policy.decide("sh -c -- ls").verdict == "ask"


class TestADecodedSpellingNeverClearsAHold:
    """Found in the same review, on main: ``$"KUBECONFIG"`` and ``"$KUBECONFIG"`` are both
    written ``$KUBECONFIG``, so the first read the variable as the text ``KUBECONFIG``."""

    def test_the_variable_stays_unknown(self) -> None:
        line = 'cat "$KUBECONFIG" $"KUBECONFIG"'
        assert ALLOW.decide(line).verdict == "ask"
        assert NO_RULES.decide(line).verdict == "deny"

    def test_a_lone_quoted_word_is_still_read_as_bash_gives_it(self) -> None:
        assert ALLOW.decide("cat $'\\x2eenv'").verdict == "deny"
