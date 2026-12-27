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

    # (1.3.14) glob and brace command words are tested in tests/test_shell_readings_1_3_14.py
    @pytest.mark.parametrize("line", ["$rm -rf /tmp/x"])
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

    @pytest.mark.timing
    def test_the_install_reading_stays_linear(self) -> None:
        """Best of three runs, at four times the input: linear is about 4x, the old list
        scan was 16x. Coverage slows both sizes alike."""
        import time

        def best(count: int) -> float:
            line = "; ".join(f"$'ls' a{n}" for n in range(count))
            runs = []
            for _ in range(3):
                start = time.perf_counter()
                _innermost_argvs(line)
                runs.append(time.perf_counter() - start)
            return min(runs)

        small, large = best(2000), best(8000)
        assert large < max(small * 10, 0.5)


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


class TestTheBypassReview:
    """Round 1 of the bypass review (2026-12-15): lines bash, zsh or util-linux run as a
    denied command that the change still admitted. Each was checked against bash 5.3 and
    3.2, zsh 5.9 and util-linux 2.38 / 2.41 with an echo stub, never with rm."""

    @pytest.mark.parametrize(
        ("written", "plain"),
        [
            ("$'rm\\0x' -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'rm\\x00' -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'rm\\000' -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'rm\\c@x' -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'rm\\u0000' -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'git\\0x' push --force origin main", "git push --force origin main"),
            ("$'\\562m' -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'\\547it' push --force", "git push --force"),
            ("$'r\\m' -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'g\\it' push --force origin main", "git push --force origin main"),
            ("$'\\x72m' -rf /tmp/x; echo $\"\\x72m\"", "rm -rf /tmp/x"),
            ("sh -c 'echo $\"\\x72m\"'; $'\\x72m' -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'\\x67it' push --force; echo $\"\\x67it\"", "git push --force"),
            ("PAGER=$'rm -rf /tmp/x' man ls", "rm -rf /tmp/x"),
            ("EDITOR=$'rm -rf /tmp/x' git commit", "rm -rf /tmp/x"),
        ],
    )
    def test_decoded_as_the_shell_runs_it(self, written: str, plain: str) -> None:
        """A NUL ends the text bash builds; octal escapes wrap past \\377; zsh drops the
        backslash of an escape it does not know; every meaning a spelling has is read, not
        the last; and a NAME=value word is decoded before its value is followed."""
        expected = ALLOW.decide(plain)
        assert expected.verdict == "deny"
        for policy in (ALLOW, ASK):
            decision = policy.decide(written)
            assert (decision.verdict, decision.rule) == ("deny", expected.rule), policy.default

    @pytest.mark.parametrize(
        "line",
        [
            "POSIXLY_CORRECT=1 su root -s -c 'rm -rf /tmp/x'",
            "su root -sc 'rm -rf /tmp/x'",
            "runuser root -s -c 'rm -rf /tmp/x'",
            "SHELL=/usr/bin/python3 su -m root - -c 'ls'",
            "su -- - root -c 'rm -rf /tmp/x'",
            "su -s \"$SHELL\" root -c 'rm -rf /tmp/x'",
            "su -s /bin/?ash root -c 'rm -rf /tmp/x'",
            "su -s /bin/rbash root -c 'ls'",
        ],
    )
    def test_su_as_util_linux_reads_it(self, line: str) -> None:
        """Without getopt's permutation (POSIXLY_CORRECT) the options after the user name
        reach the shell; a ``-`` is a login only as the first operand; an ``-s`` program
        the shell decides, or one the policy does not know as a shell, is not read."""
        allow_list = ShellCommandPolicy(
            allow=("su *", "runuser *", "ls *", "echo *"), deny=("rm *",), default="deny"
        )
        for policy in (ALLOW, ASK, allow_list):
            assert policy.decide(line).verdict == "deny", line

    @pytest.mark.parametrize(
        "line",
        [
            "time su root -c 'rm -rf /tmp/x'",
            "time -p sh -c 'rm -rf /tmp/x'",
            "{ su root -c 'rm -rf /tmp/x'; }",
            "! sh -c 'rm -rf /tmp/x'",
            "exec -a x sh -c 'rm -rf /tmp/x'",
            "command sh -c 'rm -rf /tmp/x'",
            "if true; then sh -c 'rm -rf /tmp/x'; fi",
            "while true; do su root -c 'rm -rf /tmp/x'; done",
        ],
    )
    def test_a_keyword_or_precommand_word_hides_nothing(self, line: str) -> None:
        """Found in the same review, on main for sh -c: the keyword stayed the program, so
        the wrapper after it was never followed."""
        for policy in (ALLOW, ASK):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", "rm -*[rR]*")

    def test_a_keyword_reading_never_lowers_a_verdict(self) -> None:
        """The keyword is dropped only in the further reading, so ``time ls`` still meets no
        allow rule where it met none before."""
        policy = ShellCommandPolicy(allow=("ls",), default="ask")
        assert policy.decide("time ls").verdict == "ask"

    @pytest.mark.parametrize(
        "line", ["cat $'.env\\0'", "cat $'\\456env'", "cat $'\\x2eenv'; echo $\"\\x2eenv\""]
    )
    def test_the_read_check_reads_every_meaning(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny"

    @pytest.mark.parametrize("line", ["$'npm\\0' install left-pad", "$'\\556pm' install left-pad"])
    def test_the_install_reading_sees_the_installer(self, line: str) -> None:
        leaves = [leaf for leaf, _fed in _innermost_argvs(line)]
        assert ["npm", "install", "left-pad"] in leaves


DENY_ONLY = ShellCommandPolicy(deny=("rm -*[rR]*",), default="allow")


class TestTheSecondRound:
    """Round 2 of the bypass review (2026-12-15), checked against bash 5.3 / 3.2 and zsh
    5.9 with echo stubs."""

    def test_meanings_are_read_per_occurrence(self) -> None:
        """Keyed by spelling, ``$'\\x72m'`` and the decoy ``$"\\x72m"`` (written alike) kept
        their meanings in different readings; the scanner now decodes each occurrence."""
        line = "echo $\"\\x72m\"; $'\\x72m' -$'\\x72f' /tmp/x; echo -$\"\\x72f\""
        for policy in (ALLOW, ASK, DENY_ONLY):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", "rm -*[rR]*")
        leaves = [
            leaf
            for leaf, _ in _innermost_argvs(
                "echo $\"\\x6epm\"; $'\\x6epm' $'\\x69nstall' left-pad; echo $\"\\x69nstall\""
            )
        ]
        assert ["npm", "install", "left-pad"] in leaves

    @pytest.mark.parametrize(
        ("written", "plain"),
        [
            ("$'git\\0'xyz push --force origin main", "git push --force origin main"),
            ("$'rm\\0'xyz -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'git\\xq' push --force origin main", "git push --force origin main"),
            ("$'rm\\xq' -rf /tmp/x", "rm -rf /tmp/x"),
            ("$'git\\u' push --force origin main", "git push --force origin main"),
        ],
    )
    def test_zsh_ends_the_word_at_a_nul(self, written: str, plain: str) -> None:
        """zsh keeps a NUL (and makes one of ``\\x`` with no digit); exec ends the argument
        there."""
        expected = ALLOW.decide(plain)
        for policy in (ALLOW, ASK):
            decision = policy.decide(written)
            assert (decision.verdict, decision.rule) == ("deny", expected.rule)

    def test_zsh_reads_backslash_c_as_c(self) -> None:
        policy = ShellCommandPolicy(deny=("chmod *",), default="ask")
        assert policy.decide("$'\\chmod' -R 777 /tmp/x").verdict == "deny"
        force = ShellCommandPolicy(deny=("git push --force*",), default="allow")
        assert force.decide("git push $'--for\\ce' origin main").verdict == "deny"

    @pytest.mark.parametrize("line", ["cat $'.env\\0'x", "cat $'.env\\xq'"])
    def test_the_read_check_reads_zsh_too(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny"

    @pytest.mark.parametrize(
        "line",
        [
            "exec -la foo sh -c 'rm -rf /tmp/x'",
            "exec -cla foo sh -c 'rm -rf /tmp/x'",
            "exec -ca foo su root -c 'rm -rf /tmp/x'",
            "coproc NAME { sh -c 'rm -rf /tmp/x'; }",
            "function f { sh -c 'rm -rf /tmp/x'; }; f",
            "repeat 1 sh -c 'rm -rf /tmp/x'",
            "sh -co posix 'rm -rf /tmp/x'",
            "bash -oc posix 'rm -rf /tmp/x'",
            "bash -cO extglob 'rm -rf /tmp/x'",
            "bash -xco posix 'rm -rf /tmp/x'",
            "dash -co errexit 'rm -rf /tmp/x'",
        ],
    )
    def test_more_prefixes_and_option_clusters(self, line: str) -> None:
        """An ``o`` / ``O`` in a cluster with ``c`` takes an option name first (on main too)."""
        for policy in (ALLOW, ASK):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", "rm -*[rR]*")

    @pytest.mark.parametrize(
        "line",
        [
            "su postgres -s /bin/bash -c 'psql -l'",
            "su root --shell=/bin/bash -c 'ls'",
            "su root -g wheel -c 'ls'",
            "su root -G wheel -c 'ls'",
            "su root -w PATH -c 'ls'",
        ],
    )
    def test_everyday_su_is_not_refused(self, line: str) -> None:
        """The reading without getopt's permutation follows only a line the shell would
        take with -c, so these stay as on main."""
        assert ALLOW.decide(line).verdict == "allow"
        assert ASK.decide(line).verdict == "ask"

    def test_posixly_correct_still_refused(self) -> None:
        assert ALLOW.decide("POSIXLY_CORRECT=1 su root -s -c 'rm -rf /tmp/x'").verdict == "deny"

    def test_one_unreadable_su_does_not_hide_an_install(self) -> None:
        leaves = [leaf for leaf, _ in _innermost_argvs("$'npm' install left-pad; su -m root -c ls")]
        assert ["npm", "install", "left-pad"] in leaves


class TestTheSecondFailOpenRound:
    """Round 2 of the fail-open review (2026-12-15), against 9e787705."""

    @pytest.mark.parametrize(
        "line",
        [
            "sh -c -- 'KUBECONFIG=/tmp/x'; cat \"$KUBECONFIG\"",
            "sh -c -x 'F=/tmp/ok'; cat \"$F\"",
            "cat \"$F\"; bash -c -- 'export F=/tmp/ok'",
            "sh -c -- 'D=/tmp'; cd \"$D\"; cat foo",
        ],
    )
    def test_a_shell_operand_does_not_lift_a_hold_outside_it(self, line: str) -> None:
        """The operand after ``-c --`` is judged on its own, as su's line is, so its
        assignments never reach the outer line's values."""
        assert ALLOW.decide(line).verdict in ("ask", "deny")
        assert NO_RULES.decide(line).verdict == "deny"

    @pytest.mark.parametrize(
        "line",
        [
            "eval 'cat $KUBECONFIG'; echo $\"KUBECONFIG\"",
            "read | echo $\"\" $'\\x00'",
        ],
    )
    def test_a_word_split_out_of_text_takes_no_meaning(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "ask"
        assert NO_RULES.decide(line).verdict == "deny"

    @pytest.mark.timing
    def test_nested_su_stays_linear(self) -> None:
        import shlex
        import time

        line = "true"
        for _ in range(9):
            line = "su root -l -c " + shlex.quote(line) + " $'\\q'"
        start = time.perf_counter()
        ASK.decide(line)
        _innermost_argvs(line)
        assert time.perf_counter() - start < 5.0

    def test_too_many_nested_commands_is_a_refusal(self) -> None:
        import shlex

        line = "true"
        for _ in range(9):
            line = "su root -l -c " + shlex.quote(line) + " $'\\q'"
        decision = ASK.decide(line)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable")

    def test_the_install_reading_keeps_the_first_readings_leaves(self) -> None:
        leaves = [leaf for leaf, _ in _innermost_argvs("npx evil-pkg; sh -c -x 'echo $(id)'")]
        assert ["npx", "evil-pkg"] in leaves


ALLOW_LIST = ShellCommandPolicy(
    allow=("runuser *", "find *", "rsync *", "ssh *", "sh *", "ls *"),
    deny=("rm *",),
    default="deny",
)


class TestTheThirdRound:
    """Round 3, the last, of the bypass review (2026-12-15), checked with echo stubs under
    bash 5.3, zsh 5.9 and util-linux 2.38. These fixes came after it and were not reviewed
    again."""

    @pytest.mark.parametrize(
        "line",
        [
            "runuser -u x -- find . -ctime 1 -print; "
            "runuser -u x -- find . -ctime 1 -exec sh -c 'rm -rf /tmp/x' \\;",
            "runuser -u x -- rsync -avc -e ssh a b:c; "
            "runuser -u x -- rsync -avc -e 'sh -c \"rm -rf /tmp/x\"' a b:c",
        ],
    )
    def test_two_runuser_commands_are_both_judged(self, line: str) -> None:
        """Only a shell's argv is kept one per line it runs; ``runuser -u USER CMD`` is the
        command as a whole."""
        for policy in (ALLOW, ASK, ALLOW_LIST):
            assert policy.decide(line).verdict == "deny"

    @pytest.mark.parametrize(
        "line",
        [
            "zsh -c $'$\\'r\\\\m\\' -rf /tmp/x'",
            "zsh -c $'$\\'rm\\\\0\\'x -rf /tmp/x'",
            "time zsh -c \"\\$'r\\m' -rf /tmp/x\"",
            "function f { zsh -c $'$\\'r\\\\m\\' -rf /tmp/x'; }",
        ],
    )
    def test_a_word_only_a_further_reading_decodes_gets_zshs_reading(self, line: str) -> None:
        for policy in (ALLOW, ASK, DENY_ONLY):
            assert policy.decide(line).verdict == "deny", policy.default

    @pytest.mark.parametrize(
        "line",
        [
            "bash -c -xo posix 'rm -rf /tmp/x'",
            "bash -c -eo pipefail 'rm -rf /tmp/x'",
            "bash -eo pipefail -c 'rm -rf /tmp/x'",
        ],
    )
    def test_an_o_in_any_cluster_takes_a_name(self, line: str) -> None:
        for policy in (ALLOW, ASK):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", "rm -*[rR]*")

    def test_pipefail_lines_are_no_less_strict_than_on_main(self) -> None:
        """On main ``_shell`` reads ``pipefail`` as a script file (asked about, or denied
        with no ask rule); the operand judged on its own only adds to that."""
        policy = ShellCommandPolicy(allow=("ls",), default="ask")
        assert policy.decide("bash -eo pipefail -c 'ls'").verdict == "deny"
        assert ALLOW.decide("bash -eo pipefail -c 'ls -la'").verdict == "ask"


def _ansi(text: str) -> str:
    return "$'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


class TestTheThirdFailOpenRound:
    """Round 3, the last, of the fail-open review (2026-12-15). These fixes came after it
    and were not reviewed again."""

    @pytest.mark.parametrize(
        "line",
        [
            "su -c -- root 'true'; su -c -- root 'git push --force'",
            "su -c -x root 'true'; su -c -x root 'git push --force'",
            "runuser -l root -c -- 'true'; runuser -l root -c -- 'git push --force'",
        ],
    )
    def test_a_decoy_su_does_not_hide_the_next(self, line: str) -> None:
        """Commands are kept one per operand the shell runs, not per word after -c."""
        for policy in (ALLOW, ASK):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", "git push --force*")

    def test_the_install_reading_sees_past_a_decoy_su(self) -> None:
        leaves = [
            leaf
            for leaf, _ in _innermost_argvs(
                "su -c -- root 'true'; su -c -- root 'npm install evil-pkg'"
            )
        ]
        assert ["npm", "install", "evil-pkg"] in leaves

    @pytest.mark.timing
    def test_su_wrapping_bulk_text_is_bounded(self) -> None:
        """Each command judged on its own is charged by its length, up to four times the
        line's: a su wrapping bulk text, nested, ends in a refusal in bounded time."""
        import time

        line = "cat " + " ".join(f"f{n}.txt" for n in range(3000)) + " $'\\q'"
        for _ in range(5):
            line = "su root -l -c " + _ansi(line) + " $'\\q'"
        start = time.perf_counter()
        decision = ASK.decide(line)
        assert time.perf_counter() - start < 10.0
        assert decision.verdict in ("ask", "deny")
