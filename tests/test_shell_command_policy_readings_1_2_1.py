"""1.2.1: what the 1.2.0 reviews found on main and left for the next release.

#712 listed them: a value an assignment anywhere on a line gives is read for the whole line
(``F=x true; cat "$F"``); ``su`` or ``runuser`` reading its commands from a pipe; a program
reached through a path alias (``/bin//rm``, ``/usr/bin/../bin/rm``); ``find -exec sh -c
'{}'``, ``eval`` and ``trap`` text, and ``/usr/bin/time`` as a wrapper; shells the policy
did not know (``rbash``, ``ksh93``). The reviews' own notes added one more: rule matching
took quadratic time.

Every change only adds refusals. A differential of 40,000 generated lines under five
policies, and every decision the 121 shell and install test modules make, against
``main`` found no verdict this release lowers; :class:`TestNoVerdictDrops` keeps the lines
an earlier draft did lower.
"""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import (
    _SHELLS,
    ShellCommandPolicy,
    _is_shell,
    _program,
    _wrapper,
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


class TestPathAliases:
    @pytest.mark.parametrize(
        "line",
        [
            "/bin//rm -rf /tmp/x",
            "//bin/rm -rf /tmp/x",
            "/./bin/rm -rf /tmp/x",
            "/bin/./rm -rf /tmp/x",
            "/usr/bin/../bin/rm -rf /tmp/x",
            "/usr/local/../bin/rm -rf /tmp/x",
            "nohup /usr/bin/../bin/rm -rf /tmp/x",
            "foo /usr/bin/../bin/rm -rf /tmp/x",
            "/usr/bin/../bin/sh -c 'rm -rf /tmp/x'",
            "/bin//env rm -rf /tmp/x",
        ],
    )
    def test_a_deny_rule_meets_the_program_it_names(self, line: str) -> None:
        for policy in (ALLOW, LIST):
            decision = policy.decide(line)
            assert decision.verdict == "deny", (policy.default, decision)

    def test_the_first_reading_keeps_the_word_whole(self) -> None:
        """A symbolic link before ``..`` may lead anywhere, so only the further reading
        resolves it, and an allow rule for ``cat`` never admits ``/./bin/cat``."""
        assert _program("/usr/bin/../bin/rm") == "/usr/bin/../bin/rm"
        assert _program("/bin//rm") == "/bin//rm"
        assert _verdict(ASK, "/./bin/cat a.txt") == "ask"
        assert _verdict(LIST, "/bin//cat a.txt") == "deny"

    def test_a_path_outside_the_system_directories_is_not_a_name(self) -> None:
        assert _verdict(ALLOW, "/tmp//rm -rf /tmp/x") == "allow"
        assert _verdict(ALLOW, "/home/u/../../tmp/rm -rf /tmp/x") == "allow"


class TestOtherShells:
    @pytest.mark.parametrize(
        "line",
        [
            "ksh93 -c 'rm -rf /tmp/x'",
            "rbash -c 'rm -rf /tmp/x'",
            "rzsh -c 'rm -rf /tmp/x'",
            "pdksh -c 'rm -rf /tmp/x'",
            "oksh -c 'rm -rf /tmp/x'",
            "bash5.2 -c 'rm -rf /tmp/x'",
            "zsh-5.9 -c 'rm -rf /tmp/x'",
            "/bin/ksh93 -c 'rm -rf /tmp/x'",
            "ksh93 -c -- 'rm -rf /tmp/x'",
            "docker exec c ksh93 -c 'cat .env'",
        ],
    )
    def test_the_line_they_run_meets_the_rules(self, line: str) -> None:
        assert _verdict(ALLOW, line) == "deny" or _verdict(PRESET, line) == "deny"
        assert _verdict(LIST, line) == "deny"

    def test_they_stay_commands_judged_by_their_own_rules(self) -> None:
        """Walked beside, not followed: ``ksh93 -c 'ls -la'`` still needs ``ksh93`` allowed,
        and ``su -s /bin/rbash`` is still refused (a 1.2.0 test pins it)."""
        assert _verdict(LIST, "ksh93 -c 'ls -la'") == "allow"
        assert _verdict(ASK, "ksh93 -c 'ls -la'") == "ask"
        assert _wrapper("ksh93") is None and "ksh93" not in _SHELLS
        assert _verdict(ALLOW, "su -s /bin/rbash root -c 'ls'") == "deny"

    def test_what_sh_refuses_they_refuse(self) -> None:
        assert ALLOW.decide("ksh93").rule == "unanalyzable"
        assert ALLOW.decide("ksh93 script.sh").rule == "script (unread file)"
        assert ALLOW.decide("ksh93 -c 'echo $(id)'").rule == "unanalyzable"

    def test_the_words_are_still_read_whole(self) -> None:
        """Until 1.2.1 the line was read as one word; that reading stays beside the walk."""
        assert _verdict(OPEN, "ksh93 -c -- 'echo ~/.aws/credentials'") == "deny"

    @pytest.mark.parametrize(
        ("name", "shell"),
        [("ksh93", True), ("bash5.2", True), ("zsh-5.9", True), ("rbash", True)]
        + [("ssh", False), ("rsh", False), ("python3", False), ("bash-it", False)],
    )
    def test_which_names_are_shells(self, name: str, shell: bool) -> None:
        assert _is_shell(name) is shell


class TestTimeAndToybox:
    @pytest.mark.parametrize(
        "line",
        [
            "/usr/bin/time sh -c 'rm -rf /tmp/x'",
            "/usr/bin/time -p sh -c 'rm -rf /tmp/x'",
            "time -f %e -o out.txt sh -c 'rm -rf /tmp/x'",
            "toybox sh -c 'rm -rf /tmp/x'",
        ],
    )
    def test_what_they_run_meets_the_rules(self, line: str) -> None:
        """Main judged them as themselves, so a deny rule met only their own words."""
        assert _verdict(ALLOW, line) == "deny"
        assert _verdict(LIST, line) == "deny"

    def test_an_allow_rule_for_time_no_longer_admits_what_it_runs(self) -> None:
        assert _verdict(LIST, "/usr/bin/time id") == "deny"
        assert _verdict(LIST, "/usr/bin/time ls -la") == "allow"

    def test_an_option_time_does_not_have_is_refused(self) -> None:
        assert ALLOW.decide("/usr/bin/time --bogus ls").rule == "unanalyzable"


class TestEvalTrapAndAlias:
    @pytest.mark.parametrize(
        "line",
        [
            "eval 'rm -rf /tmp/x'",
            "eval -- rm -rf /tmp/x",
            "trap 'rm -rf /tmp/x' EXIT",
            "trap -- 'rm -rf /tmp/x' INT TERM",
            "alias ll='rm -rf /tmp/x'",
            "command eval 'rm -rf /tmp/x'",
        ],
    )
    def test_their_text_meets_the_rules(self, line: str) -> None:
        assert _verdict(ALLOW, line) == "deny"
        assert _verdict(LIST, line) == "deny"

    def test_an_allow_rule_for_them_no_longer_admits_their_text(self) -> None:
        assert _verdict(LIST, "eval 'id'") == "deny"
        assert _verdict(LIST, "eval 'ls -la'") == "allow"
        assert _verdict(LIST, "trap 'ls -la' EXIT") == "allow"

    @pytest.mark.parametrize("line", ["trap - EXIT", "trap '' INT", "trap INT", "trap -p"])
    def test_a_trap_that_runs_nothing_reads_nothing(self, line: str) -> None:
        assert _verdict(LIST, line) == "allow"


class TestLinesFindAndXargsFillIn:
    @pytest.mark.parametrize(
        "line",
        [
            "find . -name x -exec sh -c '{}' \\;",
            "find . -exec sh -c 'cat {}' +",
            "find . -exec env sh -c 'echo {}' \\;",
            "find . -exec git -c core.pager='less {}' log \\;",
            "ls | xargs -I{} sh -c 'echo {}'",
            "ls | xargs -I % bash -c 'cat %'",
            "ls | xargs --replace sh -c 'echo {}'",
        ],
    )
    def test_the_line_is_refused(self, line: str) -> None:
        assert ALLOW.decide(line).rule == "unanalyzable"

    @pytest.mark.parametrize(
        "line", ["find . -exec cat {} +", "ls | xargs sh -c 'echo $1' _", "ls | xargs -n1 echo"]
    )
    def test_the_safe_forms_are_not(self, line: str) -> None:
        assert ALLOW.decide(line).rule != "unanalyzable"


class TestShellsFedFromStdin:
    @pytest.mark.parametrize(
        "line",
        [
            "printf 'rm -rf /tmp/x\\n' | su root",
            "echo 'rm -rf /tmp/x' | su -",
            "echo 'rm -rf /tmp/x' | runuser -u root",
            "su root <<< 'rm -rf /tmp/x'",
            "su root < commands.txt",
            "printf x | { su root; }",
            "printf x | sudo su -",
            "echo id | newgrp staff",
            "echo id | sg staff",
            "sh -c 'printf x | su root'",
        ],
    )
    def test_they_are_refused(self, line: str) -> None:
        assert ALLOW.decide(line).rule == "unanalyzable"
        assert _verdict(LIST, line) == "deny"

    def test_a_shell_su_opens_on_a_line_with_no_feed_is_judged_as_before(self) -> None:
        assert _verdict(ALLOW, "su - root") == "allow"
        assert _verdict(LIST, "su - root") == "allow"

    def test_su_with_a_command_is_judged_by_its_line(self) -> None:
        assert _verdict(LIST, "printf x | su root -c 'ls -la'") == "allow"
        assert _verdict(LIST, "printf x | su root -c 'rm -rf /tmp/x'") == "deny"


HELD = [
    'F=/tmp/x true; cat "$F"',
    '(F=/tmp/x); cat "$F"',
    'F=/tmp/x | cat "$F"',
    'F=/tmp/x & cat "$F"',
    'false && F=/tmp/x; cat "$F"',
    'true || F=/tmp/x; cat "$F"',
    'cat "$F"; F=/tmp/x',
    'if false; then :; F=/tmp/x; fi; cat "$F"',
    'while false; do F=/tmp/x; done; cat "$F"',
    '{ F=/tmp/x; }; cat "$F"',
    'case a in a) F=/tmp/x;; esac; cat "$F"',
    'f() { F=/tmp/x; }; cat "$F"',
    'cat <<EOF\nF=/tmp/x\nEOF\ncat "$F"',
    "sh -c 'F=/tmp/x'; cat \"$F\"",
    "F=/tmp/x sh -c 'cat \"$F\"'",
    "export F=/tmp/x; sh -c 'cat \"$F\"'",
    "trap 'F=/tmp/x' EXIT; cat \"$F\"",
    "eval 'cat \"$F\"; F=/tmp/x'",
    "eval 'cat \"$F\"'; F=/tmp/x",
    'F=/tmp/x; read F; cat "$F"',
    'D=/tmp/x true; cd "$D"; cat id_rsa',
    "OLDPWD=/tmp/x true; cd -; cat id_rsa",
]
PLACED = [
    'F=/tmp/x; cat "$F"',
    'export F=/tmp/x; cat "$F"',
    'F=/tmp/x && cat "$F"',
    'F=/tmp/x\ncat "$F"',
    'for F in /tmp/x; do cat "$F"; done',
    "eval 'F=/tmp/x'; cat \"$F\"",
    "F=/tmp/x; eval 'cat \"$F\"'",
    "eval 'F=/tmp/x; cat \"$F\"'",
    "sh -c 'F=/tmp/x; cat \"$F\"'",
    'D=/tmp/x; cd "$D"; cat a.txt',
]


class TestTheLinesValues:
    """A value counts only where the line surely set it first: a plain assignment earlier
    in the same shell (until 1.2.1 any assignment anywhere counted)."""

    @pytest.mark.parametrize("line", HELD)
    def test_a_value_the_shell_may_not_have_is_held(self, line: str) -> None:
        assert OPEN.decide(line).rule == "read (undecided path)", OPEN.decide(line)
        assert _verdict(PRESET, line) != "allow"

    @pytest.mark.parametrize("line", PLACED)
    def test_a_value_it_surely_has_is_read(self, line: str) -> None:
        assert _verdict(OPEN, line) == "allow", OPEN.decide(line)

    def test_a_value_is_still_read_where_it_is_not_sure(self) -> None:
        """A value the shell may have is still read: it can only add a denial."""
        rule = OPEN.decide('F=~/.aws/credentials true; cat "$F"').rule
        assert rule.startswith("read ") and rule != "read (undecided path)", rule

    def test_the_directories_a_line_did_follow_still_count(self) -> None:
        decision = OPEN.decide("pushd /tmp; pushd /proc/self; popd; cat environ")
        assert decision.rule == "read /proc/*/environ"


def _best_of_three(policy: ShellCommandPolicy, line: str) -> float:
    runs = []
    for _ in range(3):
        start = time.perf_counter()
        policy.decide(line)
        runs.append(time.perf_counter() - start)
    return min(runs)


def _stays_linear(policy: ShellCommandPolicy, make: Callable[[int], str], n: int) -> None:
    """Best of three runs at ``n`` and at four times ``n``: linear work is about 4x, quadratic
    about 16x, under coverage too, where an absolute ceiling failed in CI."""
    small, large = _best_of_three(policy, make(n)), _best_of_three(policy, make(4 * n))
    assert large < max(small * 10, 0.05), (small, large)


class TestLinearMatching:
    @staticmethod
    def _best(policy: ShellCommandPolicy, line: str) -> float:
        runs = []
        for _ in range(3):
            start = time.perf_counter()
            policy.decide(line)
            runs.append(time.perf_counter() - start)
        return min(runs)

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("rules", "word"),
        [
            ({"ask": ("* --force",)}, "x"),
            ({"deny": ("rm -rf",)}, "rm"),
            ({"deny": ("git push *",)}, "git"),
        ],
    )
    def test_a_rule_matched_at_every_word_stays_linear(
        self, rules: dict[str, tuple[str, ...]], word: str
    ) -> None:
        """Best of three runs at four times the words: linear is about 4x. Until 1.2.1 an
        ask rule ``* --force`` took 36 s over 16,000 words."""
        policy = ShellCommandPolicy(default="allow", **rules)  # type: ignore[arg-type]
        small = self._best(policy, "echo " + " ".join([word] * 2000))
        large = self._best(policy, "echo " + " ".join([word] * 8000))
        assert large < max(small * 10, 0.5)


class TestNoVerdictDrops:
    """Lines an earlier draft of this release lowered, found by the differential."""

    @pytest.mark.parametrize(
        ("policy", "line", "at_least"),
        [
            (ALLOW, "/./bin/cd - && env cd -", "ask"),
            (OPEN, "! cd - | /usr/bin/../bin/ls -la", "deny"),
            (ASK, "/./bin/cat a.txt", "ask"),
            (OPEN, "ksh93 -c -- 'echo ~/.aws/credentials'", "deny"),
            (OPEN, "bash5.2 -c 'cd -' || cd ~/.ssh", "deny"),
            (OPEN, "echo ~/.aws/credentials | alias x='cd -' | ( cd ~/.ssh )", "deny"),
        ],
    )
    def test_still_at_least_as_strict(
        self, policy: ShellCommandPolicy, line: str, at_least: str
    ) -> None:
        rank = {"allow": 0, "ask": 1, "deny": 2}
        assert rank[policy.decide(line).verdict] >= rank[at_least], policy.decide(line)


class TestTheFailOpenReview:
    """Round 1 of the fail-open review (2026-12-15), against 4b523cc5. Each line was
    admitted there; real bash ran the `xargs` and value cases as described."""

    XARGS_POLICY = ShellCommandPolicy(
        allow=("printf *", "cat *", "xargs *", "sh *", "echo *", "find *"), default="deny"
    )

    @pytest.mark.parametrize(
        "line",
        [
            "cat names.txt | xargs -P 1 -I {} sh -c 'echo {}'",
            "cat names.txt | xargs -n 1 -I {} sh -c 'echo {}'",
            "cat names.txt | xargs -E END -I {} sh -c 'echo {}'",
            "cat names.txt | xargs --max-args 1 -I {} sh -c 'echo {}'",
            "cat names.txt | xargs -d '\\n' -I {} sh -c 'echo {}'",
            "cat names.txt | xargs -0I{} sh -c 'echo {}'",
            "cat names.txt | xargs -tI {} sh -c 'echo {}'",
            "cat names.txt | xargs -rI{} sh -c 'echo {}'",
        ],
    )
    def test_xargs_options_before_the_replace_string(self, line: str) -> None:
        assert self.XARGS_POLICY.decide(line).rule == "unanalyzable"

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
    def test_a_shell_opened_inside_a_command_judged_on_its_own(self, line: str) -> None:
        assert ShellCommandPolicy(deny=("rm *",), default="allow").decide(line).verdict == "deny"

    @pytest.mark.parametrize(
        "line",
        [
            "$'/bin//rm' -rf /tmp/x",
            "$'\\x2fbin\\x2f\\x2frm' -rf /tmp/x",
            "$'/usr/bin/../../bin/rm' -rf /tmp/x",
            '$"/bin//rm" -rf /tmp/x',
            "sh -c $'/bin//rm -rf /tmp/x'",
        ],
    )
    def test_a_path_alias_spelled_inside_ansi_c_quotes(self, line: str) -> None:
        assert ShellCommandPolicy(deny=("rm *",), default="allow").decide(line).verdict == "deny"

    @pytest.mark.parametrize(
        "line",
        [
            'if false; then if :; then :; fi; F=/tmp/ok; fi; cat "$F"',
            'if false; then { :; }; F=/tmp/ok; fi; cat "$F"',
            'while false; do for i in a; do :; done; F=/tmp/ok; done; cat "$F"',
            'f() { if :; then :; fi; F=/tmp/ok; }; cat "$F"',
            'function f { :; F=/tmp/ok; }; cat "$F"',
            'coproc { :; F=/tmp/ok; }; cat "$F"',
            "if false; then :; 'fi'; F=/tmp/ok; fi; cat \"$F\"",
            '( case x in a) :;; esac; F=/tmp/ok ); cat "$F"',
            "PAGER='F=/tmp/ok' eval true; cat \"$F\"",
            'F=/tmp/ok; while read F; do cat "$F"; done < list.txt',
            'F=/tmp/ok; if read F < list.txt; then cat "$F"; fi',
            'F=/tmp/ok; ! read F < list.txt; cat "$F"',
            'F=/tmp/ok; { read F; } < list.txt; cat "$F"',
            'F=/tmp/ok; command read F < list.txt; cat "$F"',
            'F=/tmp/ok; builtin read F < list.txt; cat "$F"',
            'F=/tmp/ok; while mapfile F < l; do cat "$F"; done',
            'F=/tmp/ok; command declare -n F=G; cat "$F"',
            'F=/tmp/ok; nameref F=G; cat "$F"',
            'F=$G; cat "$F"',
            'export F=$G; cat "$F"',
            'for F in "$@"; do cat "$F"; done',
            'set -- ~/.ss; F=$1h/id_rsa; cat "$F"',
            'f() { F=$1$2; }; F=/tmp/ok; f ~/.ss h/id_rsa; cat "$F"',
        ],
    )
    def test_a_value_the_shell_may_not_have(self, line: str) -> None:
        assert OPEN.decide(line).verdict == "deny", OPEN.decide(line)

    def test_sg_runs_its_command_as_a_line(self) -> None:
        policy = ShellCommandPolicy(deny=("rm *",), default="allow", read_deny=())
        assert policy.decide("sg wheel 'rm -rf /tmp/x'").verdict == "deny"
        assert policy.decide("printf x | sg wheel bash").verdict == "deny"
        assert policy.decide("sg wheel 'ls -la'").verdict == "allow"

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("make", "rules"),
        [
            (lambda n: "cat $F; " * n + "F=x; " * n, {}),
            (
                lambda n: "echo git" + " -C git" * n + " status",
                {"deny": ("git push *",), "read_deny": ()},
            ),
        ],
        ids=["value-lookups", "git-globals"],
    )
    def test_these_stay_fast(
        self, make: Callable[[int], str], rules: dict[str, tuple[str, ...]]
    ) -> None:
        """Quadratic on 4b523cc5: 1.2 s and 2.1 s at 4,000, growing 4x per doubling. The
        first is the read check's lookup of where a value was set, so it keeps the default
        ``read_deny``."""
        policy = ShellCommandPolicy(default="allow", **rules)  # type: ignore[arg-type]
        _stays_linear(policy, make, 1000)


class TestTheBypassReview:
    """Round 1 of the bug and bypass review (2026-12-15), against 4b523cc5. The first three
    lists are verdicts 4b523cc5 lowered against main; the rest it admitted, as main did."""

    DENY_RM = ShellCommandPolicy(default="allow", deny=("rm -*[rR]*",))
    ASK_RM = ShellCommandPolicy(default="allow", deny=("rm *",), ask=("* --force",))

    @pytest.mark.parametrize(
        ("policy", "line", "verdict"),
        [
            (PRESET, "read F < /dev/null; cat ${F:-.env}", "deny"),
            (PRESET, "read D; cd ${D:-~/.ssh}; cat id_rsa", "deny"),
            (DENY_RM, "strace git -c alias.x='!rm -rf /tmp/x' x", "deny"),
            (DENY_RM, "strace git --exec-path=/tmp/evil status", "deny"),
            (DENY_RM, "grep git --exclude=x .", "deny"),
            (DENY_RM, "trap 'F=/tmp/x; cat \"$F\"' EXIT", "deny"),
            (ASK_RM, "alias x='F=/tmp/x; cat \"$F\"'", "ask"),
        ],
    )
    def test_main_s_verdict_stands(
        self, policy: ShellCommandPolicy, line: str, verdict: str
    ) -> None:
        assert policy.decide(line).verdict == verdict

    @pytest.mark.parametrize(
        "line",
        [
            "F=x; sg staff 'cat \"$F\"'",
            "F=x; flock /tmp/l -c 'cat \"$F\"'",
            "F=x; script -qc 'cat \"$F\"' /dev/null",
            "F=x; strace sh -c 'cat \"$F\"'",
            "F=x; docker exec c sh -c 'cat \"$F\"'",
            "F=x; tmux new 'cat \"$F\"'",
            'local F=x; cat "$F"',
            '{ { :; }; F=x; } | cat; cat "$F"',
            "f() { { :; }; OLDPWD=/tmp; }; cd -; cat id_rsa",
            'F=x; LC_ALL=C read -r F < list; cat "$F"',
        ],
    )
    def test_a_value_another_shell_or_a_reset_decides(self, line: str) -> None:
        assert self.DENY_RM.decide(line).verdict == "deny", self.DENY_RM.decide(line)

    @pytest.mark.parametrize(
        "line",
        [
            "echo id | su root -c newgrp",
            "su root -c 'su root' <<< id",
            "echo id | sg staff bash",
            "echo id | sg staff -c sh",
            "coproc su root; print -p id",
            ". /dev/stdin <<< 'rm -rf /tmp/x'",
            "echo 'rm -rf /tmp/x' | source /dev/stdin",
        ],
    )
    def test_commands_read_from_stdin(self, line: str) -> None:
        assert self.DENY_RM.decide(line).verdict == "deny"

    @pytest.mark.parametrize(
        "line",
        [
            r"find . -exec su root -c 'cat {}' \;",
            r"find . -exec su root -c {} \;",
            r"find . -exec runuser -u root -- sh -c 'cat {}' \;",
            r"find . -exec sg staff 'cat {}' \;",
            r"find . -exec flock /tmp/l -c 'cat {}' \;",
            "ls | xargs -I{} su root -c 'cat {}'",
            r"gfind . -exec sh -c 'cat {}' \;",
            "ls | gxargs -I{} sh -c 'cat {}'",
            "cat names.txt | xargs -tI {} sh -c 'echo {}'",
        ],
    )
    def test_the_marker_in_any_shell_text(self, line: str) -> None:
        policy = ShellCommandPolicy(default="allow", read_deny=())
        assert policy.decide(line).rule == "unanalyzable", policy.decide(line)

    def test_a_bare_marker_is_one_argument(self) -> None:
        """Main and the tests allow ``xargs -I{} ssh {} uptime``: there ``{}`` is the host."""
        assert (
            ShellCommandPolicy(default="allow").decide("xargs -I{} ssh {} uptime").verdict
            == "allow"
        )


class TestTheSecondRound:
    """Round 2 of both reviews (2026-12-15), against d8fc2e10: two verdicts it lowered
    against main, one false positive it added, and what still got through."""

    DENY_RM = ShellCommandPolicy(default="allow", deny=("rm -*[rR]*",))
    NO_READS = ShellCommandPolicy(default="allow", read_deny=())

    @pytest.mark.parametrize(
        ("policy", "line", "verdict"),
        [
            (DENY_RM, "env PATH=/x", "deny"),
            (DENY_RM, "env -i PATH=/x", "deny"),
            (DENY_RM, "command env PATH=/x", "deny"),
            (PRESET, "sudo env LD_PRELOAD=/x", "deny"),
            (PRESET, "ksh93 -c 'printf -v F x'; cat ${F:-.env}", "deny"),
            (PRESET, "trap 'printf -v F %s x' EXIT; cat ${F:-.env}", "deny"),
            (PRESET, "alias x='mapfile F'; cat ${F:-.env}", "deny"),
            (PRESET, "eval 'printf -v D x'; cd ${D:-~/.ssh}; cat id_rsa", "deny"),
        ],
    )
    def test_main_s_verdict_stands(
        self, policy: ShellCommandPolicy, line: str, verdict: str
    ) -> None:
        assert policy.decide(line).verdict == verdict

    @pytest.mark.parametrize(
        "line",
        ["ps aux | grep bash", "echo x | grep sh", "which bash | xargs ls -l", "grep sh < file"],
    )
    def test_a_shell_name_as_an_argument_is_no_shell(self, line: str) -> None:
        assert ShellCommandPolicy(default="allow").decide(line).verdict == "allow"

    @pytest.mark.parametrize(
        "line",
        [
            "echo id | strace -o sh bash",
            "echo id | pkexec --user sh bash",
            "echo id | ltrace -o zsh bash",
            "{ { coproc su root; }; }; print -p id",
            "if true; then { coproc su root; }; fi; print -p id",
            ". -- /dev/stdin <<< 'rm -rf /tmp/x'",
            ". /dev//stdin <<< 'rm -rf /tmp/x'",
            ". //dev/stdin <<< 'rm -rf /tmp/x'",
            ". /dev/./stdin <<< 'rm -rf /tmp/x'",
            ". /dev/fd/3 3<<< 'rm -rf /tmp/x'",
            ". /proc/self/fd/3 3<<< 'rm -rf /tmp/x'",
            ". /proc/thread-self/fd/0 <<< 'rm -rf /tmp/x'",
            "source -- /dev/stdin <<< 'rm -rf /tmp/x'",
            "$'/bin/\\/rm' -rf /tmp/x",
            "$'/usr/bin/\\.\\./bin/rm' -rf /tmp/x",
            "gxargs -tI {} sh -c 'rm -rf /tmp/x'",
        ],
    )
    def test_still_got_through(self, line: str) -> None:
        assert self.DENY_RM.decide(line).verdict == "deny", self.DENY_RM.decide(line)

    @pytest.mark.parametrize(
        "line",
        [
            r"find . -exec su root --command {} \;",
            r"find . -exec su --session-command {} root \;",
            r"find . -exec su root --command={} \;",
            r"find . -exec flock /tmp/l --command {} \;",
            r"find . -exec script --command {} /dev/null \;",
            r"find . -exec su root -c ./{} \;",
            "cat l | xargs -I{} su root -c x{}",
            "cat l | xargs -I{} docker exec c sh -c x{}",
            "cat l | xargs -IXX su root -c eXX",
            "cat l | xargs -I{} tmux new-session -d {}",
            "ls | xargs --eof -I{} sh -c 'cat {}'",
            "ls | xargs --max-lines -I{} sh -c 'cat {}'",
        ],
    )
    def test_the_marker_in_any_shell_text(self, line: str) -> None:
        assert self.NO_READS.decide(line).rule == "unanalyzable", self.NO_READS.decide(line)

    @pytest.mark.parametrize(
        "line",
        [
            'F=x; unset F; cat ".en${F}v"',
            'builtin local F=x; cat "$F"',
            'command local F=x; cat "$F"',
            'F=x; print -v F -- "$G"; cat "$F"',
            'F=x; . ./vars.sh; cat "$F"',
            'F=x; eval "$G"; cat "$F"',
            'F=x; sysread F; cat "$F"',
        ],
    )
    def test_a_value_reset_or_set_unseen(self, line: str) -> None:
        assert self.DENY_RM.decide(line).verdict == "deny", self.DENY_RM.decide(line)

    def test_eval_s_own_quoted_text_is_walked_not_reset(self) -> None:
        assert OPEN.decide("F=/tmp/x; eval 'cat \"$F\"'").verdict == "allow"

    @pytest.mark.timing
    def test_resets_after_many_assignments_stay_linear(self) -> None:
        """Quadratic on d8fc2e10 (3.6 s at 40,000; main 0.44 s)."""
        policy = ShellCommandPolicy(default="allow", deny=("rm *",))
        _stays_linear(policy, lambda n: "X=1 " * n + "true", 5000)


class TestTheThirdRound:
    """Round 3, the last, of both reviews (2026-12-15), against 7474d1b7. These fixes came
    after it and were not reviewed again."""

    DENY_RM = ShellCommandPolicy(default="allow", deny=("rm -*[rR]*",))
    NO_READS = ShellCommandPolicy(default="allow", read_deny=())

    @pytest.mark.parametrize(
        "line",
        [
            "trap 'F=(x)' EXIT; cat ${F:-.env}",
            "alias a='F=(x)'; cat ${F:-.env}",
            "ksh93 -c 'F=(x)'; cat ${F:-.env}",
            "sg staff 'F=(x)'; cat ${F:-.env}",
            "eval 'F=(x)'; cat ${F:-.env}",
        ],
    )
    def test_an_array_in_newly_walked_text_keeps_main_s_denial(self, line: str) -> None:
        assert PRESET.decide(line).verdict == "deny"

    @pytest.mark.parametrize(
        "line",
        [
            'G=F; F=x; read -r "$G" < list; cat "$F"',
            'G=F; F=x; printf -v "$G" %s y; cat "$F"',
            'F=/tmp/ok; declare "$N=$V"; cat "$F"',
            'F=/tmp/ok; export "$N=$V"; cat "$F"',
            'F=/tmp/ok; mapfile -t "$N" < l; cat "$F"',
            'F=/tmp/ok; getopts ab "$N"; cat "$F"',
            'F=/tmp/ok; trap "$G" DEBUG; cat "$F"',
            'F=; true ${F:=.env}; cat "$F"',
            'F=; : "${F:=$V}"; cat "$F"',
            'F=x; cat "${F:+$V}"',
            'F=; cat "${F:-$V}"',
            'F=x; cat "${F:+$1}"',
            "F=/tmp/ok; unset -m 'F*'; cat \"$F\"",
        ],
    )
    def test_a_value_the_shell_may_have_changed(self, line: str) -> None:
        assert OPEN.decide(line).verdict == "deny", OPEN.decide(line)

    @pytest.mark.parametrize(
        "line",
        [
            "mapfile -C 'rm -rf /tmp/x; :' -c 1 X < list",
            "readarray -C 'rm -rf /tmp/x; :' -c 1 X < list",
            "cd /dev; . ./stdin <<< 'rm -rf /tmp/x'",
            "cd /dev/fd; . ./0 <<< 'rm -rf /tmp/x'",
            ". ~/../../dev/stdin <<< 'rm -rf /tmp/x'",
            ". /proc/self/task/1/fd/0 <<< 'rm -rf /tmp/x'",
            "F=/dev/stdin; . \"$F\" <<< 'rm -rf /tmp/x'",
            "echo x | ssh-agent bash",
            "echo x | arch -arm64 bash",
            "echo x | caffeinate -i bash",
            "printf 'rm -rf ~' | rlwrap bash",
            "printf 'rm -rf ~' | setarch x86_64 bash",
        ],
    )
    def test_still_got_through(self, line: str) -> None:
        assert self.DENY_RM.decide(line).verdict == "deny", self.DENY_RM.decide(line)

    @pytest.mark.parametrize(
        "line",
        [
            r"find . -exec su root --comm {} \;",
            r"find . -exec su root --sess {} \;",
            r"find . -exec su root --comm={} \;",
            r"find . -exec flock /tmp/l --comm {} \;",
            "cat l | xargs -I{} su root --com={}",
        ],
    )
    def test_an_abbreviated_command_option(self, line: str) -> None:
        assert self.NO_READS.decide(line).rule == "unanalyzable", self.NO_READS.decide(line)

    @pytest.mark.timing
    def test_shell_words_behind_a_runner_stay_linear(self) -> None:
        """Quadratic on 7474d1b7 (9.8 s at 8,000)."""
        policy = ShellCommandPolicy(default="allow", deny=("rm *",))
        _stays_linear(policy, lambda n: "printf x | strace " + "-o sh " * n + "true", 2000)
