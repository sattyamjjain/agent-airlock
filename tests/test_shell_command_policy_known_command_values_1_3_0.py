"""A command word the line surely sets meets the shell rules (1.3.0).

NVD, 2026-12-15, CVE-2026-150232 (CVSS 7.2), context-mode before 2.0.0: deny rules matched
"against the raw command text", so "quoting, backslash escapes, line continuations,
variable expansion, eval, brace groups, leading assignments or redirects, absolute paths
and wrapper commands such as env, xargs or bash -c" ran blocked commands
(https://nvd.nist.gov/vuln/detail/CVE-2026-150232).

Measured at 1dc6249 (1.2.1) with ``shell_command_defaults(default="allow")["shell_policy"]``:
the rm rule already denied the quoting, escape, continuation, eval, brace group, prefix
assignment, redirect, absolute path, ``env``, ``xargs`` and ``bash -c`` forms, but
``X=rm; $X -rf /tmp/x``, ``X=rm`` then a newline and ``$X -rf /tmp/x``, ``"$X"`` and ``${X}``
were allowed; under the preset's ``default="ask"`` they were asked about (rule default).
The walk already read known values elsewhere: ``F=/etc/shadow; cat "$F"`` was denied.
"""

from __future__ import annotations

import pytest

from agent_airlock.policy_presets import shell_command_defaults

ALLOW = shell_command_defaults(default="allow")["shell_policy"]
ASK = shell_command_defaults(default="ask")["shell_policy"]


class TestAKnownProgramWord:
    @pytest.mark.parametrize(
        "line",
        [
            "X=rm; $X -rf /tmp/x",
            "X=rm\n$X -rf /tmp/x",
            'X=rm; "$X" -rf /tmp/x',
            "X=rm; ${X} -rf /tmp/x",
            # the assignment before && always succeeds, so $X is rm when it runs (bash
            # runs `rm` here)
            "X=rm && $X -rf /tmp/x",
            "X=rm; env $X -rf /tmp/x",
            "X='rm -rf'; $X /tmp/x",
        ],
    )
    def test_the_rule_meets_it(self, line: str) -> None:
        decision = ALLOW.decide(line)
        assert (decision.verdict, decision.rule) == ("deny", "rm -*[rR]*"), decision

    def test_another_rule_meets_it_too(self) -> None:
        decision = ALLOW.decide("X=git; $X push --force")
        assert decision.verdict == "deny"
        assert decision.rule.startswith("git push --force")

    def test_under_ask_it_is_now_denied(self) -> None:
        assert ASK.decide("X=rm; $X -rf /tmp/x").verdict == "deny"


class TestAValueTheLineMayNotHave:
    @pytest.mark.parametrize(
        "line",
        [
            "false && X=rm; $X -rf /tmp/x",
            "echo rm | read X; $X -rf /tmp/x",
            "$UNSET -rf /tmp/x",
            "$X -rf /tmp/x; X=rm",
            "(X=rm); $X -rf /tmp/x",
        ],
    )
    def test_default_still_decides(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "allow"
        decision = ASK.decide(line)
        assert (decision.verdict, decision.rule) == ("ask", "default"), decision

    def test_a_known_harmless_program_is_allowed(self) -> None:
        assert ALLOW.decide("X=ls; $X -la").verdict == "allow"

    def test_no_allow_rule_admits_it(self) -> None:
        from agent_airlock.shell_command_policy import ShellCommandPolicy

        policy = ShellCommandPolicy(default="deny", allow=("ls *",))
        assert policy.decide("X=ls; $X -la").verdict == "deny"


class TestTheFirstReview:
    """Round 1 of both reviews (2026-12-16), against eb53c56e."""

    @pytest.mark.parametrize(
        "line",
        [
            # a reset after the command runs after it
            "X=rm; $X -rf /tmp/x; unset X",
            "X=rm; $X -rf /tmp/x; . /dev/null",
            "X=rm; $X -rf /tmp/x; getopts a X",
            "X=rm; $X -rf /tmp/x; declare -n X=Y",
            # a here-string has no body to read as commands
            "X=rm; $X -rf /tmp/x <<< hi",
            "X=rm; cat <<< hi; $X -rf /tmp/x",
            "X=rm; xargs $X -rf <<< /tmp/x",
            # a quoted suffix: bash runs `rm`
            "X=r; $X'm' -rf /tmp/x",
            'X=r; $X"m" -rf /tmp/x',
            # the substituted command is walked
            "X=bash; $X -c 'rm -rf /tmp/x'",
            "X=eval; $X 'rm -rf /tmp/x'",
            "X='bash -c'; $X 'rm -rf /tmp/x'",
            # eval's own words are expanded before it runs
            "X=rm; eval $X -rf /tmp/x",
            'X=rm; eval "$X" -rf /tmp/x',
        ],
    )
    def test_the_rule_meets_it(self, line: str) -> None:
        decision = ALLOW.decide(line)
        assert decision.verdict == "deny", decision

    @pytest.mark.parametrize(
        "line",
        [
            "X=rm; unset X; $X -rf /tmp/x",
            "X=rm; read X; $X -rf /tmp/x",
            "X=rm; . ./x.sh; $X -rf /tmp/x",
        ],
    )
    def test_a_reset_before_it_leaves_it_to_default(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "allow"
        assert ASK.decide(line).verdict == "ask"

    @pytest.mark.timing
    def test_many_known_program_words_stay_linear(self) -> None:
        """Round 1: every bare `$NAME` scanned every variable name, about 4x per doubling
        (14 ms at 500, 212 ms at 2,000 on eb53c56e). Only this reading is timed: the
        whole decision on this shape is already quadratic on 1.2.1."""
        import time

        from agent_airlock.shell_command_policy import _Walk

        def line(n: int) -> str:
            names = [f"A{i}" for i in range(n)]
            return (
                ";".join(f"{name}=ls" for name in names)
                + ";"
                + ";".join(f"${name} y" for name in names)
            )

        def best(n: int) -> float:
            walk = _Walk.of(line(n))
            runs = []
            for _ in range(3):
                walk._known = None
                start = time.perf_counter()
                assert ["ls", "y"] in walk.known_argvs()  # each command read once
                runs.append(time.perf_counter() - start)
            return min(runs)

        small, large = best(500), best(2000)
        assert large < max(small * 10, 0.05), (small, large)


class TestTheSecondReview:
    """Round 2 of the two reviews of the 1.3.0 change (on 004a420a). Each line below is
    one bash runs rm in (checked with echo in place of rm)."""

    @pytest.mark.parametrize(
        "line",
        [
            # another name that is a prefix of the word's, assigned anywhere, dropped it
            "CMD=rm; C=1 $CMD -rf /tmp/x",
            "CMD=rm; $CMD -rf /tmp/x; C=1",
            "C=1 true; CMD=rm; $CMD -rf /tmp/x",
            "XY=rm; $XY -rf /tmp/x; X=1",
            'CMD=rm; "$CMD" -rf /tmp/x; C=1',
            # braced forms that give the value, or (`+`) the word when it is set
            "X=rm; ${X:-ls} -rf /tmp/x",
            "X=rm; ${X-ls} -rf /tmp/x",
            "X=rm; ${X:?} -rf /tmp/x",
            "X=rm; ${X?} -rf /tmp/x",
            "X=ls; ${X:+rm} -rf /tmp/x",
            "X=1; ${X+rm} -rf /tmp/x",
            "X=rm; ${X:=ls} -rf /tmp/x",
            "X=; ${X:-rm} -rf /tmp/x",
            "X=; ${X+rm} -rf /tmp/x",
            # a reset before the assignment, which the later value replaces
            "read X; X=rm; $X -rf /tmp/x",
            "unset X; X=rm; $X -rf /tmp/x",
            ". /dev/null; X=rm; $X -rf /tmp/x",
            "getopts a X; X=rm; $X -rf /tmp/x",
            'eval "$G"; X=rm; $X -rf /tmp/x',
            "X=ls; unset X; X=rm; $X -rf /tmp/x",
            # a reset that does not run in the line's shell before the use
            "X=rm; (unset X); $X -rf /tmp/x",
            "X=rm; unset X & $X -rf /tmp/x",
            "X=rm; true || unset X; $X -rf /tmp/x",
            "X=rm; f() { unset X; }; $X -rf /tmp/x",
            "X=rm; trap 'unset X' EXIT; $X -rf /tmp/x",
            # what the value runs is decided as a command of its own
            "X=su; $X -c 'rm -rf /tmp/x' root",
            "X=su; $X root -c 'rm -rf /tmp/x'",
            "X=sudo; $X su -c 'rm -rf /tmp/x'",
            "X=builtin; $X eval 'rm -rf /tmp/x'",
            "X=command; $X eval 'rm -rf /tmp/x'",
            "X=bash; $X -c 'Y=rm; $Y -rf /tmp/x'",
            # a heredoc in the line no longer makes every assignment unsure
            "X=rm; $X -rf /tmp/x <<EOF\nhi\nEOF",
            "cat <<EOF\nhi\nEOF\nX=rm; $X -rf /tmp/x",
        ],
    )
    def test_the_rule_meets_it(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert ASK.decide(line).verdict == "deny", line

    @pytest.mark.parametrize(
        "line",
        [
            "false && X=rm; $X -rf /tmp/x",
            "echo rm | read X; $X -rf /tmp/x",
            "$X -rf /tmp/x; X=rm",
            "(X=rm); $X -rf /tmp/x",
            "X=rm; unset X; $X -rf /tmp/x",
            "X=rm; read X; $X -rf /tmp/x",
            "X=rm; . ./env.sh; $X -rf /tmp/x",
            # computed forms are not read as the value: `${X%m}` is `r`, `${X:1}` is `mx`
            "X=rm; ${X%m} -rf /tmp/x",
            "X=rmx; ${X:1} -rf /tmp/x",
            # an empty value gives `:+` nothing
            "X=; ${X:+rm} -rf /tmp/x",
        ],
    )
    def test_a_value_it_may_not_have_stays_with_default(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "allow", line
        assert ASK.decide(line).verdict == "ask", line

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "shape",
        [
            # many values of one name, each use reading them three times (52.9 s at 4,000
            # on 004a420a, 0.26 s on 1.2.1)
            lambda n: (
                ";".join(f"X=v{i}" for i in range(n)) + ";" + ";".join("$X$X$X a" for _ in range(n))
            ),
            # many uses, then many resets
            lambda n: (
                "X=ls;"
                + ";".join("$X y" for _ in range(n))
                + ";"
                + ";".join("read X" for _ in range(n))
            ),
            lambda n: (
                "X=ls;"
                + ";".join("$X y" for _ in range(n))
                + ";"
                + ";".join(". ./f" for _ in range(n))
            ),
        ],
    )
    def test_the_decision_stays_linear(self, shape) -> None:  # type: ignore[no-untyped-def]
        import time

        def best(n: int) -> float:
            line = shape(n)
            runs = []
            for _ in range(3):
                start = time.perf_counter()
                ALLOW.decide(line)
                runs.append(time.perf_counter() - start)
            return min(runs)

        small, large = best(300), best(2400)
        # eight times the input: about 8x when linear (7.6x measured), 64x when quadratic
        # (14.7x for the resets on 004a420a, whose quadratic part is still small here)
        assert large < max(small * 11, 0.05), (small, large)


DENY_RM = __import__(
    "agent_airlock.shell_command_policy", fromlist=["ShellCommandPolicy"]
).ShellCommandPolicy(default="allow", deny=("rm -*[rR]*",))


class TestTheThirdReview:
    """Round 3 of the two reviews (on b9e8e63d). These fixes were not reviewed again: three
    rounds is where review stops. Bash runs rm in each denied line (checked with echo)."""

    @pytest.mark.parametrize(
        "line",
        [
            # after a keyword or precommand word: only a further reading drops it
            "X=rm; command $X -rf /tmp/x",
            "X=rm; exec $X -rf /tmp/x",
            "X=rm; builtin $X -rf /tmp/x",
            "X=rm; ! $X -rf /tmp/x",
            "X=rm; coproc $X -rf /tmp/x",
            "X=rm; if true; then $X -rf /tmp/x; fi",
            "X=rm; if false; then :; else $X -rf /tmp/x; fi",
            "X=rm; if false; then :; elif true; then $X -rf /tmp/x; fi",
            "X=rm; while true; do $X -rf /tmp/x; break; done",
            "X=rm; until false; do $X -rf /tmp/x; break; done",
            "for X in rm; do $X -rf /tmp/x; done",
            "X=rm; select y in a; do $X -rf /tmp/x; done",
            "X=rm; { $X -rf /tmp/x; }",
            "X=rm; f() { $X -rf /tmp/x; }; f",
            "X=rm; function f { $X -rf /tmp/x; }; f",
            "typeset X=rm;\n\nif true; then $X -r /tmp/x; fi",
            "declare X='rm -r'; command $X /tmp/x",
            # a value only a further reading decodes
            "X=$'rm'; $X -rf /tmp/x",
            "X=$'\\x72m'; $X -rf /tmp/x",
            'X=$"rm"; $X -rf /tmp/x',
            # the value bash uses is the latest assignment's
            "; ".join(f"X=a{i}" for i in range(32)) + "; X=rm; $X -rf /tmp/x",
            "Y=1; X=rm; $X -rf /tmp/x; X=$Y",
            "X=a; X=b; X=r; " + "; ".join(f"Y=b{i}" for i in range(31)) + "; Y=m; $X$Y -rf /tmp/x",
            # a heredoc body is data: a reset there undoes nothing
            "X=rm; cat <<EOF\nunset X\nEOF\n$X -rf /tmp/x",
            "X=rm; cat <<EOF\n. ./x\nEOF\n$X -rf /tmp/x",
            "X=rm; cat <<'EOF'\nread X\nEOF\n$X -rf /tmp/x",
            'X=rm; cat <<EOF\neval "$G"\nEOF\n$X -rf /tmp/x',
            "X=rm; cat <<EOF\nX=ls\nEOF\n$X -rf /tmp/x",
        ],
    )
    def test_the_rule_meets_it(self, line: str) -> None:
        assert DENY_RM.decide(line).verdict == "deny", line
        assert ALLOW.decide(line).verdict == "deny", line

    @pytest.mark.parametrize(
        "line",
        [
            # one known command per `$X`: 70 of them were refused as too many to check
            "CC=gcc; " + "; ".join(f"$CC -c a{i}.c" for i in range(70)),
            "X=ls; " + "; ".join(f"$X a{i}" for i in range(70)),
            # the later value replaces the earlier one
            "X=rm; X=ls; $X -rf /tmp/x",
        ],
    )
    def test_a_line_bash_runs_no_rm_in_stays_with_default(self, line: str) -> None:
        assert DENY_RM.decide(line).verdict == "allow", line
        assert ASK.decide(line).verdict == "ask", line
