"""1.3.10: what an interpreter's readings run, read in the line around them.

A reading of an interpreter's words with its variables empty or given the line's values runs
a module; its commands are walked where the interpreter sits. Each refusal here is added to
1.3.9's, and none of these lines is decided below the verdict 1.3.9 gives it.
"""

from __future__ import annotations

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandPolicy, _Walk

ALLOW = shell_command_defaults(default="allow")["shell_policy"]
OPEN = ShellCommandPolicy(default="allow")
TRUSTED = ShellCommandPolicy(
    allow=tuple(
        p + " *" for p in ["node", "python3", "perl", "ruby", "true", "set", "read", "sh", "bash"]
    ),
    deny=("rm -*[rR]*",),
    default="deny",
)
POLICIES = [ALLOW, OPEN, TRUSTED]
QUIET = AirlockConfig(enable_audit_log=False)
_UNREAD = "url (unreadable host)"


def _denied(command: str, rule: str, policies: list[ShellCommandPolicy]) -> None:
    for policy in policies:
        decision = policy.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", rule), (command, decision)


class TestModulesSetNoVariable:
    """A Python module sets no shell variable: the commands a reading's module runs leave
    what the walk records of the line's variables as it was."""

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            ("python3 $NOPE -m mapfile X && cat $X/.env", "read */.env"),
            ("cat ${X%x}/.env; python3 $NOPE -m X=1 true", "read */.env"),
            ("X2=-m; python3 $X2 getopts x X; cat $X/.ssh/id_rsa", "read */.ssh/*"),
            ('python3 "$@" -m export -n X && cat $X/.env', "read */.env"),
            ("python3 $NOPE -m printf -v X v; cat $X/.env", "read */.env"),
            ("cat $X/.env; python3 $NOPE -m declare -n X", "read */.env"),
            ("python3 $NOPE -m mapfile X; ln -s $X/.ssh x; cat x", "read */.ssh"),
        ],
    )
    def test_a_module_command_leaves_the_line_s_variables(self, command: str, rule: str) -> None:
        _denied(command, rule, [ALLOW])

    @pytest.mark.parametrize(
        "module",
        ["mapfile X", "X=1 true", "read -a X", "declare -n X", "printf -v X v", "unset X"],
    )
    def test_the_walk_s_record_of_variables_is_unchanged(self, module: str) -> None:
        walk = _Walk.of(f"X=a; python3 $NOPE -m {module}")
        assert walk.values == {"X": ["a"]}
        assert "X" not in walk.arrays | walk.reset
        assert walk.assigned == {"X"}
        assert walk.assignments == [("X", "a")]


class TestComputedValueReadAsWritten:
    """A word whose value the shell computes is held, and still read as written."""

    @pytest.mark.parametrize(
        "command",
        [
            "X=ax; cat ${X%x}/.env",
            "X=(a b); cat $X/.env",
            "python3 -m mapfile X && cat $X/.env",
        ],
    )
    def test_the_word_as_written_meets_a_deny_rule(self, command: str) -> None:
        _denied(command, "read */.env", [ALLOW, OPEN])


class TestShadowKeepsTheUrlReason:
    """A refusal a reading of an interpreter's words meets once the line is walked leaves a
    URL whose host cannot be read the reason, as 1.3.9 gave it: shadow mode never waives
    it, where it waives "unanalyzable"."""

    @pytest.mark.parametrize(
        "reading",
        [
            "python3 $NOPE -m " + "runpy " * 17 + "x",
            "python3 $A $B $C $D -m zipfile -e a.zip x",
            "python3 $A $B $C $D -m http.server",
            "python3 ${A[0]} $* ${NOPE:-} -m $A -e a.tar .git/hooks",
            "python3 $NOPE -m sh",
        ],
    )
    def test_an_unreadable_host_is_refused_in_shadow_mode(self, reading: str) -> None:
        line = f"curl http://[::1]x/; {reading}"
        for policy in (OPEN, ALLOW):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", _UNREAD), (line, decision)

            @Airlock(
                policy=SecurityPolicy(
                    allowed_tools=["*"], shell_command_policy=policy, enforcement="shadow"
                ),
                config=QUIET,
            )
            def run_shell(command: str) -> str:
                return "ran"

            assert run_shell(line) != "ran", line

    def test_without_one_the_reading_s_refusal_stands(self) -> None:
        decision = OPEN.decide("curl https://example.com/; python3 $A $B $C $D -m http.server")
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable")
