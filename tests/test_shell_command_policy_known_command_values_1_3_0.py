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
