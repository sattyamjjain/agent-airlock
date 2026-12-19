"""1.3.4: a glob a loop or an assignment hands an interpreter's options.

``node *.js`` has been held since 1.3.3: the glob may expand to a file named like an option.
``for f in *.js; do node "$f"; done`` and ``X=*.js; node $X`` reach the same place through a
variable, and are held the same way. ``./*.js`` expands to no option and stays allowed.
"""

from __future__ import annotations

import pytest

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandPolicy

ALLOW = shell_command_defaults(default="allow")["shell_policy"]
OPEN = ShellCommandPolicy(default="allow")
GLOB_RULE = "option (undecided glob)"


class TestGlobsThroughVariables:
    @pytest.mark.parametrize(
        "command",
        [
            'for f in *.js; do node "$f"; done',
            'for f in *.py; do python3 "$f"; done',
            "for f in *.rb; do ruby $f; done",
            "X=*.js; node $X",
            'select f in *.pl; do perl "$f"; done',
        ],
    )
    def test_it_is_held_as_the_glob_itself_is(self, command: str) -> None:
        asked = ALLOW.decide(command)
        assert (asked.verdict, asked.rule) == ("ask", GLOB_RULE), asked
        denied = OPEN.decide(command)
        assert (denied.verdict, denied.rule) == ("deny", GLOB_RULE), denied

    @pytest.mark.parametrize(
        "command",
        [
            'for f in ./*.js; do node "$f"; done',
            "X=./*.js; node $X",
            'for f in a.js b.js; do node "$f"; done',
            'for f in *.txt; do node app.js "$f"; done',
            "X=-w; node $X x.js",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            decision = policy.decide(command)
            assert decision.verdict == "allow", (command, decision)

    def test_it_is_off_with_no_redirect_deny(self) -> None:
        policy = ShellCommandPolicy(default="allow", redirect_deny=())
        decision = policy.decide('for f in *.js; do node "$f"; done')
        assert decision.verdict == "allow", decision
