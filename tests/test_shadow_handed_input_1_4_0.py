"""1.4.0, review round 3: what parallel and xargs run from the line's stdin is unreadable.

A command whose program, or the text it runs, is the input a pipe feeds parallel or xargs is a
part no record could show, so shadow mode keeps refusing it. Lines are decided, never run.
"""

from __future__ import annotations

import pytest

from agent_airlock.shell_command_policy import ShellCommandPolicy

MARKED = [
    "ls | parallel 'g() { $1 m; }; g {}'",
    "ls | parallel \"bash -c '\\$1' a {}\"",
    "ls | parallel 'x={}; $x'",
    "ls | parallel 'x={}; eval $x'",
    "ls | parallel 'set -- {}; \"$@\"'",
    "ls | parallel '{}'",
    "ls | parallel -j4 {} m",
    "ls | parallel -k 'eval {}'",
    "ls | parallel sudo",
    "ls | parallel env {}",
    "ls | parallel \"sh -c 'echo {}'\"",
    "ls | parallel 'echo id | sh; echo {}'",
    "parallel 'echo id | sh; echo {}' :::: files",
    "ls | parallel 'python3 -c 1; echo id | sh; echo {}'",
    "ls | parallel 'python3 -c 1; {}'",
    'parallel "X=\'echo id | sh\'; eval \\"\\$X\\"; python3 -c 1; echo {}" :::: files',
    "ls | parallel 'bash -c \"$(cat)\" {}'",
    "ls | parallel 'echo {} \"'",
    "ls | parallel '" + "env " * 20 + "x {}'",
    "export X='echo id | sh'; parallel 'eval \"$X\"; python3 -c 1; echo {}' :::: files",
    "ls | xargs env",
    "ls | xargs sudo",
    "ls | xargs -n1 sudo -u root",
    "ls | xargs timeout 5",
    "ls | xargs su -c",
    "ls | xargs tmux new",
]
WAIVED = [
    "ls | parallel 'echo {}; python3 -c 1'",
    "ls | parallel 'x={}; echo $x; echo $(date)'",
    "ls | parallel -j4 'gzip {} && echo $(date)'",
    "ls | parallel 'f() { python3 -c 1; echo $1; }; f {}'",
    "parallel 'x={}; $x' ::: ls",  # the input is on the line
    "ls | xargs rm; echo $(date)",
    "ls | xargs -I{} cp {} $(cat d)",
]


class TestHandedInput:
    @pytest.mark.parametrize("line", MARKED)
    def test_input_the_line_feeds_a_program_is_unreadable(self, line: str) -> None:
        policy = ShellCommandPolicy(default="allow")
        enforced, shadow = policy.decide(line), policy.decide(line, shadow=True)
        assert (enforced.verdict, shadow.verdict, shadow.unreadable) == ("deny", "deny", True)
        assert shadow.detail == enforced.detail

    @pytest.mark.parametrize("line", WAIVED)
    def test_input_read_as_data_is_waived(self, line: str) -> None:
        assert not ShellCommandPolicy(default="allow").decide(line, shadow=True).unreadable
