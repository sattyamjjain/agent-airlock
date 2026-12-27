"""1.4.0, review round 3: words no shell runs as a program are no unread program.

On a line that feeds stdin, a program word the shell decides as it runs may be a shell reading
that stdin. Arithmetic, an array's elements, the words after a program the line surely names,
and the shell setup a listed command prints for eval are not. Each case has the neighbour that
stays marked. Lines are decided, never run.
"""

from __future__ import annotations

import pytest

from agent_airlock import shell_command_policy as scp
from agent_airlock.shell_command_policy import ShellCommandPolicy

WAIVED = [
    "i=$(($i + 1)); npm ls | tail",
    'echo "took $(( $(date +%s) - $START ))s" | tee log',
    "sleep $(( $n * 2 )); curl -s $(cat url) | jq .",
    "[ $(( $a * 3 )) -gt 1 ] && ls | wc",
    "echo $[ $n + 1 ] $(x) | cat",
    'files=($(git diff --name-only)); prettier --write "${files[@]}" | tail',
    "arr=($(ls)); wc -l < f",
    "arr+=($(ls) x); ls | cat",
    "arr=($(ls)); cat <<'EOF'\na\nEOF",
    'eval "$(conda shell.bash hook)"; conda activate x; pytest | tail -5',
    'eval "$(fnm env)"; npm test 2>&1 | tail',
    'eval "$(ssh-agent -s)"; ssh-add - <<< "$KEY"',
    'X=grep; $X "$pat" $(ls) | head',
    "K='kubectl -n x'; $K $(cat a) | grep b",
]
MARKED = [
    "echo $(( $n + 1 )); $n | cat",
    "echo $(( $(x | sh) )); ls | cat",
    "i=$(($i + 1)); echo id | $(cat x)",
    "arr=($(ls)); $(cat y) | cat",
    'arr=($(ls)); echo id | "${arr[@]}"',
    "arr=($(echo sh)); echo id | ${arr[0]}",
    "arr=($(cat | sh)); ls | cat",
    'X=($A curl -o f U); "${X[@]}"; ./f',
    'eval "$(fnm env)$(cat x)"; ls | cat',
    'eval "$(fnm env)" "$(cat x)"; ls | cat',
    'eval "$(fnm env); sh"; ls | cat',
    'ls | eval "$(fnm env) sh"',
    'eval "$(fnm env)"; eval "$(cat x)"; ls | cat',
    'eval "$(fnm env | sh)"; ls | cat',
    'eval "$(cat x)"; ls | cat',
    'sh -c "$(fnm env)"; ls | cat',
    "X=; ls | $X $(cat y)",
    "X=' '; ls | $X $(cat y)",
    "if a; then X=grep; fi; ls | $X $(cat y)",
    "X=grep; for i in 1 2; do ls | $X $(cat y); X=; done",
    "X=env; echo id | $X $SHELL",
    "X=grep; ls | $Y $X",
]


class TestWordsNoShellRuns:
    @pytest.mark.parametrize("line", WAIVED)
    def test_an_ordinary_line_is_waived(self, line: str) -> None:
        decision = ShellCommandPolicy(default="allow").decide(line, shadow=True)
        assert (decision.verdict, decision.unreadable) == ("deny", False)

    def test_an_array_of_arguments_under_an_allowlist(self) -> None:
        policy = ShellCommandPolicy(allow=["npm *", "tail"], default="deny")
        assert not policy.decide('args=("$@"); npm test | tail', shadow=True).unreadable
        assert policy.decide('args=("$@"); npm test | "$1"', shadow=True).unreadable

    @pytest.mark.parametrize("line", MARKED)
    def test_the_line_beside_it_stays_marked(self, line: str) -> None:
        policy = ShellCommandPolicy(default="allow")
        assert policy.decide(line).verdict == "deny"
        assert policy.decide(line, shadow=True).unreadable

    def test_every_substitution_of_an_eval_must_print_setup(self) -> None:
        walk = scp._Walk.of("ls", read_past=True)
        marker = scp._SUBSTITUTED_VALUE
        for word, texts, expected in (
            (marker, ["fnm env"], True),
            (marker * 2, ["fnm env", "ssh-agent -s"], True),
            (marker * 2, ["fnm env", "cat x"], False),
            (marker * 2, ["fnm env"], False),  # one whose text was not kept
            (marker, [], False),
        ):
            walk.word_bodies[((1,), word)] = texts
            assert walk._only_sets_up(["eval", word], (1,)) is expected
        assert not walk._only_sets_up(["eval", "ls"], (1,))
