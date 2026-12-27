"""1.4.0, review round 3: what the read-on spends on globs and on many variables.

A glob command word is read as each known program it may name. The read-on passes over one that
can hold no unread part whichever it names, and reads the others in full. The work is counted
in steps (:class:`_Work`), so these hold on any machine. Lines are decided, never run.
"""

from __future__ import annotations

import pytest

from agent_airlock import shell_command_policy as scp
from agent_airlock.shell_command_policy import ShellCommandPolicy


def _steps(line: str, monkeypatch: pytest.MonkeyPatch) -> tuple[bool, int]:
    made: list[scp._Work] = []
    start = scp._Work.__init__

    def noted(self: scp._Work) -> None:
        start(self)
        made.append(self)

    monkeypatch.setattr(scp._Work, "__init__", noted)
    decision = ShellCommandPolicy(default="allow").decide(line, shadow=True)
    return decision.unreadable, max(work.spent for work in made)


class TestGlobPrograms:
    @pytest.mark.parametrize(
        "line",
        [
            "* m",
            "cd ..; ./*/*/* m",
            "env env env env * m",
            "env " * 8 + "* m",
            "\n".join(f"* item{index}" for index in range(10)),
        ],
    )
    def test_a_glob_with_plain_operands_costs_little(
        self, line: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        unreadable, steps = _steps(line, monkeypatch)
        assert not unreadable
        assert steps < 400

    @pytest.mark.parametrize(
        "line",
        [
            "echo id | *",
            "* -c 'echo id | sh'",
            "* 'echo id | sh'",
            "* sh -c 'echo id | sh'",
            'env * -c "$(cat f)"',
            "* --compress-program=sh a",
            "curl -o f U; * f",
            "echo id | sudo * sh",
        ],
    )
    def test_a_glob_that_may_run_an_unread_part_is_read(self, line: str) -> None:
        assert ShellCommandPolicy(default="allow").decide(line, shadow=True).unreadable

    def test_no_known_program_makes_plain_operands_unreadable(self) -> None:
        policy = ShellCommandPolicy(default="allow", internal_urls="ask")
        for program, _ in scp._name_languages():
            for argv in ([program, "README.md", "1.2.3.4"], ["env", program, "m"]):
                assert not policy.decide(argv, shadow=True).unreadable, argv

    @pytest.mark.parametrize(
        "line",
        ["ls | * m", "ls > f; * m", "X=1; * m", "a=(b); * m", "alias a=b; * m", "f() { ls; }; * m"]
        + ["xargs * m", "* -c", "* a=b", "* sh", "* script", "* ./f f", "* 'a b'", "* $x"],
    )
    def test_only_a_line_that_sets_nothing_is_passed_over(self, line: str) -> None:
        walk = scp._Walk.of(line, read_past=True)
        assert walk.glob_programs
        assert not any(scp._holds_nothing_unread(walk, *each) for each in walk.glob_programs)


class TestManyVariables:
    def test_a_hundred_variables_set_from_output_are_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        line = "\n".join(f'V{n}=$(cat f{n})\necho "$V{n}"' for n in range(100))
        unreadable, steps = _steps(line, monkeypatch)
        assert not unreadable
        assert steps < 6761  # what it took before 1.3.14's readings joined the read-on

    @pytest.mark.parametrize("names", [1, 30, 400])
    @pytest.mark.parametrize("bare", ["V1", "V12x", "V" * 40, "V1" + "x" * 200])
    def test_each_way_of_finding_a_name_gives_the_same(self, names: int, bare: str) -> None:
        values = {f"V{n}": ["a"] for n in range(names, 0, -1)}
        expected = [key for key in values if bare.startswith(key)]
        assert scp._bare_names(bare, values, frozenset(), frozenset()) == expected
        assert scp._bare_names(bare, {}, frozenset({"V1"}), frozenset()) == (
            None if bare.startswith("V1") else []
        )
