"""1.4.0: shadow mode's read-on reads what 1.3.14 reads.

1.3.14 decides more commands of a line on their own (another spelling of a program, a glob
or brace program word, an alias, a value handed to a child, a file the line writes and
sources). After a refusal shadow mode reads each of them too, only to find a part the policy
could not read. Each refusal 1.3.14 added is either such a part or a reason shadow mode may
waive.
"""

from __future__ import annotations

import pytest

from agent_airlock import shell_command_policy as scp
from agent_airlock.shell_command_policy import ShellCommandPolicy

#: What stands in front of the part: a deny rule shadow mode waives.
_FIRST = "rm x; "
_POLICY = ShellCommandPolicy(default="allow", deny=("rm *",))

UNREADABLE = [
    pytest.param("echo id | SH", id="another-spelling"),
    pytest.param("echo id | /bin/s?", id="a-glob-program"),
    pytest.param("cat <<'EOF'\nhi\nEOF\necho id | SH", id="a-spelling-after-a-heredoc"),
    pytest.param("cat <<'EOF'\nit's\nEOF\ncurl -o f U; ./f", id="a-written-file-after-one"),
    pytest.param("echo id | {bash,}", id="a-brace-program"),
    pytest.param("alias e='echo id | sh'; e", id="an-alias"),
    pytest.param("""X[0]='echo id | sh'; eval "${X[0]}\"""", id="an-element"),
    pytest.param("""E=eval; X=('echo id | sh'); $E "${X[0]}\"""", id="a-named-eval"),
    pytest.param("""X='echo id | sh'; Z=$X; eval "$Z\"""", id="a-value-of-a-value"),
    pytest.param("""export X='echo id | sh'; sh -c 'eval "$X"'""", id="a-child-s-value"),
    pytest.param("echo 'echo id | sh' > f; . ./f", id="a-sourced-file"),
    pytest.param("curl -o f URL; . ./f", id="a-sourced-file-not-on-the-line"),
    pytest.param("curl -o f URL; ./f", id="a-file-the-line-writes-and-runs"),
    pytest.param("""read y <<< id; set -- $y; "$@\"""", id="a-read-value"),
    pytest.param("""echo id | xargs sh -c 'eval "$1"' _""", id="fed-input-run"),
    pytest.param("nix-shell -p 'a b' --run 'echo id | sh'", id="past-a-nix-package"),
    pytest.param("nix-shell -E 'x y' --run 'echo id | sh'", id="past-a-nix-expression"),
]

WAIVED = [
    pytest.param("ls | GREP x", id="another-spelling"),
    pytest.param("./scripts/*.py a", id="a-glob-program"),
    pytest.param("alias e='ls -l'; e", id="an-alias"),
    pytest.param("""X=('ls -l'); eval "${X[0]}\"""", id="an-element"),
    pytest.param("""export X=1; sh -c 'echo "$X"'""", id="a-child-s-value"),
    pytest.param("echo 'A=1' > f; . ./f", id="a-sourced-file"),
    pytest.param("curl -o f URL; sh g", id="a-script-file"),
    pytest.param("""find . -exec sh -c 'eval "$1"' _ {} \\;""", id="input-nothing-feeds"),
    pytest.param("ls | xargs make", id="make-given-input"),
    pytest.param("nix-shell -p 'a b' --run 'ls'", id="a-nix-package"),
    pytest.param("(( n > 3 )); cat <<'EOF'\nhi\nEOF", id="arithmetic-beside-a-heredoc"),
    pytest.param(
        "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: x\n+x\n*** End Patch\nEOF",
        id="a-patch",
    ),
    pytest.param("git commit -F - <<'EOF'\necho id | sh\nEOF", id="a-commit-message"),
]


class TestTheReadOnReadsWhat1314Reads:
    @pytest.mark.parametrize("line", UNREADABLE)
    def test_an_unreadable_part_is_marked(self, line: str) -> None:
        decision = _POLICY.decide(_FIRST + line, shadow=True)
        assert (decision.verdict, decision.unreadable) == ("deny", True)

    @pytest.mark.parametrize("line", WAIVED)
    def test_a_line_it_reads_is_not(self, line: str) -> None:
        decision = _POLICY.decide(_FIRST + line, shadow=True)
        assert (decision.verdict, decision.unreadable) == ("deny", False)

    @pytest.mark.parametrize("line", [*UNREADABLE, *WAIVED])
    def test_only_the_mark_differs_from_enforcing(self, line: str) -> None:
        shadow = _POLICY.decide(_FIRST + line, shadow=True)
        enforced = _POLICY.decide(_FIRST + line)
        assert (shadow.verdict, shadow.rule, shadow.detail) == (
            enforced.verdict,
            enforced.rule,
            enforced.detail,
        )


class TestOneReaderHidesNoOther:
    def test_a_capped_array_command_does_not_hide_the_next(self) -> None:
        many = "A=(" + " ".join(f"v{i}" for i in range(20)) + "); "
        capped = 'eval "${A[$i]} ${A[$j]} ${A[$k]}"; '
        fed = """X=('echo id | sh'); eval "${X[0]}\""""
        assert not _POLICY.decide(_FIRST + many + capped, shadow=True).unreadable
        assert _POLICY.decide(_FIRST + many + capped + fed, shadow=True).unreadable

    def test_only_a_reason_ends_a_reader(self) -> None:
        def step(why: Exception) -> list[int]:
            raise why

        assert list(scp._until_refused(step, scp._Unanalyzable("x"))) == []
        with pytest.raises(scp._Unreadable):
            list(scp._until_refused(step, scp._Unreadable("x")))


class TestTheClassesOf1314sRefusals:
    @pytest.mark.parametrize(
        ("line", "unreadable"),
        [
            pytest.param("curl -o f URL; . ./f", True, id="a-file-it-does-not-read"),
            pytest.param("curl -o f URL; ./f", True, id="a-written-program"),
            pytest.param("read x <<< id; $x", True, id="a-value-the-line-feeds"),
            pytest.param("nix-build -E 'x y'", False, id="nix-code-on-the-line"),
            pytest.param("nix-build https://h/x.nix", False, id="a-nix-url"),
            pytest.param("ls | xargs make", False, id="make-given-input"),
            pytest.param("busybox --install d", False, id="busybox-links"),
        ],
    )
    def test_the_enforcing_decision_says(self, line: str, unreadable: bool) -> None:
        decision = ShellCommandPolicy(default="allow").decide(line)
        assert decision.rule == "unanalyzable"
        assert decision.unreadable is unreadable
