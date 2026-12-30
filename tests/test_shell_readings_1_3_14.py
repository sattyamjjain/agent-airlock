"""1.3.14: values, words and texts read where the shell reads them.

Each refusal here is added to 1.3.13's, and only one line moves the other way: a heredoc
body that bash ends where the line before its tabs are stripped matches the delimiter. A
value a loop body assigns after a command is read by that command on the next pass, and
one assigned after a trap or alias is read by its text when it runs.
"""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandPolicy, _known_programs, _Walk

NO_TOUCH = ShellCommandPolicy(default="allow", deny=("rm *", "touch *"))
#: The read check holds a word with more values than it reads: off, so the rules decide.
UNREAD = ShellCommandPolicy(default="allow", deny=("rm *", "touch *"), read_deny=())
UNREAD_ASKS = ShellCommandPolicy(default="ask", deny=("rm *", "curl *", "touch *"), read_deny=())
NO_WRITES = ShellCommandPolicy(default="allow", deny=("touch *",), read_deny=(), redirect_deny=())


def _best(work: Callable[[], object]) -> float:
    """The smallest of three readings, so one stall on the machine does not decide a test."""
    times = []
    for _ in range(3):
        start = time.process_time()
        work()
        times.append(time.process_time() - start)
    return min(times)


def _denied(command: str, rule: str | None = None, detail: str = "") -> None:
    decision = NO_TOUCH.decide(command)
    assert decision.verdict == "deny", (command, decision)
    if rule is not None:
        assert decision.rule == rule, (command, decision)
    assert detail in decision.detail, (command, decision)


def _allowed(command: str) -> None:
    decision = NO_TOUCH.decide(command)
    assert decision.verdict == "allow", (command, decision)


_STDIN = "reads its program from stdin"


class TestALoopReadsWhatItsBodyAssignsLater:
    """A loop's body runs again after the assignments that follow a command in it, so on
    the next pass the command reads them (bash 5.3 and 3.2, dash and zsh 5.9 each run the
    second pass's value)."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("X=true; for i in 1 2; do $X m; X=touch; done", id="for"),
            pytest.param("X=true; while true; do $X m; X=touch; done", id="while"),
            pytest.param("X=true; until false; do $X m; X=touch; done", id="until"),
            pytest.param("X=true; select i in 1 2; do $X m; X=touch; done", id="select"),
            pytest.param("X=true; repeat 2 { $X m; X=touch }", id="repeat"),
            pytest.param("X=true; repeat 2 do $X m; X=touch; done", id="repeat-do"),
            pytest.param("X=true; while $X m; X=touch; true; do :; done", id="condition"),
            pytest.param("X=true; for i in 1 2; do ${X} m; X=touch; done", id="braced"),
            pytest.param("X=true; for i in 1 2; do ${X}h m; X=touc; done", id="joined"),
            pytest.param(
                "X=true; for i in 1 2; do for j in 1; do $X m; done; X=touch; done", id="nested"
            ),
            pytest.param("X=true; for i in 1 2; do eval '$X m; X=touch'; done", id="eval-text"),
            pytest.param("X=true; for i in 1 2; do $X m\nX=touch\ndone", id="newlines"),
        ],
    )
    def test_the_later_value_is_read(self, command: str) -> None:
        _denied(command, "touch *")

    @pytest.mark.parametrize(
        "command",
        [
            "X=true; for i in 1 2; do eval \"$X\"; X='touch m'; done",
            'X=true; while true; do eval "$X m"; X=touch; done',
            'X=true; for i in 1 2; do trap "$X m" EXIT; X=touch; done',
        ],
    )
    def test_an_evaluated_word_reads_it_too(self, command: str) -> None:
        _denied(command)

    def test_an_unsure_value_before_the_loop_stays_unsure(self) -> None:
        # nothing sure before the loop: the body's later value leaves the trap's word
        # unknown to the reading nix-shell's --command line gets
        line = "nix-shell --command 'for i in 1 2; do trap \"echo $X\" EXIT; X=hi; done'"
        decision = UNREAD.decide(line)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision

    def test_the_first_forms_stay_inside_the_cut(self) -> None:
        # 8 x 8 forms of `$A$B`, the last of them `touch`; a ninth value of B from the loop
        # must not push the first forms past the cut
        given = "A=a0; " + "; ".join(f"true && A=a{n}" for n in range(1, 7)) + "; true && A=tou"
        given += "; B=b0; " + "; ".join(f"true && B=b{n}" for n in range(1, 7)) + "; true && B=ch"
        decision = UNREAD.decide(f"{given}; for i in 1 2; do $A$B m; B=z; done")
        assert decision.verdict == "deny", decision

    def test_a_value_past_the_limit_refuses(self) -> None:
        # 32 values reach `$X` before the loop, one of them `touch`; the loop's 33rd must
        # refuse the line, not drop the values read
        given = "; ".join(f"true && X=v{n}" for n in range(31))
        decision = UNREAD.decide(f"X=touch; {given}; for i in 1 2; do $X m; X=w; done")
        assert decision.verdict == "deny", decision

    def test_an_evaluated_value_past_the_limit_refuses(self) -> None:
        given = "; ".join(f"true && X=v{n}" for n in range(31))
        line = f"X='$(touch m)'; {given}; for i in 1 2; do eval \"$X\"; X=w; done"
        decision = UNREAD.decide(line)
        assert decision.verdict == "deny", decision

    @pytest.mark.parametrize(
        "command",
        [
            "X=true; for i in 1 2; do $X m; done",
            "X=true; for i in 1 2; do $X m; X=ls; done",
            "for f in a b; do echo $f; done",
            "X=true; $X m; X=touch",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


class TestAValueTheLineGivesReachesAProgramWord:
    """A program word reads a value the line gives it also where nothing sure stands before
    a loop or trap, where the value names other variables or is added to one, and where a
    compound command comes before it (each line made the marker file in every shell that has
    the form: bash 5.3 and 3.2, dash, zsh)."""

    @pytest.mark.parametrize(
        "command",
        [
            # nothing sure before the loop, or before the text that runs later
            pytest.param("for i in 1 2; do $X m; X=touch; done", id="for"),
            pytest.param("while :; do $X m; X=touch; done", id="while"),
            pytest.param("until [ -e m ]; do $X m; X=touch; done", id="until"),
            pytest.param("for i in 1 2; do eval \"$X\"; X='touch m'; done", id="eval"),
            pytest.param("X=true; unset X; for i in 1 2; do $X m; X=touch; done", id="unset"),
            pytest.param("read X < f; for i in 1 2; do $X m; X=touch; done", id="read"),
            pytest.param("trap '$X m' EXIT; X=touch", id="trap"),
            pytest.param("for i in 1 2; do env $X m; X=touch; done", id="wrapped"),
            pytest.param("for i in 1 2; do ${X:-true} m; X=touch; done", id="default"),
            pytest.param("for i in 1 2; do $X$Y m; X=tou; Y=ch; done", id="two-names"),
            pytest.param("for i in 1 2; do $Y m; Y=$X; X=touch; done", id="given-on-later"),
            # a value that names another variable, read where it is assigned
            pytest.param("Y=touch; X=$Y; $X m", id="named"),
            pytest.param('Y=touch; X="$Y"; $X m', id="named-quoted"),
            pytest.param("Y=tou; X=${Y}ch; $X m", id="named-joined"),
            pytest.param("X=touch; X=$X; $X m", id="named-itself"),
            pytest.param("Y=touch; X=${Y:-ls}; $X m", id="named-default"),
            pytest.param("A=touch; B=$A; C=$B; D=$C; E=$D; $E m", id="chain"),
            pytest.param("A='touch m'; B=$A; C=$B; D=$C; E=$D; eval \"$E\"", id="chain-eval"),
            pytest.param("Y=touch; X=$Y; Y=ls; $X m", id="named-then-changed"),
            pytest.param("X=tou; X+=ch; $X m", id="added"),
            pytest.param("cat <<E\nx\nE\nX=$Q; X=touch; $X m", id="heredoc"),
            pytest.param("X='; tou'; X+='ch m'; sh -c \"echo $X\"", id="added-shell"),
            pytest.param(
                "for i in 1 2; do eval \"echo $X\"; X='; touch m'; done", id="eval-in-the-text"
            ),
            pytest.param("for i in 1 2; do sh -c \"echo $X\"; X='; touch m'; done", id="shell"),
            pytest.param("X=tou; { X+=ch; }; $X m", id="added-in-a-group"),
            # an unset name in the program word is empty
            pytest.param("tou${Z}ch m", id="unset-name"),
            pytest.param("tou$1ch m", id="unset-positional"),
            pytest.param("X=tou${Z}ch; $X m", id="unset-in-the-value"),
            # after a compound command, and in one
            pytest.param("{ :; }; X=touch; $X m", id="after-a-group"),
            pytest.param("if :; then :; fi; X=touch; $X m", id="after-an-if"),
            pytest.param("case a in a) X=touch;; esac; $X m", id="case-arm"),
            # one the line may give: after `&&` or `||`
            pytest.param("true && X=touch; $X m", id="and"),
            pytest.param("[ -e m ] || X=touch; $X m", id="or"),
            pytest.param("Y=touch; true && X=$Y; $X m", id="and-named"),
            pytest.param("true && export X=touch; $X m", id="and-export"),
            pytest.param("false && X=rm; $X -rf /tmp/x", id="false-and"),
            pytest.param("Y=touch; { X=$Y; $X m; }", id="named-in-a-group"),
            pytest.param("if :; then Y=touch; fi; X=$Y; $X m", id="named-after-an-if"),
            pytest.param("for i in t; do X=${i}ouch; done; $X m", id="loop-variable"),
        ],
    )
    def test_the_value_is_read(self, command: str) -> None:
        decision = UNREAD.decide(command)
        assert decision.verdict == "deny", decision
        assert decision.rule in ("touch *", "rm *"), decision
        _denied(command)

    @pytest.mark.parametrize(
        "command",
        [
            # a loop that joins text to a value spells what no reading shows
            pytest.param("X=; for c in t o u c h; do X=$X$c; done; $X m", id="joined"),
            pytest.param("X=; for c in t o u c h; do X+=$c; done; $X m", id="added"),
            pytest.param(
                "for i in 1 2 3 4 5; do $A m; A=$B; B=$C; C=$D; D=$E; E=touch; done", id="rounds"
            ),
            pytest.param("X=a; " + "X=$X$X; " * 30 + "$X m", id="doubled"),
            pytest.param(
                "{ :; }; " + "; ".join(f"X=v{n}" for n in range(33)) + "; $X m", id="values"
            ),
        ],
    )
    def test_a_value_past_what_it_reads_is_refused(self, command: str) -> None:
        decision = UNREAD.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
        assert "more values than the policy reads" in decision.detail, decision

    @pytest.mark.parametrize(
        "command",
        [
            'CMD=ls; CMD="$CMD -la"; $CMD',
            'CMD=ls; for f in a b; do CMD="$CMD $f"; done; $CMD',
            "D=/opt/x; CC=$D/bin/cc; $CC -c a.c",
            "X=touch; Y=ls; Z=$Y; $Z a",
            'OUT=; for f in a b; do OUT="$OUT$f"; done; echo "$OUT"',
            "if [ -f a ]; then CC=gcc; else CC=clang; fi; $CC -c a.c",
            "gcc$SUFFIX -c a.c",
            "$HOME/bin/tool run",
            "(X=touch); $X m",
            "[ -d x ] && X=ls; $X m",
            "command -v gcc && CC=gcc || CC=clang; $CC -c a.c",
            "{ :; }; (:; X=touch); $X m",
            "X=true; eval 'for i in 1 2; do $X m; done'; X=touch",
            "for i in 1 2; do $X m; done; ls",
            "{ :; }; " + "; ".join(f"X=v{n}" for n in range(32)) + "; $X m",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)

    @pytest.mark.timing
    @pytest.mark.parametrize("later", ["values", "reaches"])
    def test_the_reading_stays_linear(self, later: str) -> None:
        def reads(count: int) -> float:
            walk = _Walk()
            walk.loops = [(1, place) for place in range(count)]
            walk.value_places = {"X": [((1, place), "a") for place in range(count)]}
            walk._unsure = {"X": [(1, place) for place in range(count)]}
            walk.values = {"X": ["a"]}
            runs = []
            for _ in range(3):
                start = time.process_time()
                for place in range(count):
                    if later == "values":
                        walk._unsure_values("X", (1, place), False)
                    else:
                        walk._later_reach((1, place))
                runs.append(time.process_time() - start)
            return min(runs)

        low, high = reads(250), reads(2000)
        assert high < max(low * 16, 0.05), (low, high)


class TestTrapAndAliasTextReadsTheLaterValues:
    """Trap text runs when the shell exits or takes the signal, and alias text where the
    alias is used, both after the assignments that follow them in the line (bash, dash and
    zsh for a trap; dash, zsh and bash with ``expand_aliases`` for an alias)."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("X=true; trap '$X m' EXIT; X=touch", id="exit"),
            pytest.param("X=true; trap '$X m' USR1; X=touch; kill -USR1 $$", id="signal"),
            pytest.param("X=true; trap '${X} m' EXIT\nX=touch", id="braced"),
            pytest.param("X=true; trap 'eval \"$X m\"' EXIT; X=touch", id="eval"),
            pytest.param("X=true; alias a='$X m'; X=touch\na", id="alias"),
            pytest.param("X=true; eval \"trap '\\$X m' EXIT\"; X=touch", id="eval-trap"),
        ],
    )
    def test_the_later_value_is_read(self, command: str) -> None:
        _denied(command)

    @pytest.mark.parametrize(
        "command", ["X=true; trap '$X m' EXIT; X=ls", "trap 'echo done' EXIT; X=touch"]
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


_BARE = "with no command starts a shell that reads stdin"


class TestAnUnclosedExpansionKeepsTheShellOpen:
    """nix-shell's interactive shell reads its ``--command`` line with ``exit`` written
    after it; an expansion the line leaves open takes that ``exit`` into its text, so the
    shell goes on to read stdin (bash 5.3 and 3.2 run the next stdin line)."""

    @pytest.mark.parametrize(
        "text",
        [
            "echo ${x/",
            "echo ${x",
            "echo ${#x",
            "echo ${x:-a b",
            "echo $[x",
            "echo $[x[1]",
            'echo "$y" ${x',
            "echo ${x/a/${y}",
            "echo ${x:-'}'",
            'echo ${x:-"}"',
            "echo ${x:-\\}",
        ],
    )
    def test_it_is_refused(self, text: str) -> None:
        quoted = "'" + text.replace("'", "'\\''") + "'"
        _denied(f"nix-shell --command {quoted}", "unanalyzable", _BARE)

    @pytest.mark.parametrize(
        "text",
        [
            "echo ${x/}",
            "echo ${x:-a}",
            "echo ${x:-'a'}",
            "echo $[1+1]",
            "echo ok # ${x",
            "echo '${x'",
            "echo \\${x",
            'echo "\\${x"',
            "echo a#${x}",
        ],
    )
    def test_a_closed_one_keeps_its_verdict(self, text: str) -> None:
        quoted = "'" + text.replace("'", "'\\''") + "'"
        _allowed(f"nix-shell --command {quoted}")


class TestATabLedDelimiterEndsWhereBashEndsIt:
    """bash (5.3 and 3.2) and zsh end a ``<<-`` body at a line that is the delimiter
    before its tabs are stripped as well as after (bash's ``make_here_document`` checks
    both), so a delimiter that starts with a tab ends at its own line; dash strips first
    and never ends it. nix-shell's line runs in bash."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("nix-shell --command 'cat <<-\"\tEOF\"\nx\n\tEOF'", id="quoted"),
            pytest.param("nix-shell --command 'cat <<-\\\tEOF\nx\n\tEOF'", id="escaped"),
            pytest.param("nix-shell --command 'cat <<-\"\t\"EOF\n\tEOF'", id="part-quoted"),
        ],
    )
    def test_the_line_is_allowed(self, command: str) -> None:
        _allowed(command)

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("nix-shell --command $'cat <<-$\\'\\\\tEOF\\'\\nEOF'", id="never-ends"),
            pytest.param("nix-shell --command $'cat <<-\"\\tEOF\"\\n\\t\\tEOF'", id="two-tabs"),
            pytest.param("cat <<-$'\\tEOF'\n\tEOF\ntouch m", id="command-after"),
            # dash reads this body to the end of the line, which is refused
            pytest.param("cat <<-\"\tEOF\"\nx\n\tEOF\necho 'hi'", id="dash-reads-on"),
        ],
    )
    def test_the_line_is_still_refused(self, command: str) -> None:
        _denied(command)


_RUNS = "a shell runs the input find, xargs or parallel hands it as a command"
_TEXT = "the text a shell runs holds the input find or xargs puts in it"


class TestInputHandedToAShellsParameters:
    """find, xargs and parallel hand their input to a shell as its ``$0``, ``$1`` ... (the
    words after ``-c LINE NAME``, appended or at ``{}``): the line runs it where it reads
    one of them as a program, through ``exec`` or ``.``, or as text it runs (each made a
    marker file under /bin/sh, bash 5.3 and 3.2, dash and zsh 5.9)."""

    @pytest.mark.parametrize(
        ("command", "detail"),
        [
            pytest.param("cat c | xargs sh -c 'eval \"$@\"' sh", _TEXT, id="eval-all"),
            pytest.param("cat c | xargs sh -c '\"$@\"' sh", _RUNS, id="program-all"),
            pytest.param("cat c | xargs -n1 sh -c '$1' sh", _RUNS, id="program-one"),
            pytest.param("cat c | xargs sh -c 'exec -a \"$@\"' sh", _RUNS, id="exec-a"),
            pytest.param("cat c | xargs bash -c 'eval \"$@\"' bash", _TEXT, id="bash"),
            pytest.param("cat c | xargs sh -c 'eval \"$@\"'", _TEXT, id="no-name"),
            pytest.param("cat c | xargs -I{} sh -c 'eval \"$1\"' sh {}", _TEXT, id="replace"),
            pytest.param("cat c | xargs -I{} sh -c '\"$@\"' sh {}", _RUNS, id="replace-all"),
            pytest.param("find . -exec sh -c '\"$@\"' sh {} +", _RUNS, id="find-plus"),
            pytest.param("find . -exec sh -c '$1' sh {} \\;", _RUNS, id="find-one"),
            pytest.param("find . -exec sh -c '. \"$1\"' sh {} \\;", _RUNS, id="source"),
            pytest.param("cat c | xargs sh -c 'shift; eval \"$@\"' sh", _TEXT, id="shift"),
            pytest.param("cat c | xargs -I{} sh -c 'eval \"$0\"' {}", _TEXT, id="zero"),
            pytest.param("cat c | xargs sh -c 'eval \"${10}\"' sh", _TEXT, id="braced"),
            pytest.param("cat c | xargs sh -c 'trap \"$1\" EXIT' sh", _TEXT, id="trap"),
            pytest.param('cat c | xargs sh -c \'X="$1"; eval "$X"\' sh', _TEXT, id="assigned"),
            pytest.param("cat c | xargs sh -c 'X=$1; Y=$X; $Y m' sh", _RUNS, id="chained"),
            pytest.param(
                "cat c | xargs sh -c 'for f in \"$@\"; do $f; done' sh", _RUNS, id="for-in"
            ),
            pytest.param("cat c | xargs sh -c 'command \"$1\" m' sh", _RUNS, id="command"),
            pytest.param("cat c | xargs sh -c 'timeout 5 \"$@\"' sh", _RUNS, id="timeout"),
            pytest.param("cat c | xargs sh -c 'env \"$@\"' sh", _RUNS, id="env"),
            pytest.param("cat c | xargs sh -c 'sudo \"$1\"' sh", _RUNS, id="sudo"),
            pytest.param("cat c | xargs sh -c 'nice -n 5 \"$1\"' sh", _RUNS, id="nice"),
            pytest.param("cat c | xargs sh -c '/usr/bin/time \"$1\"' sh", _RUNS, id="time"),
            pytest.param(
                "cat c | xargs sh -c 'ssh -o ProxyCommand=\"$1\" h' sh", _TEXT, id="ssh-proxy"
            ),
            pytest.param(
                "cat c | xargs sh -c 'git -c core.pager=\"$1\" log' sh", _TEXT, id="git-pager"
            ),
            pytest.param("cat c | xargs sh -c 'if \"$@\"; then :; fi' sh", _RUNS, id="if"),
            pytest.param("cat c | xargs sh -c 'sh -c \"$1\"' sh", _TEXT, id="nested"),
            pytest.param(
                'cat c | xargs sh -c \'echo "$1" | while read l; do eval "$l"; done\' sh',
                _TEXT,
                id="piped",
            ),
            pytest.param(
                "cat c | xargs sh -c 'bash -c '\"'\"'eval \"$1\"'\"'\"' bash \"$1\"' sh",
                _TEXT,
                id="passed-on",
            ),
            pytest.param("cat c | xargs sh -c 'eval '\"'\"'\"$1\"'\"'\"'' sh", _RUNS, id="eval-sq"),
            pytest.param(
                "cat c | xargs sh -c 'trap '\"'\"'$1'\"'\"' EXIT' sh", _RUNS, id="trap-sq"
            ),
            pytest.param("cat c | xargs zsh -c 'eval \"$argv\"' zsh", _TEXT, id="argv"),
            pytest.param("cat c | xargs sh -c 'f=${1%.txt}; $f' sh", _RUNS, id="trimmed"),
            pytest.param(
                "cat c | xargs -I{} sh -c 'shift; eval \"$1\"' sh x {}", _TEXT, id="shift-one"
            ),
            pytest.param("find . -exec sh -c '$2' sh {} +", _RUNS, id="find-plus-two"),
            pytest.param(
                "cat c | xargs -I{} sh -c 'exec -a $1 true' sh {}", _RUNS, id="exec-split"
            ),
            pytest.param(
                "cat c | xargs sh -c 'while getopts c: o; do eval \"$OPTARG\"; done' sh",
                _TEXT,
                id="getopts",
            ),
            pytest.param('cat c | xargs bash -c \'A=("$@"); "${A[@]}"\' bash', _RUNS, id="array"),
            # a here-string hands read or mapfile the input
            pytest.param(
                "cat c | xargs sh -c 'read X <<< \"$1\"; $X' sh", _RUNS, id="read-here-string"
            ),
            pytest.param(
                "cat c | xargs bash -c 'read -r X <<< $1; eval \"$X\"' bash",
                _TEXT,
                id="read-here-string-eval",
            ),
            pytest.param(
                'cat c | xargs bash -c \'read -a A <<< "$1"; "${A[@]}"\' bash',
                _RUNS,
                id="read-array",
            ),
            pytest.param(
                'cat c | xargs bash -c \'mapfile -t A <<< "$1"; eval "${A[0]}"\' bash',
                _TEXT,
                id="mapfile-here-string",
            ),
            pytest.param("ls | parallel sh -c '\"$1\"' sh", _RUNS, id="parallel-shell"),
            pytest.param("ls | parallel 'command {} m'", _RUNS, id="parallel-command"),
            pytest.param("ls | parallel 'exec -a x {}'", _RUNS, id="parallel-exec"),
            pytest.param("ls | parallel 'sudo {}'", _RUNS, id="parallel-sudo"),
            pytest.param("ls | parallel 'timeout 5 {} m'", _RUNS, id="parallel-timeout"),
            pytest.param("ls | parallel '. {}'", _RUNS, id="parallel-source"),
        ],
    )
    def test_the_line_is_refused(self, command: str, detail: str) -> None:
        _denied(command, "unanalyzable", detail)

    def test_a_loop_with_no_words_reads_them(self) -> None:
        # `for f; do` loops over "$@"; with the read check off the refusal is this one
        decision = UNREAD.decide("cat c | xargs sh -c 'for f; do $f; done' sh")
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
        assert _RUNS in decision.detail, decision

    @pytest.mark.parametrize(
        "command",
        [
            "ls | xargs sh -c 'echo \"$@\"' sh",
            "ls | xargs -n1 sh -c 'echo \"$1\"' sh",
            "ls | xargs sh -c 'echo \"$#\"' sh",
            "ls | xargs -I{} sh -c 'echo \"$1\"' sh {}",
            "ls | xargs sh -c 'test -f \"$1\" && echo y' sh",
            "ls | xargs sh -c 'command -v \"$1\"' sh",
            "ls | xargs sh -c 'echo \"${#1}\"' sh",
            "ls | xargs sh -c 'echo $0' fixed",
            'ls | xargs sh -c \'X="$1"; echo "$X"\' sh',
            'ls | xargs sh -c \'for f in "$@"; do test -d "$f" && echo "$f"; done\' sh',
            "ls | xargs sh -c 'case $1 in a) echo a;; esac' sh",
            "ls | xargs sh -c 'eval \"$X\"' sh",
            "ls | xargs bash -c 'A=(\"$@\"); echo hi' bash",
            "ls | xargs sh -c 'while getopts c: o; do echo \"$OPTARG\"; done' sh",
            'ls | xargs bash -c \'read X <<< "$1"; echo "$X"\' bash',
            "ls | parallel 'echo {}'",
            "ls | parallel 'wc -l {}'",
            "find . -name x -exec sh -c 'echo hi' sh {} \\;",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


_MAKE = "it runs make with a variable that holds the input find or xargs puts in it"


class TestMakeReadsTheInputAVariableHolds:
    """GNU Make reads every environment variable and each ``NAME=VALUE`` word as a variable,
    and ``$(shell ...)`` in a value runs where a makefile uses it (GNU Make 3.81 made a
    marker file for each line here). Input a variable holds on a line that runs make is
    refused: before make, in an ``export``, or in a plain assignment the line exports:
    ``export F={}; make`` and ``export F={} G=x; make`` too (1.3.13's pins run ``true``
    instead). Input at a word of make's own is refused
    too (``TestMakeIsHandedNoInput`` in ``test_shell_readings_1_3_14_r1.py``)."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("ls | parallel 'export F={}; make'", id="pinned-export"),
            pytest.param("ls | parallel 'export F={} G=x; make'", id="pinned-export-two"),
            pytest.param("ls | parallel 'CFLAGS={} make'", id="prefix"),
            pytest.param("ls | parallel 'F={}; export F; make'", id="exported-later"),
            pytest.param("ls | parallel 'export F; F={}; make'", id="exported-first"),
            pytest.param("ls | parallel 'set -a; F={}; make'", id="allexport"),
            pytest.param("ls | parallel 'make CFLAGS={}'", id="make-words"),
            pytest.param("ls | parallel 'F={} gmake'", id="gmake"),
            pytest.param("ls | parallel 'F={} nice make'", id="wrapper"),
            pytest.param("ls | parallel 'F={} sh -c make'", id="shell"),
            pytest.param("ls | xargs -I{} env CFLAGS={} make", id="env"),
            pytest.param("ls | xargs -I{} make CFLAGS={}", id="xargs-words"),
            pytest.param("find . -exec env F={} make \\;", id="find-env"),
            pytest.param("find . -exec make F={} \\;", id="find-words"),
            pytest.param("ls | xargs sh -c 'CFLAGS=\"$1\" make' sh", id="parameter"),
            pytest.param(
                "ls | xargs -I{} sh -c 'export F; X=\"$1\"; F=$X; make' sh {}", id="through"
            ),
        ],
    )
    def test_the_line_is_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", _MAKE)

    @pytest.mark.parametrize("make", ["make", "gmake"])
    @pytest.mark.parametrize(
        "template",
        [
            pytest.param("export CFLAGS={{}}; {make}", id="export-named"),
            pytest.param("export F={{}}; exec {make}", id="exec"),
            pytest.param("CFLAGS={{}} {make}", id="prefix"),
            pytest.param("F={{}}; export F; {make}", id="exported-later"),
            pytest.param("CFLAGS={{}}; export CFLAGS; {make}", id="named-exported-later"),
            pytest.param("export F={{}}; command {make}", id="command"),
            pytest.param("export F={{}}; exec env {make}", id="exec-env"),
        ],
    )
    def test_each_way_the_variable_reaches_make_is_refused(self, template: str, make: str) -> None:
        _denied(f"ls | parallel '{template.format(make=make)}'", "unanalyzable", _MAKE)

    @pytest.mark.parametrize("prefix", ["exec", "command", "exec env"])
    def test_a_shell_that_evaluates_the_variable_stays_refused(self, prefix: str) -> None:
        # refused in 1.3.13 already, as evaluating a value the shell gives again
        _denied(f"ls | parallel 'export F={{}}; {prefix} bash -c \"let x=F\"'", "unanalyzable")

    @pytest.mark.parametrize(
        "command",
        [
            "ls | parallel 'export F={}; test F -eq 1'",
            "ls | parallel 'readonly F={}'",
            "ls | parallel 'F={}; make'",
            "ls | parallel 'export F={}; true'",
            "ls | parallel 'export F={}; ./configure'",
            "ls | xargs -I{} sh -c 'F=\"$1\"; make' sh {}",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


class TestALaterCommandAnAliasNamesRunsItsText:
    """sh, dash and bash with ``expand_aliases`` put an alias in for a command word on each
    line read after the alias was defined, so ``alias echo=eval`` on one line makes ``echo
    TEXT`` on the next run TEXT (/bin/sh, bash 3.2 and 5.3, dash; zsh through ``eval``,
    which reads its text when it runs, and zsh's global and suffix aliases the same way).
    The command is read as the alias's text as well."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("alias echo=eval\necho 'touch m'", id="next-line"),
            pytest.param("command alias echo=eval\necho 'touch m'", id="command-alias"),
            pytest.param("\\alias echo=eval\necho 'touch m'", id="escaped"),
            pytest.param("eval 'alias echo=eval'\necho 'touch m'", id="eval-defines"),
            pytest.param("alias echo=eval\neval \"echo 'touch m'\"", id="eval-uses"),
            pytest.param("alias c='command '\nalias echo=eval\nc echo 'touch m'", id="blank"),
            pytest.param("alias a=b\nalias b=eval\na 'touch m'", id="chained"),
            pytest.param("alias x='true; eval'\nx 'touch m'", id="last-command"),
            pytest.param("alias echo=eval\nif true; then echo 'touch m'; fi", id="keyword"),
            pytest.param("alias echo=eval\nX=1 echo 'touch m'", id="prefix"),
            pytest.param("alias echo=eval\ntrue | echo 'touch m'", id="piped"),
            pytest.param("alias echo=eval\nf() { echo 'touch m'; }\nf", id="function-after"),
            pytest.param("alias -g G=eval\ncommand G 'touch m'", id="zsh-global"),
            pytest.param("alias -s x=eval\ntouch\\ m.x", id="zsh-suffix"),
        ],
    )
    def test_the_alias_text_is_read(self, command: str) -> None:
        _denied(command, "touch *")

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("ls | parallel 'alias echo=eval\necho {}'", id="parallel"),
            pytest.param("ls | parallel 'alias e=eval\ne {}'", id="parallel-new-name"),
            pytest.param("ls | parallel 'alias echo=\"eval \"\necho {}'", id="parallel-blank"),
            pytest.param("ls | parallel 'alias -- echo=eval\necho {}'", id="parallel-options"),
            pytest.param(
                "ls | xargs -I{} sh -c 'alias echo=eval\necho \"$1\"' sh {}", id="xargs-replace"
            ),
            pytest.param("ls | xargs sh -c 'alias echo=eval\necho \"$1\"' sh", id="xargs"),
            pytest.param(
                'ls | xargs sh -c \'alias e="command "\nalias echo=eval\ne echo "$@"\' sh',
                id="xargs-blank",
            ),
            pytest.param("find . -exec sh -c 'alias echo=eval\necho \"$1\"' sh {} \\;", id="find"),
        ],
    )
    def test_the_input_the_alias_text_runs_is_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", _TEXT)

    @pytest.mark.parametrize(
        "template",
        [
            pytest.param("alias l=let\nl x={}", id="let"),
            pytest.param("alias r=read\nr {}", id="read"),
            pytest.param('alias x="printf -v"\nx {} y', id="printf"),
        ],
    )
    def test_the_input_the_alias_text_reads_as_a_name_is_refused(self, template: str) -> None:
        detail = "it sets a variable a `$` value names"
        _denied(f"ls | parallel '{template}'", "unanalyzable", detail)

    @pytest.mark.parametrize(
        "template",
        [
            pytest.param("alias t=test\nt -v {}", id="test"),
            pytest.param("alias u=unset\nu {}", id="unset"),
        ],
    )
    def test_the_input_the_alias_text_evaluates_again_is_refused(self, template: str) -> None:
        detail = "it evaluates again a value the shell gives a variable"
        _denied(f"ls | parallel '{template}'", "unanalyzable", detail)

    @pytest.mark.parametrize(
        "command",
        [
            "alias ll='ls -l'\nll",
            "alias echo='echo x'\necho y",
            "alias echo=ls\necho 'touch m'",
            # a function's body is read where it is defined, before the alias
            "f() { echo 'touch m'; }\nalias echo=eval\nf",
            # the loop's body is read once, before the alias is defined
            "for i in 1 2; do echo 'touch m'; alias echo=eval; done",
            "ls | parallel 'alias echo=ls\necho {}'",
            "ls | parallel 'alias ll=\"ls -l\"\nll {}'",
            "ls | xargs sh -c 'alias echo=ls\necho \"$1\"' sh",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


class TestAValueASubshellGivesIsReadInIt:
    """A value a subshell gives counts for the commands in it and in the ones it holds, and
    for none once it has ended. No line here was run in a shell by this work."""

    @pytest.mark.parametrize(
        "command",
        [
            "(X=touch; $X m)",
            "(X=touch && $X m)",
            "(X=touch; ( $X m ))",
            "( X=touch; ( ls ); $X m )",
            "(X=touch; Y=$X; $Y m)",
            "(export X=touch; $X m)",
            "(eval X=touch; $X m)",
            "if ls; then (X=touch; $X m); fi",
            "f() (X=touch; $X m); f",
            "ls | (X=touch; $X m)",
            "(X=touch; $X m) | cat",
            "(case x in a) X=touch; $X m;; esac)",
            "(case x in a) ls;; esac; X=touch; $X m)",
            "(X=touch; case x in a) ls;; esac; $X m)",
            "(X=ls; $X); (X=touch; $X m)",
        ],
    )
    def test_the_value_is_read(self, command: str) -> None:
        assert UNREAD.decide(command).rule == "touch *", UNREAD.decide(command)

    @pytest.mark.parametrize(
        "command",
        [
            "(X=touch); $X m",
            "(X=touch); ($X m)",
            "(X=touch); (X=ls; $X m)",
            "(eval X=touch); $X m",
            "(eval 'ls; X=touch'); $X m",
            "(eval 'ls && X=touch'); $X m",
            "( ( X=touch; ls ); $X m )",
            "f() { (X=touch); $X m; }",
            "(cd d && make)",
            "( X=ls; $X )",
            '(X=a; echo "$X")',
            "(X=touch); " + "; ".join(f"(X=v{index}; $X m)" for index in range(200)),
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        assert UNREAD.decide(command).verdict == "allow", UNREAD.decide(command)


class TestAValueReadFromInputIsFollowedToTheCommand:
    """A value ``read``, ``mapfile`` or ``select`` takes from the line's input is not run as
    a command, by any route the input find, xargs or parallel hands a shell is followed
    through. No line here was run in a shell by this work."""

    @pytest.mark.parametrize(
        "command",
        [
            "echo 'touch m' | { read -r x; set -- $x; \"$@\"; }",
            "echo 'touch m' | { read -r x; set -- $x; $1 m; }",
            "echo touch | { read -r x; sh -c '$1 m' _ \"$x\"; }",
            "echo 'touch m' | { read -r x; sh -c 'eval \"$1\"' _ \"$x\"; }",
            "read -r x < f; : ${y:=$x}; $y m",
            "read -r x < f; n=x; ${!n} m",
            "read -r x < f; $=x",
            "read -r x < f; ${(z)x}",
            "{read,} -r x < f; $x",
            "r=read; $r x < f; $x",
            "alias r=read\nr x < f\n$x",
            "[r]ead x < f; $x",
            "command read x < f; $x",
            "while read -r x; do y=$x; $y; done < cmds",
            "while read -r x; do if ls; then y=$x; fi; $y; done < cmds",
            "while read -r x\ndo y=$x\n$y\ndone < cmds",
            "if ls; then read x; y=$x; $y; fi < f",
            "read x < f; then y=$x; $y",
            "read x < f; a=($x); ${a[0]} m",
            "read x < f; a[0]=$x; ${a[0]} m",
            "read x < f; for y in $x; do $y m; done",
            "read x < f; env $x m",
            'read x < f; sh -c "$x"',
            "read x < f; y=$x sh -c '$y'",
            "read x < f; export x; sh -c '$x'",
            'read x < f; g() { $1; }; g "$x"',
            'read x < f; alias z="$x"\nz',
            'read x < f; trap "$x" EXIT',
            "read x < f; exec $x",
            "echo a | select c in ls touch; do $REPLY m; done",
            "select c in touch ls; do $c m; done",
            'mapfile -t x < f; for y in "${x[@]}"; do $y; done',
            'read x < f; bash <<< "$x"',
            'read x < f; printf -v y %s "$x"; $y',
            "read x < f; declare -n r=x; $r",
            "read x < f; y=${x%z}; $y",
            "echo 'touch m' | { read -r x; set -- $x; $*; }",
            "read x < f; set -- $x; shift; $1",
            'read x < f; run() { "$@"; }; run $x',
            'read x < f; run() { "$@"; }; run eval "$x"',
            'read x < f; run() { eval "$1"; }; run "$x"',
            'read x < f; run() { shift; "$@"; }; run a $x',
            'read x < f; run() { "$@"; }; r=run; $r $x',
            "read x < f; run() { \"$@\"; }; eval 'run $x'",
            'read x < f; run() { "$@"; }; alias r=run\nr $x',
            'read x < f; function run { "$@"; }; run $x',
            'read x < f; run() ( "$@" ); run $x',
            "read x < f; run() { $2; }; run a $x",
            'read x < f; C="eval $x"; $C',
            'read x < f; C="sh -c $x"; $C',
            'read x < f; C="echo $x"; C=$x; $C',
            'read x < f; C="env $x"; $C m',
            'read x < f; e=ev; e+=al; $e "$x"',
            'read x < f; e=al; e=ev; e+=al; $e "$x"',
            "read x < f; y+=$x; $y",
            "read x < f; y=t; y+=$x; $y",
            'read x < f; C="echo $x"; eval "$C"',
            'read x < f; C="echo $x"; sh -c "$C"',
            'read x < f; C="X=1 $x"; $C',
            "echo touch | select c in a; do $REPLY m; done",
            "re[a]d x < f; $x",
            'read x < f; g=r; run() { "$@"; }; ${g}un eval "$x"',
            'read x < f; e=e; e+=v; e+=al; $e "$x"',
            "S=sh; $S -c 'read x; set -- $x; \"$@\"' < f",
            "select c in a; do $REPLY m; done < f",
            'while read x; do a() { $1; }; b() { a "$@"; }; b $x; done < f',
        ],
    )
    def test_the_value_is_not_run(self, command: str) -> None:
        assert UNREAD_ASKS.decide(command).verdict == "deny", UNREAD_ASKS.decide(command)

    @pytest.mark.parametrize(
        "command",
        [
            'while read -r f; do echo "$f"; done',
            'read -r v < VERSION; echo "$v"',
            'sh -c \'echo "$1"\' _ "$x"',
            'read -r x < f; sh -c \'echo "$1"\' _ "$x"',
            'while read -r h; do ssh "$h" uptime; done < hosts',
            'while read -r h; do ssh "$h" "df -h"; done < hosts',
            'while read -r p; do pip install "$p"; done < req.txt',
            'while read -r c; do docker exec "$c" ls; done < cs',
            'C=gcc; C+=" -O2"; while read -r f; do $C "$f"; done < files',
            'while read -r f; do eval "echo $n"; done < files',
            "read -r v < VERSION; make V=$v",
            "read -r v < VERSION; export v; make",
            'read -r v < VERSION; git tag "v$v"; git push origin "v$v"',
            'read -r v < VERSION; set -- a b; echo "$1"',
            'read -r v < VERSION; set -- "$v"; echo "$1"',
            'git diff --name-only | while read -r f; do npx prettier --check "$f"; done',
            'ls | while read -r f; do [ -f "$f" ] && wc -l "$f"; done',
            'while read -r f; do case "$f" in *.py) python3 -m py_compile "$f";; esac; done < l',
            'run() { "$@"; }; while read -r f; do run cat "$f"; done < l',
            'select f in a b; do echo "$f"; break; done',
            'while read -r pid; do kill "$pid"; done < pids',
            'kubectl get pods | while read -r p _; do kubectl logs "$p"; done',
            'while read -r d; do (cd "$d" && make); done < dirs',
            'while read -r t; do timeout 5 pytest "$t"; done < tests',
            'read x < f; C="echo $x"; $C',
            'while read -r f; do C="wc -l $f"; $C; done < l',
            'while read -r f; do CMD="echo $f"; "$CMD"; done < l',
            'C=gcc; C+=" -O2"; while read -r f; do $C -c "$f"; done < l',
            'C=${CC:-gcc}; while read -r f; do $C -c "$f"; done < l',
            'run() { echo "+ $*"; "$@"; }; while read -r f; do run cat "$f"; done < l',
            'log() { echo "$1"; }; while read -r f; do log "$f"; done < l',
            'log() { echo "$1"; }\nwhile read -r f; do\n  log "x $f"\n  cp "$f" out/\ndone < l',
            'usage() { echo hi; }; read -r v < VERSION; usage; echo "$v"',
            "while read -r d; do X=$d; make; done < l",
            "while read -r d; do X=$d make; done < l",
            "while read -r d; do DIR=$d npm test; done < l",
            'read -r v < VERSION; set -- "$v"; cp "$1" out',
            'echo a | select c in a; do echo "$REPLY"; done',
            'PM=npm; while read -r p; do $PM install "$p"; done < l',
            'for t in lint test; do while read -r p; do npm run $t -- "$p"; done < l; done',
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        assert UNREAD_ASKS.decide(command).verdict == "ask", UNREAD_ASKS.decide(command)

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "shape",
        [
            lambda n: "read x < f; " + "; ".join(f'y{i}=$x; echo "$y{i}"' for i in range(n)),
            lambda n: "read x < f; y0=$x; " + "; ".join(f"y{i + 1}=$y{i}" for i in range(n)),
            lambda n: 'run() { "$@"; }; read x < f; ' + "; ".join(['run cat "$x"'] * n),
            lambda n: 'read x < f; C="ls $x"; ' + "; ".join(["$C"] * n),
        ],
        ids=["names", "chain", "calls", "held"],
    )
    def test_the_reading_stays_linear(self, shape: Callable[[int], str]) -> None:
        times = []
        for size in (60, 240):
            line = shape(size)
            assert UNREAD_ASKS.decide(line).verdict == "ask"
            times.append(_best(lambda line=line: UNREAD_ASKS.decide(line)))
        assert times[1] < 12 * max(times[0], 0.02), times

    def test_an_argv_is_read_as_the_line_it_runs(self) -> None:
        line = 'read x < f; set -- $x; "$@"'
        assert UNREAD_ASKS.decide(["sh", "-c", line]).verdict == "deny"
        line = 'read x < f; set -- $x; echo "$@"'
        assert UNREAD_ASKS.decide(["sh", "-c", line]).verdict == "ask"


class TestAnUnsetNeighbourDoesNotHideAValue:
    """An expansion the line does not set reads as empty, or as the word it defaults to,
    beside the values the line does give. No line here was run in a shell by this work."""

    @pytest.mark.parametrize(
        "command",
        [
            "X=touch; $X$Z m",
            "X=touch; $Z$X m",
            "X=touch; ${X}${Z} m",
            'X=touch; "$X$Z" m',
            "X=touch; $X$1 m",
            "X=touch; $X$@ m",
            "X=touch; $X${Z%y} m",
            "X=touch; $X${Z:-} m",
            "X=tou; $X${Z}ch m",
            "X=tou; Y=ch; $X$Z$Y m",
            "X='touch m'; $X$Z",
            "X=/usr/bin/touch; $X$Z m",
            "D=/usr/bin; $D/touch$Z m",
            "X=touch; Y=$X$Z; $Y m",
            "X=touch; env $X$Z m",
            "X=touch; command $X$Z m",
            'X=touch; sh -c "$X$Z m"',
            'X=touch; eval "$X$Z m"',
            "if ls; then X=touch; fi; $X$Z m",
            "(X=touch; $X$Z m)",
            "for X in touch; do $X$Z m; done",
            "ls && X=touch; $X$Z m",
            "X=touch; for i in 1; do $X$Z m; done",
            "X=touch; $X$(true) m",
            "tou${Z}ch m",
            'tou"$Z"ch m',
            "tou$1ch m",
            "tou${Z:-ch} m",
            "tou${Z-ch} m",
            "${Z:-touch} m",
            "${Z-touch} m",
            "$Z${Y:-touch} m",
            'X=touch; $X"$Z" m',
            "X=sh; echo 'touch m' | $X$Z",
            "X=touch; $'\\x24X'$Z m",
            "a[0]=touch; ${a[0]}$Z m",
            "X='tou?h'; $X$Z m",
            'tou\'x\'$Z"ch" m; tou"$Z"ch m',
        ],
    )
    def test_the_program_is_read(self, command: str) -> None:
        assert UNREAD_ASKS.decide(command).verdict == "deny", UNREAD_ASKS.decide(command)

    @pytest.mark.parametrize(
        "command",
        [
            "X=ls; $X$Z",
            "CC=gcc; $CROSS_COMPILE$CC -c x.c",
            "CC=gcc; ${CROSS_COMPILE}${CC} -c x.c -o x.o",
            "B=build; $HOME/$B/run",
            "P=python; $P$VER -m pytest",
            "$PREFIX/bin/ls",
            "N=touch; echo $N$Z",
            "N=touch; $HOME/$N$Z",
            "V=1; ./tool-$V$ARCH --help",
            "X=make; $X$Z test",
            "${CC:-gcc} -c x.c",
            "${PYTHON:-python3} -m pytest",
            "${EDITOR:-vi} README.md",
            "${MAKE:-make} test",
            "$HOME/.local/bin/${TOOL:-ruff} check .",
            "${SUDO:-} ls",
            "${DOCKER:-docker} build .",
            "${VENV:-.venv}/bin/pytest -q",
            "A=1; $A$B$C$D$E$F x",
            "${RUNNER:-npx} prettier --check .",
            "$HOME/bin/touch$Z m",
            "X=touch; $HOME/$X$Z m",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        assert UNREAD_ASKS.decide(command).verdict == "ask", UNREAD_ASKS.decide(command)

    def test_more_readings_than_the_cap_are_refused(self) -> None:
        line = "X=a; Y=b; " + "; ".join(f"ls && X=v{i}; ls && Y=w{i}" for i in range(9))
        assert UNREAD_ASKS.decide(f"{line}; $X$Y$Z m").rule == "unanalyzable"


class TestTheOtherWaysALineGivesAValueAreRead:
    """A default that assigns, a program the shell spells, a trap, a loop inside a loop, a
    function's body and words however it is written, and an alias named by a brace list. No
    line here was run in a shell by this work."""

    @pytest.mark.parametrize(
        "command",
        [
            ": ${X:=touch}; $X m",
            ": ${X=touch}; $X m",
            ': "${X:=touch}"; $X m',
            "echo ${X:=touch}; $X m",
            "e=export; $e X=touch; $X m",
            "e=declare; $e X=touch; $X m",
            "e=eval; $e X=touch; $X m",
            "trap '$X m' DEBUG; X=touch; ls",
            "X=ls; trap '$X m' DEBUG; X=touch; ls",
            "trap 'X=touch' DEBUG; $X m",
            "for A in tou; do for B in ch; do $A$B m; done; done",
            "for A in tou x; do for B in ch y; do $A$B m; done; done",
            "function f { X=touch; }; f; $X m",
            "function f { $X m; }; X=touch; f",
            'function f { "$@"; }; f touch m',
            "function f { $1 m; }; f touch",
            "f() ( $X m ); X=touch; f",
            'f() ( "$@" ); f touch m',
            "f() ( $1 m ); f touch",
            "V='alias e=touch'; eval \"$V\"\ne m",
            "eval 'alias e=touch'\ne m",
            "alias {e,g}=touch\ne m",
            "alias {e,g}=touch\ng m",
            "alias {e=touch,g=ls}\ne m",
            "trap 'X=touch' DEBUG; :; $X m",
            "X=ls; function f { $X m; }; X=touch; f",
            "X=ls; f() ( $X m ); X=touch; f",
            "if ls; then for X in touch; do $X m; done; fi",
            "{ for X in touch; do $X m; done; }",
            "set -- touch; $1 m",
            "set -- m touch; ${2} m",
            "local X=touch; $X m",
            "alias e=export\ne X=touch\n$X m",
            "function f { $1 m; }; X=1 f touch",
            "{export,} X=touch; $X m",
        ],
    )
    def test_the_value_is_read(self, command: str) -> None:
        assert UNREAD.decide(command).rule == "touch *", UNREAD.decide(command)

    @pytest.mark.parametrize(
        "command",
        [
            "alias n='echo {1..300}'\nn",
            ": ${X:=ls}; $X",
            "local X=ls; $X",
            ': "${CC:=gcc}"; $CC -c x.c',
            ': "${OUT:=touch}"; echo $OUT',
            ": ${PORT:=8080}; ./serve --port $PORT",
            "e=export; $e X=touch; echo $X",
            "M=make; $M CC=gcc; ls",
            "for a in 1 2; do for b in x y; do echo $a$b; done; done",
            "for t in py311 py312; do for m in unit it; do tox -e $t-$m; done; done",
            "function f { echo hi; }; f",
            'function f { ls "$1"; }; f src',
            "function build { $CC -c x.c; }; CC=gcc; build",
            'f() ( cd "$1" && make ); f sub',
            'f() ( cd "$1"; ls ); f touch',
            "function f { $1 --help; }; f npm",
            "trap 'X=1' DEBUG; ls",
            "alias {ll,la}=ls\nll",
            "alias ll='ls {a,b}'\nll",
            "set -- a b; echo $1",
            "set -- ls; $1 src",
            'arr=(a b); for x in "${arr[@]}"; do echo "$x"; done',
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        assert UNREAD.decide(command).verdict == "allow", UNREAD.decide(command)

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "shape",
        [
            lambda n: "; ".join(f": ${{X{i}:=ls}}; $X{i}" for i in range(n)),
            lambda n: "function f { $1 a; }; " + "; ".join(f"f ls{i}" for i in range(n)),
            lambda n: "; ".join(f"function f{i} {{ $X; }}; X=v{i % 9}" for i in range(n)),
        ],
        ids=["defaults", "calls", "bodies"],
    )
    def test_the_reading_stays_linear(self, shape: Callable[[int], str]) -> None:
        times = []
        for size in (60, 240):
            line = shape(size)
            assert UNREAD.decide(line).verdict == "allow"
            times.append(_best(lambda line=line: UNREAD.decide(line)))
        assert times[1] < 12 * max(times[0], 0.02), times


class TestTextAnArrayHoldsIsRead:
    """Text the line puts in an array by any assignment meets the rules where it is a program
    or text a shell reads, as bash counts elements (from 0) and as zsh does (from 1)."""

    @pytest.mark.parametrize(
        "command",
        [
            "a[0]='touch m'; eval \"${a[0]}\"",
            "a[1]='touch m'; eval \"${a[1]}\"",
            "a[1]='touch m'; eval \"$a[1]\"",
            "a[0]+='touch m'; eval \"${a[0]}\"",
            "a[0]=tou; a[0]+='ch m'; eval \"${a[0]}\"",
            "a[${#a[@]}]='touch m'; eval \"${a[0]}\"",
            "a[0]=x; a[1]='touch m'; eval \"${a[-1]}\"",
            "declare 'a[0]=touch m'; eval \"${a[0]}\"",
            "printf -v 'a[0]' 'touch m'; eval \"${a[0]}\"",
            "printf -v 'a[0]' '%s m' touch; ${a[0]} m",
            "set -A a 'touch m'; eval \"$a[1]\"",
            "set -A a -- 'touch m'; eval \"${a[@]}\"",
            "a[1]=touch; ${a[1]} m",
            "a[0]=touch; $a m",
            'a[0]=touch; a[1]=m; "${a[@]}"',
            "a[0]=to; a[1]=uch; ${a[0]}${a[1]} m",
            "a[0]=/usr/bin/tou?h; ${a[0]} m",
            "a[0]=touch; env ${a[0]} m",
            "set -A a touch; $a m",
            "set -A a -- touch; $a m",
            "set -A -- a touch; $a m",
            "set -A a x 'touch m'; eval \"$a[2]\"",
            "a[0]='touch m'; [ -d x ] && a[0]=ls; eval \"${a[0]}\"",
            'a[0]=\'touch m\'; for c in "${a[@]}"; do eval "$c"; done',
            'a=(touch ls); for c in "${a[@]}"; do $c m; done',
            'a[0]=\'touch m\'; x="${a[0]}"; eval "$x"',
            "a[1]=touch; x=${a[1]}; $x m",
            "a=(touch); x=${a[0]}; $x m",
            "a[1]=touch; x=${a[1]}; y=$x; x=ls; $y m",
            "a[0]='touch m'; sh -c \"${a[0]}\"",
            "a[0]=-c; a[1]='touch m'; sh \"${a[@]}\"",
            "a[0]='touch m'; su -c \"${a[0]}\"",
            "a[0]='touch m'; watch \"${a[0]}\"",
            "a[0]='touch m'; alias x=\"${a[0]}\"\nx",
        ],
    )
    def test_the_text_is_read(self, command: str) -> None:
        decision = NO_WRITES.decide(command)
        assert decision.verdict == "deny", decision
        assert decision.rule in ("touch *", "script (unread file)"), decision

    @pytest.mark.parametrize(
        "command",
        [
            'a[0]=f; a[1]=touch; a[2]=m; flock "${a[@]}"',
            "a[0]=sh; a[1]=-c; a[2]='ls; touch m'; \"${a[@]}\"",
        ],
    )
    def test_each_element_is_a_word_of_its_own(self, command: str) -> None:
        assert NO_WRITES.decide(command).rule == "touch *", NO_WRITES.decide(command)

    @pytest.mark.parametrize("program", ["$a", "${a[0]}", '"${a[@]}"'])
    def test_an_array_assigned_whole_is_a_program_without_write_rules(self, program: str) -> None:
        assert NO_WRITES.decide(f"a=(touch); {program} m").rule == "touch *"

    @pytest.mark.parametrize(
        "command",
        [
            'sh -c "$x"',
            'sh -c "$x; ls"',
            'ksh93 -c "$x"',
            'env sh -c "$x"',
            'su -c "$x"',
            'runuser -u app -- sh -c "$x"',
            'sg grp -c "$x"',
            'script -qc "$x" /dev/null',
            'flock f -c "$x"',
            'watch "$x"',
            'parallel "$x" ::: a',
        ],
    )
    def test_text_a_value_gives_is_read_as_a_line(self, command: str) -> None:
        for given in ("x='echo id | sh'; ", "x[0]='echo id | sh'; "):
            decision = NO_WRITES.decide(given + command)
            assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
            assert _STDIN in decision.detail

    @pytest.mark.parametrize(
        "command",
        [
            'files=(a b); for f in "${files[@]}"; do echo "$f"; done',
            'args=(-l -a); ls "${args[@]}"',
            'a[0]=x; echo "${a[0]}"',
            "a[0]='touch m'; echo \"${a[0]}\"",
            'a[0]=git; a[1]=status; "${a[@]}"',
            "a[0]=touch; x=${a[0]}; x=ls; $x m",
            'x=ls; su -c "$x"',
            "; ".join(f"a[{index}]=v{index}" for index in range(40)) + "; ls",
            "; ".join(['eval "${a[0]}"'] * 40),
            "; ".join(f"o+=(--f{index} v)" for index in range(60)) + '; sh -c "$x" "${o[@]}"',
            "f=(" + " ".join(f"f{i}.py" for i in range(200)) + ')\nfor x in "${f[@]}"; '
            'do eval "echo $x"; done',
            "a[0]=x; " + "; ".join(f"a[{i}]=w{i}" for i in range(300)) + '; sh -c ls "${a[i]}"',
        ],
    )
    def test_ordinary_arrays_keep_their_verdict(self, command: str) -> None:
        assert UNREAD.decide(command).verdict == "allow", UNREAD.decide(command)

    def test_more_text_than_it_reads_is_refused(self) -> None:
        many = "; ".join(f"a[{index}]=w{index}" for index in range(300))
        for command in ('eval "${a[@]:0:1}"', 'bash -c -o pipefail "${a[@]:0:1}"', "${a[@]:0:1} m"):
            _denied(f"{many}; {command}", "unanalyzable", "more values than")

    def test_a_long_array_expanded_many_times_stays_linear(self) -> None:
        line = "; ".join([*(f"a[{i}]=ls" for i in range(800)), *["${a[@]} x"] * 800])
        _denied(line, "unanalyzable", "more values than")


class TestAReadAfterAConditionTakesNoPipe:
    """A pipe elsewhere on the line does not feed a ``read`` after ``&&`` or ``||``."""

    @pytest.mark.parametrize(
        "command",
        [
            "cp x y || read X; $X; ls | grep x",
            "cp x y && read X; $X; ls | grep x",
            "ls | grep x && read X; $X",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        assert UNREAD.decide(command).verdict == "allow"

    @pytest.mark.parametrize(
        "command",
        [
            "echo touch | (ls && read X; $X)",
            "echo touch | { ls && read X; $X; }",
            "f() { ls && read X; $X; }; echo touch | f",
            "ls && echo touch | read X; $X",
            "ls && read X < f; $X",
            "ls && read X <<< touch; $X",
            "ls && read X <<EOF\ntouch\nEOF\n$X",
            "echo touch | sh -c 'ls && read X; $X'",
            "echo touch | while ls && read X; do $X; done",
        ],
    )
    def test_a_read_the_line_feeds_is_refused(self, command: str) -> None:
        assert UNREAD.decide(command).verdict == "deny"


class TestAProgramInAnotherLetterCaseOrByAClimbIsRead:
    """A program word in capitals, which macOS's and Windows' file systems read as the same
    file, and a relative path that climbs to a system directory (bash 5.3 and 3.2, dash, zsh
    and sh made the marker file for ``TOUCH``, ``/usr/bin/TOUCH`` and the climb)."""

    @pytest.mark.parametrize(
        "command",
        [
            "TOUCH m",
            "Touch m",
            "/usr/bin/TOUCH m",
            "/USR/BIN/touch m",
            "env TOUCH m",
            "ls && TOUCH m",
            "X=TOUCH; $X m",
            "=TOUCH m",
            "strace TOUCH m",
            "BASH -c 'touch m'",
            "EVAL 'touch m'",
            "../../../../usr/bin/touch m",
            "x/../../../usr/bin/touch m",
            "~/../../usr/bin/touch m",
            "env ../../../usr/bin/touch m",
            "../../../usr/bin/tou?h m",
            "../../../USR/bin/TOUCH m",
            "unknown-runner ../../../usr/bin/tou?h m",
        ],
    )
    def test_the_program_is_read(self, command: str) -> None:
        decision = UNREAD.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "touch *"), decision

    @pytest.mark.parametrize(
        ("rule", "command"),
        [
            ("MyTool *", "mytool x"),
            ("MyTool *", "MYTOOL x"),
            ("MyTool *", "strace mytool x"),
            ("RM* *", "rmx a"),
            ("/opt/Bin/tool *", "/opt/bin/TOOL x"),
        ],
    )
    def test_a_rule_in_capitals_meets_every_case(self, rule: str, command: str) -> None:
        denied = ShellCommandPolicy(default="allow", deny=(rule,), read_deny=())
        assert denied.decide(command).rule == rule
        asked = ShellCommandPolicy(default="allow", ask=(rule,), read_deny=())
        assert asked.decide(command).verdict == "ask"

    def test_a_rule_in_capitals_keeps_its_own_verdict(self) -> None:
        policy = ShellCommandPolicy(default="allow", ask=("MyTool *", "MYTOOL *"), read_deny=())
        assert policy.decide("MyTool x; mytool x; MYTOOL x").verdict == "ask"

    @pytest.mark.parametrize("command", ["echo 'touch m' | SH", "X=SH; echo a | $X"])
    def test_a_shell_in_capitals_reads_its_stdin(self, command: str) -> None:
        _denied(command, "unanalyzable", _STDIN)

    def test_a_path_rule_does_not_meet_the_bare_name(self) -> None:
        policy = ShellCommandPolicy(default="allow", deny=("/opt/bin/tool *",), read_deny=())
        assert policy.decide("TOOL x").verdict == policy.decide("tool x").verdict == "allow"

    def test_an_allow_rule_meets_only_its_own_case(self) -> None:
        policy = ShellCommandPolicy(default="deny", allow=("rscript *", "Rscript *", "ls *"))
        assert policy.decide("LS x").verdict == "deny"
        assert policy.decide("../../../bin/ls x").verdict == "deny"
        assert policy.decide("RSCRIPT x").verdict == "deny"
        only = ShellCommandPolicy(default="deny", allow=("Rscript *",))
        assert only.decide("Rscript a.R").verdict == "allow"
        assert only.decide("rscript a.R").verdict == "deny"

    @pytest.mark.parametrize(
        "command",
        [
            "Rscript a.R",
            "R -e 1",
            "Makefile",
            "echo TOUCH m",
            "../bin/tool x",
            "../src/touchy m",
            "x=touch; $X m",
            "strace " + " ".join(f"A{index}" for index in range(300)),
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        assert UNREAD.decide(command).verdict == "allow"


class TestAnAliasTheShellSpellsIsRead:
    """An alias whose command, name's value or text the shell spells when it runs the line
    (sh, dash and zsh made the marker file for the value, brace and glob forms)."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("a=alias; $a x=touch\nx m", id="program-value"),
            pytest.param("A=touch; alias x=$A\nx m", id="value"),
            pytest.param("A=touch; alias x=$A; A=ls\nx m", id="value-then-changed"),
            pytest.param("alias x='$T'\nT=touch\nx m", id="text-value"),
            pytest.param("alias x='$T'\nT='/usr/bin/tou?h'\nx m", id="text-value-glob"),
            pytest.param("alias x='eval $A'\nA='touch m'\nx", id="text-eval"),
            pytest.param("alias x=eval\nA='; tou'; A+='ch m'\nx \"echo $A\"", id="eval-of-a-value"),
            pytest.param("alias x='$T'\nB=touch; T=$B\nx m", id="text-value-given-on"),
            pytest.param("alias x='{touch,}'\nx m", id="text-brace"),
            pytest.param("alias x='/usr/bin/tou?h'\nx m", id="text-glob"),
            pytest.param("alias ls==touch\nls m", id="text-zsh"),
            pytest.param("{alias,} ls=touch\nls m", id="brace"),
            pytest.param("[a]lias ls=touch\nls m", id="glob"),
            pytest.param("[e]val 'alias ls=touch'\nls m", id="glob-eval"),
            pytest.param("{eval,} 'alias ls=touch'\nls m", id="brace-eval"),
            pytest.param("e=eval; $e 'alias x=touch'\nx m", id="value-eval"),
            pytest.param("A='alias x=touch'; $A\nx m", id="value-command"),
            pytest.param("A='eval alias'; $A x=touch\nx m", id="value-eval-command"),
        ],
    )
    def test_the_alias_is_read(self, command: str) -> None:
        decision = UNREAD.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "touch *"), decision

    @pytest.mark.parametrize(
        "command",
        [
            "alias ll='ls -la'\nll",
            "alias gs='git status'\ngs",
            "alias g='git $OPTS'\ng status",
            "CC=gcc; $CC FOO=touch\nls m",
            "FOO=bar; $CMD FOO=baz\nls",
            "$MAKE CC=gcc",
            "$W 'alias (' x",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        assert UNREAD.decide(command).verdict == "allow"


class TestStringsAProfilesPlusTurnsOnAreRead:
    """parallel reads ``~/.parallel/config`` and ``$PARALLEL`` before the line's options,
    so a ``--plus`` there makes ``{:-y}``, ``{%y}``, ``{+.}`` and the rest put the input
    in, which the line does not show. Where one sits in a quoted word of parallel's line
    the input would land in shell text, so the line is refused, as ``"{}"`` is; under
    ``-q``, which quotes each word whole, the strings are read as ``--plus`` reads them.
    Elsewhere they stay unread, as 1.3.13 pins (``parallel sh -c {+/} ::: a/b``). GNU
    parallel is not installed on the box these were written on: the readings follow
    parallel(1) ("--plus", "Profile files") and 1.3.13's reading of ``--plus``."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("ls | parallel \"sh -c 'x {:-y}'\"", id="single-quoted"),
            pytest.param("ls | parallel 'sh -c \"{%y}\"'", id="double-quoted"),
            pytest.param("ls | parallel 'echo \"{+.}\"'", id="echo-quoted"),
            pytest.param("ls | parallel 'echo \"{,x}\"'", id="lower-case"),
            pytest.param("parallel \"sh -c 'x {%y}'\" ::: a", id="literal-quoted"),
        ],
    )
    def test_a_string_in_a_quoted_word_is_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", "the text a shell runs holds the input")

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("ls | parallel -q sh -c 'x {:-y}'", id="input"),
            pytest.param("parallel -q sh -c 'x {:-y}' ::: a", id="literal"),
            pytest.param("parallel -q sh -c {+/} ::: a/b", id="literal-plus"),
        ],
    )
    def test_a_string_under_quote_is_read(self, command: str) -> None:
        _denied(command, "unanalyzable", "the line its shell runs holds the input")

    @pytest.mark.parametrize(
        "command",
        [
            # the outer shell's quotes go: parallel runs `sh -c x {:-y}`, the input $0
            "ls | parallel sh -c 'x {:-y}'",
            "ls | parallel echo {:-y}",
            "ls | parallel 'echo {+.}'",
            "ls | parallel 'echo a{,.bak}'",
            "ls | parallel 'echo {%jq:.a%}'",
            "ls | parallel 'echo \"{##}\"'",
            "ls | parallel -q echo 'a {:-y}'",
            "parallel 'echo {:-y}' ::: a",
            "ls | parallel 'awk \"{print}\" {}'",
            "ls | parallel 'echo \"{print}\"'",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


_EXPRESSION = "evaluates a Nix expression the line gives"
_PACKAGE = "evaluates a package that is no attribute path"
_ARG = "evaluates an --arg value that may run code"


class TestNixCodeTheLineGivesIsRefused:
    """nix-shell's ``-E`` / ``--expr`` read its operands as Nix expressions, and the new
    CLI's ``--expr`` takes one; nix-shell runs the derivation's ``shellHook`` before its
    ``--run`` or ``--command`` line (nix-shell(1), Nix 2.35.6; nix-build.cc writes ``runHook
    shellHook`` into the rc file ahead of the command). ``-p`` pastes each operand as it is
    into the expression it evaluates (nix-build.cc: ``joined << '(' << i << ") "``), and
    ``--arg``'s value is a Nix expression. Nix is not installed on the box these were
    written on: the readings follow the manual and the source."""

    @pytest.mark.parametrize(
        ("command", "detail"),
        [
            pytest.param(
                "nix-shell -E 'with import <nixpkgs> {}; mkShell { shellHook = \"touch m\"; }'"
                " --run true",
                _EXPRESSION,
                id="nix-shell-expr",
            ),
            pytest.param("nix-shell --expr x --run true", _EXPRESSION, id="nix-shell-long"),
            pytest.param("nix-shell -Ep x --run true", _EXPRESSION, id="nix-shell-compound"),
            pytest.param("nix develop --expr '{}' -c true", _EXPRESSION, id="develop"),
            pytest.param("nix shell --expr x -c true", _EXPRESSION, id="shell"),
            pytest.param("nix run --expr x", _EXPRESSION, id="run"),
            pytest.param(
                "nix-shell -p 'hello) ]; shellHook = \"touch m\"; x = [ (hello' --run true",
                _PACKAGE,
                id="package-code",
            ),
            pytest.param("nix-shell --packages 'a; b' --run true", _PACKAGE, id="packages"),
            pytest.param(
                "nix-shell -p 'python3.withPackages (ps: [ps.requests (f x)])' --run true",
                _PACKAGE,
                id="package-call",
            ),
            pytest.param("nix-shell hello -p 'a b' --run true", _PACKAGE, id="operand-first"),
            pytest.param("nix-shell --arg pkgs 'import ./x.nix' --run true", _ARG, id="import"),
            pytest.param("nix-shell --arg x '\"${y}\"' --run true", _ARG, id="interpolated"),
            pytest.param("nix-shell --arg x 'rec { a = 1; }' --run true", _ARG, id="set"),
            pytest.param("nix develop --arg x 'y z' -c true", _ARG, id="develop-arg"),
            pytest.param("nix --arg x 'y z' develop -c true", _ARG, id="global-arg"),
            pytest.param("nix-shell --arg src './${x}' --run true", _ARG, id="path-interpolated"),
            pytest.param("sudo nix-shell -E x --run true", _EXPRESSION, id="sudo"),
            pytest.param("bash -c 'nix-shell -E x --run true'", _EXPRESSION, id="shell-text"),
            pytest.param(
                "~/.nix-profile/bin/nix develop --expr x -c true", _EXPRESSION, id="profile-path"
            ),
            pytest.param('nix-shell -p "$pkg" --run true', _PACKAGE, id="package-value"),
            # an option no table knows is read as taking no word and as taking one
            pytest.param("nix-shell --foo 'a b' -p --run true", _PACKAGE, id="unknown-option"),
        ],
    )
    def test_the_line_is_refused(self, command: str, detail: str) -> None:
        _denied(command, "unanalyzable", detail)

    @pytest.mark.parametrize(
        ("command", "detail"),
        [
            pytest.param("ls | xargs nix-shell -p --run true", _PACKAGE, id="xargs-packages"),
            pytest.param("ls | xargs -I{} nix-shell -p {} --run true", _PACKAGE, id="replace"),
            pytest.param("find . -exec nix-shell -p {} --run true \\;", _PACKAGE, id="find"),
            pytest.param("ls | parallel nix-shell -p {} --run true", _PACKAGE, id="parallel"),
            pytest.param("ls | xargs nix-shell --run true --arg x", _ARG, id="xargs-arg"),
            # xargs may hand the name and the value
            pytest.param("ls | xargs nix-shell --run true --arg", _ARG, id="xargs-pair"),
            pytest.param("ls | xargs -n1 nix-shell --run true --arg x", _ARG, id="one-word"),
            pytest.param("ls | xargs nice nix-shell -p --run true", _PACKAGE, id="wrapped"),
            pytest.param("ls | xargs env A=1 nix-shell -p --run true", _PACKAGE, id="env"),
            pytest.param("ls | parallel nix-shell -p --run true", _PACKAGE, id="parallel-end"),
            pytest.param(
                "ls | xargs -I{} nix develop --expr {} -c true", _EXPRESSION, id="xargs-expr"
            ),
        ],
    )
    def test_the_input_given_as_nix_code_is_refused(self, command: str, detail: str) -> None:
        _denied(command, "unanalyzable", detail)

    @pytest.mark.parametrize(
        "command",
        [
            "nix-shell -p hello --run true",
            "nix-shell -p python3Packages.requests --run true",
            "nix-shell --arg pkgs 'import <nixpkgs> {}' --run make",
            "nix-shell --argstr x 'a b' --run true",
            "nix-shell --arg x 1 --run true",
            "nix-shell --arg x true --run true",
            "nix-shell --arg x '\"s\"' --run true",
            "nix-shell --arg src ./. --run true",
            "nix-shell --arg x pkgs.hello --run true",
            # an option's value is no package
            "nix-shell -I 'a b' -p hello --run true",
            "nix-shell --arg src /a/b --run true",
            # the new CLI's shell and develop take no -p
            "nix shell -p 'a b' -c true",
            # the words after develop's -c are the command's
            "nix develop -c ./run --expr x",
            # --pure takes no word: the next is --run's
            "nix-shell -p hello --pure --run 'make check'",
            # a file is read as a script is: it is not on the line
            "nix-shell shell.nix --run true",
            "nix develop .#ci -c make",
            "ls | xargs nix-shell --run true",
            "ls | xargs nix-shell shell.nix --run true",
            "ls | xargs -I{} nix-shell -p hello --argstr x {} --run true",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


class TestACommandWordTheShellExpandsIsReadAsEachProgram:
    """bash and zsh make a brace word their expansions before they run it, and a glob may
    name any file in the directory it reads: a command word of either kind is read as
    each program it may be, and the line refused when any reading is (bash 3.2 and 5.3 ran
    each of these; zsh the inner-brace and glob ones, dash the glob ones). Words after the
    command word keep their 1.2.0 reading."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("{touch,} m", id="empty-alternative"),
            pytest.param("{touch,m2}", id="operand-alternative"),
            pytest.param("t{ouch,} m4", id="inside"),
            pytest.param("/usr/bin/{touch,} m5", id="path"),
            pytest.param("{touch,-m} m7", id="option-alternative"),
            pytest.param("{,} touch m", id="no-word"),
            pytest.param("{tou?h,} m", id="glob-alternative"),
            pytest.param("/usr/bin/tou?h m6", id="glob-path"),
            pytest.param("tou[c]h m", id="bracket"),
            pytest.param("[t]ouch m", id="bracket-first"),
            pytest.param("/usr/*/touch m", id="glob-directory"),
            pytest.param("x=1 {touch,} m", id="assignment"),
            pytest.param("if true; then {touch,} m; fi", id="keyword"),
            pytest.param("command {touch,} m", id="builtin-prefix"),
            pytest.param("nice {touch,} m", id="wrapper"),
            pytest.param("env A=1 {touch,} m", id="env-assignment"),
            pytest.param("find . -exec {touch,} m \\;", id="find"),
            pytest.param("(tou[c]h m)", id="subshell"),
            pytest.param("sudo {bash,} -c 'touch m'", id="shell-line"),
        ],
    )
    def test_a_denied_program_is_refused(self, command: str) -> None:
        _denied(command, "touch *")

    @pytest.mark.parametrize(
        ("command", "detail"),
        [
            pytest.param("echo 'touch m' | {bash,}", _STDIN, id="shell"),
            pytest.param("env {bash,}", _STDIN, id="env-shell"),
            pytest.param("echo 'touch m' | [b]ash", _STDIN, id="glob-shell"),
            pytest.param("echo 'touch m' | [s]udo bash", _STDIN, id="glob-wrapper"),
            pytest.param("echo x | [p]ython3", _STDIN, id="glob-python"),
            pytest.param("echo x | pyth?n3.12", _STDIN, id="glob-versioned"),
            # a Python's name is read in either case, and in its other spellings
            pytest.param("echo x | PYTH?N3", _STDIN, id="glob-upper-python"),
            pytest.param("echo x | pyth?n3.1[0-9]", _STDIN, id="glob-version-class"),
            pytest.param("echo x | pyth?n3.13t", _STDIN, id="glob-abi"),
            pytest.param("echo x | pyth?n3-dbg.exe", _STDIN, id="glob-debug-build"),
            pytest.param("echo 'touch m' | b?sh-5.2", _STDIN, id="glob-versioned-shell"),
            pytest.param("echo x | p?rl5.34", _STDIN, id="glob-versioned-perl"),
            pytest.param("echo x | sq*3 x.db", "sqlite3 may read", id="glob-star-run"),
            # under a directory that may be a system one, the file's name is read
            pytest.param("echo 'touch m' | /*/b?sh", _STDIN, id="glob-system-directory"),
            pytest.param("echo 'touch m' | /usr/./b?n/b?sh", _STDIN, id="glob-spelled-directory"),
            # a `..` may follow a symbolic link into one
            pytest.param("echo 'touch m' | /x/../b?sh", _STDIN, id="glob-dot-dot"),
            # under any other, as that path reads (`./x/python3` reads stdin)
            pytest.param("echo x | ./[p]ython3", "./python reads", id="glob-path-python"),
            pytest.param(
                "echo 'touch m' | {source,} /dev/stdin",
                "it runs commands it reads from stdin",
                id="source",
            ),
            pytest.param("{.,} /dev/stdin", "it runs commands it reads from stdin", id="dot"),
            pytest.param("ls | xargs {bash,} -c", "its -c has no command", id="xargs"),
            # what xargs hands the command is read with it, through its wrappers too
            pytest.param(
                "ls | xargs {bash,} -c 'eval \"$1\"' sh", "holds the input", id="xargs-input"
            ),
            pytest.param(
                "ls | xargs env A=1 {bash,} -c 'eval \"$1\"' sh",
                "holds the input",
                id="xargs-wrapped",
            ),
            # each reading reads stdin as its command does
            pytest.param("echo x | {sqlite3,} x.db", "sqlite3 may read", id="fed-brace"),
            pytest.param("echo x | [s]qlite3 x.db", "sqlite3 may read", id="fed-glob"),
            pytest.param(
                "{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n} x",
                "a command word expands to more words than it reads",
                id="many-expansions",
            ),
            pytest.param(
                "; ".join(f"x{i}? y" for i in range(33)),
                "it names more programs by a glob than the check reads",
                id="many-globs",
            ),
            pytest.param(
                "zz" + "?" * 63 + " m",
                "a command word is a glob longer than the check reads",
                id="long-glob",
            ),
        ],
    )
    def test_a_reader_of_stdin_is_refused(self, command: str, detail: str) -> None:
        _denied(command, "unanalyzable", detail)

    @pytest.mark.parametrize(
        "command", ["; ".join(f"x{i}? y" for i in range(32)), "zz" + "?" * 62 + " m"]
    )
    def test_a_line_at_the_limits_is_read(self, command: str) -> None:
        assert ShellCommandPolicy(default="allow").decide(command).verdict == "allow"

    def test_a_builtin_prefix_xargs_runs_is_read_past(self) -> None:
        """xargs runs `command bash -c ...` with its input as the script's `$1`."""
        line = "ls | xargs command {bash,} -c 'eval \"$1\"' sh"
        assert ShellCommandPolicy(default="allow").decide(line).verdict == "deny"

    @pytest.mark.parametrize("line", ["/bin/r? -rf /tmp/x", "{rm,-rf,/tmp/x}"])
    @pytest.mark.parametrize("default", ["allow", "ask"])
    def test_the_lines_1_2_0_allowed_are_refused(self, line: str, default: str) -> None:
        """1.2.0 pinned these as meeting no rule; they meet the default policy's rm rule."""
        policy = shell_command_defaults(default=default)["shell_policy"]
        assert isinstance(policy, ShellCommandPolicy)
        assert policy.decide(line).verdict == "deny"

    @pytest.mark.parametrize(
        "line", ["c[p] a .git/hooks/x", "./c? a .git/hooks/x", "c[p].exe a .git/hooks/x"]
    )
    def test_a_writer_a_glob_may_name_is_read(self, line: str) -> None:
        _denied(line, "redirect .git/hooks/*")

    def test_a_rule_the_glob_may_match_refuses_it(self) -> None:
        _denied("{rm,-f} x", "rm *")
        assert NO_TOUCH.decide("* x").verdict == "deny"
        policy = ShellCommandPolicy(default="allow", deny=("r? *",))
        assert policy.decide("[r]m x").verdict == "deny"
        assert policy.decide("[s]m x").verdict == "allow"
        asking = ShellCommandPolicy(default="allow", ask=("touch *",))
        assert asking.decide("tou[c]h m").verdict == "ask"
        # a rule for a path is met by the whole word
        pathed = ShellCommandPolicy(default="allow", deny=("./deploy.sh *",))
        assert pathed.decide("./deploy.s? x").verdict == "deny"
        assert pathed.decide("./other.s? x").verdict == "allow"

    @pytest.mark.parametrize(
        "command",
        [
            "'{touch,}' m",
            '"{touch,}" m',
            "\\{touch,\\} m",
            "{echo,hi} there",
            "./run-*.sh",
            "{ echo; }",
            "[ -f x ] && echo",
            "[[ -f x ]] && echo",
            "case $x in t*) echo;; [ab]*) echo;; esac",
            # a word after the command word keeps its 1.2.0 reading
            "echo {rm,x}",
            "l[s] -la",
            "{ls,-la}",
            "[b]ash -c 'echo hi'",
            "builtin {echo,} x",
            "{sqlite3,} x.db",
            "[s]qlite3 x.db",
            # bash runs `cat bash`: the expansions are words of one command
            "echo 'touch m' | {cat,bash}",
            # a quoted command word is no glob, whatever another word is
            "'{touch,}' m *.c",
            '"tou[c]h" m *.c',
            # arithmetic runs no command
            "(( " + "a[" * 100 + " ))",
            "(( tou[c]h ))",
            # a path outside the system directories is read as that path, as `./touch m`
            # and `./x/bash -c ...` are
            "./tou[c]h m",
            "./x/b?sh -c 'touch m'",
            # no shell, Python or writer has a name these may be
            "*.py",
            "./scripts/*.sh",
            "*.md",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


class TestAProgramAGlobOrBraceReachesOtherwiseIsRead:
    """A glob in the value of an unquoted ``$`` program word, a brace word in a wrapper's own
    words, and a glob among the words a runner runs (the marker file was made in bash 5.3 and
    3.2, and by zsh for the brace words; the runners other than env, nice, timeout, stdbuf,
    exec and bash follow the reviews' notes and were not run)."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("X='/usr/bin/tou?h'; $X m", id="value"),
            pytest.param("X='tou?h'; $X m", id="value-bare"),
            pytest.param("X='[t]ouch'; $X m", id="value-class"),
            pytest.param("X='/usr/bin/tou?h m'; $X", id="value-line"),
            pytest.param("X='/usr/bin/tou?h'; Y=$X; $Y m", id="value-given-on"),
            pytest.param("X='touch *'; $X m", id="value-later-glob"),
            pytest.param("env -u {X,touch} m", id="env"),
            pytest.param("nice -n {1,touch} m", id="nice"),
            pytest.param("nice -n {1,touch,} m", id="nice-empty"),
            pytest.param("timeout {5,touch} m", id="timeout"),
            pytest.param("sudo -u {root,touch} m", id="sudo"),
            pytest.param("exec -a {x,touch} ./m", id="exec"),
            pytest.param("stdbuf -o {0,touch} ./m", id="stdbuf"),
            pytest.param("xargs -n {1,touch} ./m", id="xargs"),
            pytest.param("bash -c {'touch ./m',}", id="shell-text"),
            pytest.param("find . {-exec,touch,m,\\;}", id="find"),
            pytest.param("screen -dm {touch,} m", id="screen-brace"),
            pytest.param("screen -dm /usr/bin/tou?h m", id="screen"),
            pytest.param("tmux new -d /usr/bin/tou?h m", id="tmux"),
            pytest.param("strace tou?h m", id="strace-bare"),
            pytest.param("launchctl asuser 501 /usr/bin/tou?h m", id="launchctl"),
            pytest.param("unknown-runner /usr/bin/tou?h m", id="unknown-runner"),
            pytest.param("shopt -s nocaseglob; /usr/bin/TOU?H m", id="nocaseglob"),
        ],
    )
    def test_the_program_is_read(self, command: str) -> None:
        decision = UNREAD.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "touch *"), decision

    @pytest.mark.parametrize(
        "command",
        [
            "X='/usr/bin/tou?h'; \"$X\" m",
            "X='{touch,}'; $X m",
            "CMD='ls *.c'; $CMD",
            "npx prettier *",
            "ls /usr/bin/t*",
            "cp a.{txt,bak}",
            "mkdir -p src/{a,b,c}",
            "echo {rm,x}",
            "mytool *.c",
            "[g]it status",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)

    def test_more_expansions_before_the_program_than_it_reads_are_refused(self) -> None:
        _denied("nice -n {1..100} ls", "unanalyzable", "expands to more words than it reads")
        assert UNREAD.decide("mytool {1..100}").verdict == "allow"  # after it, as in 1.2.0

    @pytest.mark.parametrize(
        "shape",
        [
            "echo x | {}",
            "{} -c 'touch m'",
            "{} -c alias.x='!touch m' x",
            "{} a .git/hooks/x",
            "{} PAGER='touch m'",
            "{} BASH_ENV=./x",
        ],
    )
    def test_no_spelling_of_a_known_program_is_read_weaker(self, shape: str) -> None:
        rank = {"allow": 0, "ask": 1, "deny": 2}
        named = {"git", "export", "declare", "read", "eval", "alias", "trap", "man", "less"}
        assert named <= set(_known_programs())
        for program in _known_programs():
            if not program[0].isalnum():
                continue
            plain = rank[NO_TOUCH.decide(shape.replace("{}", program)).verdict]
            for word in (f"[{program[0]}]{program[1:]}", f"{program[:-1]}?", f"{{{program},}}"):
                line = shape.replace("{}", word)
                assert rank[NO_TOUCH.decide(line).verdict] >= plain, line


_STDIN = "reads its program from stdin"


class TestZshCommandWordsAreReadAsTheProgramTheyName:
    """zsh runs ``=sh`` as the path ``sh`` resolves to (EQUALS), ``$commands[sh]`` and
    ``${commands[sh]}`` as the path its command table holds, and the command after a
    ``[[ ... ]]`` test that follows ``if``, ``while`` or ``until`` with no ``then`` or
    ``do`` (its short forms): zsh 5.9 made a marker file for each line here. Each is read
    as that command as well."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("echo x | =sh", id="equals"),
            pytest.param("echo x | =bash -s", id="equals-option"),
            pytest.param("echo x | $commands[sh]", id="table"),
            pytest.param("echo x | ${commands[sh]}", id="table-braced"),
            pytest.param('echo x | "$commands[sh]"', id="table-quoted"),
            pytest.param("echo x | nice =sh", id="equals-wrapped"),
            pytest.param("echo x | if [[ -n 1 ]] sh", id="short-if"),
            pytest.param("echo x | while [[ -n 1 ]] { sh }", id="short-while-braced"),
            pytest.param("echo x | until [[ -z 1 ]] sh", id="short-until"),
            pytest.param("echo x | if [[ a ]] && [[ b ]] sh", id="short-second-test"),
        ],
    )
    def test_a_shell_reading_stdin_is_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", _STDIN)

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("=touch m", id="equals"),
            pytest.param("$commands[touch] m", id="table"),
            pytest.param("${commands[touch]} m", id="table-braced"),
            pytest.param("nice =touch m", id="equals-wrapped"),
            pytest.param("=sh -c 'touch m'", id="equals-shell"),
            pytest.param("if [[ -n 1 ]] sh -c 'touch m'", id="short-if"),
            pytest.param("if [[ -n 1 ]] { sh -c 'touch m' }", id="short-if-braced"),
            pytest.param("while [[ ! -e m ]] touch m", id="short-while"),
            pytest.param("until [[ -e m ]] { touch m }", id="short-until-braced"),
            pytest.param("if [[ a ]] && [[ b ]] touch m", id="short-second-test"),
        ],
    )
    def test_a_denied_command_is_refused(self, command: str) -> None:
        _denied(command, "touch *")

    @pytest.mark.parametrize(
        "command",
        [
            "echo =sh",
            "echo $commands[sh]",
            "echo ${commands[sh]}",
            "[[ -n 1 ]] && echo y",
            "if [[ -f x ]]; then echo y; fi",
            "while [[ -e x ]]; do sleep 1; done",
            "if [[ -n 1 ]] echo y",
            "=ls -la",
            "$commands[git] status",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


_WRITTEN = "it sources a file the line writes, whose text it does not read"


class TestAFileTheLineWritesAndSourcesIsRead:
    """``.`` and ``source`` run a file's text in the line's shell: a file the same line
    writes (``printf 'touch m' > f; . ./f`` made a marker file in bash 5.3 and 3.2, dash and
    zsh) is read as that text when ``echo`` or ``printf`` writes it literally, each text
    that may be the file's at the end, and refused when the line writes it otherwise.
    Sourcing a file the line does not write is read as before."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("printf 'touch m' > f; . ./f", id="printf"),
            pytest.param("echo 'touch m' > f; source f", id="echo"),
            pytest.param("printf '%s\\n' 'touch m' > f; . f", id="printf-format"),
            pytest.param("printf 'touch ' > f; printf m >> f; . f", id="appended"),
            pytest.param("echo 'ls' > f; echo 'touch m' > f; . f", id="rewritten"),
            pytest.param("sh -c \"printf 'touch m' > f; . f\"", id="inner-shell"),
            pytest.param("echo 'touch m' > ./d/../f && . f", id="spelled-otherwise"),
            pytest.param("echo -n 'touch m' > f; . f", id="echo-n"),
            pytest.param("printf '%s\\n' ls 'touch m' > f; . f", id="printf-again"),
            pytest.param("echo -n 'touch ' > f; echo m >> f; . f", id="echo-n-joined"),
            pytest.param("{ echo ls; echo touch m; } > f; . f", id="group"),
            pytest.param("cat > f <<'E'\nls\ntouch m\nE\n. f", id="heredoc"),
        ],
    )
    def test_the_written_text_is_read(self, command: str) -> None:
        _denied(command, "touch *")

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("echo 'echo x | sh' > f; . f", id="piped"),
            # a later `>` starts the file again: it holds `sh` alone, not `echo sh`
            pytest.param("printf 'echo ' > f; printf 'sh' > f; . f", id="truncated"),
        ],
    )
    def test_a_written_text_that_runs_a_shell_on_stdin_is_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", "reads its program from stdin")

    def test_a_written_text_of_assignments_meets_the_assignment_checks(self) -> None:
        _denied("echo 'PATH=/tmp/x' > f; . f", "unanalyzable", "it sets PATH")

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param('echo "$X" > f; . f', id="value"),
            pytest.param("echo x | tee f; . f", id="tee"),
            pytest.param("cp a f; . ./f", id="copied"),
            pytest.param("echo -e 'a\\x20b' > f; . f", id="escapes"),
            pytest.param("{ echo a; date; } > f; . f", id="group"),
            pytest.param("printf '%d' 1 > f; . f", id="conversion"),
            pytest.param("cat > f <<E\nls $X\nE\n. f", id="heredoc"),
            pytest.param("printf -v X 'ls' > f; . f", id="printf-variable"),
        ],
    )
    def test_a_text_the_line_writes_otherwise_is_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", _WRITTEN)

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("ls | xargs sh -c 'echo \"$1\" > f; . ./f' x", id="xargs"),
            pytest.param("ls | xargs -I{} sh -c 'echo \"$1\" > f; . ./f' x {}", id="replace"),
            pytest.param("find . -exec sh -c 'echo \"$1\" > f; . ./f' x {} \\;", id="find"),
            pytest.param("ls | xargs sh -c 'echo \"$@\" > f; source f' x", id="all"),
            pytest.param("ls | xargs bash -c 'echo \"$1\" > f && . f' x", id="bash"),
            pytest.param("ls | xargs sh -c 'cat > f; . ./f'", id="cat"),
            pytest.param("ls | xargs sh -c 'echo $1 >> f; . ./f' x", id="appended"),
            pytest.param("echo 'touch m' | sh -c 'read -r x; echo \"$x\" > f; . ./f'", id="read"),
        ],
    )
    def test_a_written_text_of_handed_input_is_refused(self, command: str) -> None:
        # the read check holds some of these first; with it off, the written text decides
        decision = UNREAD.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
        assert _WRITTEN in decision.detail, decision

    @pytest.mark.parametrize(
        "command",
        [
            "source venv/bin/activate",
            ". ./env.sh && make",
            "echo 'export A=1' > f; . f",
            "printf 'A=1\\n' > f; . ./f",
            "echo 'A=1' > f; . f && echo $A",
            "echo 'touch m' > f; cat f",
            "echo x > log; source venv/bin/activate",
            "echo 'ls -la' >> f; source f",
            "unlink f; echo 'ls' > f; . ./f",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


class TestBusyboxRunsTheAppletItsFirstWordNames:
    """busybox_main (libbb/appletlib.c, master) runs the applet named by the last path
    component of its first word (``bb_get_last_path_component_nostrip``: ``busybox
    ./x/sh`` runs its sh), and busybox_main again for a name that starts with ``busybox``;
    ``--install`` makes a link for each applet. An unknown option word is read as an applet
    name that busybox does not find, so it runs nothing (``applet not found``)."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("busybox ./x/sh -c 'touch m'", id="path"),
            pytest.param("busybox x/touch m", id="relative"),
            pytest.param("busybox busybox.static sh -c 'touch m'", id="named-busybox"),
            pytest.param("busybox /opt/bb/busybox ./sh -c 'touch m'", id="path-busybox"),
        ],
    )
    def test_the_applet_is_read(self, command: str) -> None:
        _denied(command, "touch *")

    def test_a_shell_applet_on_a_fed_line_is_refused(self) -> None:
        _denied("echo x | busybox ./x/sh", "unanalyzable", _STDIN)

    def test_install_is_refused(self) -> None:
        _denied("busybox --install -s /tmp/x", "unanalyzable", "busybox --install")

    @pytest.mark.parametrize(
        "command",
        [
            # no applet is named so: busybox runs nothing
            "busybox --bogus sh -c 'touch m'",
            "busybox --help sh",
            "busybox --list",
            "busybox ls -la",
            "busybox ./x/ls",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


class TestAProgramWordTheLineDoesNotSpellIsRead:
    """A program word the shell fills in: a shell's ``-c`` text reads its ``$0``, ``$1`` ...
    from the words after it (``sh -c '$1' x sh`` runs sh), ``$SHELL``, ``$BASH``,
    ``$ZSH_NAME`` and ``$0`` name a shell, an unknown ``$W`` may be empty, so the words after
    it run as the command, and find's ``{}`` is a file its name tests name, which reads
    find's stdin (bash 5.3 and 3.2, dash and zsh each ran these; the here-string ones bash
    and zsh)."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("echo 'touch m' | sh -c '$1' x sh", id="first"),
            pytest.param("echo 'touch m' | sh -c '\"$1\"' x sh", id="quoted"),
            pytest.param("echo 'touch m' | sh -c '${1}' x sh", id="braced"),
            pytest.param("echo 'touch m' | sh -c '$@' x sh", id="all"),
            pytest.param("echo 'touch m' | sh -c '$*' x sh", id="star"),
            pytest.param("echo 'touch m' | sh -c '$0' sh", id="zero"),
            pytest.param("echo 'touch m' | bash -c '$0'", id="zero-unset"),
            pytest.param("echo 'touch m' | bash -c 'X=$0; $X'", id="zero-assigned"),
            pytest.param("echo 'touch m' | sh -c -- '$1' x sh", id="dashes"),
            pytest.param("echo 'touch m' | $SHELL", id="shell"),
            pytest.param("echo 'touch m' | \"${SHELL}\"", id="shell-braced"),
            pytest.param("echo 'touch m' | $BASH", id="bash"),
            pytest.param("echo 'touch m' | $ZSH_NAME", id="zsh"),
            pytest.param("echo 'touch m' | $0", id="top-zero"),
            pytest.param("find /bin -name sh -exec {} \\; <<< 'touch m'", id="find"),
            pytest.param("echo 'touch m' | find /bin -type f -exec {} \\;", id="find-any"),
        ],
    )
    def test_a_shell_named_so_on_a_fed_line_is_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", _STDIN)

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("$W sh -c 'touch m'", id="unknown"),
            pytest.param("$W env touch m", id="unknown-wrapper"),
            pytest.param("${W} touch m", id="unknown-braced"),
            pytest.param("$SHELL -c 'touch m'", id="shell"),
            pytest.param("sh -c '$1 m' x touch", id="positional"),
            pytest.param("sh -c '$1' x 'touch m'", id="split"),
            pytest.param("sh -c 'eval \"$1\"' x 'touch m'", id="eval"),
            pytest.param("bash -c '\"$@\"' x touch m", id="all"),
            pytest.param("sh -c '$2' x a 'touch m'", id="second"),
            pytest.param("sh -c 'touch$1' x ' m'", id="leading-blank"),
            pytest.param("sh -c '$1m' x 'touch '", id="trailing-blank"),
            pytest.param("sh -c 'eval \"$*\"' x touch m", id="star"),
            pytest.param("sh -c \"eval '\\$1'\" x 'touch m'", id="eval-single"),
            pytest.param("find /bin -name sh -exec {} -c 'touch m' \\;", id="find"),
            pytest.param("find /usr/bin -name 'tou*' -exec {} m \\;", id="find-glob"),
        ],
    )
    def test_the_command_is_read(self, command: str) -> None:
        _denied(command, "touch *")

    @pytest.mark.parametrize(
        "command",
        [
            "git log | $PAGER",
            "$EDITOR notes.txt",
            "sh -c 'echo \"$1\"' x 'touch m'",
            "sh -c '$1' x ls",
            "echo x | sh -c 'grep \"$1\"' x y",
            "$EDITOR touch.txt",
            "bash -c 'echo $0' sh",
            "find . -name '*.py' -exec wc -l {} +",
            "echo x | sh -c 'wc -l' x",
            # the words after `$X` are echo's: the line gives X
            "X=echo; $X sh -c 'touch m'",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


#: (1.3.14) The refusal of a line that runs a value read or mapfile takes from its input.
_READ_RUN = "it runs a command read or mapfile takes from its input"


class TestAValueReadFromInputThatRunsIsRefused:
    """A value ``read`` or ``mapfile`` takes from its input is text the line does not hold:
    run as a command (eval's or trap's text, the program word, a shell's ``-c`` line), it
    runs what the input says (bash 5.3 and 3.2 each ran these; dash and zsh the forms they
    have)."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("echo 'touch m' | { read -r x; eval \"$x\"; }", id="eval"),
            pytest.param("echo 'touch m' | while read -r l; do eval \"$l\"; done", id="loop"),
            pytest.param("echo 'touch m' | { mapfile -t a; eval \"${a[0]}\"; }", id="mapfile"),
            pytest.param("echo 'touch m' | { read -r x; $x; }", id="program"),
            pytest.param("echo 'touch m' | { read -r x; sh -c \"$x\"; }", id="shell"),
            pytest.param("read -r X <<< 'touch m'; eval \"$X\"", id="here-string"),
            pytest.param("echo 'touch m' | { read -r x; y=$x; eval \"$y\"; }", id="given-on"),
            pytest.param("echo 'touch m' | { read -r x; trap \"$x\" EXIT; }", id="trap"),
            pytest.param("echo 'touch m' | { read -r x; command $x; }", id="prefixed"),
            pytest.param("echo 'touch m' | { read -ra a; \"${a[@]}\"; }", id="array"),
            pytest.param("echo 'touch m' | { read -r; eval \"$REPLY\"; }", id="reply"),
            pytest.param("echo 'touch m' | { mapfile -t; eval \"${MAPFILE[0]}\"; }", id="default"),
            pytest.param('read -r x < f; eval "$x"', id="file"),
            pytest.param("read -r x < f; $x", id="file-program"),
            pytest.param("echo 'touch m' | { read -r x; exec $x; }", id="exec"),
            # zsh runs a pipeline's last part in the line's own shell
            pytest.param("echo rm | read X; $X -rf /tmp/x", id="pipeline"),
            pytest.param("echo 'touch m' | read -r x; $x", id="pipeline-line"),
            pytest.param("exec < f; read -r x; $x", id="input-of-the-shell"),
            pytest.param("eval 'read -r x' <<< 'touch m'; $x", id="eval-here-string"),
            pytest.param("echo 'touch m' | sh -c 'read -r x; $x'", id="shell-fed"),
            pytest.param("echo touch | read -r x; $x m", id="pipeline-word"),
            pytest.param("echo touch | cat | read -r x && $x m", id="pipeline-last-of-three"),
            pytest.param("echo touch | { read -r x; }; $x m", id="pipeline-group"),
            pytest.param("echo 'touch m' | read -r x; eval \"$x\"", id="pipeline-eval"),
            pytest.param("echo touch | read -r x; y=$x; $y m", id="pipeline-given-on"),
        ],
    )
    def test_the_line_is_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", _READ_RUN)

    def test_a_value_in_eval_s_words_is_refused_too(self) -> None:
        # the read check holds eval's `$` word first; with it off, the value read decides
        decision = UNREAD.decide("echo '; touch m' | { read -r x; eval \"echo $x\"; }")
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
        assert _READ_RUN in decision.detail, decision

    def test_a_line_su_runs_reads_the_line_s_input(self) -> None:
        decision = UNREAD.decide("echo 'touch m' | su -c 'read -r x; $x'")
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
        assert _READ_RUN in decision.detail, decision

    @pytest.mark.parametrize(
        "command",
        [
            'while read -r l; do echo "$l"; done < f',
            "read -r ans",
            "git ls-files | while read -r f; do echo ok; done",
            'read -r x; eval "echo hi"',
            "X=ls; read -r y; $X",
            "mapfile -t lines < f",
            "echo 'touch m' | { read -r x; echo \"$x\"; }",
            # no input on the line: read as 1.3.0 reads it
            "read -r x; $x",
            # nor one a pipe elsewhere feeds
            "ls | wc -l; read -r x; $x",
            "read -r x; $x; ls | wc -l",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


class TestAValueTheLineGivesIsReadWhereAShellRunsIt:
    """A value the line gives, put where a shell reads it as a line: a shell's ``-c`` word
    the line expands (``sh -c "$X"``: the shell parses the value), a ``-c`` line that
    expands a variable the shell is given (a prefix assignment or an export), eval's text
    from a variable given another's value (``Y=$X; eval "$Y"``) and from ``set --``'s
    words (bash 5.3 and 3.2, dash and zsh each ran these)."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("X='$(touch m)'; sh -c \"$X\"", id="line"),
            pytest.param("X='$(touch m)'; sh -c \"echo $X\"", id="in-line"),
            pytest.param("X='touch m'; sh -c \"$X\"", id="command"),
            pytest.param("X='touch m' sh -c '$X'", id="prefix"),
            pytest.param("X='$(touch m)' bash -c 'eval echo $X'", id="prefix-eval"),
            pytest.param("X='$(touch m)'; Y=$X; eval \"$Y\"", id="given-on"),
            pytest.param("X='echo : \\> m | sh'; sh -c \"$X\"", id="stdin-shell"),
            pytest.param("X='echo : \\> m | sh'; nohup sh -c \"$X\"", id="nohup"),
            pytest.param("X='echo : \\> m | sh'; env sh -c \"$X\"", id="env"),
            pytest.param("X='echo : \\> m | sh'; timeout 5 sh -c \"$X\"", id="timeout"),
            pytest.param("X='echo : \\> m | sh'; sh -c \"$X\" sh", id="operands"),
            pytest.param(
                "X='echo : \\> m | sh'; find . -maxdepth 0 -exec sh -c \"$X\" \\;", id="find"
            ),
            pytest.param("X='echo : \\> m | sh'; Y=$X; eval \"$Y\"", id="given-on-stdin"),
            pytest.param("set -- 'echo : \\> m | sh'; eval \"$1\"", id="set"),
            pytest.param("X='echo : \\> m | sh' sh -c 'eval \"$X\"'", id="prefix-stdin"),
            pytest.param("export X='echo : \\> m | sh'; sh -c 'eval \"$X\"'", id="export"),
        ],
    )
    def test_the_value_is_read(self, command: str) -> None:
        _denied(command)

    @pytest.mark.parametrize(
        "command",
        [
            "X='hello world'; sh -c \"echo $X\"",
            'X=ls; sh -c "$X -la"',
            "M='a b'; Y=$M; sh -c \"echo $Y\"",
            'set -- a b; sh -c "echo $1"',
            "set -- 'touch m'; echo \"$1\"",
            "X='a;b' sh -c 'echo \"$X\"'",
            "export G=hi; sh -c 'echo $G'",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


class TestAProgramFindOrXargsFillsInIsRefused:
    """A program word find or xargs fills in from its input, directly or after a wrapper,
    runs whatever the input names: ``echo touch | xargs -I{} timeout 5 {} m`` made a marker
    file with macOS xargs, and ``find . -name '*.sh' -exec {} \\;`` ran each script find
    found. GNU xargs puts the input in the program word itself too (``xargs -I{} {} m``);
    BSD xargs does not, and the line is refused on both."""

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("cat f | xargs -I{} {} m", id="program"),
            pytest.param("ls | xargs -I{} timeout 5 {} m", id="timeout"),
            pytest.param("ls | xargs -I{} command {} m", id="command"),
            pytest.param("ls | xargs -I{} sudo {}", id="sudo"),
            pytest.param("ls | xargs -I{} env {}", id="env"),
            pytest.param("ls | xargs -I % nice % m", id="other-marker"),
            pytest.param("ls | xargs -i nohup {} m", id="lower-i"),
            pytest.param("ls | xargs -I{} ./{}", id="in-the-word"),
            pytest.param("find . -name '*.sh' -exec {} \\;", id="find-named"),
            pytest.param("find . -name ba -exec {}sh m \\;", id="find-in-the-word"),
            pytest.param("find . -name '*.sh' -exec timeout 5 {} \\;", id="find-timeout"),
            pytest.param("find . -name '*.sh' -execdir {} \\;", id="execdir"),
            pytest.param("find . -name '*.sh' -ok {} \\;", id="ok"),
            pytest.param("find . -name '*.sh' -exec env {} +", id="plus"),
            pytest.param("find /bin -name 'l[s]' -exec {} \\;", id="find-glob-name"),
            pytest.param("find /bin -name ls -exec {} \\;", id="find-one-name"),
            pytest.param("find /usr/bin -name ls -exec {} -la \\;", id="find-one-name-words"),
            pytest.param("find . -name '*.sh' -okdir {} \\;", id="okdir"),
            pytest.param("find . -name '*.sh' -exec {} +", id="direct-plus"),
            pytest.param("find . -name a.sh -exec nice {} \\;", id="one-name-wrapped"),
        ],
    )
    def test_the_line_is_refused(self, command: str) -> None:
        # with no rule and no read check, which refuse some of these first
        decision = ShellCommandPolicy(default="allow", read_deny=()).decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
        assert "is named by its input" in decision.detail, decision
        _denied(command)

    @pytest.mark.parametrize(
        "command",
        [
            "ls | xargs -I{} echo {}",
            "ls | xargs -I % echo % done",
            "find . -name '*.py' -exec wc -l {} \\;",
            "find . -name '*.txt' -exec grep -l x {} +",
            "find . -name '*.py' -exec nice wc -l {} \\;",
            "find . -type f -exec env LC_ALL=C grep -l x {} +",
            "find . -name '*.sh' -exec echo {} \\;",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)
