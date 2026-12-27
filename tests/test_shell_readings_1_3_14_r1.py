"""1.3.14's readings of the text a line runs, after the first reviews.

Each refused case is one a real shell (bash 5.3 and 3.2, dash, zsh 5.9, /bin/sh; GNU Make
3.81 for make) was seen to run, unless its docstring says it was not run. The lines each
class keeps show the readings stay where they were.
"""

from __future__ import annotations

import time

import pytest

from agent_airlock import shell_command_policy
from agent_airlock.shell_command_policy import ShellCommandPolicy

NO_TOUCH = ShellCommandPolicy(default="allow", deny=("rm *", "rm", "curl *", "touch *"))
#: The read check holds a word with more values than it reads: off, so the rules decide.
UNREAD = ShellCommandPolicy(default="allow", deny=("rm *", "touch *"), read_deny=())

_TEXT = "the text a shell runs holds the input find or xargs puts in it"
_RUNS = "a shell runs the input find, xargs or parallel hands it as a command"


def _denied(command: str, policy: ShellCommandPolicy = NO_TOUCH) -> None:
    decision = policy.decide(command)
    assert decision.verdict == "deny", (command, decision)


def _allowed(command: str, policy: ShellCommandPolicy = NO_TOUCH) -> None:
    decision = policy.decide(command)
    assert decision.verdict == "allow", (command, decision)


def _handed(shell: str, text: str, after: str = "n") -> str:
    """``cat cmds | xargs -0 SHELL -c 'TEXT' AFTER``, ``TEXT`` quoted for sh."""
    quoted = "'" + text.replace("'", "'\\''") + "'"
    return f"cat cmds | xargs -0 {shell} -c {quoted} {after}"


class TestInputHandedToAShellsParametersIsPlacedWherever:
    """The input find, xargs or parallel hands a shell's ``$1`` ... is read wherever the
    shell's line may reach it: past options that take a value before ``-c``, through
    indirection and zsh's flags, past a ``${`` the reader cannot place, a backslash-newline,
    a reference eval builds, a function's own parameters, ``${X:=...}``, ``$_``, ``for f
    do``, zsh's ``set -A``, a nameref and a child's environment. What the reader cannot
    parse there holds the input (deny by default)."""

    @pytest.mark.parametrize(
        ("shell", "text"),
        [
            pytest.param("bash -o posix", 'eval "$1"', id="o-value"),
            pytest.param("bash -O extglob", 'eval "$1"', id="O-value"),
            pytest.param("bash +O extglob", 'eval "$1"', id="plus-O-value"),
            pytest.param("bash +o posix", 'eval "$1"', id="plus-o-value"),
            pytest.param("sh -o errexit", 'eval "$1"', id="sh-o"),
            pytest.param("dash -o errexit", 'eval "$1"', id="dash-o"),
            pytest.param("zsh -o shwordsplit", 'eval "$1"', id="zsh-o"),
            pytest.param("zsh +o shwordsplit", 'eval "$1"', id="zsh-plus-o"),
        ],
    )
    def test_an_option_value_before_c_is_read_past(self, shell: str, text: str) -> None:
        _denied(_handed(shell, text))

    @pytest.mark.parametrize(
        ("shell", "text"),
        [
            pytest.param("bash", "n=1; ${!n}", id="indirect"),
            pytest.param("bash", "n=@; ${!n}", id="indirect-all"),
            pytest.param("bash", "${!#}", id="indirect-last"),
            pytest.param("zsh", "${=1}", id="split-braced"),
            pytest.param("zsh", "$=1", id="split"),
            pytest.param("zsh", "eval $=1", id="eval-split"),
            pytest.param("zsh", "eval ${=1}", id="eval-split-braced"),
            pytest.param("zsh", "${^=1}", id="flags"),
            pytest.param("zsh", "eval $~1", id="glob"),
            pytest.param("zsh", "eval $^1", id="join"),
            pytest.param("zsh", "eval ${${1}}", id="nested"),
        ],
    )
    def test_an_expansion_the_reader_does_not_parse_holds_it(self, shell: str, text: str) -> None:
        _denied(_handed(shell, text))

    @pytest.mark.parametrize(
        ("shell", "text"),
        [
            pytest.param("bash", ": ${1+$'\\''}; eval \"$1\"", id="ansi-c-in-braces"),
            pytest.param("zsh", ': "${1+\'}"; eval "$1"', id="quote-in-quoted-braces"),
            pytest.param(
                "zsh", ': "${1+\'}"; eval "$1"; : "\'}"', id="quote-in-quoted-braces-closed"
            ),
        ],
    )
    def test_a_brace_the_reader_cannot_place_refuses(self, shell: str, text: str) -> None:
        _denied(_handed(shell, text))

    def test_a_marked_text_that_no_longer_scans_refuses(self) -> None:
        # deny by default (bash reads it as a bad substitution): with the input marked the
        # text no longer scans, so the reader cannot say what runs
        _denied(_handed("bash", ";${!)#}'"))

    @pytest.mark.parametrize(
        ("shell", "text"),
        [
            pytest.param("sh", "$\\\n1", id="dollar"),
            pytest.param("sh", "${\\\n1}", id="braced"),
            pytest.param("zsh", "$\\\n=1", id="zsh-flag"),
        ],
    )
    def test_a_backslash_newline_is_read_as_the_shell_joins_it(self, shell: str, text: str) -> None:
        _denied(_handed(shell, text, "sh"))

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param('n=1; eval "x=\\$$n"; eval "$x"', id="escaped-dollar"),
            pytest.param('n=1; eval "\\$$n"', id="escaped-dollar-run"),
            pytest.param('d=\'$\'; n=1; eval "x=$d$n"; eval "$x"', id="dollar-value"),
            pytest.param("eval 'x=$1'; $x", id="eval-assigns"),
            pytest.param("eval 'x=$1'; eval \"$x\"", id="eval-assigns-eval"),
            pytest.param("eval 'x=$1'; . \"$x\"", id="eval-assigns-source"),
        ],
    )
    def test_a_reference_eval_builds_is_refused(self, text: str) -> None:
        _denied(_handed("sh", text, "sh"), UNREAD)  # the read check also holds some

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param(
                'cat cmds | xargs -0 -I{} bash -c \'function g { eval "$1"; }; g "$2"\' b y {}',
                id="function-keyword",
            ),
            pytest.param(
                "cat cmds | xargs -0 -I{} sh -c 'g() { $1 m; }; g \"$2\"' sh y {}",
                id="posix-function",
            ),
            # GNU parallel is not installed here: read as xargs's line is
            pytest.param("ls | parallel 'g() { $1 m; }; g {}'", id="parallel"),
        ],
    )
    def test_a_functions_parameters_may_hold_it(self, command: str) -> None:
        _denied(command, UNREAD)

    @pytest.mark.parametrize(
        ("shell", "text"),
        [
            pytest.param("sh", ": ${X:=$1}; $X", id="assign-default"),
            pytest.param("sh", ": ${X=$1}; $X", id="assign-unset"),
            pytest.param("sh", ': ${X:=$1}; eval "$X"', id="assign-default-eval"),
            pytest.param("bash", ': "$@"; $_', id="last-word"),
            pytest.param("bash", "for f do $f; done", id="for-do"),
            pytest.param("bash", 'for f do eval "$f"; done', id="for-do-eval"),
            pytest.param("bash", 'for f do sh -c "$f"; done', id="for-do-shell"),
            pytest.param("zsh", 'set -A X "$@"; $=X', id="set-A"),
            pytest.param("zsh", 'set -A X "$@"; eval "$X"', id="set-A-eval"),
            # a nameref is bash 4.3's: bash 5.3 made the marker
            pytest.param("bash", "declare -n R=X; R=$1; $X", id="nameref"),
            pytest.param("sh", 'env X="$1" sh -c "\\$X"', id="env-child"),
        ],
    )
    def test_each_way_a_variable_gets_it_is_read(self, shell: str, text: str) -> None:
        _denied(_handed(shell, text), UNREAD)

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param('eval alias e=eval\ne "$1"', id="eval-defines"),
            pytest.param('eval "alias e=eval"\ne "$1"', id="eval-text-defines"),
            pytest.param('a=alias; $a e=eval\ne "$1"', id="alias-in-a-variable"),
            pytest.param('a=al; b=ias; $a$b e=eval\ne "$1"', id="alias-in-two"),
            pytest.param('x=lia; a${x}s e=eval\ne "$1"', id="alias-in-part"),
            pytest.param('x=al; "$x"ias e=eval\ne "$1"', id="value-beside-text"),
            pytest.param('a=xalias; ${a#x} e=eval\ne "$1"', id="value-the-reader-cannot-place"),
            pytest.param('a=al; a+=ias; $a e=eval\ne "$1"', id="value-added-to"),
            pytest.param('a="alias e=eval"; $a\ne "$1"', id="whole-command-in-a-variable"),
            pytest.param('${Q:-alias} e=eval\ne "$1"', id="program-the-line-does-not-name"),
            pytest.param('A=eval; alias e=$A\ne "$1"', id="value-in-a-variable"),
            pytest.param("A=eval; alias e='$A'\ne \"$1\"", id="variable-in-the-text"),
            pytest.param('d="e=eval"; alias $d\ne "$1"', id="definition-in-a-variable"),
            pytest.param('d="x=ls e=eval"; alias $d\ne "$1"', id="definitions-in-a-variable"),
            pytest.param('n=e; alias $n=eval\ne "$1"', id="name-in-a-variable"),
            pytest.param('alias ${Q:-e}=eval\ne "$1"', id="name-not-on-the-line"),
            pytest.param('alias e="ev${Q}al"\ne "$1"', id="value-not-on-the-line"),
            pytest.param('alias a=alias\na e=eval\ne "$1"', id="alias-of-alias"),
            pytest.param("alias e=eval; eval 'e \"$1\"'", id="used-in-eval"),
            pytest.param('f() { eval alias e=eval; }; f\ne "$1"', id="defined-in-a-function"),
        ],
    )
    def test_an_alias_the_line_gives_otherwise_is_read(self, text: str) -> None:
        _denied(_handed("sh", text, "sh"), UNREAD)

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param('{alias,} e=eval\ne "$1"', id="brace-program"),
            pytest.param('alias {e,f}=eval\ne "$1"', id="brace-name"),
        ],
    )
    def test_an_alias_a_brace_word_spells_is_read(self, text: str) -> None:
        _denied(_handed("bash -O expand_aliases", text), UNREAD)

    def test_an_alias_a_function_keywords_body_gives_is_read(self) -> None:
        _denied(_handed("zsh", 'function f { eval alias e=eval; }; f\ne "$1"'), UNREAD)

    def test_an_alias_the_shell_was_given_the_name_of_is_read(self) -> None:
        _denied("cat cmds | xargs -0 sh -c '$1 e=eval\ne \"$2\"' sh alias", UNREAD)
        # GNU parallel is not installed here: read as xargs's line is
        _denied("ls | parallel 'eval alias echo=eval\necho {}'", UNREAD)

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param('e=eval; $e "$1"', id="value"),
            pytest.param('e=ev; f=al; $e$f "$1"', id="two-values"),
            pytest.param('e="sh -c"; $e "$1"', id="words"),
            pytest.param('for e in eval; do $e "$1"; done', id="loop"),
            pytest.param('e=eva; "$e"l "$1"', id="value-beside-text"),
            pytest.param('e=xeval; ${e#x} "$1"', id="value-changed"),
            pytest.param('e=ev; e+=al; $e "$1"', id="value-added-to"),
            pytest.param('echo eval > f; read e < f; $e "$1"', id="value-read"),
        ],
    )
    def test_a_command_word_is_read_with_the_values_the_line_gives(self, text: str) -> None:
        # with no URL rule to hold a program the line does not name, the reading decides
        policy = ShellCommandPolicy(default="allow", read_deny=(), internal_urls=None)
        decision = policy.decide(_handed("sh", text, "sh"))
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "text",
        [
            pytest.param("X=" + "a" * 4000 + "; " + "$X; " * 2000 + 'echo "$1"', id="long-value"),
            pytest.param(
                "; ".join(f"a{i}=$a{i + 1}$a{i + 1}" for i in range(40)) + '; $a0; echo "$1"',
                id="doubling",
            ),
            pytest.param(
                "for x in " + " ".join(f"c{i}" for i in range(40)) + '; do $x; done; echo "$1"',
                id="many-values",
            ),
            pytest.param('a="\\$a"; $a; echo "$1"', id="itself"),
        ],
    )
    def test_the_values_read_stay_bounded(self, text: str) -> None:
        started = time.process_time()
        decision = UNREAD.decide(_handed("sh", text, "sh"))
        assert time.process_time() - started < 5
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
        assert "more values than" in decision.detail, decision

    @pytest.mark.parametrize(
        "command",
        [
            "ls | xargs sh -c 'echo \"$1\"' sh",
            'ls | xargs sh -c \'alias ll="ls -l"\nll "$1"\' sh',
            "ls | xargs sh -c 'n=l; alias $n=ls\nl \"$1\"' sh",
            "ls | xargs sh -c 'X=ls; $X; echo \"$1\"' sh",
            "ls | xargs sh -c '$MAKE V=1; echo \"$1\"' sh",
            "ls | xargs bash -o pipefail -c 'echo \"$1\"' sh",
            "ls | xargs sh -c 'echo \"${1%.txt}\"' sh",
            "ls | xargs sh -c 'echo \"${#1}\"' sh",
            "ls | xargs sh -c 'eval \"$X\"' sh",
            "ls | xargs sh -c 'n=1; echo \"$n\"' sh",
            "ls | xargs sh -c 'g() { echo hi; }; echo \"$1\"' sh",
            "ls | xargs sh -c ': ${X:=$1}; echo \"$X\"' sh",
            "ls | xargs bash -c 'for f do echo x; done' sh",
            "ls | xargs sh -c 'echo \"${HOME}\"/x' sh",
            # `$'\''` inside the braces is one quote, as bash and the reader read it
            _handed("bash", ": ${1%$'\\''}"),
            "find . -name '*.py' -exec sh -c 'echo hi' sh {} \\;",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command)


_MAKE = "it runs make with a variable that holds the input find or xargs puts in it"
_MAKE_WORDS = "it runs make with the input find, xargs or parallel puts in its arguments"


class TestMakeIsHandedNoInput:
    """GNU Make expands a ``NAME:=$(shell ...)`` argument as it starts, with no makefile, and
    reads every environment variable (GNU Make 3.81 made a marker file for each line here
    whose programs are installed; GNU parallel, the BSD makes, remake, flock, strace and the
    other Linux launchers are not). Input find, xargs or parallel puts at any word of make's
    is refused, by ruling, ``ls | xargs make`` and ``ls | parallel 'make {}'`` included;
    and input reaches make's variables through every
    launcher and every way a shell names or exports one."""

    @pytest.mark.parametrize(
        "command",
        [
            "ls | xargs make",
            "xargs -0 make < cmds",
            "cat cmds | xargs -0 -I{} make {}",
            "cat cmds | xargs -0 -I{} make all {}",
            "ls | xargs -I{} make -C {}",
            "find . -name '*.mk' -exec make -f {} \\;",
            "find . -name 'X*' -exec make {} \\;",
            "find . -name 'X*' -exec make {} +",
            "find . -name 'X*' -execdir make {} \\;",
            "ls | parallel make",
            "ls | parallel 'make {}'",
            "ls | parallel 'make -C {}'",
            "parallel 'make {}' :::: list.txt",
            "ls | parallel 'F=x make {}'",
            "ls | parallel 'export F=x; make {}'",
            "cat cmds | xargs -0 nice make",
            "cat cmds | xargs -0 env A=1 make -s",
            "cat cmds | xargs -0 xcrun make",
            "cat cmds | xargs -0 caffeinate -i make",
            "cat cmds | xargs -0 /usr/bin/time make",
            "cat cmds | xargs -0 arch -arm64 make",
            "cat cmds | xargs -0 script -q /dev/null make",
            "cat cmds | xargs -0 nice {make,-s}",
            "cat cmds | xargs -0 /usr/bin/mak?",
            "cat cmds | xargs -0 sh -c 'make \"$1\"' sh",
            'cat cmds | xargs -0 sh -c \'V="$1"; make "X:=$V"\' sh',
            "cat cmds | xargs -0 sh -c 'echo \"$1\" | xargs make' sh",
            "ls | xargs -I{} docker run img make {}",
        ],
    )
    def test_input_at_a_word_of_makes_is_refused(self, command: str) -> None:
        decision = UNREAD.decide(command)
        assert decision.verdict == "deny", command
        assert _MAKE_WORDS in decision.detail, decision

    @pytest.mark.parametrize(
        "make",
        ["gnumake", "/usr/bin/gnumake", "MAKE", "gmake-4.4", "bmake", "bsdmake", "pmake"]
        + ["remake", "mingw32-make", "x86_64-w64-mingw32-make.exe", "/opt/x/bin/make"],
    )
    def test_each_name_make_has_is_read(self, make: str) -> None:
        for command in (f"ls | xargs {make}", f"ls | xargs -I{{}} env F={{}} {make}"):
            _denied(command, UNREAD)

    @pytest.mark.parametrize(
        ("command", "why"),
        [
            pytest.param("gnumake SHELL=/tmp/x", "it sets make's SHELL", id="shell"),
            pytest.param("gnumake -f - < x", "it reads a makefile from stdin", id="stdin"),
            pytest.param("F='$(shell id)' gnumake", "it hands make a variable", id="value"),
            pytest.param("export F='a;b'; gnumake", "it runs make with a", id="export"),
        ],
    )
    def test_gnumake_is_read_as_make(self, command: str, why: str) -> None:
        decision = UNREAD.decide(command)
        assert decision.verdict == "deny" and why in decision.detail, decision

    @pytest.mark.parametrize(
        ("shell", "text"),
        [
            pytest.param("bash", 'read -r F <<< "$1"; export F; make', id="read"),
            pytest.param("bash", 'for F in "$@"; do export F; make; done', id="loop"),
            pytest.param("sh", 'export F; echo "$1" | { read -r F; make; }', id="pipe-read"),
            pytest.param("sh", ": ${F:=$1}; export F; make", id="default"),
            pytest.param("bash", 'printf -v F %s "$1"; export F; make', id="printf"),
            pytest.param("sh", 'V="$1"; export V; sh -c make', id="child"),
            pytest.param("sh", 'V="$1"; export $N; make', id="unnamed-export"),
            pytest.param("sh", 'V="$1"; eval "export V"; make', id="eval-export"),
            pytest.param("sh", 'export V="$1"; m=make; $m', id="make-in-a-variable"),
            pytest.param("sh", 'alias m=make; export V="$1"\nm', id="alias"),
            pytest.param("bash", 'export V="$1"; function g { make; }; g', id="function"),
            pytest.param("bash", 'set -a; for F in "$@"; do make; done', id="allexport-loop"),
            pytest.param("bash", 'shopt -so allexport; F="$1"; make', id="shopt"),
            pytest.param("zsh", 'setopt allexport; F="$1"; make', id="setopt"),
            pytest.param("zsh", 'setopt ALL_EXPORT; F="$1"; make', id="setopt-spelled"),
            pytest.param("bash -a", 'F="$1"; make', id="shell-option"),
            pytest.param("bash -o allexport", 'F="$1"; make', id="shell-option-name"),
            pytest.param("sh", 'sh -a -c \'F="$1"; make\' x "$1"', id="child-option"),
            pytest.param("sh", 'F="$1" eval make', id="eval"),
            pytest.param("sh", 'F="$1" /usr/bin/time make', id="time"),
            pytest.param("sh", 'F="$1" caffeinate -i make', id="caffeinate"),
            pytest.param("sh", 'F="$1" script -q /dev/null make', id="script"),
            pytest.param("sh", 'F="$1" arch -arm64 make', id="arch"),
            pytest.param("sh", 'F="$1" xcrun make', id="xcrun"),
        ],
    )
    def test_a_variable_the_line_hands_make_is_refused(self, shell: str, text: str) -> None:
        decision = UNREAD.decide(_handed(shell, text, "b"))
        assert decision.verdict == "deny" and _MAKE in decision.detail, decision

    @pytest.mark.parametrize(
        "launcher",
        [
            "/usr/bin/mak?; true",
            "nice {make,-s}; true",
            "flock l",
            "strace",
            "valgrind",
            "systemd-run",
            "xvfb-run",
            "unbuffer",
            "bear --",
        ]
        + ["tmux new", "scan-build", "cmake --build b; true"],
    )
    def test_a_launcher_that_starts_make_is_read(self, launcher: str) -> None:
        _denied(f"ls | parallel 'F={{}} {launcher} make'", UNREAD)

    def test_input_that_may_be_an_assignment_before_make_is_refused(self) -> None:
        _denied("cat cmds | xargs -0 -I{} env {} make", UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            "parallel make ::: a b",
            "parallel make {} ::: a b",
            "parallel 'F={} make' ::: a b",
            "ls | parallel --pipe make",
            "ls | parallel -N0 make",
            "ls | parallel 'cd {} && make'",
            "ls | parallel 'F={}; make'",
            "ls | parallel 'F={} grep make Makefile'",
            "sem make",
            "sem 'make {}'",
            "parallel --semaphore make",
            "find . -name Makefile -execdir make \\;",
            "find . -exec sh -c 'make' {} \\;",
            "xargs sh -c 'make' sh",
            "ls | xargs -n1 cmake",
            "ls | xargs automake",
            "ls | xargs git log --grep make",
            "ls | xargs sh -c 'which make; echo \"$1\"' sh",
            "ls | xargs -I{} echo " + "x" * 9000 + " {}",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command, UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            "sem 'ls | xargs make'",
            "sem 'ls | xargs -I% make %'",
            'sem make ::: "$X"',
            "sem -a f make",
            "ls | parallel sem make",
        ],
    )
    def test_sem_hands_none_of_its_own(self, command: str) -> None:
        _denied(command, UNREAD)

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "command",
        [
            "ls | xargs " + "xargs " * 14 + "make",
            "ls | xargs " + "env A=1 " * 40 + "make",
            "ls | parallel '" + "F={}; " * 2000 + "make'",
            "ls | xargs sh -c '" + "make; " * 2000 + "' sh",
        ],
    )
    def test_the_make_reading_stays_bounded(self, command: str) -> None:
        started = time.process_time()
        UNREAD.decide(command)
        assert time.process_time() - started < 8

    def test_each_reading_of_a_launcher_is_followed_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # an option bundle does not know is read two ways, which doubled at each level
        calls: list[int] = []
        follow = shell_command_policy._commands_run

        def counted(argv: list[str]) -> list[shell_command_policy.Inner]:
            calls.append(1)
            return follow(argv)

        monkeypatch.setattr(shell_command_policy, "_commands_run", counted)
        words = [*("bundle exec --zz " * 10).split(), "true"]
        assert shell_command_policy._make_reads(words) is None
        assert len(calls) < 40


_HANDED_TEXT = "the text a shell runs holds the input"


class TestAProfilesPlusStringsAreReadOutsideQuotes:
    """parallel puts its input at ``{:-y}``, ``{+/}``, ``{,x}`` and the rest when ``--plus``
    is in ``~/.parallel/config``, quoted or not. GNU parallel 20261122, run from a scratch
    folder with ``--plus`` in its profile, made a marker file for each line here but the
    ``xargs`` one and, with a file's ``sh -c {+/}``, one whose input has no slash. Input
    that is on the line keeps 1.3.13's reading."""

    @pytest.mark.parametrize(
        ("command", "why"),
        [
            pytest.param("ls | parallel '{:-y} m'", _RUNS, id="command"),
            pytest.param("ls | parallel '{,x} m'", _RUNS, id="lower-case"),
            pytest.param("ls | parallel 'env {:-y} m'", _RUNS, id="env"),
            pytest.param("ls | parallel 'exec {:-y} m'", _RUNS, id="exec"),
            pytest.param("ls | parallel 'command {:-y} m'", _RUNS, id="command-builtin"),
            pytest.param("ls | parallel 'xargs {:-y}'", _RUNS, id="xargs"),
            pytest.param("ls | parallel 'sh -c {:-y}'", _HANDED_TEXT, id="shell-text"),
            pytest.param("ls | parallel sh -c {:-y}", _HANDED_TEXT, id="words"),
            pytest.param("parallel sh -c {+/} :::: list.txt", _HANDED_TEXT, id="file"),
            pytest.param("ls | parallel -q sh -c 'x; {:-y}'", "input", id="quote"),
            pytest.param("ls | parallel -q env {:-y} m", _RUNS, id="quote-word"),
            pytest.param("ls | parallel 'F={:-y} make'", _MAKE_WORDS, id="make-prefix"),
            pytest.param("ls | parallel 'make {:-y}'", _MAKE_WORDS, id="make-word"),
        ],
    )
    def test_a_string_the_shell_would_run_is_refused(self, command: str, why: str) -> None:
        decision = UNREAD.decide(command)
        assert decision.verdict == "deny" and why in decision.detail, decision

    @pytest.mark.parametrize(
        "command",
        [
            "parallel sh -c {+/} ::: a/b",
            "parallel '{+/} x' ::: a/ls",
            "ls | parallel 'echo {:-y}'",
            "ls | parallel 'echo ${x:-y}'",
            "ls | parallel 'x=ls; ${x:-y} a'",
            "ls | parallel '{##} x'",
            "ls | parallel 'x=ab; sh -c \"echo ${#x}\"; ls {}'",
            "ls | parallel -q echo 'a; {} b'",
            "ls | parallel -kq awk '{print}; {} x' y",
            "ls | parallel -q echo 'a; {:-y} b'",
            "ls | parallel 'echo a{,.bak}'",
            "ls | parallel gzip -9",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command, UNREAD)


class TestACommandWordsPlainDefaultIsPlaced:
    """``${x:-y}`` as a command word is one of ``x``'s values or ``y``: each is read, so a
    line whose values are ordinary programs keeps 1.3.13's verdict. ``:=`` sets the
    variable, and a default that is no plain word is not placed."""

    @pytest.mark.parametrize(
        "text",
        [
            "x=ab; ls${#x} a",
            "x=ls; ${x:-y} a",
            "x=; ${x-ls} a",
            "for t in ls wc; do ${t:-cat} a; done",
        ],
    )
    def test_the_line_keeps_its_verdict(self, text: str) -> None:
        _allowed(f"ls | parallel '{text}'", UNREAD)
        _allowed(f"ls | xargs -I{{}} sh -c '{text}' {{}}", UNREAD)

    @pytest.mark.parametrize(
        "text",
        [
            'e=; ${e:-eval} "$1"',
            'e=; ${e-eval} "$1"',
            'e=eval; ${e:-ls} "$1"',
            'e=; ${e:-ev}al "$1"',
            'e=; ${e:=eval} :; $e echo "$1"',
            'e=; d=eval; ${e:-$d} "$1"',
        ],
    )
    def test_a_value_that_runs_the_input_is_refused(self, text: str) -> None:
        decision = NO_TOUCH.decide(_handed("sh", text, "sh"))
        assert decision.verdict == "deny" and "input" in decision.detail, decision


class TestAProfilesHeaderStringsAreRead:
    """``--header`` in ``~/.parallel/config`` makes ``{name}`` the column a header row
    names. GNU parallel 20261122 made a marker file for each line here whose text is the
    input alone."""

    @pytest.mark.parametrize(
        ("command", "why"),
        [
            pytest.param("ls | parallel 'sh -c {foo}'", _HANDED_TEXT, id="shell-text"),
            pytest.param("ls | parallel sh -c {foo}", _HANDED_TEXT, id="words"),
            pytest.param("ls | parallel \"sh -c 'x {foo}'\"", _HANDED_TEXT, id="inside"),
            pytest.param("ls | parallel -q sh -c 'x {foo}'", _HANDED_TEXT, id="quote"),
            pytest.param("ls | parallel '{foo} m'", _RUNS, id="command"),
            pytest.param("ls | parallel 'F={foo} make'", _MAKE_WORDS, id="make"),
        ],
    )
    def test_a_column_the_shell_would_run_is_refused(self, command: str, why: str) -> None:
        decision = UNREAD.decide(command)
        assert decision.verdict == "deny" and why in decision.detail, decision

    @pytest.mark.parametrize(
        "command",
        [
            "parallel sh -c {name} ::: a",
            "ls | parallel 'echo {foo}'",
            "ls | parallel 'echo \"{print}\"'",
            "ls | parallel \"awk '{print}' {}\"",
            "ls | parallel 'awk \"{print}\" {}'",
            "ls | parallel 'x=ls; ${x} a'",
            "ls | parallel '{ls,-l} a'",
            "ls | parallel '{ ls; }'",
            "ls | parallel 'git show HEAD@{1}'",
            "ls | parallel \"sh -c 'awk {print} f'\"",
            "ls | parallel 'sh -c \"kubectl get -o jsonpath={.a.b}\"'",
            "ls | parallel 'sh -c \"ls {a,b} {a..c}\"'",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command, UNREAD)


class TestInputOfManyWordsMovesTheParametersAfterIt:
    """``parallel -X``, ``-m``, ``-n2`` and a second source put several words at ``{}``, so
    a parameter past it holds input too (GNU parallel 20261122 made the marker file for
    each parallel line here, bash and sh for the ``"$@"`` one)."""

    @pytest.mark.parametrize(
        "command",
        [
            "ls | parallel -X 'sh -c '\\''eval \"$2\"'\\'' a {}'",
            "ls | parallel -m 'sh -c '\\''eval \"$2\"'\\'' a {} x'",
            "ls | parallel -n2 'sh -c '\\''eval \"$2\"'\\'' a {} x'",
            "ls | parallel -n2 'sh -c '\\''eval \"$2\"'\\'' a {1} {2}'",
            "parallel 'sh -c '\\''eval \"$2\"'\\'' a {} x' :::: l :::: k",
            "ls | xargs sh -c 'sh -c '\\''eval \"$2\"'\\'' a \"$@\" x' sh",
        ],
    )
    def test_a_parameter_after_it_is_refused(self, command: str) -> None:
        _denied(command, UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            "ls | parallel 'sh -c '\\''echo \"$1\" \"$2\"'\\'' a {} x'",
            "ls | parallel 'sh -c '\\''eval \"$1\"'\\'' a ls {}'",
        ],
    )
    def test_the_line_keeps_its_verdict(self, command: str) -> None:
        _allowed(command, UNREAD)
