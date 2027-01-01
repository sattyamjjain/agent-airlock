"""How the shell policy reads values a line changes before it runs them (1.3.15).

Each class holds one way a line may give a program word, with lines that run ``mytool``,
which the policy denies, and beside them lines of nearly the same shape that do not.
"""

from __future__ import annotations

import re
import time

import pytest

from agent_airlock import _shell_patterns as patterns
from agent_airlock._shell_values import LineValues
from agent_airlock.shell_command_policy import (
    ShellCommandDecision,
    ShellCommandPolicy,
    _ansi_c_text,
    _arithmetic_assignments,
    _assignments,
    _facts_of,
    _reset_variables,
    _Segment,
)

#: Allows all but one program, and checks no file or host the line names, so a line is
#: refused for what it runs.
POLICY = ShellCommandPolicy(
    default="allow",
    deny=("mytool", "mytool *"),
    read_deny=(),
    redirect_deny=(),
    internal_urls=None,
)
#: The same with those checks as shipped.
CHECKED = ShellCommandPolicy(default="allow", deny=("mytool", "mytool *"))
_COMPUTED = "its program is a value the shell computes"


def _refused(line: str) -> ShellCommandDecision:
    """What :data:`POLICY` says of ``line``, which both policies deny."""
    assert CHECKED.decide(line).verdict == "deny", line
    decision = POLICY.decide(line)
    assert decision.verdict == "deny", (line, decision)
    return decision


def _denied(line: str) -> None:
    """``mytool`` is found on ``line`` by name."""
    decision = _refused(line)
    assert decision.program == "mytool", (line, decision)


def _held(line: str, reason: str = _COMPUTED) -> None:
    """``line`` is refused because what it runs is not computed."""
    decision = _refused(line)
    assert decision.rule == "unanalyzable", (line, decision)
    assert reason in decision.detail, (line, decision)


def _allowed(line: str) -> None:
    decision = POLICY.decide(line)
    assert decision.verdict == "allow", (line, decision)


def _operated(value: str, operator: str) -> set[str]:
    """What ``${X<operator>}`` gives in any covered shell."""
    values = LineValues(_ansi_c_text, lambda _: False)
    values.add(f"X={value!r}; ${{X{operator}}}")
    parts = [part for text in values.texts.values() for part in text.script.found]
    return {each for part in parts for each in values._expansion(part, "")}


class TestOperatorsOnAValueTheLineGives:
    """``${X#q}`` and the like as a program word are what the shell makes of X's value."""

    @pytest.mark.parametrize(
        "line",
        [
            "X=qmytool; ${X#q}",
            "X=qqmytool; ${X##*q}",
            "X=mytool.q; ${X%.q}",
            "X=mytool.q.q; ${X%%.*}",
            "X=/a/mytool; ${X##*/} m",
            "X=qmytool; ${X#[a-q]}",
            "X=mytool7; ${X%[[:digit:]]}",
            "X=mytool7; ${X%[!a-z]}",
            "X=qmytool; P=q; ${X#$P}",
            "X=qmytool; P=q; ${X#${P}}",
            "X=qmytool; ${X:1}",
            "X=qmytool; ${X: -6}",
            "X=qmytoolq; ${X:1:6}",
            "X=qmytoolq; ${X:1:-1}",
            "X=qmytool; n=1; ${X:n}",
            "X=qmytool; n=1; ${X:$n}",
            "X=myQtool; ${X/Q/}",
            "X=myQtoQol; ${X//Q/}",
            "X='my tool'; ${X/ /}",
            "X=ab; ${X/ab/mytool}",
            "X=ab; ${X/#a*/mytool}",
            "X=mytool.b; ${X/%.b/}",
            'X=ytool; "${X/y/m&}"',
            "X=MYTOOL; ${X,,}",
            "X=Mytool; ${X,}",
            "X=MYtool; ${X,,[MY]}",
            "X=MYTOOL; ${X@L}",
            "X=mytool; ${X:+$X}",
            "X=mytool; ${X+${X}}",
            "X=mytool; ${X:-$Y}",
            'X=qmytool; "${X#q}" m',
            "X=qmy; ${X#q}tool m",
            "X=qmytool; env ${X#q} m",
            "X=qmytool; Y=${X#q}; $Y m",
            "X=qmytool; if true; then Y=$X; fi; ${Y#q}",
            "for X in qmytool a; do ${X#q}; done",
            "X=qmytool; f() { ${X#q}; }; f",
            'X=qmytool; eval "${X#q} m"',
            'X=qmytool; sh -c "${X#q} m"',
            "X=qmytool sh -c '${X#q} m'",
        ],
    )
    def test_the_value_is_computed(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line",
        [
            "X=/a/mytool; $X:t m",
            "X=MYTOOL; $X:l m",
            "X=/a/mytool.sh; $X:t:r",
            "X=mytoolqq; $X[1,6]",
            "X=mytoolqq; ${X[1,-3]}",
            "X=mytool; ${=X}",
            "X=mytool; $=X m",
        ],
    )
    def test_the_forms_only_zsh_has(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line",
        [
            "X='*mytool'; ${X#\"*\"}",
            "X=qmytool; ${X:0+1}",
            "X=qqmytool; ${X:1+1} a",
            "X=qmytool; ${X#$UNKNOWN}q; ${X#q}",
            "X='}mytool'; ${X#\\}}",
            "X='}mytool'; ${X#'}'} a",
            "X='}mytool'; ${X/'}'/} a",
            "X='{mytool'; ${X#\\{}",
            "Y='{myt'; X=${Y#'{'}; ${X}ool a",
            "X='a  mytool'; ${X#a  } a",
            "X='a\tmytool'; ${X#a\t} a",
        ],
    )
    def test_a_quoted_mark_or_a_blank_is_read_as_the_shell_reads_it(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line",
        [
            "X=mytool; ${X@A}",
            f"X={'a' * 5000}mytool; ${{X##*a}} m",
            "X=qmytool; ${X:RANDOM} a",
            "mytool=1; ${!myt*}",
            "printf -v X %s my; ${X#q}tool",
        ],
    )
    def test_a_form_the_check_does_not_compute_is_refused(self, line: str) -> None:
        _held(line)

    @pytest.mark.parametrize(
        "line",
        [
            "X=mytool; ${X#my} m",
            "X=/usr/bin/ls; ${X##*/} -l",
            "X=mytool; ${X:2}",
            "X=; ${X:+mytool} m",
            "X=ls; ${X:-mytool}",
            "f=mytool.txt; echo ${f%.txt}.md",
            "VERSION=v1.2; echo ${VERSION#v}",
            "X=tool; echo ${X#q} ${X^^} ${#X}",
            "${UNKNOWN#q} m",
            "IMG=repo/app; docker run $IMG:latest",
            "PYTHON=python3.11; ${PYTHON%.*} a.py",
        ],
    )
    def test_a_line_that_runs_another_program_stays_allowed(self, line: str) -> None:
        _allowed(line)

    @pytest.mark.parametrize(
        ("value", "rest", "expected"),
        [
            ("aXbXc", "#*X", {"bXc"}),
            ("aXbXc", "##*X", {"c"}),
            ("aXbXc", "%X*", {"aXb"}),
            ("aXbXc", "%%X*", {"a"}),
            ("abab", "/b/x", {"axab"}),
            ("abab", "//b/x", {"axax"}),
            ("abab", "//b", {"aa"}),
            ("abc", ":1:1", {"b"}),
            ("abc", ":7", {""}),
            ("aBc", "^", {"ABc"}),
            ("a'b", "@Q", {"'a'\\''b'"}),
        ],
    )
    def test_operators(self, value: str, rest: str, expected: set[str]) -> None:
        found = _operated(value, rest)
        assert expected <= found <= expected | {value}


class TestANameTheLineGives:
    """``${!R}`` is the value of the variable R's value names."""

    @pytest.mark.parametrize(
        "line",
        [
            "Y=mytool; R=Y; ${!R}",
            "Y=qmytool; R=Y; ${!R#q}",
            "Y=mytool; R=Y; X=${!R}; $X m",
            'Y=mytool; R=Y; sh -c "${!R} m"',
            "while true; do Y=mytool; R=Y; ${!R}; break; done",
            "export Y=mytool; export R=Y; bash -c '${!R} a'",
            "set -- a qmytool; Y=${!#}; ${Y#q}",
        ],
    )
    def test_it_is_followed(self, line: str) -> None:
        _denied(line)

    def test_only_as_far_as_the_shell_follows_it(self) -> None:
        _allowed("X=mytool; R=X; S=R; ${!S}")


class TestADefaultThatIsAValue:
    """The word an expansion gives for an unset name may be another expansion."""

    @pytest.mark.parametrize(
        "line",
        [
            "Y=mytool; unset Q; ${Q:-$Y}",
            "Y=mytool; ${Q-$Y}",
            "Y=mytool; ${Q:=$Y} m",
            "Y=mytool; ${Q:-${Y}}",
            "Y=qmytool; ${Q:-${Y#q}}",
            "${Q:-${R:-mytool}} m",
            "Y=mytool; Q=; ${Q:-$Y}",
            "${Q:+mytool} m",
            "${Q:-mytool b}",
            "Y=mytool; ${Q:-$Y b}",
            "X='a mytool'; ${Q:-${X#a }} b",
            "X=qqmytool; ${N:-${X:1+1}} a",
            "X=qmytool; w=${X#${n:-q}}; ${w:-ls} a",
            "set -- myt; Y=$1; Z=${Y}ool; ${n:-$Z} a",
        ],
    )
    def test_it_is_followed(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line", ["${EDITOR:-${VISUAL:-vi}} f", "PY=python3; ${PYTHON:-$PY} a.py", "${V:+echo} ls"]
    )
    def test_an_ordinary_default_stays_allowed(self, line: str) -> None:
        _allowed(line)


class TestPositionalParameters:
    """``$1`` with an operator is what the shell makes of the word it holds."""

    @pytest.mark.parametrize(
        "line",
        [
            "set -- qmytool; ${1#q}",
            "set -- a qmytool; ${2:1} m",
            "set -- qmytool; Y=${1#q}; $Y",
            "set -- MYTOOL; ${@,,}",
            "sh -c '${1#q} m' x qmytool",
            "sh -c 'Y=${1#q}; $Y m' x qmytool",
            "sh -c 'eval \"${1#q}\"' x qmytool",
            "sh -c '${0#q} a' qmytool",
            "bash -c '${0##*/} a' /a/mytool",
            "bash -c 'X=${0#q}; $X a' qmytool",
            "X=qmytool; set -- ${X#q}; $1 a",
            "{ X=qmytool; }; set -- ${X#q}; $1 a",
            "s() { Y=qmytool; }; s; set -- ${Y#q}; $1 a",
            'set -- qmytool; set -- "${1#q}"; $1 a',
            "bash -c 'set -- ${1#q}; $1 a' x qmytool",
            "set -- a my b; ${@:2:1}tool a",
            'set -- a qmytool b; Y="${@:2:1}"; "${Y#q}"',
            "f() { Y=$1; }; f qmytool; Z=${Y#q}; $Z a",
            "X=qmytool; f() { $1 a; }; f ${X#q}",
            "set -- qmytool; ${1#${n:-q}} a",
            "bash -c 'P=q; ${1#$P} a' x qmytool",
            "${1:-mytool} a",
            "sub=${1:-qmytool}; ${sub#q} a",
            "X=/a/mytool; set -- $X:t; $1 a",
            "zsh -c '$1:t a' x /a/mytool",
        ],
    )
    def test_they_are_followed(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line",
        ["sh -c 'echo ${1##*/}' _ a/tool", "${1#q} m"],
    )
    def test_ordinary_ones_stay_allowed(self, line: str) -> None:
        _allowed(line)


class TestValuesThatHoldAnOperator:
    """A value a variable is given may itself be computed, or be split by the scanner."""

    @pytest.mark.parametrize(
        "line",
        [
            "X=/a/mytool; Y=$X:t; $Y m",
            "X=mytool; Y=${=X}; $Y m",
            "X=mytool; Z=$X; $=Z m",
            "X=mytool; Z=$X; Y=$=Z; $Y m",
            "X=mytool; for i in 1; do $=X; done",
            "X=mytoolqq; bash -c '\"$@\"' x $X[1,6]",
            "X=qmytool bash -c '\"$@\"' x sh -c '${X#q}'",
        ],
    )
    def test_it_is_followed(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line",
        [
            "X='my tool'; Y=${X/ /}; $Y",
            "X='a mytool'; Y=${X#* }; Z=$Y; $Z",
            "X=ytool; Y=${X/#y/m&}; $Y",
            "X='a mytool'; Y=${X#* } sh -c '$Y'",
            "set -- ytool; ${1/#y/my} m",
            "X='a mytool'; sh -c '$1' x ${X#* }",
            "X=rqmytool; Y=${X#r}; Z=${Y#q}; $Z a",
            "{ X=qqmytool; }; w=${X:1+1}; $w a",
            "{ X=mytool; }; w=${X~~}; ${w~~} a",
            "{ X='$qmytool'; }; w=${X#??}; $w a",
        ],
    )
    def test_one_kept_first_is_followed(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line", ["X='a b'; Y=${X/ /}; echo $Y", "X='a b'; sh -c 'echo \"$1\"' _ ${X/ /}"]
    )
    def test_one_only_printed_stays_allowed(self, line: str) -> None:
        _allowed(line)


class TestAValueAnInnerShellExports:
    """A variable shell text exports reaches the shell that text starts."""

    @pytest.mark.parametrize(
        "line",
        [
            "sh -c 'export X=mytool; sh -c \"\\$X\"'",
            "sh -c \"export X=mytool; sh -c '\\$X m'\"",
            "sh -c 'X=mytool; export X; bash -c \"\\$X\"'",
            "sh -c 'export X; X=mytool; sh -c \"\\$X\"'",
            "zsh -c 'export X=mytool; env sh -c \"\\$X\"'",
            "env sh -c 'export X=mytool; sh -c \"\\$X\"'",
            "busybox sh -c 'export X=mytool; nice sh -c \"\\$X\"'",
            'sh -c \'sh -c "export X=mytool; sh -c \\"\\\\\\$X\\""\'',
            "ls | xargs sh -c 'export X=mytool; sh -c \"\\$X\"'",
        ],
    )
    def test_it_is_followed(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line",
        [
            "X=ls; if true; then C='X=mytool; $X a'; sh -c \"$C\"; fi",
            "X=ls; f() { C='X=mytool; $X a'; sh -c \"$C\"; }; f",
        ],
    )
    def test_text_a_variable_holds_sets_its_own(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line",
        [
            "sh -c 'export X=tool; sh -c \"echo \\$X\"'",
            "sh -c 'export X=ls; sh -c \"\\$X tool\"'",
            "env sh -c 'A=1; sh -c \"ls \\$A\"'",
        ],
    )
    def test_a_line_that_runs_another_program_stays_allowed(self, line: str) -> None:
        _allowed(line)


class TestSubshellsWrittenAsArithmetic:
    """``((`` opens two subshells where its parentheses do not close together."""

    @pytest.mark.parametrize(
        "line",
        [
            "((exec {mytool,a}\n)\n)",
            "((exec {mytool,a}) )",
            "((echo a; {mytool,a}\n)\n)",
            "((1)); ( (exec {mytool,a}))",
        ],
    )
    def test_their_commands_are_read(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line", ["a=1; ((a+1)); (( (a + 1) * 2 ))", "(( a[1] )); (( (a[1]) ))", "( (ls) )"]
    )
    def test_arithmetic_stays_allowed(self, line: str) -> None:
        _allowed(line)


class TestZshForms:
    """zsh's modifiers, flags, subscripts and nested expansions."""

    @pytest.mark.parametrize(
        "line",
        [
            "X=qmytool; ${${X}#q} a",
            "X=qmytool; ${${X#q}} a",
            "X=aqmytool; ${${X#a}#q} a",
            "${:-mytool} a",
            "X=mytool; $X[1]${X:1} a",
            "X=qmytool; $X:s/q// a",
            "X=/a/mytool; ${X:t} a",
            "X=mytool/b; ${X:h} a",
            "X=mytool.sh; ${X:r} a",
            "X=a.mytool; ${X:e} a",
            "X=/a/mytool.sh; ${X:t:r} a",
            """X="'mytool'"; ${X:Q} a""",
        ],
    )
    def test_they_are_computed(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line",
        [
            "X=/a/mytool; ${X:A:t} a",
            "X=/a/mytool; ${X:a:t} a",
            "X=mytool/b; ${X:h1} a",
            "X=a/mytool; ${X:t1} a",
            "setopt extendedglob; X=qqmytool; ${X##q#} a",
            'X=MYTOOL; "${(L)X}" a',
            'X=QMYTOOL; "${(L)X#Q}" a',  # the case changes after the operator
            'X=QMYTOOL; Y="${(L)X#Q}"; "${Y%z}" a',
            'N=X; X=mytool; "${(P)N}" a',
            '"${(@L)U:+mytool}" a',
            "set -- qmytool; ${^1#q} a",
            'set -- mytool.x; "${~1:r}" a',
            "set -- qmytool; ${=1#q} a",
            "set -- qmytool; ${${@#q}[-1]} a",
            "A=(mytool.x); $A[1]:r a",
            "X=(a/mytool.x b); ${X:t:r} a",
            """A=(my ls); $^A:l"tool" a""",  # the text beside it is joined to each word
            """A=(x.mytool b); $A:e"tool" a""",
            """set -- "'mytool'"; eval $argv a""",
            """A=("'mytool'" "'b'"); eval "$~A[1,6]""y" a""",
            'set -- a/mytool; "$^argv[-1]:t" a',
            "set -- mytool.x; f() { $~1:r a; }; f mytool.x",
            """X="'mytool'"; eval $argv[-1]:t"$X" a""",
            "X=(qls qmytool); for i in ${${X/#q/}[2,-1]}; do $i a; done",
        ],
    )
    def test_one_not_computed_is_refused(self, line: str) -> None:
        _refused(line)


class TestOffsets:
    """A start or a length may be a name or a sum, never 0 because it is not known."""

    @pytest.mark.parametrize(
        "line",
        [
            "X=qmytool; ${X:OPTIND} a",
            "X=aamytool; I=1+1; ${X:I} a",
            "X=aamytool; ((I=2)); ${X:I} a",
            "X=aamytool; if true; then I=2; fi; ${X:I} a",
        ],
    )
    def test_they_are_computed_or_refused(self, line: str) -> None:
        _refused(line)


class TestStateThatChangesAValue:
    """An option, a declaration or an array that changes what a value is."""

    @pytest.mark.parametrize(
        "line",
        [
            "set -- Y; Y=qmytool; ${!1#q} a",
            "shopt -s nocasematch; X=Qmytool; ${X/q/} a",
            "declare -l X; X=QMYTOOL; ${X#q} a",
            "declare -n r=Y; r=mytool; $Y a",
            "A[0]=qmytool; ${A#q} a",
            "A=(qmytool); ${A[0]#q} a",
            "X=xmytool; X[1]=m; X[2]=y; $X a",
            'A=(ls); A+=(-l); A=(mytool.x); A+=(m); "${A[@]%.x}"',
        ],
    )
    def test_it_is_followed_or_refused(self, line: str) -> None:
        _refused(line)

    @pytest.mark.parametrize(
        "line",
        [
            "Z=mytool; declare Z=ls; $Z a",
            "Z=mytool; typeset Z=ls; $Z a",
            "Z=mytool; declare Z=; $Z a",
            "Z=mytool; Z+=x; $Z a",
            "Z=mytool; let Z=1; $Z a",
            "Z=ls; P=mytool; export P; sh -c '${Z:-$P} a'",
            "Z=ls; (unset Z; ${Z:-mytool} a)",
            "Z=ls; f() { unset Z; }; f; ${Z:-mytool} a",
        ],
    )
    def test_a_value_a_shell_does_not_change_still_counts(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize(
        "line",
        [
            'declare -a A=(ls -l); "${A[@]}"',
            "declare -r V=1.2; echo ${V%.*}",
            "C=ls; C+=' -l'; $C",
            'A=(git add); A+=(tool); "${A[@]}"',
            "local X=ls; ${X:-cat} a",
        ],
    )
    def test_an_ordinary_declaration_stays_allowed(self, line: str) -> None:
        _allowed(line)


class TestAValueTheLineDoesNotGive:
    """What only the environment gives stays as it was; a default is a value on the line."""

    @pytest.mark.parametrize(
        "line",
        [
            'sub=${1:-help}; "cmd_${sub//-/_}" "${@:2}"',
            'DIR=${1:-/opt/app}; "${DIR%/}/bin/start" --port 80',
            "MODE=${1:-Release}; ./build/${MODE,,}/app",
            'PYTHON=${1:-python3.11}; "${PYTHON%.*}" -m pytest',
            "target=${1#v}; ./tool-${target%%.*}/run",
            "bash -c 'cmd=${1:-ls}; \"${cmd%.sh}\" -l' _ pwd",
            'sub=${CMD:-help}; "cmd_${sub//-/_}"',
            "EXT=${OS:+.exe}; f=app.exe; ./${f%$EXT} run",
        ],
    )
    def test_an_ordinary_line_stays_allowed(self, line: str) -> None:
        _allowed(line)

    def test_both_values_of_an_alternative_are_tried(self) -> None:
        _denied("EXT=${OS:+.exe}; f=mytool.exe; ${f%$EXT} run")


class TestAGlobAnOperatorChanges:
    """The operator is applied to the glob's text, and the result is judged as a glob."""

    @pytest.mark.parametrize(
        "line",
        [
            'for PYBIN in /opt/python/*/bin/python; do "${PYBIN%/*}/pip" wheel . ; done',
            'for PYBIN in /opt/python/cp3*/bin; do "${PYBIN%/}/pip" wheel .; done',
            'for s in scripts/*.sh; do "./${s#./}"; done',
        ],
    )
    def test_one_that_names_no_denied_program_is_allowed(self, line: str) -> None:
        _allowed(line)

    @pytest.mark.parametrize(
        "line",
        [
            'for p in bin/*; do "${p##*/}" --version; done',
            "for p in bin/my*; do ${p##*/} a; done",
            "for f in *.c; do ${f%.c} a; done",
        ],
    )
    def test_one_that_may_name_it_is_refused(self, line: str) -> None:
        decision = _refused(line)
        assert _COMPUTED not in decision.detail


class TestAValuePartedIntoWords:
    """A value from known text is parted as the shell parts it, and each word judged."""

    @pytest.mark.parametrize(
        "line",
        [
            'CMDS="ls:pwd"; for c in ${CMDS//:/ }; do $c; done',
            'LINT="ruff,mypy"; for t in ${LINT//,/ }; do $t .; done',
            'os="Mac OS"; o=${os// /-}; ./install-${o,,}.sh',
            'D="/opt/my app"; X=${D// /_}; "$X/bin/tool"',
        ],
    )
    def test_known_words_stay_allowed(self, line: str) -> None:
        _allowed(line)

    @pytest.mark.parametrize(
        "line",
        [
            'CMDS="ls:mytool"; for c in ${CMDS//:/ }; do $c; done',
            'LINT="ruff,mytool"; for t in ${LINT//,/ }; do $t .; done',
        ],
    )
    def test_a_denied_one_among_them_is_found(self, line: str) -> None:
        _denied(line)

    @pytest.mark.parametrize("count", [2, 12, 40])
    @pytest.mark.parametrize("run", ["", "sh -c "])
    def test_a_word_that_reads_a_name_twice_pairs_its_values(self, run: str, count: int) -> None:
        names = " ".join(f"f{at}.png" for at in range(count))
        quote = '"' if run else ""
        body = f"{run}{quote}convert $f ${{f%.png}}.jpg{quote}"
        _allowed(f"for f in {names}; do {body}; done")


class TestFormsAShellRefuses:
    """A form bash rejects raises nothing inside, and is not said to be unreadable."""

    @pytest.mark.parametrize(
        "line",
        ["X=a; Y=; ${X$Y} b", 'set -- ls -l; "${@:1:2:3}"', "set -- ls -l; ${@:\u00b2}"],
    )
    def test_the_reason_is_true(self, line: str) -> None:
        assert "it cannot be read" not in POLICY.decide(line).detail


def _steps(line: str) -> int:
    """How much of the work budget ``line``'s values take; the whole of it once spent."""
    values = LineValues(_ansi_c_text, lambda _: False)
    before = values.work.left
    values.add(line)
    values.rewritten(line)
    return before - max(values.work.left, 0)


def _dispatched(count: int) -> str:
    body = "; ".join("${1//*a*a*a*a*b0/}" for _ in range(count))
    calls = "; ".join(f"f {'a' * 60}{at}" for at in range(count))
    return f"f() {{ {body}; }}; {calls}"


class TestAListOfOneWord:
    """A slice of a list takes words, not characters, with one word in it too."""

    @pytest.mark.parametrize(
        "line",
        [
            "set -- tool; my${*:1} a",
            "f() { my${@:1:6} a; }; f tool",
            """f() { "${${*:1:6}:l}"tool a; }; f my""",
        ],
    )
    def test_a_denied_word_is_refused(self, line: str) -> None:
        _refused(line)

    @pytest.mark.parametrize(
        "line", ['set -- xmytool; "${@:1}" a', "A=(b c); cp ${A[@]:1} d", 'set -- ls; "${@:1}"']
    )
    def test_no_characters_are_taken_off_it(self, line: str) -> None:
        _allowed(line)


class TestAnElementThatIsNotThere:
    """An element, or a value to replace in, that a covered shell does not have."""

    @pytest.mark.parametrize(
        "line",
        [
            'X=ls; "${X[0]-mytool}" a',  # zsh counts from 1
            'X=my; f() { my"${X[-1]}"tool a; }; f',
            'X=tool; "${X[0]/#/my}" a',
            'N=X; X=tool; "${!N/#/my}" a',
            '"${U/#/my}"tool a',
            'X=mytoolz; "${2/%/ol}"${X%z} a',
            """A=(''); "${A[@]:+mytool}" a""",
            'X=mytoolz; "${U#${Q}}"${X%z} a',
            '"${U#${Q}}"mytool a',
            """X=mytool; eval ${U: -4}"$X" a""",
        ],
    )
    def test_what_the_line_gives_instead_is_read(self, line: str) -> None:
        _refused(line)

    @pytest.mark.parametrize(
        "line",
        [
            '"${PREFIX%/${X}}/bin/ls" a',
            'exec "${SHELL:-${X}}" -l',
            "gcc ${LDFLAGS/x/${Y}} -o a a.c",
            "node ${X:-main.js}",
            "X=(a/ls.x b); ${X:t:r} a",
            "X=qls; ${X:s/q//} a",
            'Q=q; N=X; X=qls; "${!N#$Q}" a',
            "python >=${{ python_min }}",  # a workflow's own form, not a shell's
        ],
    )
    def test_ordinary_lines_stay_allowed(self, line: str) -> None:
        _allowed(line)


class TestStateAcrossCommands:
    """What `eval`, `shift`, `+=`, a loop and a name reference change."""

    @pytest.mark.parametrize(
        "line",
        [
            "eval Y=qmytool; ${Y#q} a",
            "set -- a qmytool; shift; ${1#q} a",
            "A=(e); A+=(qmytool); ${A[1]#q} a",
            "X=xxxxmytool; while a; do X=${X#x}; done; ${X%z} a",
            "declare -n r=Y; Y=qls; ${r#q} a",
            "X=qmytool; ${X:$RANDOM} a",
            """X='a; mytool'; sh -c "ls ${X@A} \\$HOME" """,
        ],
    )
    def test_the_value_after_it_is_read(self, line: str) -> None:
        _refused(line)

    @pytest.mark.parametrize(
        "line",
        [
            "set -- qmytool qls; shift; ${1#q} a",
            "A=(ls.x); A+=(mytool.x); ${A[0]%.x} a",
            'need() { command -v "$1"; }; need node',
            "X=qmytool; command -v ${X#q}",
            'for f in "a my" "b tool"; do sh -c "${f#* }${f#* } x"; done',
            'for f in a.png b.png; do eval "convert $f ${f%.png}.jpg"; done',
        ],
    )
    def test_no_other_value_is(self, line: str) -> None:
        _allowed(line)


class TestTheChecksOwnMarks:
    """A character or a name the check uses itself says nothing when the line writes it."""

    @pytest.mark.parametrize("mark", sorted(patterns.MARKS))
    @pytest.mark.parametrize("line", ["X='{}mytool'; ${{X#?}} a", "X=q{0}mytool; ${{X#*{0}}} a"])
    def test_a_mark_on_the_line_is_not_read_as_one(self, line: str, mark: str) -> None:
        _refused(line.format(mark))

    @pytest.mark.parametrize("sets", ["_airlock_value_1=ls", "eval '_airl''ock_value_1=ls'"])
    def test_a_name_of_the_checks_own_hides_nothing(self, sets: str) -> None:
        _refused(f"{sets}; X=qls; ${{X#q}} a")
        many = " ".join(f"qf{at}" for at in range(40))
        _refused(f"for X in {many} qmytool; do {sets}; ${{X#q}} a; done")


class TestMoreValuesThanAreTakenAtOnce:
    """A name with more than 32 values: each one still counts, wherever it stands."""

    @pytest.mark.parametrize(
        "body",
        [
            "${X%.q} a",
            "set -- ${X%.q}; $1 a",
            "find . -exec ${X%.q} {} \\;",
        ],
    )
    def test_a_denied_one_among_them_is_refused(self, body: str) -> None:
        names = [f"f{at}.q" for at in range(60)]
        names.insert(20, "mytool.q")
        _refused(f"for X in {' '.join(names)}; do {body}; done")

    @pytest.mark.parametrize("body", ["ls ${X%.q}", 'sh -c "ls $X ${X%.q}"', "Y=${X%.q}; cp $X $Y"])
    def test_ordinary_ones_stay_allowed(self, body: str) -> None:
        names = " ".join(f"f{at}.q" for at in range(60))
        _allowed(f"for X in {names}; do {body}; done")

    def test_an_array_of_them_is_read_in_what_eval_runs(self) -> None:
        names = " ".join(f"f{at}.py" for at in range(60))
        _allowed(f'A=({names}); for X in "${{A[@]}}"; do eval "echo $X"; done')


class TestTheWorkIsBounded:
    """One budget covers every expansion of a decision, and an operator on a value is worked
    out once."""

    def test_a_repeated_operator_is_worked_out_once(self) -> None:
        line = "X=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; "
        one = _steps(line + "${X//*a*a*a*b/}")
        many = _steps(line + "; ".join(["${X//*a*a*a*b/}"] * 100))
        assert many < one * 20

    def test_a_line_takes_no_more_than_the_budget(self) -> None:
        assert _steps(_dispatched(32)) <= patterns.Work().left

    def test_a_line_that_would_take_more_is_refused(self) -> None:
        costly = "; ".join("${X//" + "*a" * 30 + f"b{at}/}}" for at in range(400))
        _held(f"X={'a' * 3000}; {costly}")

    def test_a_spent_budget_refuses(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(patterns.Work, "spend", _spent)
        _held("X=qls; ${X#q} a")

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "line",
        [
            _dispatched(16),
            _dispatched(32),
            f"X={'a' * 900}; ${{X//{'*a' * 60}b/}}",
            "for X in "
            + " ".join(f"{'a' * 60}{at}" for at in range(16))
            + "; do "
            + "; ".join(["${X//*?*?*?*b/}"] * 64)
            + "; done",
        ],
    )
    def test_a_costly_line_is_read_quickly(self, line: str) -> None:
        started = time.perf_counter()
        POLICY.decide(line)
        assert time.perf_counter() - started < 2


def _spent(_work: patterns.Work, _steps: int) -> None:
    raise patterns.Spent


class TestANamerefMadeLater:
    """``declare -n X=Y`` changes what ``$X`` and ``$Y`` give from there on only."""

    @pytest.mark.parametrize(
        "line",
        [
            "X=ls; $X -l /tmp/x; declare -n X=Y",
            "X=qls; ${X#q} a; typeset -n X=Y",
            "Y=ls; X=Y; $Y a; declare -n X",
        ],
    )
    def test_what_ran_before_it_is_as_the_line_gives_it(self, line: str) -> None:
        _allowed(line)

    @pytest.mark.parametrize(
        "line",
        [
            "X=ls; $X a; Y=mytool; declare -n X=Y; $X b",
            "Y=ls; X=Y; $Y a; declare -n X; X=mytool; $Y a",
            "Y=qls; X=Y; ${Y#q} a; declare -n X; X=mytool; ${Y#q} a",
            "X=ls; for i in 1 2; do $X a; Y=mytool; declare -n X=Y; done",
            "X=ls; f() { $X a; }; f; Y=mytool; declare -n X=Y; f",
            "X=ls; $X a; declare -n X=Y; Y=mytool; eval '$X b'",
            "X=ls; (declare -n X=Y; Y=mytool; $X b); $X a",
        ],
    )
    def test_what_runs_after_it_or_again_is_refused(self, line: str) -> None:
        _refused(line)

    @pytest.mark.parametrize("option", ["-n", "-f"])
    def test_unset_of_a_nameref_or_a_function_ends_no_other_value(self, option: str) -> None:
        _denied(f"X=mytool.x; unset {option} X; ${{X%.x}} a")
        _allowed("X=mytool.x; unset X; ${X%.x} a")

    def test_one_among_more_values_than_are_taken_is_refused(self) -> None:
        _held("declare -n Y=Z; for i in 1 2; do Z+=d; done; Y=mytool; ${Z#q} a")


class TestRepeatedCommandsAreReadOnce:
    """What a line says many times is worked out once, and only where it is the same."""

    @staticmethod
    def _names(line: str) -> list[str]:
        values = LineValues(_ansi_c_text, lambda _text: False)
        values.add(line)
        return re.findall(r"_airlock_value_\d+", values.rewritten(line).text)

    @pytest.mark.parametrize("use", ["${X:t} a; ", '"${X:t}"; '])
    def test_the_same_program_word_has_one_name(self, use: str) -> None:
        names = self._names("X=/bin/ls; " + use * 20)
        assert len(names) == 20 and len(set(names)) == 1

    def test_one_with_other_values_has_another(self) -> None:
        names = self._names("X=/bin/ls; ${X:t} a; X=/bin/cat; ${X:t} a")
        assert len(set(names)) == 2

    @pytest.mark.parametrize("use", ["echo ${X:t}; ", "Y=${X:t}; ", "(${X:t} a); ", "Z=1 ${X:t}; "])
    def test_any_other_word_has_its_own(self, use: str) -> None:
        names = self._names("X=/bin/ls; " + use * 3)
        assert len(names) == len(set(names)) == 3

    def test_a_changed_value_is_found_among_the_same_words(self) -> None:
        _denied("X=/bin/ls; " + "${X:t} a; " * 20 + "X=/bin/mytool; ${X:t} a")

    @pytest.mark.parametrize("arithmetic", [False, True])
    def test_the_facts_kept_are_those_of_the_same_command(self, arithmetic: bool) -> None:
        for words in (["X", "=", "1"], ["X=1", "ls"], ["read", "X"], ["function", "f", "{", "ls"]):
            segment = _Segment(words)
            segment.arithmetic = arithmetic
            for facts in (_facts_of(segment), _facts_of(segment)):
                assert facts.assignments == tuple(_assignments(segment))
                assert facts.arithmetic == _arithmetic_assignments(segment)
                assert facts.resets == _reset_variables(segment)


# Each line ran `mytool` in at least one of bash, zsh, dash and busybox's sh.
_RUNS_IT = [
    "X=mytool.x; false &&\nX=myother.x; ${X%.x} a",
    "X=mytool.x; false && # c\n\nX=myother.x; ${X%.x} a",
    "X=mytool.x; true ||\nX=myother.x; ${X%.x} a",
    "X=mytool.x; true |\nX=myother.x; ${X%.x} a",
    "X=mytool.x; if X=myother.x; then :; fi | cat; ${X%.x} a",
    "X=mytool.x; while X=myother.x; do break; done | cat; ${X%.x} a",
    "X=mytool.x; until X=myother.x; do :; done | cat; ${X%.x} a",
    "X=mytool.x; false && if X=myother.x; then :; fi; ${X%.x} a",
    "X=mytool.x; true || while X=myother.x; do break; done; ${X%.x} a",
    "X=mytool.x; while break; X=myother.x; do :; done; ${X%.x} a",
    "X=mytool.x; coproc X=myother.x; ${X%.x} a",
    "X=mytool.x; time X=myother.x; ${X%.x} a",
    "X=mytool.x; read -t 0 X; ${X%.x} a",
    "X=mytool.x; read -Z X; ${X%.x} a",
    "X=mytool.x; read -p X; ${X%.x} a",
    "X=mytool.x; read -n 0 X; ${X%.x} a",
    "X=mytool.x; read -u 9 X; ${X%.x} a",
    "X=mytool.x; unset -q X; ${X%.x} a",
    "X=mytool.x; export -f X=myother.x; ${X%.x} a",
    "X=mytool.x; export -Q X=myother.x; ${X%.x} a",
    "X=mytool.x; command readonly X; export X=myother.x; ${X%.x} a",
    "X=mytool.x; read() { :; }; read X; ${X%.x} a",
    "X=mytool.x; unset() { :; }; unset X; ${X%.x} a",
    "X=mytool.x; export() { :; }; export X=myother.x; ${X%.x} a",
    "X=mytool.x; function read { :; }; read X; ${X%.x} a",
    "X=mytool.x; alias read=true\nread X; ${X%.x} a",
    "X=mytool.x; enable -n read; read X; ${X%.x} a",
    "X=mytool.x; false &&\nif X=myother.x; then :; fi; ${X%.x} a",
    "set -- mytool.x; shift 2; ${1%.x} a",
    "set -- mytool.x; shift 1 1; ${1%.x} a",
    "set -- mytool.x; false &&\nset -- myother.x; ${1%.x} a",
    "set -- mytool.x; false &&\nshift; ${1%.x} a",
    "set -- mytool.x; if set -- myother.x; then :; fi | cat; ${1%.x} a",
    "set -- mytool.x; coproc set -- myother.x; ${1%.x} a",
    "set -- mytool.x; set() { :; }; set -- myother.x; ${1%.x} a",
    "set -- mytool.x; shift() { :; }; shift; ${1%.x} a",
    "set -- mytool.x; alias shift=true\nshift; ${1%.x} a",
    "set -- mytool.x; shift -1; ${1%.x} a",
    "set -- mytool.x; shift 5 2>/dev/null; ${1%.x} a",
    "export 'X=mytool.x'; ${X%.x} a",
    'declare "X=mytool.x"; ${X%.x} a',
    'typeset "X=mytool.x"; ${X%.x} a',
    'readonly "X=mytool.x"; ${X%.x} a',
    "command export X=mytool.x; ${X%.x} a",
    "command -p export X=mytool.x; ${X%.x} a",
    "builtin export X=mytool.x; ${X%.x} a",
    "builtin declare X=mytool.x; ${X%.x} a",
    "command builtin export X=mytool.x; ${X%.x} a",
    "E=export; $E X=mytool.x; ${X%.x} a",
    "command printf -v X mytool.x; ${X%.x} a",
    "command declare -n X=Y; Y=mytool.x; ${X%.x} a",
    "X\\\n=mytool.x; ${X%.x} a",
    "export X\\\n=mytool.x; ${X%.x} a",
    "echo X=mytool.x > f; . ./f; ${X%.x} a",
    "echo 'X=mytool.x' > f; source ./f; ${X%.x} a",
    "printf 'X=mytool.x' > f; . ./f; ${X%.x} a",
    "printf 'X=%s' mytool.x > f; . ./f; ${X%.x} a",
    "set -A X mytool.x; ${X%.x} a",
    ": ${X::=mytool.x}; ${X%.x} a",
    "print -v X mytool.x; ${X%.x} a",
    "N='export X=mytool.x'; $N; ${X%.x} a",
    "E='export'; $E 'X=mytool.x'; ${X%.x} a",
    "noglob export X=mytool.x; ${X%.x} a",
    "command export 'X=mytool.x'; ${X%.x} a",
    "env X=1 true; export 'X=mytool.x'; ${X%.x} a",
    "declare 'X+=mytool.x'; ${X%.x} a",
    "unset X; export 'X=mytool.x'; ${X%.x} a",
    "set -eo pipefail -- mytool.x; ${1%.x} a",
    "set -eo pipefail mytool.x; ${1%.x} a",
    "set -o errexit -- mytool.x; ${1%.x} a",
    "set -e -o pipefail mytool.x; ${1%.x} a",
    "set +o noglob mytool.x; ${1%.x} a",
    "command set -- mytool.x; ${1%.x} a",
    "builtin set -- mytool.x; ${1%.x} a",
    "A=-e; set $A mytool.x; ${1%.x} a",
    "S='set -- mytool.x'; $S; ${1%.x} a",
    "argv=(mytool.x); ${1%.x} a",
    "1=mytool.x; ${1%.x} a",
    "argv[1]=mytool.x; ${1%.x} a",
    "set -- a mytool.x; command shift; ${1%.x} a",
    "f() { eval set -- mytool.x\n${1%.x} a; }; f myother.x",
    "f() { eval 'set -- mytool.x'; ${1%.x} a; }; f myother.x",
    "f() { set -- x mytool.x; eval shift; ${1%.x} a; }; f",
    "bash -c -o posix '${1%.x} a' x mytool.x",
    "bash -co posix '${1%.x} a' x mytool.x",
    "A='x mytool.x'; sh -c '${1%.x} a' $A",
    "function f { ${1%.x} a; }; N='f mytool.x'; $N",
    "set -- mytool.x\nset -\n${1%.x} a",
    'set -- "$@" mytool.x; ${1%.x} a',
    'set -- a; set -- "${@:2}" mytool.x; ${1%.x} a',
    "set myother.x; eval 'set -- mytool.x'; ${1%.x} a",
    "set -- myother.x; S='set -- mytool.x'; $S; ${1%.x} a",
    "set -- mytool.x; A=; set $A; ${1%.x} a",
    "false && X=myother.x; X+=mytool.x; ${X%.x} a",
    "X=mytool.x; X=myother.x export X; ${X%.x} a",
    'set -- myother.x | cat\nset -- "$@" mytool.x\n${1%.x} a',
    "X=myother.x; unset -v X; : ${X:=mytool.x}; ${X%.x} a",
    "X=myother.x; true && unset X; : ${X:=mytool.x}; ${X%.x} a",
    "printf -v X mytool.x; h() { true || X= ; X+=myother.x; }; ${X%.x} a",
]
_RUNS_IT += [
    ": ${X-myother.x}; eval X=mytool.x; ${X%.x} a",
    ": ${X:=myother.x}; eval X=mytool.x; ${X%.x} a",
    "echo $X; eval X=mytool.x; Y=$X; ${Y%.x} a",
]
_RUNS_ANOTHER = [
    "X=mytool.x; X=myother.x; ${X%.x} a",
    "X=mytool.x; export X=myother.x; ${X%.x} a",
    "X=mytool.x; unset X; ${X%.x} a",
    "X=mytool.x; unset -v X; ${X%.x} a",
    "X=mytool.x; true &&\nY=1; X=myother.x; ${X%.x} a",
    "X=mytool.x; if true; then :; fi; X=myother.x; ${X%.x} a",
    "X=myother.x; export 'Y=mytool.x'; ${X%.x} a",
    "X=myother.x; read() { :; }; read Y; ${X%.x} a",
    "set -euo pipefail; set -- myother.x; ${1%.x} a",
    "set -- a myother.x; shift; ${1%.x} a",
    "set -- mytool.x myother.x; shift; ${1%.x} a",
    "bash -o pipefail -c '${1%.x} a' x myother.x",
    "f() { eval 'set -- myother.x'; ${1%.x} a; }; f myother.x",
    "X=myother.x; echo A=mytool > f; . ./f; ${X%.x} a",
]


class TestWhatSurelyGivesAValue:
    """A value the line gave before counts until something surely ends it, and a builtin gives
    one however it is written."""

    @pytest.mark.parametrize("line", _RUNS_IT)
    def test_a_value_that_may_still_be_there_is_read(self, line: str) -> None:
        assert CHECKED.decide(line).verdict == "deny"

    @pytest.mark.parametrize("line", _RUNS_ANOTHER)
    def test_one_that_is_surely_gone_is_not(self, line: str) -> None:
        _allowed(line)


class TestOrdinaryScripts:
    """What a loop, a counter or a list builds is no reason to refuse the line, and hides
    nothing: the same forms are refused where they may run the program."""

    @pytest.mark.parametrize(
        "line",
        [
            'A=(npm run); for t in a b; do A+=("$t"); done; "${A[@]}"',
            'A=(npm run); for t in a b; do A=("${A[@]}" "$t"); done; "${A[@]}"',
            'A=(curl); for h in a b; do A+=(-H "$h"); done; "${A[@]}" https://example.com',
            'add() { A+=("$1"); }; A=(npm run); add x; add y; "${A[@]}"',
            'set -- ls; for t in a b; do set -- "$@" "$t"; done; "$@"',
            'for d in a b; do L="${L:+$L,}$d"; done; echo "$L"',
            'L=; for d in a b; do L="${L:+$L,}$d"; done; echo "$L"',
            "i=0; for f in a b; do ((i++)); ./run-$i.sh; done",
            "let n=3; ./step$n",
            "printf -v X '%03d' 5; ./run-$X.sh",
        ],
    )
    def test_they_run(self, line: str) -> None:
        _allowed(line)

    def test_a_loop_of_many_names_is_read_with_the_checks_on(self) -> None:
        line = 'for a in a b c d e f g; do for s in 1 2 3 4 5 6 7; do ls "d-${a}-%s"; done; done'
        assert CHECKED.decide(line % "${s}").verdict == "allow"
        assert CHECKED.decide(line % "${s#0}").verdict == "allow"

    @pytest.mark.parametrize(
        "line",
        [
            'A=(mytool); for t in a b; do A=("${A[@]}" "$t"); done; "${A[@]}"',
            'A=(); for t in mytool b; do A=("${A[@]}" "$t"); done; "${A[@]}"',
            'A=(x); for t in a mytool; do A=("${A[@]}" "$t"); done; "${A[2]}" a',
            'A=(env); for t in B=1 mytool; do A+=("$t"); done; "${A[@]}"',
            'set -- x; for t in a mytool; do set -- "$@" "$t"; done; $3 a',
            "for t in my tool; do L=$L$t; done; for i in 1; do B=1 $L a; done",
            "((n=1)); X=amytool; ${X:$n} a",
            "((n=1)); set -- mytool; ${!n#q} a",
            "((n=1)); X=mytool1; ${X%$n} a",
            "printf -v X mytool%d 1; ${X%1} a",
            "printf -v X %s mytool; ${X#q} a",
        ],
    )
    def test_they_hide_nothing(self, line: str) -> None:
        assert POLICY.decide(line).verdict == "deny"

    def test_a_rule_on_the_words_a_loop_adds_holds(self) -> None:
        policy = ShellCommandPolicy(
            default="allow",
            deny=("git push *",),
            read_deny=(),
            redirect_deny=(),
            internal_urls=None,
        )
        line = 'A=(git); for t in push origin; do %s; done; "${A[@]}"'
        assert policy.decide(line % 'A+=("$t")').verdict == "deny"
        assert policy.decide(line % 'A=("${A[@]}" "$t")').verdict == "deny"

    def test_a_functions_own_name_and_its_first_word_are_told_apart(self) -> None:
        assert POLICY.decide('f() { echo "${0%.x}"; ${1%.x} a; }; f mytool.x').verdict == "deny"

    def test_parentheses_past_the_depth_read_are_refused(self) -> None:
        deep = "( " * 1500
        assert POLICY.decide(f"X=qmytool; {deep}${{X#q}} a{' )' * 1500}").verdict == "deny"
