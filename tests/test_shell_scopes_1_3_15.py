"""1.3.15: a value is taken as gone only where every covered shell surely ends it.

A ``case`` clause, a function without braces, a redirection that may not open, a ``set``
option one shell refuses, or a form only zsh reads may leave the value before in place, so
the program it names is still judged. ``env`` and ``sudo`` take a variable of any name.
"""

from __future__ import annotations

import pytest

from agent_airlock.shell_command_policy import ShellCommandPolicy

#: Only the program rule judges, so no other check can refuse a line in its place.
POLICY = ShellCommandPolicy(
    default="allow",
    deny=("mytool", "mytool *"),
    read_deny=(),
    redirect_deny=(),
    internal_urls=None,
)

STILL_READ = (
    "P=xmytool\ncat <<E\nx\\\nE\nP=xother\nE\n${P#x} a",
    "P=xmytool; P=xother <1; ${P#x} a",
    'P=xmytool\nal""ias unset=:\nunset P\n${P#x} a',
    'read A B <<< "x qmytool"; ${B#q} a',
    'read A B <<< "$X qmytool"; $B a',
    'read A B <<< "x mytool"; $B a',
    "set -- xmytool b; set -- xother &>/dev/null\n${1#x} a",
    "P=(a xmytool); false && P[0]=q; ${P[1]#x} a",
    "P=(a xmytool); P[0]=q; ${P[@]#x} a",
    '(P=xmytool\ncase $E\nin\n$E)\ndeclare P=xother\n;;\nesac; "${P#x}" a)',
    '(P=xmytool; case b { a) read -r P }; for i; do :; done\n"${P#x}" a)',
    "k() { set -- xmytool b; coproc X { set -- xother; }; ${1#x} a; }; k q",
    "k() { set -- xmytool b; if [[ a = b ]] { set -- xother; }; ${1#x} a; }; k q",
    "k() { set -- xmytool b; repeat 0 { set -- xother; }; ${1#x} a; }; k q",
    "k() { set -- xmytool b; for i in; { set -- xother; }; ${1#x} a; }; k q",
    "k() { set -- xmytool b; function f g { set -- xother; }; ${1#x} a; }; k q",
    "P=xmytool; (case a in a) P=xother;; esac); ${P#x} a",
    "P=xmytool; (case b in a) P=xother;; esac; ${P#x} a)",
    "P=xmytool; (if :; then case b in a) P=xother;; esac; fi; ${P#x} a)",
    "P=xmytool; : |& P=xother; ${P#x} a",
    "P=xmytool; f() P=xother; ${P#x} a",
    "P=xmytool; repeat 0 { :; P=xother; }; ${P#x} a",
    "P=xmytool; if [[ a = b ]] { :; P=xother; }; ${P#x} a",
    "P=xmytool; if (( 0 )) P=xother; ${P#x} a",
    "P=xmytool; while (( 0 )) P=xother; ${P#x} a",
    "P=xmytool; for i () P=xother; ${P#x} a",
    "P=xmytool; case b { a) P=xother; }; ${P#x} a",
    "P=xmytool; function f g { :; P=xother; }; ${P#x} a",
    "P=xmytool; coproc X { :; P=xother; }; ${P#x} a",
    "P=xmytool; case b in a) P=xother ;& b) ${P#x} a;; esac",
    "P=xmytool; case b in a) P=xother ;| b) ${P#x} a;; esac",
    "P=xmytool; if false; then case x in a) ;; fi) P=xother;; esac; fi; ${P#x} a",
    "P=xmytool; if false; then case x in a) :;; fi) P=xother;; esac; fi; ${P#x} a",
    "P=xmytool; f(){ P=xother; echo }; ${P#x} a",
    "P=xmytool; false && { P=xother; echo }; ${P#x} a",
    "P=xmytool; P=xother >&7; ${P#x} a",
    "P=xmytool; P=xother 2>&7; ${P#x} a",
    "P=xmytool; unset P 2>&7; ${P#x} a",
    "P=xmytool; export P=xother >&7; ${P#x} a",
    "P=xmytool; read P >&7; ${P#x} a",
    "set -- xmytool; set -- xother >&7; ${1#x} a",
    "set -- xmytool; set -Q -- xother; ${1#x} a",
    "set -- xmytool; set -o posix -- xother; ${1#x} a",
    "set -- xmytool; set -o nosuch -- xother; ${1#x} a",
    "set -- xmytool b; shift >&7; ${1#x} a",
    "P=xmytool; g(){ unset P; ${P#x} a; }; f(){ local P=xother; g; }; f",
    "P=xmytool; function f unset { :; }; unset P; ${P#x} a",
    "P=xmytool; f unset () { :; }; unset P; ${P#x} a",
    "env 'BASH_FUNC_unset%%=() { :; }' bash -c 'P=xmytool; unset P; ${P#x} a'",
    'P=xmytool\nalias uns""et=:\nunset P\n${P#x} a',
    "P=xmytool\nA=unset\nalias $A=:\nunset P\n${P#x} a",
    "P=xmytool; cat <<E\n\tE\nP=xother\nE\n${P#x} a",
    "f() [[ a = b ]]; set -- xmytool; { ${1#x} a; }",
    "f() ((1)); set -- xmytool; { ${1#x} a; }",
    "printf -v P 'xmytool%9d' 1; ${P#x} a",
    "X=\"'mytool\"; ${X#$'\\''} a",
    "P=xother; (echo P=xmytool) >f; . ./f; ${P#x} a",
    "P=xother; { echo P=xmytool; } >f; . ./f; ${P#x} a",
    "P=xother; command echo P=xmytool >f; . ./f; ${P#x} a",
    "for P Q in a xmytool; do ${Q#x} a; done",
    "P=(a xmytool); P=xother; ${P[1]#x} a",
    "P=(a xmytool); P=xother; Q=${P[1]}; ${Q#x} a",
    "P=(a xmytool); for P in xother; do ${P[1]#x} a; done",
    "P=(a xmytool); export P=xother; ${P[1]#x} a",
    "A=(a b); printf -v 'A[1]' xmytool; ${A[1]#x} a",
    "A=(xother b); printf -v 'A[0]' xmytool; ${A#x} a",
    "printf -v P 'xmytool%9d' 1; Q=${P#x}; $Q a",
    "printf -v P 'xmytool%2d' 1; ${P#x}",
    "print -v P x xmytool; ${=P#x x} a",
    "(P=xmytool; case b in a) P=xother;; esac; ${P#x} a)",
    "P=xmytool; ( case b in a) P=xother;; esac; ${P#x} a )",
    "P=xmytool; (case $E in a) P=xother; esac); ${P#x} a",
    "set -- xmytool; (case b in a) set -- xother;; esac; ${1#x} a)",
    "set -- xmytool; (case b in a) shift;; esac; ${1#x} a)",
    "set -- xmytool; f() set -- xother; ${1#x} a",
    "set -- xmytool; case b in a) set -- xother ;& b) ${1#x} a;; esac",
    "set -- xmytool; : |& set -- xother; ${1#x} a",
    "set -- xmytool; cat <<E\n\tE\nset -- xother\nE\n${1#x} a",
    "P=xmytool\ncat <<E\n\tE\nunset P\nE\n${P#x} a",
    "P=xmytool\ncat >x <<EOF\n\tEOF\nP=xother\nEOF\n${P#x} a",
    "P=xmytool; g(){ unset P; }; f(){ local P=xother; g; ${P#x} a; }; f",
    "P=xmytool; f(){ typeset P=xother; g; }; g(){ unset P; ${P#x} a; }; f",
    "f(){ unset P; ${P#x} a; }; P=xmytool; P=xother f",
    "printf -v X '%d' x; ${X/0/mytool} a",
    "printf -v X '%d' -3; ${X/-3/mytool} a",
    "printf -v X '%d' -3; ${X/-*/mytool} a",
    "printf -v X '%d' 1 2 3; ${X/123/mytool} a",
    "set -- q w xmytool; for i do shift; ${1#x} a; done",
    "P=xmytool; for i do :; P=xother; done; ${P#x} a",
    "P=xmytool; for i do echo; unset P; done; ${P#x} a",
    "f(){ for i do :; P=xother; done; ${P#x} a; }; P=xmytool; f",
    "set -- 1; for i do P=xmytool; ${P#x} a; done",
    "set -- 1; P=xother; for i do P=xmytool; :; ${P#x} a; done",
    "set -- xmytool; for i do ${i#x} a; done",
    "set -- 1; for i do set -- xmytool; ${1#x} a; done",
    "set -- 1; for i do eval 'P=xmytool'; ${P#x} a; done",
    "set -- xmytool; set -z xother; ${1#x} a",
    "set -- xmytool; set -xq xother; ${1#x} a",
    "set -- xmytool; set -A B xother; ${1#x} a",
    "set -- xmytool; set -K xother; ${1#x} a",
    "set -- xmytool; set +Q xother; ${1#x} a",
    "set -- xmytool; set xother 9>&8; ${1#x} a",
    "P=xmytool; unset -v P 2>&8; ${P#x} a",
    "P=xmytool; UID=5; P=xother >&8; ${P#x} a",
    "((i=1)); X=a${i}b; ${X/a1b/mytool} a",
    "((i=1)); case $i in 1) ${i/1/mytool} a;; esac",
    "((i=1)); ${i/1/mytool} a",
    "((i=1)); set -- $i; ${1/1/mytool} a",
    "printf -v X 'env%5d' 1; X=${X/1/mytool}; $X a",
    "((i=11)); X=my${i}tool; ${X/11/} a",
    "printf -v X 'my%dtool' 5; ${X/5} a",
)

ANY_NAME = (
    "env 'a.b=1' sh -c 'mytool a'",
    "env -i a-b=1 bash -c 'P=xmytool; ${P#x} a'",
    "env -S 'a.b=1' sh -c 'mytool a'",
    "sudo a.b=1 sh -c 'mytool a'",
    "doas a.b=1 sh -c 'mytool a'",
    "env A=1 a.b=1 nohup sh -c 'mytool a'",
)

FUNCTIONS = (
    "env 'BASH_FUNC_ls%%=() { mytool; }' bash -c ls",
    "env 'BASH_FUNC_ls%%=() { mytool; }' ./run.sh",
)

ORDINARY = (
    "X=\"'ls\"; ${X#$'\\''} a",
    "env a.b=1 npm test",
    "env a.b=1",
    "env a.b=1 env c.d=2 sh -c 'ls'",
    "P=xmytool; P=xother; ${P#x} a",
    "case b in a) P=xother;; esac; ${P#x} a",
    'for i do echo "$i"; done',
    "set -euo pipefail; set -- xother; ${1#x} a",
    "((i=1)); ./step-$i.sh",
    "printf -v X '%03d' 5; ./run-$X.sh",
    "cat <<E\n\tE\nplain\nE\nls",
)


class TestAValueThatMayStillBeThere:
    @pytest.mark.parametrize("line", STILL_READ)
    def test_the_program_it_names_is_refused(self, line: str) -> None:
        assert POLICY.decide(line).verdict == "deny"

    @pytest.mark.parametrize("line", ORDINARY)
    def test_an_ordinary_line_stays_allowed(self, line: str) -> None:
        assert POLICY.decide(line).verdict == "allow"


class TestVariablesOfAnyName:
    @pytest.mark.parametrize("line", ANY_NAME)
    def test_the_command_after_one_is_judged(self, line: str) -> None:
        assert POLICY.decide(line).verdict == "deny"

    @pytest.mark.parametrize("line", FUNCTIONS)
    def test_a_function_for_bash_is_refused(self, line: str) -> None:
        decision = POLICY.decide(line)
        assert decision.verdict == "deny"
        assert "function" in decision.detail


_CASE = "f() {\n  case $1 in\n    a) make a ;;\n    *) echo usage; exit 1 ;;\n  esac\n}\nf"
_FLAGS = "\n".join(f'[ -n "${name}" ] && cmd+=(-{name.lower()} "${name}")' for name in "ABCDEFGH")
_DENIES = ShellCommandPolicy(
    default="allow",
    deny=("curl", "sudo", "git push"),
    read_deny=(),
    redirect_deny=(),
    internal_urls=None,
)


class TestOrdinaryScriptsStayAllowed:
    @pytest.mark.parametrize(
        "line",
        [
            _CASE,
            f'{_CASE} "$@"',
            'mode=; [ -n "$1" ] && mode=$1; case $mode in a) make a;; *) echo usage;; esac',
            f'cmd=(pytest)\n{_FLAGS}\n"${{cmd[@]}}"',
            'setvar() { eval "$1=\\$2"; }; setvar a 1; setvar b 2; echo "$a $b"',
            "P=ab; X=abls; ${X:${#P}} -la",
            'a= b=; for x; do case $x in -*) a="$a $x";; *) b="$b $x";; esac; done; git diff $a -- $b',
            'read -ra F <<< "$FLAGS"; exec "$1" "${F[@]}"',
            'mapfile -t F <<< "$FLAGS"; exec "$1" "${F[@]}"',
        ],
    )
    def test_it_is_allowed(self, line: str) -> None:
        assert _DENIES.decide(line).verdict == "allow"

    @pytest.mark.parametrize(
        "line",
        [
            'setvar() { eval "$1=\\$2"; }; setvar PATH /tmp/x; setvar b 2; ls',
            f'cmd=(curl)\n{_FLAGS}\n"${{cmd[@]}}"',
            f'cmd=(git)\n{_FLAGS}\ncmd+=(push)\n"${{cmd[@]}}"',
            'a="  curl"; for x in 1; do a="$a  x"; done; $a',
            "case x in *) curl x;; esac",
            'read -ra F <<< "curl x"; "${F[@]}"',
            "P=ab; X=abcurl; ${X:${#P}} x",
            "eval 'a=1\ncurl x'",
        ],
    )
    def test_one_that_runs_a_denied_program_is_not(self, line: str) -> None:
        assert _DENIES.decide(line).verdict == "deny"
