"""1.3.14, after the second reviews: where the new readings stop.

Each class gives back lines 1.3.13 allowed, which the first 1.3.14 readings refused, and
beside them the neighbouring lines that stay refused. No line was run in a shell for these
tests unless a docstring says so.
"""

from __future__ import annotations

import re
import shlex
import time
from collections.abc import Callable
from typing import Any

import pytest

from agent_airlock import shell_command_policy
from agent_airlock.shell_command_policy import ShellCommandPolicy

RULES = ShellCommandPolicy(default="allow", deny=("rm *", "rm", "curl *", "touch *"))
ASKS = ShellCommandPolicy(default="ask", deny=("rm *", "rm", "curl *", "touch *"))
#: The read, write and URL checks hold a value the line does not give: off, so the rules
#: decide.
UNREAD = ShellCommandPolicy(
    default="allow",
    deny=("rm *", "rm", "curl *", "touch *"),
    read_deny=(),
    redirect_deny=(),
    internal_urls=None,
)


def _denied(command: str, policy: ShellCommandPolicy = RULES) -> None:
    decision = policy.decide(command)
    assert decision.verdict == "deny", (command, decision)


def _allowed(command: str, policy: ShellCommandPolicy = RULES) -> None:
    decision = policy.decide(command)
    assert decision.verdict == "allow", (command, decision)


#: Text whose lines read as programs in the letter-case, glob, make and Nix readings.
_TEXTS = [
    pytest.param("* text=auto", id="gitattributes"),
    pytest.param("build/*\nlogs/*", id="gitignore"),
    pytest.param("/* main */", id="c-comment"),
    pytest.param("Fix x\n\n* one\n* two", id="bullets"),
    pytest.param("At the core, x", id="at"),
    pytest.param("Bash", id="shell-name"),
    pytest.param("Curl is needed\nRm is not", id="ruled-names"),
    pytest.param("while read x; do $x; done", id="read-values"),
    pytest.param("ls | xargs make", id="make"),
    pytest.param("X=At\n$X the core", id="value"),
    pytest.param("for i in 1 2; do $X m; X=touch; done", id="loop"),
    pytest.param("it's * and it's *", id="quote"),
]


class TestAHeredocsBodyIsText:
    """What lies inside a heredoc's body, as bash and as dash find its end, is read as 1.3.13
    read it: the letter-case, glob, brace, input and later-value readings skip it."""

    @pytest.mark.parametrize("text", _TEXTS)
    @pytest.mark.parametrize(
        "line",
        [
            pytest.param("cat > notes.md <<'EOF'\n{}\nEOF", id="cat"),
            pytest.param("cat <<EOF > notes.md\n{}\nEOF", id="unquoted"),
            pytest.param("git commit -F - <<'EOF'\n{}\nEOF\ngit log -1", id="commit"),
            pytest.param("cat <<'EOF' | tee notes.md\n{}\nEOF", id="tee"),
            pytest.param("ssh h 'cat > notes.md' <<'EOF'\n{}\nEOF", id="ssh-command"),
            pytest.param("cat <<'A' <<'B'\nx\nA\n{}\nB", id="two"),
            pytest.param("(( n > 1 )) && a[1]=2\ncat > n.md <<'EOF'\n{}\nEOF", id="arithmetic"),
            pytest.param("cat > n.md <<'EOF'\n{}\nEOF\nssh h uptime; node x.js", id="after"),
        ],
    )
    def test_the_text_is_not_a_command(self, line: str, text: str) -> None:
        if "'" in text and "'" not in line.partition("\n")[0]:
            text = text.replace("'", "")
        _allowed(line.replace("{}", text))

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("bash <<'EOF'\n{}\nEOF", id="bash"),
            pytest.param("cat <<EOF | sh\n{}\nEOF", id="pipe"),
            pytest.param("cat <<EOF |\n{}\nEOF\nssh h", id="pipe-next-line"),
            pytest.param("ssh h <<'EOF'\n{}\nEOF", id="ssh"),
            pytest.param("ssh -p 22 h <<EOF\n{}\nEOF", id="ssh-options"),
            pytest.param("sudo -u x ssh h <<'EOF'\n{}\nEOF", id="wrapped-ssh"),
            pytest.param("<<'EOF' ssh h\n{}\nEOF", id="redirect-first"),
            pytest.param("{ ssh h; } <<'EOF'\n{}\nEOF", id="group"),
            pytest.param("(ssh h) <<'EOF'\n{}\nEOF", id="subshell"),
            pytest.param("if true; then ssh h; fi <<'EOF'\n{}\nEOF", id="if"),
            pytest.param("f() { ssh h; }; f <<'EOF'\n{}\nEOF", id="function"),
            pytest.param("exec <<'EOF'\n{}\nEOF\nssh h", id="exec"),
            pytest.param("$X <<'EOF'\n{}\nEOF", id="unknown-program"),
            pytest.param("vagrant ssh <<'EOF'\n{}\nEOF", id="vagrant"),
            pytest.param("pwsh - <<'EOF'\n{}\nEOF", id="pwsh"),
            pytest.param("repeat 2 { ssh h } <<'EOF'\n{}\nEOF", id="zsh-repeat"),
            pytest.param("{ ssh h } <<'EOF'\n{}\nEOF", id="zsh-group"),
            pytest.param("cat <<$'EOF'\nx\n$EOF\nssh h <<'B'\n{}\nB\nEOF", id="dash-only"),
            pytest.param("tee f <<'EOF'\n{}\nEOF\nssh h < f", id="file-to-ssh"),
        ],
    )
    @pytest.mark.parametrize("text", ["RM -rf x", "/bin/r? -rf x", "{rm,-rf} x"])
    def test_a_body_a_shell_reads_is_read_as_commands(self, command: str, text: str) -> None:
        _denied(command.replace("{}", text))

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("cat > f <<'EOF'\nRM x\nEOF\nchmod +x f; ./f", id="run"),
            pytest.param("cat > d/f <<'EOF'\nRM x\nEOF\ncd d && nohup ./f", id="wrapped"),
            pytest.param("tee f <<'EOF'\nRM x\nEOF\ncp f g; ./g", id="copied"),
            pytest.param("F=./f; cat > f <<'EOF'\nRM x\nEOF\n$F", id="value"),
            pytest.param("cat > f <<'EOF'\nRM x\nEOF\n./{f,}", id="brace"),
            pytest.param("cat > f <<'EOF'\nRM x\nEOF\n. ./f", id="dot"),
            pytest.param("cat > f <<'EOF'\nRM x\nEOF\nsource f", id="source"),
            pytest.param("cat > f <<'EOF'\nRM x\nEOF\nsh f", id="sh"),
            pytest.param('cat > f <<EOF\nRM x\nEOF\ncd d; . "$PWD/f"', id="dot-spelled"),
            pytest.param('cat > "$F" <<EOF\nRM x\nEOF\n./x.sh', id="unread-name"),
            pytest.param('X=./x; cat > "$F" <<EOF\nRM x\nEOF\n$X', id="unread-name-value"),
            pytest.param("cat > Makefile <<'EOF'\nall:\n\tRM x\nEOF\nmake", id="makefile"),
            pytest.param("cat > b.txt <<'EOF'\nall:\n\tRM x\nEOF\nmake -fb.txt", id="make-f"),
        ],
    )
    def test_a_file_the_line_writes_from_a_body_and_runs(self, command: str) -> None:
        _denied(command, UNREAD)

    @pytest.mark.parametrize("last", ["RM -rf x", "/bin/r? -rf x", "ls | xargs make", "{rm,x} y"])
    @pytest.mark.parametrize(
        "before",
        [
            pytest.param("cat <<'EOF'\n* x\nEOF\n", id="after"),
            pytest.param("cat <<A <<B\nx\nA\n* y\nB\n", id="two"),
            pytest.param("cat <<-EOF\n\tx\n\tEOF\n", id="tabs"),
            pytest.param("cat <<-$'\\tEOF'\n\tEOF\n", id="tab-delimiter"),
            pytest.param("cat <<EOF\nEO\\\nF\n", id="joined-delimiter"),
            pytest.param("cat <<'EOF'\nx\nEOF \nEOF\n", id="not-the-end"),
            pytest.param("cat <<EOF; true\nx\nEOF\n", id="same-line"),
            pytest.param("echo '<<EOF'\n", id="quoted-operator"),
            pytest.param("ls # <<EOF\n", id="comment"),
            pytest.param("cat <<EOF\nx\n", id="no-end"),
        ],
    )
    def test_what_is_outside_the_body_keeps_every_reading(self, before: str, last: str) -> None:
        _denied(before + last)

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param("(( x = 1 <<EOF ))\nRM -rf x\nEOF", id="arithmetic"),
            pytest.param("(( x = (1+2) <<EOF ))\nRM -rf x\nEOF", id="arithmetic-group"),
            pytest.param("a[1<<EOF]=x\nRM -rf x\nEOF", id="subscript"),
            pytest.param("a[b[0]<<EOF]=x\nRM -rf x\nEOF", id="nested-subscript"),
            pytest.param("cat <<EOF\n$(id)\nEOF", id="substitution"),
            pytest.param("cat <<EOF\n`id`\nEOF", id="backticks"),
            pytest.param("read -r x <<'EOF'\ntouch m\nEOF\n$x", id="read"),
        ],
    )
    def test_a_shift_or_an_expanded_body_is_no_text(self, command: str) -> None:
        _denied(command)

    def test_a_body_only_one_shell_ends_keeps_its_verdict(self) -> None:
        _allowed("cat <<EOF\nx\nEO\\\nF\nls")  # dash reads on to the end of the line
        _denied("cat <<EOF\nx\nEO\\\nF\nRM -rf x")


class TestInputPutSomewhereElseIsNotMakes:
    """xargs with ``-I`` puts its input only where the string stands and adds none after the
    command, so make gets it only in its own words, its variables or its shell's line."""

    @pytest.mark.parametrize(
        "command",
        [
            "cat hosts | xargs -I{} ssh {} make -C /srv restart",
            "docker ps -q | xargs -I{} docker exec {} make test",
            "ls | xargs -I{} docker build -t {} --target make .",
            "ls | xargs -I% ssh % make test",
            "ls | xargs -i ssh {} make test",
            "ls | xargs --replace={} ssh {} make test",
            "seq 5 | xargs -I{} make test",
            "seq 5 | xargs -n1 -P5 -I{} make bench",
            "seq 5 | xargs -n 1 -I{} nice -n {} make",
            "ls | xargs -I{} timeout {} make",
            "ls | xargs -I{} sudo -u {} make",
            "ls | xargs -I{} sh -c 'make' _ {}",
        ],
    )
    def test_make_gets_no_input(self, command: str) -> None:
        _allowed(command, UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            "ls | xargs make",
            "ls | xargs ssh h make",
            "ls | xargs -n1 make",
            "ls | xargs -I{} ssh {} ls; ls | xargs make",
            "ls | xargs -I{} make {}",
            "ls | xargs -I{} make -C {}",
            "ls | xargs -I{} make test-{}",
            "ls | xargs -I{} ssh h make {}",
            "ls | xargs -I{} ssh {} make {}",
            "ls | xargs -I{} env {} make",
            "ls | xargs -I{} env F={} make",
            "ls | xargs -I{} docker exec {} make F={}",
            "ls | xargs -I{} sh -c 'make \"$1\"' _ {}",
            "ls | xargs -I{} sh -c 'export F=\"$1\"; make' _ {}",
            "ls | xargs -I{} xargs make",
            "ls | xargs -I{} sh -c 'ls | xargs make'",
            "ls | xargs -I{} find . -exec make {} \\;",
            "ls | xargs -I{} -n2 make",
            "ls | xargs -I{} -L1 make",
            "ls | xargs -I{} --max-args=2 make",
            "ls | xargs -I{} --max-lines=2 make",
            "ls | xargs -I{} -l make",
            "ls | xargs -J % make",
            "ls | xargs -I{} xargs -n1 ssh {} make",
        ],
    )
    def test_make_gets_the_input(self, command: str) -> None:
        _denied(command, UNREAD)


def _flags(count: int, run: str, *, start: str = "node x", tail: str = "--f{}") -> str:
    """A command built from ``count`` optional flags, then ``run``."""
    lines = [f'C="{start}"']
    lines += [f'[ -n "$V{n}" ] && C="$C {tail.format(n)}"' for n in range(count)]
    return "\n".join([*lines, run])


class TestAValueBuiltFromItself:
    """A value a line adds flags to, gives a default or takes the end off is read without
    each combination: with every flag, and with each on its own. Text joined to a value's
    own first word stays refused where it may name a program."""

    @pytest.mark.parametrize("count", [3, 7, 20])
    @pytest.mark.parametrize("run", ["$C", 'eval "$C"', 'bash -c "$C"', 'sh -c "$C y"'])
    def test_flags_are_added(self, run: str, count: int) -> None:
        _allowed(_flags(count, run), UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            'C="node x"; if [ -n "$A" ]; then C="$C -a"; fi; test "$B" = 1 && C+=" -b"\n'
            '[ -n "$D" ] && C="${C} -d"; [ -n "$E" ] && C="$C -e1"; eval "$C"',
            'O=""; [ -n "$A" ] && O="$O -a"; [ -n "$B" ] && O="$O -b"; [ -n "$D" ] && '
            'O="$O -d"; [ -n "$E" ] && O="$O -g"; eval "node x.js $O"',
            "for i in 1 2; do PY=${PY:-python3}; $PY x.py $i; done",
            'while true; do PORT=${PORT:-80}; bash -c "node x.js $PORT"; done',
            'for i in 1 2; do PORT="${PORT:=80}"; sh -c "node x.js $PORT"; done',
            'for i in 1 2; do D=${D%/}; bash -c "ls $D"; done',
            'C="node x"; for i in 1 2; do C="$C -v"; done; eval "$C"',
            _flags(7, 'eval "node x $C"').split("\n", 1)[1],
            'D=/a/b/c; while true; do D=${D%/*}; bash -c "ls $D"; done',
            'F=./x.js; for i in 1 2; do F=${F#./}; bash -c "ls $F"; done',
            "ls | xargs -n1 bash -c 'NODE=${NODE:-node}; $NODE w.js \"$1\"' _",
            'ls | xargs -n1 bash -c \'NODE="${NODE:-node}"; "$NODE" w.js "$1"\' _',
            'for f in a b; do OUT="$OUT$f,"; done; bash -c "echo $OUT"',
            'for f in a b; do OUT="$OUT$f,"; done; eval "echo $OUT"',
            'for f in a b; do OUT="$OUT$f,"; done; trap "echo $OUT" EXIT',
            'for d in a b; do CP="$CP:$d"; done; bash -c "java -cp $CP Main"',
        ],
    )
    def test_a_value_is_built_on(self, command: str) -> None:
        _allowed(command, UNREAD)

    @pytest.mark.parametrize("tail", ["$X{}", "; touch m{}", "| sh{}", "`id`{}", "& touch m{}"])
    @pytest.mark.parametrize("run", ['eval "$C"', 'bash -c "$C"'])
    def test_a_tail_a_shell_may_run_is_refused(self, run: str, tail: str) -> None:
        _denied(_flags(7, run, tail=tail).replace("`id`", "\\`id\\`"), UNREAD)

    def test_a_value_only_split_may_hold_a_dollar(self) -> None:
        _allowed(_flags(7, "$C", tail="--gpu $G{}"), UNREAD)
        _denied(_flags(7, 'eval "$C"', tail="--gpu $G{}"), UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param(_flags(7, 'eval "$C"', start="rm x"), id="denied"),
            pytest.param(_flags(7, "$C", start="touch"), id="denied-word"),
            pytest.param(_flags(7, 'eval "$C"', start="node x; touch m"), id="base-operator"),
            pytest.param(_flags(7, 'eval "$C"', start="node") + "; :", id="reads-stdin"),
            pytest.param('[ -n "$Q" ] && C="touch m"\n' + _flags(7, "$C")[11:], id="either"),
            pytest.param(
                _flags(7, 'eval "$C"').replace('C="$C --f3"', 'C="touch m"'), id="set-again"
            ),
            pytest.param(_flags(7, 'eval "$C"').replace("--f3", "\ntouch m"), id="newline"),
            pytest.param(
                _flags(7, 'eval "$C"', start="node")
                .replace("--f2", "--title")
                .replace("--f3", "-e 1"),
                id="value-before",
            ),
            pytest.param(_flags(7, 'eval "$C"', start="node").replace("--f3", "-e 1"), id="step"),
            pytest.param(
                _flags(20, 'eval "$C"', start="node").replace("--f3", "-e 1"), id="step-of-many"
            ),
            pytest.param(
                _flags(20, "$C", start="env", tail="A{}=1")
                .replace("A0=1", "-u")
                .replace("A1=1", "X touch m"),
                id="all-of-many",
            ),
            pytest.param(
                _flags(7, 'eval "$C"').replace("--f1", ";").replace("--f3", "touch m"),
                id="operator-then-word",
            ),
            pytest.param(
                "C=t\n" + "\n".join(f'[ -n "$V" ] && C="${{C}}{c}"' for c in "xoxuxcxh") + "\n$C m",
                id="letters",
            ),
            pytest.param(
                "for T in x touch; do :; done\n" + _flags(7, "$C m", start="nice", tail="$T"),
                id="flag-of-two-values",
            ),
            pytest.param(_flags(40, 'eval "$C"'), id="past-the-cap"),
        ],
    )
    def test_each_first_word_and_flag_is_judged(self, command: str) -> None:
        _denied(command, UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            "X=to; for c in u ch; do X=$X$c; done; $X m",
            "for c in t o u c h; do X=$X$c; $X m; done",
            'for c in t o u c h; do X=$X$c; done; eval "$X m"',
            'for c in t o u c h; do X=$X$c; done; bash -c "$X m"',
            'for c in t o u c h; do X=$X$c; done; bash -c "nice $X m"',
            'for c in t o u c h; do X=$X$c; done; eval "echo m | xargs $X"',
            "for c in a ';' b; do X=$X$c; done; eval \"echo $X\"",
            'for c in *; do X=$X$c; done; eval "echo $X"',
            'for c in a b; do X=$X$c$Q; done; eval "echo $X"',
            'for c in b x; do X=$X$c; done; eval "echo a > $X"',
            'for c in a b; do X=$X$c; done; eval "cp x $X"',
            'for c in a b; do X=$X$c; done; eval "node $X"',
            'for c in a b; do X=$X$c; done; eval "git $X"',
            'for c in a b; do X=$X$c; done; eval "cat $X"',
            "for c in a b; do X=$X$c; done; trap ls $X",
            "X=to/; for c in u c h; do X=${X%/}$c; $X m; done",
            "X=/usr/bin/touch/b; X=${X%/*}; $X m",
            "X=touch/a/b; X=${X%%/*}; $X m",
            "X=a/b/touch; X=${X##*/}; $X m",
            "X=$Q/touch; while true; do X=${X#*/}; $X m; done",
            'for T in touch; do :; done; X=nice/; X="${X%/} $T"; $X m',
            "X=nice/; X='touch '${X%/}; for i in 1; do X=\"${X%/} m\"; done; $X",
            "for i in 1 2; do X=${X:-tou}ch; $X m; done",
            "for i in 1 2; do X=${X:+$X}c; $X m; done",
            "X=xtouch; for i in 1 2; do $X m; X=${X#?}; done",
            "X=touch/; for i in 1 2; do $X m; X=${X%/}; done",
            "X=touch/a/b; while true; do X=${X%/*}; $X m; done",
            "for i in 1 2; do X=${X:-touch}; $X m; done",
            "X=xtouch; for i in 1 2; do $X m; X=${X#[x]}; done",
            "X=t; for c in ou ch; do X=${X:-z}$c; $X m; done",
            "X=t; for c in ou ch; do X=${X:+$X$c}; $X m; done",
            "X=touch; for i in 1 2; do X=${X%/}; $X m; done",
            "ls | xargs -n1 bash -c 'X=${X:-eval}; $X \"$1\"' _",
        ],
    )
    def test_a_value_that_may_name_a_program(self, command: str) -> None:
        _denied(command, UNREAD)

    @pytest.mark.parametrize("count", [7, 20])
    @pytest.mark.parametrize(
        ("old", "new"),
        [
            pytest.param("w3", "run m", id="alone"),
            pytest.param("w0", "a", id="first"),
            pytest.param("w3", "$T m", id="two-values"),
        ],
    )
    def test_a_rule_meets_a_word_the_line_adds(self, old: str, new: str, count: int) -> None:
        rules = ShellCommandPolicy(
            default="allow", deny=("java run *", "java a w1 w2 *"), read_deny=(), internal_urls=None
        )
        lines = "for T in x run; do :; done\n" + _flags(count, "$C", start="java", tail="w{}")
        _allowed(lines, rules)
        _denied(lines.replace(f'{old}"', f'{new}"'), rules)

    def test_a_value_set_again_starts_over(self) -> None:
        rules = ShellCommandPolicy(
            default="allow", deny=("java w4 w5 *",), read_deny=(), internal_urls=None
        )
        line = _flags(7, "$C", start="java", tail="w{}")
        _allowed(line, rules)
        again = line.replace('C="$C w3"', "C=java")
        _denied(again, rules)
        _denied(again.replace('C="$C ', 'C+=" '), rules)

    def test_a_rule_meets_words_added_after_an_operator(self) -> None:
        rules = ShellCommandPolicy(
            default="allow", deny=("java run *",), read_deny=(), internal_urls=None
        )
        line = _flags(7, 'eval "$C"')
        _allowed(line.replace("--f3", "run m"), rules)
        _denied(line.replace("--f1", "; java").replace("--f3", "run m"), rules)

    def test_a_ruled_word_joined_to_a_value(self) -> None:
        pushes = ShellCommandPolicy(default="allow", deny=("java run *",), read_deny=())
        line = 'for c in r un; do X=$X$c; done; eval "java $X main"'
        _denied(line, pushes)
        _allowed(line, UNREAD)


def _packages(expression: str) -> str:
    return f"nix-shell -p {shlex.quote(expression)} --run 'python x.py'"


class TestNixCodeOnTheLine:
    """nix-shell's ``-p`` may name ``withPackages`` in two exact shapes. An expression the
    line gives, or one a URL names, is refused for every Nix program that evaluates it; a
    local expression file is not on the line and stays allowed."""

    @pytest.mark.parametrize(
        "expression",
        [
            "python3.withPackages(ps: with ps; [ requests flask ])",
            "python3.withPackages (ps: with ps; [ requests ])",
            "python3.withPackages (ps: [ ps.requests ])",
            "python311.withPackages(p: [ p.numpy p.scipy.dev ])",
            "pkgs.python3.withPackages\n  (ps: with ps; [\n    requests\n    flask\n  ])",
            "python3.withPackages(ps:[ps.requests ps.flask])",
            "python3.withPackages (ps: with ps; [])",
        ],
    )
    def test_with_packages_in_its_two_shapes(self, expression: str) -> None:
        _allowed(_packages(expression))
        _allowed(f"nix-shell -p jq {shlex.quote(expression)} nodejs --run 'node x.js'")

    @pytest.mark.parametrize(
        "expression",
        [
            'python3.withPackages(ps: with ps; [ requests "x" ])',
            "python3.withPackages(ps: with ps; [ ./x.nix ])",
            "python3.withPackages(ps: with ps; [ <x> ])",
            "python3.withPackages(ps: with ps; [ import x ])",
            "python3.withPackages(ps: with ps; [ builtins.x ])",
            "python3.withPackages(ps: with ps; [ (f x) ])",
            "python3.withPackages(ps: with ps; [ a ] ++ [ b ])",
            "python3.withPackages(ps: with ps; [ a ${b} ])",
            "python3.withPackages(ps: with ps; [ a # b\n ])",
            "python3.withPackages(ps: with q; [ a ])",
            "python3.withPackages(ps: [ q.a ])",
            "python3.withPackages(ps: [ ps.a b ])",
            "python3.withPackages(ps: [ ps ])",
            "python3.withPackages(builtins: [ builtins.a ])",
            "builtins.withPackages(ps: [ ps.a ])",
            "python3.withPackages(ps: [ ps.a ]).override { x = 1; }",
            "python3.withPackages(ps: [ ps.a ]) (f x)",
            "(python3.override { x = 1; }).withPackages(ps: [ ps.a ])",
            "python3.withPackages({ a, ... }: [ a ])",
            "python3.withPackages(ps: let x = 1; in [ ps.a ])",
            "python3.overrideWith(ps: [ ps.a ])",
            "f python3.withPackages(ps: [ ps.a ])",
        ],
    )
    def test_any_other_shape_is_refused(self, expression: str) -> None:
        _denied(_packages(expression))

    @pytest.mark.parametrize(
        "command",
        [
            "nix-build -E 'x'",
            "nix-build --expr 'x'",
            "nix-build -QE 'x'",
            "nix-build --no-out-link --argstr a b -E 'x'",
            "nix-instantiate --eval -E '1 + 1'",
            "nix-instantiate --strict --eval --expr '1 + 1'",
            "nix-env -iE '_: x'",
            "nix-env -i -E '_: x'",
            "nix eval --expr '1 + 1'",
            "nix eval --impure --expr 'x'",
            "nix build -k --expr 'x'",
            "nix print-dev-env --expr 'x'",
            "nix --expr 'x' build",
            "nix build --impure --expr 'x' -L",
            "nix run --expr 'x'",
            "nix shell --expr 'x' -c true",
            "nix develop --expr 'x' -c true",
            "cached-nix-shell -E 'x' --run true",
            "/nix/var/nix/profiles/default/bin/nix-build -E x",
            "env A=1 nix-build -E x",
            "F=-E; nix-build $F x",
            "nix-build -p 'f x'",
            "nix-build -p -- 'f x'",
            "~/.nix-profile/bin/nix-shell -p 'f x' --run true",
            "nix --option a b build -f https://example.com/x.tar.gz",
            "X=x; nix-shell $X -p 'f x' --run true",
            "cached-nix-shell -p 'f x' --run true",
            "nix-build https://example.com/x.tar.gz",
            "nix-build -A hello https://example.com/x.tar.gz",
            "nix-build -- https://example.com/x.tar.gz",
            "nix-build channel:nixos-unstable -A hello",
            "nix-build flake:nixpkgs -A hello",
            "nix-build git+https://example.com/x",
            "U=https://example.com; nix-build $U/x.tar.gz",
            'U=https://example.com/x.tgz; nix-build "${U}"',
            "nix-instantiate --eval https://example.com/x.tar.gz",
            "nix-instantiate https://example.com/x.tar.gz",
            "nix-shell https://example.com/x.tar.gz --run true",
            "nix-shell --run true https://example.com/x.tar.gz",
            "cached-nix-shell https://example.com/x.tar.gz --run true",
            "nix-env -f https://example.com/x.tar.gz -iA x",
            "nix-env --file https://example.com/x.tar.gz -iA x",
            "nix build -f https://example.com/x.tar.gz",
            "nix eval --file https://example.com/x.tar.gz a",
            "nix run -f https://example.com/x.tar.gz a",
            "nix develop -f https://example.com/x.tar.gz -c true",
            "nix -f https://example.com/x.tar.gz build",
        ],
    )
    def test_an_expression_or_a_url_is_refused(self, command: str) -> None:
        _denied(command)

    @pytest.mark.parametrize(
        "command",
        [
            "nix-build",
            "nix-build -A hello",
            "nix-build ./release.nix -A tests.x",
            "nix-build '<nixpkgs>' -A hello",
            "nix-build --argstr system x86_64-linux --arg doCheck false",
            "nix-build --option substituters https://cache.example.com -A x",
            "nix-build --substituters https://cache.example.com default.nix",
            "nix-build --argstr url https://example.com/x -A x",
            "nix-build -I nixpkgs=./nixpkgs -A x",
            "D=./x; nix-build $D/release.nix",
            "nix-instantiate --eval default.nix",
            "nix-shell shell.nix --run 'cargo test'",
            "nix-shell -p jq --run 'node x.js https://example.com'",
            "cached-nix-shell -p jq --run 'jq .'",
            "cached-nix-shell shell.nix --run make",
            "cached-nix-shell shell.nix --exec grep -E x",
            "cat > notes.md <<'EOF'\nnix-build -E x\nEOF",
            "nix-env -iA nixpkgs.jq",
            "nix-env -f default.nix -iA x",
            "nix-env -p /nix/var/x -i 'hello-2.*'",
            "nix-env -p ./profile -iA x https://example.com/x",
            "nix-env -f '<nixpkgs>' -iA x",
            "nix build .#default",
            "nix build -f default.nix a",
            "nix eval --raw .#version",
            "nix run nixpkgs#cowsay -- --expr hi",
            "nix run nixpkgs#x -- -f https://example.com",
            "nix shell nixpkgs#jq -c jq -E x",
            "nix shell nixpkgs#x -c x -f https://example.com",
            "nix develop -c make",
            "nix flake check",
            "nix-store --gc",
            "echo nix-build -E x",
        ],
    )
    def test_local_expressions_and_other_words_stay_allowed(self, command: str) -> None:
        _allowed(command)


class TestASystemGlobGivenAsData:
    """A glob of a system directory's files is read as a program where a command may stand,
    or as an option's value; given to a command as a file, it is a file."""

    BARE = ShellCommandPolicy(default="allow", deny=("rm",))

    @pytest.mark.parametrize(
        "command",
        [
            "rsync -a /usr/local/bin/* host:/x",
            "rsync -a --delete /usr/local/bin/r* host:/x",
            "tar -czf x.tgz /usr/bin/r* y",
            "zip x.zip /usr/local/bin/*",
            "strip /usr/local/bin/*",
            "objdump -d /usr/bin/r*",
            "dpkg -S /usr/bin/*",
            "md5sum /usr/bin/r* x",
            "codesign -s - /usr/local/bin/*",
            "node x.js /usr/bin/*",
            "foo a /usr/bin/r? x",
            "env ls /usr/bin/*",
            "nice -n 10 du -sh /usr/bin/r* x",
            "sudo md5sum /usr/bin/r* x",
            "xargs ls /usr/bin/*",
            "find . -exec ls /usr/bin/* \\;",
            "chroot /mnt ls /usr/bin/*",
            "ssh h ls /usr/bin/r* x",
            "docker run --rm img ls /usr/bin/*",
            "docker exec c md5sum /usr/bin/r* x",
            "for f in /usr/bin/* x; do echo $f; done",
            'for f in /usr/local/bin/*; do ls -l "$f"; done',
        ],
    )
    def test_a_file_is_not_a_program(self, command: str) -> None:
        _allowed(command, ShellCommandPolicy(default="allow", deny=("rm *",)))
        _allowed(command, self.BARE)

    @pytest.mark.parametrize(
        "command",
        [
            "/usr/bin/r? m",
            "env /usr/bin/r? m",
            "timeout 5 /usr/bin/r? m",
            "sudo -u x /usr/bin/r? m",
            "xargs /usr/bin/r? m",
            "find . -exec /usr/bin/r? {} \\;",
            "chroot /mnt /usr/bin/r? m",
            "docker run --rm img /usr/bin/r? m",
            "docker run --name ls img /usr/bin/r? m",
            "docker exec ls /usr/bin/r? m",
            "kubectl exec p -- /usr/bin/r? m",
            "ssh h /usr/bin/r? m",
            "ssh ls /usr/bin/r? m",
            "ssh -p 22 -l ls h /usr/bin/r? m",
            "systemd-run /usr/bin/r? m",
            "strace /usr/bin/r? m",
            "entr /usr/bin/r? m",
            "foo /usr/bin/r? m",
            "foo -n 1 /usr/bin/r? m",
            "foo a -e /usr/bin/r? m",
            "foo a --exec /usr/bin/r? m",
            "rsync -e /usr/bin/r? a h:b",
            "rsync -a --rsh /usr/bin/r? a h:b",
            "tar -I /usr/bin/r? -cf a.tar b",
            "sort --compress-program /usr/bin/r? x",
            "man -P /usr/bin/r? ls",
            "trap /usr/bin/r? EXIT",
            "for X in /usr/bin/r?; do $X m; done",
            "for X in /usr/bin/r?; do env $X m; done",
            'set -- /usr/bin/r? m; "$@"',
            "eval /usr/bin/r? m",
        ],
    )
    def test_a_glob_that_may_name_the_program_is_refused(self, command: str) -> None:
        _denied(command, ShellCommandPolicy(default="allow", deny=("rm *",)))


def _handed(script: str) -> str:
    return f"ls | xargs -n1 bash -c {shlex.quote(script)} _"


class TestInputHandedToAFunctionOrAFile:
    """A function that runs its words is read as the command each call makes of them, and
    ``source FILE WORD`` hands WORD to a file: refused only where the input is the program,
    the file or its text."""

    @pytest.mark.parametrize(
        "script",
        [
            '. ./lib.sh "$1"',
            'source ./lib.sh "$1"; build',
            'source lib.sh "$@"',
            'run() { "$@"; }; run node w.js "$1"',
            'run() { "$@"; }; run node w.js "$@"',
            'run() { echo "+ $*"; "$@"; }\nrun node w.js "$1"',
            'function run() { "$@"; }; run node w.js "$1"',
            'retry() { "$@" || "$@"; }; retry wget "$1"',
            'log() { echo "$1"; "$2"; }; log x ls "$1"',
            'a() { "$@"; }; b() { a node "$1"; }; b "$1"',
            'run() { "$@"; }; if run test -f "$1"; then echo y; fi',
            'run() { "$@"; }; for f in "$@"; do run node w.js "$f"; done',
        ],
    )
    def test_the_input_is_a_word(self, script: str) -> None:
        _allowed(_handed(script), UNREAD)

    @pytest.mark.parametrize(
        "script",
        [
            '. "$1"',
            'source "$1" x',
            'source "$1/env.sh"; f',
            ". ./$1 x",
            '. ./$X "$1"',
            'source -- "$1"',
            '. -p "$1" lib.sh',
            'exec -a "$1" ls',
            'run() { "$@"; }; run "$1"',
            'run() { "$1"; }; run "$1"',
            'run() { "$@"; }; run "$@" node',
            'run() { "$2"; }; run "$1" ls',
            'run() { "$2"; }; run x "$1"',
            'run() { $2 $1; }; run "$1"',
            'run() { shift; "$@"; }; run node "$1"',
            'run() { eval "$2"; }; run node "$1"',
            'run() { eval "$@"; }; run node "$1"',
            'run() { "$@"; }; run eval "$1"',
            'run() { "$@"; }; run sh -c "$1"',
            'run() { "$@"; }; run timeout 5 "$1"',
            'run() { "$@"; }; run env "$1"',
            'run() { sh -c \'"$1"\' _ "$2"; }; run ls "$1"',
            'run() { "$@"; }; a() { run "$1"; }; a "$1"',
            'run() { run "$@"; "$2"; }; run node "$1"',
            'run() { "$@"; }; X=run; $X "$1"',
            'run() { "$@"; }; r"u"n "$1"',
            'run() { "$@"; }; {run,} "$1"',
            'run() { "$@"; }; alias x=run; x "$1"',
            'run() { "$@"; }; run node "$1"; trap \'run "$1"\' EXIT',
            'run() { "$@"; }; run node x; "$1"',
            'run() { X="$1"; }; run "$1"; $X',
            'run() { X="$1"; }; run "$1"; run2() { $X; }; run2',
            'run() { for f; do "$f"; done; }; run node "$1"',
            'run() { ${@:2}; }; run node "$1"',
            'run() { "${2}"; }; run node "$1"',
            'run() { $argv; }; run "$1"',
            'run() { : "$2"; $_; }; run node "$1"',
            'run() { "$2" x; }; run "$X" "$1"',
            'run() { "$3"; }; run node "$@"',
            'node() { "$@"; }; node "$1"',
            'run() { "$@"; }; run rm "$1"',
            'run() { "$@"; } && run "$1"',
            'run() { ls; }; run() { "$1"; }; run "$1"',
            'run() { "$@"; }; X=ru; Y=n; $X$Y "$1"',
            'run() { "$@"; }; r{u,}n "$1"',
            'run() { "$@"; }; coproc run "$1"',
            'run() { sh -c "$2"; }; mapfile -C run -c 1 <<< "$1"',
            'run() { "$@"; }; noglob run "$1"',
            'run() { echo $1; "$2"; }; run "#" "$1"',
            'log() { echo "$1"; "$2" "$3"; }; log x rm "$1"',
        ],
    )
    def test_the_input_as_a_program_or_text_is_refused(self, script: str) -> None:
        _denied(_handed(script), UNREAD)

    @pytest.mark.parametrize(
        "script",
        [
            "run() { for f; do $f; done; }; run {}",
            'run() { for f; do sh -c "$f"; done; }; run {}',
            'run() { sh -c "$argv"; }; run {}',
            "run() { sh -c $=1; }; run {}",
            'run() { "$@"; }; run {}',
        ],
    )
    def test_input_parallel_puts_in_a_call(self, script: str) -> None:
        _denied(f"ls | parallel {shlex.quote(script)}", UNREAD)
        _allowed("ls | parallel 'run() { \"$@\"; }; run node w.js {}'", UNREAD)

    @pytest.mark.parametrize("body", ['"$1"', 'sh -c "$1"'])
    def test_a_function_defined_after_a_call(self, body: str) -> None:
        script = f'run() {{ "$@"; }}; run node w.js; f() {{ {body}; }}; f "$2"'
        _denied(f"ls | xargs -I{{}} bash -c {shlex.quote(script)} _ ls {{}}", UNREAD)


class TestARefusalNamesTheWordOnTheLine:
    """A program a glob or ``find`` may name is not on the line: the refusal says which word
    may name it. A program the line gives is named as before."""

    @pytest.mark.parametrize(
        ("command", "shown"),
        [
            ("/usr/bin/r? m", "`/usr/bin/r?` may name"),
            ("nice /usr/bin/r? m", "`/usr/bin/r?` may name"),
            ("X=r?; $X m", "`r?` may name"),
            ("find . -type f -exec {} --version \\;", "a file `find` finds may name"),
        ],
    )
    def test_the_word_is_named(self, command: str, shown: str) -> None:
        for kind in ("deny", "ask"):
            policy = ShellCommandPolicy(default="allow", **{kind: ("rm *", "rm")})
            decision = policy.decide(command)
            assert decision.verdict != "allow"
            assert decision.detail.startswith(shown), decision

    @pytest.mark.parametrize("command", ["rm m", "X=rm; $X m", "{rm,x} m", "rm m; /usr/bin/r? m"])
    def test_a_program_on_the_line_is_named_itself(self, command: str) -> None:
        assert RULES.decide(command).detail == "`rm` is not permitted"


class TestAScriptOfManyAssignmentsIsReadOnce:
    """The values a ``-c`` script gives its own variables are put in together, not in a
    reading of the script for each variable."""

    def _readings(self, count: int, monkeypatch: pytest.MonkeyPatch) -> int:
        decide = ShellCommandPolicy._decide
        calls: list[object] = []

        def counted(policy: ShellCommandPolicy, *args: Any, **kwargs: Any) -> Any:
            calls.append(args)
            return decide(policy, *args, **kwargs)

        monkeypatch.setattr(ShellCommandPolicy, "_decide", counted)
        script = "\n".join(f'X{n}="$1"; echo "$X{n}"' for n in range(count))
        _allowed(_handed(script), UNREAD)
        monkeypatch.undo()
        return len(calls)

    def test_the_readings_do_not_grow(self, monkeypatch: pytest.MonkeyPatch) -> None:
        assert self._readings(40, monkeypatch) <= self._readings(3, monkeypatch)

    @pytest.mark.parametrize(
        "command",
        [
            "bash -c 'A=a; X=touch :; B=b; $X m'",
            "bash -c 'A=a; (X=touch;) B=$A; \"$X\" m'",
            "bash -c 'A=ls; X=ls; A=x; X=tou; X=${X}ch; sh -c \"\\$X m\"'",
            "X=touch bash -c 'A=a; [ -n \"$Q\" ] && X=ls; $X m'",
            "X=touch bash -c '$X m; X=touch; A=a'",
            "Y=ls X=touch bash -c '$Y m; $X m'",
        ],
    )
    def test_each_value_is_read(self, command: str) -> None:
        _denied(command, UNREAD)

    def test_a_scripts_own_sure_value_replaces_the_one_it_is_given(self) -> None:
        _allowed("X=touch bash -c 'A=a; X=ls; $X m'", UNREAD)


class TestASetCommandGivenAgain:
    """The words of each ``set`` command are put in a text once, however often it is given."""

    @staticmethod
    def _forms(count: int, monkeypatch: pytest.MonkeyPatch) -> int:
        """How many forms of the text the words of ``count`` ``set`` commands are put in."""
        pattern = shell_command_policy._POSITIONAL
        forms: list[str] = []

        class Counted:
            def sub(self, put: Callable[[re.Match[str]], str], form: str) -> str:
                forms.append(form)
                return pattern.sub(put, form)

            def __getattr__(self, name: str) -> Any:
                return getattr(pattern, name)

        monkeypatch.setattr(shell_command_policy, "_POSITIONAL", Counted())
        _allowed("set -- ls; " * count + 'eval "$1"', UNREAD)
        monkeypatch.undo()
        return len(forms)

    def test_the_same_words_are_put_in_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        assert self._forms(12, monkeypatch) == self._forms(1, monkeypatch)

    @pytest.mark.timing
    def test_many_different_words_are_refused_at_the_cap(self) -> None:
        begin = time.process_time()
        line = "; ".join(f"set -- a{n}" for n in range(60))
        _denied(f'{line}; eval "$1"', UNREAD)
        assert time.process_time() - begin < 2.0

    @pytest.mark.parametrize("count", [30, 31])
    def test_values_up_to_the_cap_are_read(self, count: int) -> None:
        line = "; ".join(f"set -- a{n}" for n in range(count))
        _allowed(f'{line}; eval "$1"', UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            "set -- ls; set -- 'touch m'; eval \"$1\"",
            "set -- 'touch m'; set -- ls; set -- ls; eval \"$1\"",
            "set -- ls 'touch m'; eval \"$2\"",
            "set -- 'touch m'; X='$1'; eval \"$X\"",
        ],
    )
    def test_each_set_commands_words_are_read(self, command: str) -> None:
        _denied(command, UNREAD)


class TestAnAliasOfNoCommand:
    """An alias whose text leaves no words runs nothing, and a shape no reader expects is a
    refusal, not an exception."""

    @pytest.mark.parametrize(
        "command",
        [
            "alias ll='ls -l;'\nll",
            "alias e=''\ne",
            "alias e=' '\ne",
            "alias e=';'\ne",
            "alias e=''\ne ls",
        ],
    )
    def test_it_is_read_as_a_command_of_its_own_name(self, command: str) -> None:
        _allowed(command, UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            "alias e=''\ne touch m",
            "alias e='ls;'\ne touch m",
            "alias e='' f=touch\ne\nf m",
            "alias e='ls; touch m;'\ne",
        ],
    )
    def test_what_runs_beside_it_is_still_judged(self, command: str) -> None:
        _denied(command, UNREAD)

    @pytest.mark.parametrize("error", [IndexError, KeyError, AttributeError])
    def test_a_readers_error_is_a_refusal(
        self, error: type[Exception], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(*_args: Any, **_kwargs: Any) -> Any:
            raise error("x")

        monkeypatch.setattr(ShellCommandPolicy, "_unblanked", broken)
        decision = UNREAD.decide("ls")
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable")


def _named(count: int, last: str = "ls") -> str:
    """A line that gives ``count`` variables a value and hands ``sh -c`` a use of each."""
    given = "; ".join(f"V{n}={shlex.quote(last if n == count - 1 else 'ls')}" for n in range(count))
    return f"{given}; sh -c '{' '.join(f'$V{n};' for n in range(count))}'"


def _written(count: int, last: str = "ls") -> str:
    """A line that writes ``count`` commands to a file and sources it."""
    writes = ["echo ls >> f"] * (count - 1) + [f"echo {last} >> f"]
    return "; ".join(writes) + "; . ./f"


class TestManyTextsAreChargedBeforeTheyAreRead:
    """A line that gives more texts than the check follows is refused before the first is
    built and read. The variables a child's line expands are given to it together, in one
    reading, however many there are."""

    def test_past_the_cap_no_text_is_read(self, monkeypatch: pytest.MonkeyPatch) -> None:
        decide = ShellCommandPolicy._decide
        depths: list[int] = []

        def counted(
            policy: ShellCommandPolicy, command: Any, argument: str, depth: int, *rest: Any
        ) -> Any:
            depths.append(depth)
            return decide(policy, command, argument, depth, *rest)

        monkeypatch.setattr(ShellCommandPolicy, "_decide", counted)
        _denied(_written(100), UNREAD)
        assert max(depths) == 0

    @pytest.mark.timing
    def test_a_long_line_is_refused_fast(self) -> None:
        begin = time.process_time()
        _denied(_written(600), UNREAD)
        assert time.process_time() - begin < 3.0

    @pytest.mark.timing
    @pytest.mark.parametrize("count", [100, 300])
    def test_many_names_are_read_at_once(self, count: int) -> None:
        begin = time.process_time()
        _allowed(_named(count), UNREAD)
        assert time.process_time() - begin < 3.0
        _denied(_named(count, "touch m"), UNREAD)

    @pytest.mark.parametrize("line", [_named, _written])
    def test_under_the_cap_each_is_read(self, line: Callable[..., str]) -> None:
        _allowed(line(12), UNREAD)
        _denied(line(12, "touch m"), UNREAD)

    def test_a_name_the_script_does_not_expand_makes_no_text(self) -> None:
        given = "; ".join(f"V{n}=1" for n in range(80))
        names = " ".join(rf"\$V{n}" for n in range(80))
        _allowed(f"{given}; sh -c 'echo {names}'", UNREAD)

    def test_writes_of_nothing_make_one_text(self) -> None:
        _allowed("; ".join(["echo -n '' >> f"] * 80) + "; . ./f", UNREAD)

    def test_the_files_count_together(self, monkeypatch: pytest.MonkeyPatch) -> None:
        judge = ShellCommandPolicy._judge
        judged: list[object] = []

        def counted(policy: ShellCommandPolicy, *args: Any, **kwargs: Any) -> Any:
            judged.append(args)
            return judge(policy, *args, **kwargs)

        monkeypatch.setattr(ShellCommandPolicy, "_judge", counted)
        other = _written(40).replace("echo ls >> f", "echo pwd >> g").replace("./f", "./g")
        _denied(f"{_written(40)}; {other}", UNREAD)
        assert len(judged) < 10

    def test_names_beside_a_file_make_one_reading(self) -> None:
        _allowed(f"{_written(40)}; {_named(40)}", UNREAD)
        _denied(f"{_written(40)}; {_named(40, 'touch m')}", UNREAD)
        _denied(f"{_written(40, 'touch m')}; {_named(40)}", UNREAD)

    def test_the_readings_do_not_grow_with_the_names(self, monkeypatch: pytest.MonkeyPatch) -> None:
        give = shell_command_policy._Walk._take
        given: list[object] = []

        def counted(walk: Any, carried: Any) -> None:
            given.append(carried)
            give(walk, carried)

        monkeypatch.setattr(shell_command_policy._Walk, "_take", counted)
        _allowed(_named(3), UNREAD)
        few = len(given)
        _allowed(_named(100), UNREAD)
        assert 0 < few == len(given) - few


class TestAnInstallCheckReadsAHeredocsBodyAsText:
    """The package checks read a line's commands as the shell policy does: a body that is
    text adds no refusal, and what runs beside it is still read."""

    @staticmethod
    def _leaves(command: str) -> list[list[str]]:
        found = shell_command_policy._innermost_argvs(command, strict=True)
        return [leaf for leaf, _fed in found]

    @pytest.mark.parametrize(
        "body",
        ["find . | xargs make", "nix-shell -p 'p.withPackages(x)' --run a", "ls | xargs {}"],
    )
    def test_a_body_that_is_text(self, body: str) -> None:
        line = f"cat > a.md <<'EOF'\n{body}\nEOF\nnpm install left@1.0.0"
        assert ["npm", "install", "left@1.0.0"] in self._leaves(line)

    @pytest.mark.parametrize(
        "command",
        [
            "cat > a.md <<'EOF'\nx\nEOF\nfind . | xargs make",
            "cat > a.md <<'EOF'\nx\nEOF\nsu x -c 'find . | xargs make'",
            "sh <<'EOF'\nfind . | xargs make\nEOF",
            "cat <<'EOF' | sh\nfind . | xargs make\nEOF",
            "cat > a.sh <<'EOF'\nfind . | xargs make\nEOF\nsh a.sh",
            "find . | xargs make",
        ],
    )
    def test_what_runs_is_still_refused(self, command: str) -> None:
        with pytest.raises(shell_command_policy._Unanalyzable):
            self._leaves(command)


class TestAnAliasInTextGivenToEval:
    """Text an eval or a trap is given by a value is read with the line's aliases, as text
    written in its words is."""

    @pytest.mark.parametrize(
        "command",
        [
            "alias e=touch\nX='e m'; eval \"$X\"",
            "alias e=touch\nX='e m'\neval $X",
            "alias e=touch\nX='ls; e m'; eval \"$X\"",
            "alias e=touch\nX='e m'; Y=$X; eval \"$Y\"",
            "alias e=touch\nset -- 'e m'; eval \"$1\"",
            "alias e=touch\nX='e m'; trap \"$X\" EXIT",
            "alias e=touch f=e\nX='f m'; eval \"$X\"",
            "alias e='touch m;'\nX=e; eval \"$X\"",
        ],
    )
    def test_the_alias_is_put_in(self, command: str) -> None:
        _denied(command, UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            "alias e=ls\nX='e m'; eval \"$X\"",
            "alias e=touch\nX='echo e m'; eval \"$X\"",
            "alias e=touch\nX=e; $X m",
            "alias e=touch\nX=e; ls $X m",
            "alias gs='git status'\nCMD='gs -s'; eval \"$CMD\"",
            "alias e=touch\nX='ls m'; eval \"$X\"",
        ],
    )
    def test_text_that_runs_no_such_alias_is_kept(self, command: str) -> None:
        _allowed(command, UNREAD)


class TestAnAliasWithAnUnsetPart:
    """An alias's text with an unset name a quote ends (``tou$Z''ch``) is read so where a
    second alias puts it after a command that runs its words."""

    @pytest.mark.parametrize("runner", ["command ", "env ", "nohup "])
    def test_it_is_read_after_another_alias(self, runner: str) -> None:
        _denied(f"alias c='{runner}'\nalias e=tou$Z''ch\nc e m", UNREAD)
        _allowed(f"alias c='{runner}'\nalias e=l$Z''s\nc e m", UNREAD)

    def test_two_unset_parts_are_read(self) -> None:
        _denied("alias c='command '\nalias e=to$A''u$Z''ch\nc e m", UNREAD)


class TestALookupOfAnArraysElementRunsNothing:
    """``command -v`` and ``command -V`` say what a word names: an array's element there is
    not a command the line runs."""

    LOOP = 'T=(node npm docker); for t in "${T[@]}"; do '

    @pytest.mark.parametrize(
        "body",
        [
            'command -v "$t"',
            'command -V "$t"',
            'command -pv "$t"',
            'if ! command -v "$t" >/dev/null; then echo "missing $t"; fi',
            'command -v "$t" >/dev/null || exit 1',
        ],
    )
    def test_it_is_not_run(self, body: str) -> None:
        _allowed(f"{self.LOOP}{body}; done", UNREAD)

    @pytest.mark.parametrize(
        "body",
        [
            'command "$t"',
            'command -p "$t"',
            'exec -a command "$t"',
            'command -v "$t" && "$t"',
            'command -- "$t"',
            'time -v "$t"',
            'command time -v "$t"',
            'builtin command "$t"',
        ],
    )
    def test_what_runs_it_is_still_read(self, body: str) -> None:
        _denied(f"{self.LOOP}{body}; done", UNREAD)

    @pytest.mark.parametrize("body", ['"$t" m', 'command "$t" m', 'command -v "$t" && "$t" m'])
    def test_a_denied_element_that_runs(self, body: str) -> None:
        _denied(f'T=(touch ls); for t in "${{T[@]}}"; do {body}; done', UNREAD)

    @pytest.mark.parametrize(
        "define", ['command() { shift; "$@"; }', "alias command='env '", "function command { :; }"]
    )
    def test_a_command_the_line_redefines_is_read(self, define: str) -> None:
        _denied(f'{define}\n{self.LOOP}command -v "$t"; done', UNREAD)


class TestTextALoopJoinsInARemoteCommand:
    """``ssh h "echo $OUT"`` prints text a loop joined, as ``sh -c`` does."""

    LOOP = 'for f in a b; do OUT="$OUT$f,"; done; '

    @pytest.mark.parametrize(
        "command",
        [
            'ssh h "echo $OUT"',
            "ssh h \"echo '$OUT'\"",
            'ssh -p 22 u@h "cd x && echo $OUT"',
            "ssh h echo $OUT",
            "sh -c \"echo '$OUT'\"",
        ],
    )
    def test_it_is_printed(self, command: str) -> None:
        _allowed(self.LOOP + command, UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            'ssh h "$OUT x"',
            "ssh h $OUT",
            "ssh $OUT h",
            'ssh -o "$OUT" h ls',
            'ssh h -o "$OUT" ls',
            'ssh h "echo x > $OUT"',
            'ssh h "echo $OUT > $OUT"',
            'ssh h "echo a | $OUT"',
            'ssh h "eval $OUT"',
            'ssh h "eval echo $OUT"',
            'ssh h "bash -c $OUT"',
            'ssh h "ssh g $OUT"',
            'ssh h "trap $OUT EXIT"',
            'ssh h "rm $OUT"',
            'ssh h "env X=$OUT ls"',
        ],
    )
    def test_where_it_may_run_or_change_a_command(self, command: str) -> None:
        _denied(self.LOOP + command, UNREAD)

    @pytest.mark.parametrize("joined", ["$f;", "$f|", "$f&", "$X", "$f'", "\\`$f", "$f ", "$f\\n"])
    @pytest.mark.parametrize("command", ['ssh h "echo $OUT"', "sh -c \"echo '$OUT'\""])
    def test_text_that_may_end_the_word(self, joined: str, command: str) -> None:
        _denied(f'for f in a b; do OUT="$OUT{joined}"; done; {command}', UNREAD)


class TestALineOfReadsIsScannedFewTimes:
    """A here-string starts no body, and a line with no function and no ``set`` is not read
    for them again."""

    def test_the_scans(self, monkeypatch: pytest.MonkeyPatch) -> None:
        scan = shell_command_policy._segments
        scans: list[object] = []

        def counted(*args: Any, **kwargs: Any) -> Any:
            scans.append(args)
            return scan(*args, **kwargs)

        monkeypatch.setattr(shell_command_policy, "_segments", counted)
        _allowed("read X <<< v; read Y <<< w; node $X; node $Y", UNREAD)
        assert len(scans) <= 5

    @pytest.mark.parametrize(
        "command",
        [
            'read x < l; set -- $x; "$@"',
            'read x < l; g() { "$1"; }; g "$x"',
            "read x <<< 'touch m'; $x",
            "cat <<EOF | sh\ntouch m\nEOF",
            "cat <<<a <<EOF | sh\ntouch m\nEOF",
        ],
    )
    def test_what_they_read_is_still_refused(self, command: str) -> None:
        _denied(command, UNREAD)

    def test_a_body_beside_a_here_string_is_text(self) -> None:
        _allowed("cat <<<a; cat > a.md <<'EOF'\nfind . | xargs make\nEOF", UNREAD)

    @pytest.mark.parametrize("call", ["run a", 'run cat "$x"'])
    def test_a_function_of_the_line_is_still_given_its_words(self, call: str) -> None:
        _allowed(f'run() {{ "$@"; f() {{ :; }}; }}; read x < l; {call}', UNREAD)


class TestXargsOptionsWithAnOptionalValue:
    """``--max-lines`` and ``--eof`` take a value only after ``=``: the next word is the
    command, which xargs's input reaches."""

    @pytest.mark.parametrize("option", ["--max-lines", "--eof", "--max-lines=2", "--eof=x"])
    @pytest.mark.parametrize("make", ["make", "gmake -j2", "env make", "sudo make all"])
    def test_make_is_given_the_input(self, option: str, make: str) -> None:
        _denied(f"ls | xargs {option} {make}", UNREAD)
        _denied(f"ls | gxargs {option} {make}", UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            "ls | xargs --max-lines echo",
            "ls | xargs --eof node x.js",
            "ls | xargs --replace make",
            "ls | xargs --replace=R make x",
        ],
    )
    def test_no_make_or_no_input_for_it(self, command: str) -> None:
        _allowed(command, UNREAD)


class TestAValueWithAnUnsetPartAQuoteEnds:
    """``tou$Z''ch`` in a value is ``touch`` where Z is unset, as ``tou${Z}ch`` is."""

    @pytest.mark.parametrize(
        "command",
        [
            "X=tou$Z''ch; $X m",
            'X=tou$Z""ch; $X m',
            'X="tou$Z"ch; $X m',
            "X=tou$Z\\ch; $X m",
            "X=$Z''touch; $X m",
            "X=to$A''u$Z''ch; $X m",
            "X=\"tou$Z\"'ch m'; $X",
            "X=tou$Z''ch; Y=$X; $Y m",
            "X=tou$Z''ch; command $X m",
            "X=tou$Z''ch; env $X m",
            "X=tou$Z''ch; eval \"$X m\"",
            "X=tou$Z''ch; sh -c \"$X m\"",
            "for i in 1 2; do X=tou$Z''ch; $X m; done",
            "X=tou${Z}ch; $X m",
            "X=(tou$Z''ch); ${X[0]} m",
            "X=(tou$Z''ch' m'); ${X[0]}",
            "X=(ls tou$Z''ch); \"${X[1]}\" m",
        ],
    )
    def test_the_program_it_spells_is_read(self, command: str) -> None:
        _denied(command, UNREAD)

    @pytest.mark.parametrize(
        "command",
        [
            "X=l$Z''s; $X",
            "X=l$Z''s; $X m",
            "X=a$Z''b; echo $X",
            "X=tou$Z''ch; echo $X",
            "Z=q; X=tou$Z''ch; $X m",
            "X=tou$Zch; $X m",
            "X=(l$Z''s); ${X[0]} m",
            "X=(tou$Z''ch); echo ${X[0]}",
        ],
    )
    def test_no_denied_program(self, command: str) -> None:
        _allowed(command, UNREAD)

    def test_the_rest_of_an_elements_words_stay(self) -> None:
        policy = ShellCommandPolicy(
            default="allow",
            deny=("touch m",),
            read_deny=(),
            redirect_deny=(),
            internal_urls=None,
        )
        _denied("X=(ls tou$Z''ch' m'); ${X[1]}", policy)
