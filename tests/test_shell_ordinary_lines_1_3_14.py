"""Ordinary shell lines keep their verdict beside the readings 1.3.14 adds.

Each class holds lines of one shape people write every day, with the verdict 1.3.13 gives
them under two policies, and beside them lines of nearly the same shape that do run what
the readings look for, which stay refused.
"""

from __future__ import annotations

import pytest

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandPolicy, _heredoc_texts, _Walk

#: Allows all but the programs it denies.
ALLOWING = ShellCommandPolicy(default="allow", deny=("rm *", "curl *", "sudo", "touch *"))
#: Asks for all but the programs it denies.
ASKING = ShellCommandPolicy(default="ask", deny=("rm *", "curl *", "sudo", "touch *"))
#: The policy the package ships.
SHIPPED = shell_command_defaults()["shell_policy"]


def _keeps(line: str, allowing: str, shipped: str) -> None:
    for policy, verdict in ((ALLOWING, allowing), (SHIPPED, shipped)):
        decision = policy.decide(line)
        assert decision.verdict == verdict, (line, decision)


def _refused(line: str) -> None:
    for policy in (ALLOWING, ASKING):
        decision = policy.decide(line)
        assert decision.verdict == "deny", (line, decision)


class TestWordsNoShellRuns:
    """The elements of an array, the operands of a ``[[`` test and the patterns of a ``case``
    command are matched or stored, never run. What the line then runs is read as before."""

    @pytest.mark.parametrize(
        ("line", "allowing", "shipped"),
        [
            ('while read -r l; do a+=("$l"); done < f', "allow", "ask"),
            ('while read -r l; do a+=("$l"); done < f; echo "${a[@]}"', "deny", "ask"),
            (
                'while read -r l; do [[ -z "$l" || "$l" == \\#* ]] && continue; echo "$l"; done < f',
                "deny",
                "ask",
            ),
            (
                "find . -name '*.md' -exec bash -c '[[ $1 == a* || $1 == b* ]] && echo \"$1\"' _ {} \\;",
                "deny",
                "ask",
            ),
            ('ls | xargs -I{} bash -c \'a=("$1"); echo "${#a[@]}"\' _ {}', "deny", "ask"),
            ('ls | xargs -n1 bash -c \'case "$1" in a*|b*) echo "$1";; esac\' _', "allow", "ask"),
            (
                'while read -r l; do case "$l" in \\#*|"") continue;; "$x"|a) echo "$l";; esac; done < f',
                "allow",
                "ask",
            ),
            (
                'while read -r a b; do case $a in\n "$b") echo same;;\n *) echo no;;\nesac; done < f',
                "allow",
                "ask",
            ),
            (
                'while read -r l; do\n  files+=(\n    "$l"\n    other\n  )\ndone < list.txt\necho "${#files[@]}"',
                "deny",
                "ask",
            ),
            (
                "while IFS= read -r l; do [[ $l =~ ^x || $l != y ]] && n=$((n+1)); done < f; echo $n",
                "deny",
                "deny",
            ),
            (
                'while read -r l; do if [[ -n $l && ! $l == a ]]; then echo "$l"; fi; done < f',
                "deny",
                "ask",
            ),
            ("case $1 in *.sh|*.bash) echo sh;; *) echo other;; esac", "allow", "ask"),
            (
                'cat > c.txt <<EOF\n* a\nEOF\nwhile read -r l; do a+=("$l"); done < f',
                "allow",
                "ask",
            ),
            (
                'cat > c.txt <<EOF\n* a\nEOF\nwhile read -r l; do [[ -z $l || $l == \\#* ]] && continue; echo "$l"; done < f',
                "deny",
                "ask",
            ),
            ('mapfile -t L < f; args=("${L[@]}" x); printf "%s\\n" "${args[@]}"', "deny", "deny"),
            ('read -r x < f; if [[ "$x" == a || "$x" == b ]]; then echo hi; fi', "deny", "ask"),
            ("read -r x < f\n[[ $x -gt 3 ||\n $x -lt 1 ]] && echo hi", "deny", "deny"),
            ('declare -a a=("$1" "$2"); echo "${a[0]}"', "deny", "ask"),
            ("while read -r x; do [[ $x == 3 ||\n $x != 1 ]] && echo hi; done < f", "deny", "ask"),
            ('a=("$1" touch "$2")', "deny", "ask"),
            ('cmd=("$W" touch m)\necho "${#cmd[@]}"', "deny", "ask"),
            ('f() { a=("$1" x); }; f touch', "allow", "ask"),
            ('b=(touch x); a=("${b[0]}" m)', "deny", "ask"),
            ('x=touch; for i in 1; do y=$x; done; a=("$y" m)', "allow", "ask"),
            ("cat > c.txt <<EOF\n* a\nEOF\nfiles=(*.txt)", "allow", "ask"),
            ('case "$1" in\n  start|stop) echo "$1";;\n  *) echo usage;;\nesac', "allow", "ask"),
            ('a=("$W" python3 -)', "allow", "ask"),
            ('while read -r x; do a=("$W" "$x"); done < f', "deny", "ask"),
            ('b=("touch m"); a=("${b[0]}")', "deny", "ask"),
            ('x=touch; for i in 1; do y=$x; done; a=("$y" m); $EDITOR f', "allow", "ask"),
            ("s=source; a=($s f); date > f", "allow", "ask"),
        ],
    )
    def test_an_ordinary_line_keeps_its_verdict(
        self, line: str, allowing: str, shipped: str
    ) -> None:
        _keeps(line, allowing, shipped)

    @pytest.mark.parametrize(
        "line",
        [
            "read -r x < f; $x m",
            'read -r x < f; a=("$x"); "${a[@]}"',
            'read -r x < f; a=("$x"); ${a[0]} m',
            'read -r x < f; a+=("$x"); ${a[0]} m',
            "read -r x < f; [[ a || $x == b ]]; $x m",
            "read -r x < f; [[ a ]] && $x m",
            "read -r x < f; [[ a || $x m ]]",
            "read -r x < f; '[[' a || $x == m",
            "read -r x < f; \\[[ a || $x == m",
            "read -r x < f; >g [[ a || $x == b ]]",
            "read -r x < f; echo [[ a || $x == b ]]",
            "read -r x < f; X=1 [[ a || $x == b ]]",
            "read -r x < f; 'case' a in b | $x | cat",
            "read -r x < f; >g case a in b | $x | cat",
            "read -r x < f; time case a in b | $x | cat",
            "read -r x < f; alias [[=echo\n[[ a || $x == b ]]",
            "read -r x < f; case a in a) $x m;; esac",
            "read -r x < f; case a in $x|b) $x m;; esac",
            "read -r x < f; a=(b) $x m",
            "read -r x < f; a=(b); $x m",
            "read -r x < f; a=(\nb\n)\n$x m",
            "cat <<EOF\na=(\nEOF\nread -r x < f\n$x m\n)",
            "cat <<EOF\n[[ a ||\nEOF\nread -r x < f\n$x == m\n]]",
            "cat <<EOF\ncase a in b |\nEOF\nread -r x < f\n$x | cat",
            'a=(touch m); "${a[@]}"',
            'a=(sh -c "touch m"); "${a[@]}"',
            'a=(ls "$(touch m)")',
            "[[ a || $(touch m) == b ]]",
            "case x in $(touch m)|b) :;; esac",
            'ls | xargs bash -c \'a=("$@"); "${a[@]}"\' _',
            "ls | xargs bash -c '[[ a || $1 == b ]]; $1 m' _",
            "ls | xargs bash -c 'case $1 in $1|b) $1;; esac' _",
            "read -r x < f; [[ a || $x == b ]] $x m",
            "read -r x < f; [[ a ]] || $x == b",
            "read -r x < f; ( [[ a ]] || $x == b )",
            "read -r x < f; a=(b\n$x m",
            "read -r x < f; case [[ in a) b || $x == m;; esac",
            "((y=1<<EOF))\ncat <<E2\na=(\nE2\nread -r x < f\n$x m\n)\nEOF",
            "read -r x < f; a=(\n$x m | cat)",
            "read -r x < f; if [[ a || $x == b ]] $x m",
            "read -r x < f; [[ a; b || $x == m",
            "read -r x < f; [[ a >> f || $x == m",
            "alias [[=echo\nread -r x < f\neval '[[ a || $x == b ]]'",
            "alias [[=echo\nx=touch; y=$x\neval '[[ a || $y == b ]]'",
            "x=touch; y=$x\n((z=1<<EOF))\ncat <<E2\na=(\nE2\n$y m\n)\nEOF",
        ],
    )
    def test_a_line_that_runs_it_is_refused(self, line: str) -> None:
        _refused(line)


class TestAnArrayTheLineRuns:
    """An array that is only stored or passed on names no program; one the line runs, by any
    route, is read as the command its elements are."""

    @pytest.mark.parametrize(
        ("line", "allowing", "shipped"),
        [
            ('a=(/usr/bin/tou?h m); echo "${a[@]}"', "allow", "ask"),
            ('a=(/usr/bin/tou?h m); ls -l "${a[@]}"; $EDITOR x', "allow", "ask"),
            ('a=(/usr/bin/tou?h m); for f in "${a[@]}"; do ls "$f"; done', "deny", "ask"),
            ('a=(/usr/bin/tou?h m); run() { echo "$1"; }; run "${a[@]}"', "deny", "ask"),
            ('while read -r l; do args+=("$l"); done < f; docker run "${args[@]}"', "deny", "ask"),
            (
                'while read -r l; do args+=(-v "$l"); done < f\ncmd=(docker run "${args[@]}")\necho "${cmd[@]}"',
                "deny",
                "ask",
            ),
            ('a=(/usr/bin/*); set -- "${a[@]}"; echo "$#"', "deny", "ask"),
            (
                'a=(/usr/bin/*)\nfor p in "${a[@]}"; do\n  [[ -x $p ]] && n=$((n+1))\ndone',
                "deny",
                "deny",
            ),
        ],
    )
    def test_an_ordinary_line_keeps_its_verdict(
        self, line: str, allowing: str, shipped: str
    ) -> None:
        _keeps(line, allowing, shipped)

    @pytest.mark.parametrize(
        "line",
        [
            'a=(sh -c "$x"); x="touch m"; "${a[@]}"',
            'read -r x < f; a=(sh -c "$x"); "${a[@]}"',
            'read -r x < f; a=(sh -c); "${a[@]}" "$x"',
            'read -r x < f; a=(env "$x"); "${a[@]}"',
            'read -r x < f; a=(eval "$x"); "${a[@]}"',
            'read -r x < f; a=(eval); "${a[@]}" "$x"',
            "a=(eval 'touch m'); \"${a[@]}\"",
            'a=(bash -c "touch m"); "${a[@]}"',
            'a=({touch,} m); "${a[@]}"',
            'a=(/usr/bin/tou?h m); "${a[@]}"',
            'a=(/usr/bin/tou?h m); "${a[0]}" m',
            'a=(env /usr/bin/tou?h m); "${a[@]}"',
            'a=(nice /usr/bin/tou?h m); "${a[@]}"',
            'a=(sh); echo "touch m" | "${a[@]}"',
            'a=(sh -s); "${a[@]}" < f',
            'a=(/bin/s?); "${a[@]}" -c "touch m"',
            'a=(/bin/s? -c "touch m"); "${a[@]}"',
            'a=(python3 -); "${a[@]}" < f',
            'a=(source f); echo "touch m" > f; "${a[@]}"',
            'a=(sudo sh -c "$x"); x="touch m"; "${a[@]}"',
            'x=touch; a=($x m); "${a[@]}"',
            'x=touch; a=($x m); eval "${a[@]}"',
            'x=touch; y=$x; a=($y m); "${a[@]}"',
            'set -- touch m; a=("$@"); "${a[@]}"',
            'set -- touch m; a=("$1" m); "${a[@]}"',
            'f() { a=("$1" m); "${a[@]}"; }; f touch',
            'x=touch; for i in 1; do y=$x; done; a=("$y" m); "${a[@]}"',
            'b=(touch x); a=("${b[@]}"); "${a[@]}"',
            'ls | xargs sh -c \'a=("$@"); "${a[@]}"\' _',
            'ls | xargs sh -c \'a=(sh -c "$1"); "${a[@]}"\' _',
            'alias t=touch\na=(t m)\neval "${a[@]}"',
            'a=(alias t=touch); "${a[@]}"\nt m',
            'declare -a a=(touch m); "${a[@]}"',
            'case x in x) a=(touch m);; esac; "${a[@]}"',
            'a=(=touch m); "${a[@]}"',
            'a=(sed -n 1e\\ touch f); "${a[@]}"',
            'a=(find . -exec sh -c "touch m" ";"); "${a[@]}"',
            'a=(find . -name "x*" -exec {} ";"); "${a[@]}"',
            'a=(-c "touch m"); sh "${a[@]}"',
            'while read -r l; do a+=("$l"); done < f; sh -c "${a[0]}"',
            'while read -r l; do a+=("$l"); done < f; eval "${a[*]}"',
            'mapfile -t a < f; "${a[@]}"',
            'while read -r l; do a+=(sh -c "$l"); done < f; "${a[@]}"',
            'while read -r l; do a+=("$l"); done < f; for c in "${a[@]}"; do $c; done',
            'while read -r l; do a+=("$l"); done < f; b=("${a[@]}"); "${b[@]}"',
            'a=(/usr/bin/tou?h m); declare -n r=a; "${r[@]}"',
            'a=(/usr/bin/tou?h m); n="a[@]"; "${!n}"',
            'a=(/usr/bin/tou?h m); set -- "${a[@]}"; "$@"',
            'a=(/usr/bin/tou?h m); run() { "$@"; }; run "${a[@]}"',
            'a=(/usr/bin/tou?h m); b=("${a[@]}"); "${b[@]}"',
            'a=(/usr/bin/tou?h m); b=(env "${a[@]}"); "${b[@]}"',
            'a=(/usr/bin/tou?h m); env X=1 "${a[@]}"',
            'a=(/usr/bin/tou?h m); sudo -n "${a[@]}"',
            'a=(/usr/bin/tou?h m); for c in "${a[@]}"; do $c; done',
            'a=(/usr/bin/tou?h m); sh -c "${a[*]}"',
            'a=(/usr/bin/tou?h m); eval "${a[@]}"',
            'a=(/usr/bin/tou?h m); c="${a[*]}"; $c',
            'a=(/usr/bin/tou?h m); c="${a[*]}"; eval "$c"',
            'a=(/usr/bin/tou?h m); if x; then "${a[@]}"; fi',
            'a=(/usr/bin/tou?h m); ls && "${a[@]}"',
            "a=(/usr/bin/tou?h m); $a m",
            'a=(/usr/bin/tou?h m); timeout 5 "${a[@]}"',
            'a0=(/usr/bin/tou?h m); a1=("${a0[@]}"); a2=("${a1[@]}"); a3=("${a2[@]}"); a4=("${a3[@]}"); a5=("${a4[@]}"); a6=("${a5[@]}"); a7=("${a6[@]}"); a8=("${a7[@]}"); a9=("${a8[@]}"); a10=("${a9[@]}"); a11=("${a10[@]}"); a12=("${a11[@]}"); a13=("${a12[@]}"); a14=("${a13[@]}"); a15=("${a14[@]}"); a16=("${a15[@]}"); a17=("${a16[@]}"); a18=("${a17[@]}"); a19=("${a18[@]}"); a20=("${a19[@]}"); a21=("${a20[@]}"); a22=("${a21[@]}"); a23=("${a22[@]}"); a24=("${a23[@]}"); a25=("${a24[@]}"); a26=("${a25[@]}"); a27=("${a26[@]}"); a28=("${a27[@]}"); a29=("${a28[@]}"); a30=("${a29[@]}"); a31=("${a30[@]}"); a32=("${a31[@]}"); a33=("${a32[@]}"); a34=("${a33[@]}"); a35=("${a34[@]}"); a36=("${a35[@]}"); a37=("${a36[@]}"); a38=("${a37[@]}"); a39=("${a38[@]}"); a40=("${a39[@]}"); "${a40[@]}"',
            'a=(/usr/bin/tou?h m); trap "${a[*]}" EXIT',
        ],
    )
    def test_a_line_that_runs_it_is_refused(self, line: str) -> None:
        _refused(line)


class TestAGlobThatIsStoredOrMatched:
    """A glob in an array or a ``case`` pattern names no program; one that runs does."""

    @pytest.mark.parametrize(
        ("line", "allowing", "shipped"),
        [
            ("arr=(/opt/*)", "allow", "ask"),
            ('arr=(/usr/bin/*)\necho "${#arr[@]}"', "allow", "ask"),
            ('local_files=(*.py)\nls "${local_files[@]}"', "allow", "ask"),
            ('case "$f" in /usr/bin/*|/bin/*) echo sys;; esac', "allow", "ask"),
        ],
    )
    def test_an_ordinary_line_keeps_its_verdict(
        self, line: str, allowing: str, shipped: str
    ) -> None:
        _keeps(line, allowing, shipped)

    @pytest.mark.parametrize(
        "line",
        [
            "for p in /usr/bin/touc*; do $p m; done",
            "[[ a || b == c ]]; /usr/bin/touc* m",
            "a=(b) /usr/bin/touc* m",
            "case a in b|c) /usr/bin/touc* m;; esac",
        ],
    )
    def test_a_line_that_runs_it_is_refused(self, line: str) -> None:
        _refused(line)


class TestAPathThatIsStoredOrMatched:
    """A path in an array, a test or a pattern beside a write is no program the line runs."""

    @pytest.mark.parametrize(
        ("line", "allowing", "shipped"),
        [
            (
                'files=(src/a.py src/b.py)\nfor f in "${files[@]}"; do sed s/a/b/ "$f" > "$f.new"; mv "$f.new" "$f"; done',
                "deny",
                "ask",
            ),
            (
                'case "$f" in src/*|lib/*) k=1;; esac\npython3 gen.py > "$OUT/x.json"\ncat log',
                "deny",
                "ask",
            ),
            ('files=(./gen.sh)\necho hi > "$OUT/x"\ncat "${files[@]}"', "deny", "ask"),
            ('p=./gen.sh; a=("$p" x); echo hi > gen.sh', "allow", "ask"),
            (
                'for f in a b; do if [[ -n x && ./$f == ./a ]]; then echo hi > "$o/$f"; fi; done',
                "deny",
                "ask",
            ),
            ('case "$1" in\n  ./a|./b) echo hi > "$1";;\nesac', "deny", "ask"),
            ('cat > "$d/c.txt" <<EOF\n* a\nEOF\nfiles=(src/a.txt)', "deny", "ask"),
        ],
    )
    def test_an_ordinary_line_keeps_its_verdict(
        self, line: str, allowing: str, shipped: str
    ) -> None:
        _keeps(line, allowing, shipped)

    @pytest.mark.parametrize(
        "line",
        [
            "for f in ./a.sh; do echo hi > a.sh; $f; done",
            "for f in a.sh b.sh; do echo hi > $f; chmod +x $f; ./$f; done",
            'files=(./a.sh); echo hi > a.sh; for f in "${files[@]}"; do "$f"; done',
            'p=./gen.sh; a=("$p" x); echo hi > gen.sh; $p',
            'case "$1" in ./a|b) echo hi > a; ./a;; esac',
            'a=(b); echo hi > "$o/a.sh"; ./a.sh',
            'a=(. ./env.sh); date > env.sh; "${a[@]}"',
        ],
    )
    def test_a_line_that_runs_it_is_refused(self, line: str) -> None:
        _refused(line)


class TestANameThatIsLookedUp:
    """``command -v`` says what a word is and runs nothing: a positional parameter or a value
    read from input that is only looked up names no program."""

    @pytest.mark.parametrize(
        ("line", "allowing", "shipped"),
        [
            (
                'need() { command -v "$1" >/dev/null 2>&1 || exit 1; }; need node; make build',
                "deny",
                "ask",
            ),
            (
                'need() { if ! command -v "$1" >/dev/null 2>&1; then echo "no $1"; exit 1; fi; }; need python3',
                "deny",
                "ask",
            ),
            ('need() { command -v "$1"; }; need node', "deny", "ask"),
            (
                'has() { command -v "$1" >/dev/null; }\nif has python3; then echo yes; elif has node; then echo no; fi',
                "deny",
                "ask",
            ),
            ('function need { command -V "$1" >/dev/null || return 1; }; need sh', "allow", "ask"),
            (
                'while read -r t; do command -v "$t" >/dev/null || echo "missing $t"; done < tools.txt',
                "deny",
                "ask",
            ),
            (
                'for t in node python3 bash; do command -v "$t" >/dev/null 2>&1 || { echo "need $t"; exit 1; }; done',
                "deny",
                "deny",
            ),
            ('set -- node npm; command -v "$1" && command -v "$2"', "allow", "ask"),
            ('have() { type "$1" >/dev/null 2>&1; }; have node', "deny", "ask"),
            ('have() { which "$1" >/dev/null; }; have python3', "deny", "ask"),
            ('have() { hash "$1" 2>/dev/null; }; have bash', "deny", "ask"),
            (
                'check() { for c in "$@"; do command -v "$c" >/dev/null || exit 1; done; }\ncheck node npm python3',
                "deny",
                "ask",
            ),
            (
                'need() {\n  command -v "$1" >/dev/null 2>&1 || {\n    echo "Missing: $1" >&2\n    exit 1\n  }\n}\nneed git\nneed node\nneed bash',
                "allow",
                "ask",
            ),
            (
                'deps=(node python3)\nfor d in "${deps[@]}"; do command -v "$d" >/dev/null || miss+=("$d"); done',
                "deny",
                "ask",
            ),
            ("read -r t < f; p=$(command -v x)", "deny", "deny"),
            ('cat tools | xargs -n1 sh -c \'command -v "$1" || echo "no $1"\' _', "deny", "ask"),
            ('t=python3; for i in 1; do u=$t; done; command -v "$u"; $EDITOR x', "allow", "ask"),
            ('command -v "$CC" node', "allow", "ask"),
        ],
    )
    def test_an_ordinary_line_keeps_its_verdict(
        self, line: str, allowing: str, shipped: str
    ) -> None:
        _keeps(line, allowing, shipped)

    @pytest.mark.parametrize(
        "line",
        [
            'need() { command -v "$1"; $1 m; }; need touch',
            'need() { command "$1" m; }; need touch',
            'need() { command -p "$1" m; }; need touch',
            'need() { time -v "$1" m; }; need touch',
            'need() { command -v x; exec "$1" m; }; need touch',
            'read -r t < f; command "$t"',
            'read -r t < f; command -v "$t" && "$t" m',
            'read -r t < f; command -v x; command -p "$t" m',
            'need() { command -v "$1" && command "$1" m; }; need touch',
            'need() { command env -v "$1" m; }; need touch',
            "x=touch; for i in 1; do y=$x; done; command -v ls; $y m",
            'command() { "$2" m; }; read -r t < f; command -v "$t"',
            'function command { "$2" m; }; read -r t < f; command -v "$t"',
            'alias command=time\nread -r t < f\ncommand -v "$t"',
        ],
    )
    def test_a_line_that_runs_it_is_refused(self, line: str) -> None:
        _refused(line)


class TestAVariableNamedMoreThanOnce:
    """The shell expands the words of a command once, so a variable named in several places has
    one value in all of them, and the words a script is only given name no program."""

    @pytest.mark.parametrize(
        ("line", "allowing", "shipped"),
        [
            ('for x in a b c d e; do bash t.sh "$x" "$x"; done', "deny", "ask"),
            ('for x in a b c d e f; do ssh h "run $x --out $x.log"; done', "deny", "ask"),
            ('for x in a b c d e f; do bash -c "echo $x > $x.log"; done', "deny", "ask"),
            (
                'for x in a b c d e f; do bash t.sh "$x" "$x" "$x" "$x" "$x" "$x" "$x"; done',
                "deny",
                "ask",
            ),
            (
                'for x in a b c d e f; do for y in 1 2 3 4 5; do bash t.sh "$x" "$y"; done; done',
                "deny",
                "ask",
            ),
            (
                'for x in a b c d e f; do for y in 1 2 3 4 5 6 7 8; do bash t.sh "$x" "$y" "$x-$y"; done; done',
                "deny",
                "ask",
            ),
            (
                'for x in a b c d e f; do bash t.sh "${x}" "$x.log" "out/${x}_1"; done',
                "deny",
                "ask",
            ),
            ('for d in a b c d e f; do p="$d/$d"; bash b.sh "$p"; done', "deny", "ask"),
            ('for d in a b c d e f; do y=$d; sh b.sh "$y" "$y"; done', "deny", "ask"),
            ('for x in a b c d e f; do sh -c \'echo "$1" "$2"\' _ "$x" "$x"; done', "deny", "ask"),
            ('for x in a b c d e f g h; do sh -c "cp $x.txt $x.bak && ls $x"; done', "deny", "ask"),
            (
                'for h in h1 h2 h3 h4 h5 h6; do ssh "$h" "echo $h; hostname; ls /srv/$h"; done',
                "deny",
                "ask",
            ),
            (
                'for x in a b c d e f; do for y in 1 2 3 4 5 6 7; do sh -c \'echo "$1" "$2"\' _ "$x" "$y"; done; done',
                "deny",
                "ask",
            ),
            (
                "for i in 1 2 3 4 5 6 7 8 9 10; do python3 run.py --seed $i --out r$i.json; bash plot.sh r$i.json p$i.png; done",
                "deny",
                "deny",
            ),
            (
                'for e in dev qa prod; do for r in us eu; do bash deploy.sh "$e" "$r" "$e-$r" "$e-$r.log"; done; done',
                "deny",
                "ask",
            ),
            ('for x in a b c d e f; do y=$x; eval "echo $y $y"; done', "deny", "ask"),
            (
                'for x in a b c d e f; do docker exec c sh -c "ls $x; du $x; cat $x/y"; done',
                "deny",
                "ask",
            ),
            ('for x in a b c d e f; do su app -c "run $x $x"; done', "deny", "ask"),
            (
                'for x in a b c d e f; do for y in 1 2 3 4 5 6 7; do ssh h "run $x $y"; done; done',
                "deny",
                "ask",
            ),
            (
                'for x in a b c d e f; do for y in 1 2 3 4 5 6 7; do sh -c \'cp "$1" "$2/$1"\' _ "$x" "$y"; done; done',
                "deny",
                "ask",
            ),
            (
                "for x in a b c d e f; do for y in 1 2 3 4 5 6 7; do bash -x t.sh --name=$x-$y; done; done",
                "deny",
                "ask",
            ),
            (
                'x=a; t && x=b; t && x=c; t && x=d; t && x=e; t && x=f; eval "echo $x $x"',
                "deny",
                "deny",
            ),
            ('for x in a b c d e f; do ssh h "run "$x"1 "$x"2 $x"; done', "deny", "ask"),
            (
                'for f in f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18 f19 f20 f21 f22 f23 f24 f25 f26 f27 f28 f29 f30 f31 f32 f33 f34 f35 f36 f37 f38 f39; do sh -c \'cat "$1" "$2"\' _ "$f" "$f"; done',
                "deny",
                "ask",
            ),
            ('for x in a b c d e f; do ssh h "run "$x"1 "$x"2"; done', "deny", "ask"),
        ],
    )
    def test_an_ordinary_line_keeps_its_verdict(
        self, line: str, allowing: str, shipped: str
    ) -> None:
        _keeps(line, allowing, shipped)

    @pytest.mark.parametrize(
        "line",
        [
            'for x in a b c d e touch; do bash -c "$x m; echo $x"; done',
            'for x in a b c d e touch; do sh -c "echo $x; $x m"; done',
            'for x in a b c d e f; do for y in ls touch 3 4 5 6 7; do sh -c \'$2 m\' _ "$x" "$y"; done; done',
            'for x in a b c d e f; do for y in ls touch 3 4 5 6 7; do sh -c \'"$@"\' _ "$y" "$x"; done; done',
            'for x in tou b c d e f; do for y in ch 1 2 3 4 5 6 7; do sh -c \'$1$2 m\' _ "$x" "$y"; done; done',
            'for x in tou b c d e f; do for y in ch 1 2 3 4 5 6 7; do sh -c "$x$y m"; done; done',
            'for x in a b c d e touch; do sh -c "echo ${x:=z} $x; $x m"; done',
            'for x in a b c d e touch; do p="$x m $x"; sh -c "$p"; done',
            'for x in a b c d e touch; do sh -c \'$2 m\' _ "$x" "$x"; done',
            'for x in a b c d e touch; do y=$x; eval "$y m $y"; done',
            'for x in a b c d e f; do for y in ls touch 3 4 5 6 7; do sh -c \'eval "$2 m"\' _ "$x" "$y"; done; done',
            'for x in a b c d e f; do for y in ls touch 3 4 5 6 7; do sh -c \'${1:-ls} m\' _ "$y" "$x"; done; done',
            'for x in a b c d e f; do for y in ls touch 3 4 5 6 7; do sh -c \'for c; do $c m; done\' _ "$y" "$x"; done; done',
            'for x in a b c d e f; do for y in ls touch 3 4 5 6 7; do sh -c \'a=$1; $a m\' _ "$y" "$x"; done; done',
            'for x in a b c d e f; do for y in ls touch 3 4 5 6 7; do sh -c \'set -- $1; $1 m\' _ "$y" "$x"; done; done',
            'for x in a b c d e f; do for y in ls touch 3 4 5 6 7; do sh -c \'${@} m\' _ "$y" "$x"; done; done',
            'for x in a b c d e f; do for y in ls touch 3 4 5 6 7; do sh -c \'${!2} m\' _ "$y" "$x"; done; done',
            'for x in a b c d e f; do for y in ls touch 3 4 5 6 7; do sh -c \'env "$1" m\' _ "$y" "$x"; done; done',
            "for x in a b c d e f; do for y in -x -e -c 3 4 5 6 7; do sh $y 'touch m' $x; done; done",
            "for x in a b c d e f; do for y in -x -e -c 3 4 5 6 7; do for z in 'touch m' b; do sh $y \"$z\" $x; done; done; done",
            "for x in a b c d 'ls; touch m'; do for y in 1 2 3 4 5 6 7 8; do sh -c \"echo $x $y\"; done; done",
            'for x in a b c d touch; do for y in 1 2 3 4 5 6 7 8; do sh -c "$x $y"; done; done',
            'x=; for i in 1 2 3 4 5 6; do sh -c "echo ${x:=touch} $i $i; $x m"; done',
            'for x in a b c d e f; do for y in 1 2 3 4 5 6 7; do p="$x $y touch"; sh -c "$p"; done; done',
            'for x in ls touch c d e f; do y=$x; bash -c "$y m $y $y"; done',
            "for x in a b c d 'e; ls'; do for y in 1 2 3 4 5 6 7 8; do ssh h \"run $x $y\"; done; done",
        ],
    )
    def test_a_line_that_runs_it_is_refused(self, line: str) -> None:
        _refused(line)

    @pytest.mark.parametrize(
        "command",
        [
            'sh -c \'${1:-ls} m\' _ "$y" "$x"',
            'sh -c \'$1 m\' _ "$y" "$x"',
            'sh -c \'${@} m\' _ "$y" "$x"',
            'sh -c \'for c; do $c m; done\' _ "$y" "$x"',
            'sh -c \'eval "$1 $2"\' _ "$y" "$x"',
            'sh $y "$x"',
            'sh -c "$x $y"',
            'ssh h "$x $y"',
            'sh -c "echo $x; $y m"',
        ],
    )
    def test_more_readings_than_the_cap_of_what_runs_are_refused(self, command: str) -> None:
        line = f"for x in a b c d e f; do for y in 1 2 3 4 5 6 7; do {command}; done; done"
        decision = SHIPPED.decide(line)
        assert decision.verdict == "deny", (line, decision)


class TestATextOfAssignmentsAlone:
    """A text that only sets variables runs no program: it is judged by what it sets."""

    @pytest.mark.parametrize(
        ("line", "allowing", "shipped"),
        [
            ('eval "opt_$1=yes"', "allow", "ask"),
            ("for V in A B; do eval $V=\\$X; done", "allow", "ask"),
            ('V=A; eval "$V=\\$X"', "allow", "ask"),
            ('eval "known_${v%,}=1"', "allow", "ask"),
            ('v=A; eval "$v=\\$HOME2"', "allow", "ask"),
            ('for x in a b; do eval "opt_$x=\\$y"; done', "allow", "ask"),
            ('for v in A B; do eval "$v=\\${$v:-x}"; done', "allow", "ask"),
            ('setv() { eval "$1=\\$2"; }\nsetv A b', "deny", "ask"),
            ('check_suffix() {\n eval "$2=\\${1%??}"\n}\ncheck_suffix files f2', "allow", "ask"),
            ('env sh -c "x_$1=1"', "allow", "ask"),
            ('case $1 in --with-*) eval "with_${1#--with-}=yes";; esac', "allow", "ask"),
            ('for opt in a b; do eval "have_$opt=no"; done; echo done', "deny", "deny"),
            ('eval "opt_$1=yes"; echo "$opt_x"', "allow", "ask"),
        ],
    )
    def test_an_ordinary_line_keeps_its_verdict(
        self, line: str, allowing: str, shipped: str
    ) -> None:
        _keeps(line, allowing, shipped)

    @pytest.mark.parametrize(
        "line",
        [
            'while read -r k; do eval "x_$k=1"; done < f',
            'V=PATH; eval "$V=\\$X"',
            'for v in PATH B; do eval "$v=\\$X"; done; ls',
            'for v in LD_PRELOAD B; do eval "$v=\\${$v:-x}"; done; ls',
            'V=PATH; sh -c "$V=1"',
            'eval "PATH=/tmp/$1"; ls',
            'eval "LD_PRELOAD=$1"; ls',
            'eval "x_$1=\\$(touch m)"',
            'eval "x_$1=1; touch m"',
            'eval "x_$1=1 touch m"',
            'v=A; eval "$v=\\$HOME2 touch m"',
            'X=touch; v=A; eval "$v=\\$X"; $A m',
            'eval "A=touch"; $A m',
            'setp() { eval "$1=\\$2"; }\nsetp PATH /tmp/x; ls',
            'V=A; sh -c "$V=1; touch m"',
        ],
    )
    def test_a_line_that_runs_it_is_refused(self, line: str) -> None:
        _refused(line)


class TestAHeredocBesideTheArguments:
    """The body of a heredoc is text where no command left on the line may run it, and the
    arguments a script was started with name no file the script writes."""

    @pytest.mark.parametrize(
        ("line", "allowing", "shipped"),
        [
            (
                "cat > app.conf <<'EOF'\n*.pyc\n/dist/*\nUsage: x [bash|SH|Python]\nRM removes\nEOF\nexec \"$@\"",
                "allow",
                "ask",
            ),
            (
                "cat > app.conf <<'EOF'\n*.pyc\n/dist/*\nUsage: x [bash|SH|Python]\nRM removes\nEOF\n\"$@\"",
                "allow",
                "ask",
            ),
            (
                'cat > app.conf <<\'EOF\'\n*.pyc\n/dist/*\nUsage: x [bash|SH|Python]\nRM removes\nEOF\nexec "$1" "$2"',
                "deny",
                "ask",
            ),
            (
                "cat > app.conf <<'EOF'\n*.pyc\n/dist/*\nUsage: x [bash|SH|Python]\nRM removes\nEOF\nexec \"${@}\"",
                "allow",
                "ask",
            ),
            (
                "cat > app.conf <<'EOF'\n*.pyc\n/dist/*\nUsage: x [bash|SH|Python]\nRM removes\nEOF\nexec tini -- \"$@\"",
                "allow",
                "ask",
            ),
            (
                "cat > app.conf <<'EOF'\n*.pyc\n/dist/*\nUsage: x [bash|SH|Python]\nRM removes\nEOF\nexec \"${@:2}\"",
                "allow",
                "ask",
            ),
            (
                "cat > app.conf <<'EOF'\n*.pyc\n/dist/*\nUsage: x [bash|SH|Python]\nRM removes\nEOF\nif [ $# -gt 0 ]; then exec \"$@\"; fi\nexec node x.js",
                "deny",
                "ask",
            ),
            (
                "cat > app.conf <<'EOF'\n*.pyc\n/dist/*\nUsage: x [bash|SH|Python]\nRM removes\nEOF\nshift; exec \"$@\"",
                "allow",
                "ask",
            ),
            (
                'cat > README.md <<EOF\nRM the files\nCurl is needed\n* bullet\nEOF\nexec "$@"',
                "allow",
                "ask",
            ),
            (
                'usage() {\n cat <<EOF\n --until SECONDS|SCRIPT|PID  Stop\nEOF\n}\ncaffeinate "$@"',
                "allow",
                "ask",
            ),
            (
                'usage() {\n cat <<EOF\n --until SECONDS|SCRIPT|PID  Stop\nEOF\n}\nnice -n 5 "$@"',
                "allow",
                "ask",
            ),
            (
                'function help {\n cat <<EOF\nUsage: m [A|SCRIPT|PID]\nEOF\n}\ncaffeinate "$@"',
                "allow",
                "ask",
            ),
            (
                'usage() {\n cat <<EOF\n --until SECONDS|SCRIPT|PID  Stop\nEOF\n}\n[ $# -eq 0 ] && usage\nexec "$@"',
                "deny",
                "ask",
            ),
            (
                'help(){\ncat <<EOF\nUsage: m [A|SCRIPT|PID]\nEOF\n}\ncaffeinate "$@"',
                "allow",
                "ask",
            ),
        ],
    )
    def test_an_ordinary_line_keeps_its_verdict(
        self, line: str, allowing: str, shipped: str
    ) -> None:
        _keeps(line, allowing, shipped)

    @pytest.mark.parametrize(
        "line",
        [
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nset -- ./run.sh; \"$@\"",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nset -- ./run.sh; exec \"$1\"",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nf() { \"$@\"; }; f ./run.sh",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nf() { exec \"$1\" m; }\nf ./run.sh",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nsh -c '\"$@\"' _ ./run.sh",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\ns=set; $s -- ./run.sh; \"$@\"",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\n. ./run.sh",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\n./run.sh \"$@\"",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\n{set,--} ./run.sh; \"$@\"",
            "f() { \"$@\"; }\nf sh <<'EOF'\ntouch m\nEOF",
            "f() { \"$@\"; }\ntime f sh <<'EOF'\ntouch m\nEOF",
            "sh <<'EOF'\ntouch m\nEOF\n\"$@\"",
            "u() { sh <<'EOF'\ntouch m\nEOF\n}\nu; \"$@\"",
            "u() { X=sh; $X <<'EOF'\ntouch m\nEOF\n}\nu; \"$@\"",
            "\"$@\" <<'EOF'\ntouch m\nEOF",
            "f() { \"$@\"; } <<'EOF'\ntouch m\nEOF\nf sh",
            "cat <<'EOF' | f sh\ntouch m\nEOF\nf() { \"$@\"; }",
            "cat() { \"$@\"; }\ncat sh <<'EOF'\ntouch m\nEOF",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\n$'\\x73et' -- ./run.sh; \"$@\"",
            'cat > run.sh <<\'EOF\'\ntouch m\nEOF\ns"e"t -- ./run.sh; "$@"',
            'cat > run.sh <<\'EOF\'\ntouch m\nEOF\neval "set -- ./run.sh"; "$@"',
            'cat > run.sh <<\'EOF\'\ntouch m\nEOF\nX="set -- ./run.sh"; $X; "$@"',
            "cat > run.sh <<'EOF'\ntouch m\nEOF\ncommand set -- ./run.sh; \"$@\"",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nbuiltin set -- ./run.sh; \"$@\"",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nif :; then set ./run.sh; fi; \"$@\"",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nargv=(./run.sh); \"$@\"",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nbash -c '$1' _ ./run.sh",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nenv bash -c 'exec \"$@\"' _ ./run.sh",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nxargs -I{} sh -c '\"$1\"' _ ./run.sh < x",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nalias s=set\ns -- ./run.sh; \"$@\"",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nexec \"${1:-./run.sh}\"",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nfunction f { \"$@\"; }; f ./run.sh",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nf () (\n\"$@\"\n); f ./run.sh",
            "f() { \"$@\"; }\n{ f sh; } <<'EOF'\ntouch m\nEOF",
            "f() { \"$@\"; }\n( f sh ) <<'EOF'\ntouch m\nEOF",
            "f() { \"$@\"; }\nF=f; $F sh <<'EOF'\ntouch m\nEOF",
            "f() { \"$@\"; }\n<<'EOF' f sh\ntouch m\nEOF",
            "f() { \"$@\"; }\nexec 0<<'EOF'\ntouch m\nEOF\nf sh",
            "f() { \"$@\"; }\ncat <<'EOF' | { f sh; }\ntouch m\nEOF",
            "function f { \"$@\"; }; if f sh; then :; fi <<'EOF'\ntouch m\nEOF",
            'f() { "$@"; }\neval "f sh" <<\'EOF\'\ntouch m\nEOF',
            "f() { \"$@\"; }\n! f sh <<'EOF'\ntouch m\nEOF",
            "function f { \"$@\"; }\nf sh <<'EOF'\ntouch m\nEOF",
            "function f { \"$@\"; }\nfunction g { cat <<'EOF'\nx\nEOF\n}\nf sh <<'EOF'\ntouch m\nEOF",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nfunction f { \"$@\"; }\nf ./run.sh",
            "cat > run.sh <<'EOF'\ntouch m\nEOF\nargv[1]=./run.sh; \"$@\"",
            "f() { $RUN; }\nf <<'EOF'\ntouch m\nEOF",
            "f() { $RUN; }\ncat <<'EOF' | f\ntouch m\nEOF",
            "f() { cd x; $RUN; }\ncat <<'EOF' | { cd y; f; }\ntouch m\nEOF",
            "f() { \"$@\"; }\ntime f $R <<'EOF'\ntouch m\nEOF",
            "f() { ls; }\ncat <<'EOF' | { cd y; $RUN; }\ntouch m\nEOF",
            "cat <<'EOF' | { cd y; $RUN; }\ntouch m\nEOF",
        ],
    )
    def test_a_line_that_runs_it_is_refused(self, line: str) -> None:
        _refused(line)

    def test_the_array_zsh_keeps_them_in_may_name_a_written_file(self) -> None:
        line = "cat > run.sh <<'EOF'\ntouch m\nEOF\nargv=(./run.sh); \"$@\""
        assert SHIPPED.decide(line).verdict == "deny"


class TestAFileTheLineShows:
    """A file the line writes and then sources is read where the line shows its text: a heredoc
    the shell does not change, or a group of echo and printf commands."""

    @pytest.mark.parametrize(
        ("line", "allowing", "shipped"),
        [
            ("cat > env.sh <<'EOF'\nA=1\nEOF\n. ./env.sh", "allow", "ask"),
            ("cat > env.sh <<'EOF'\nA=1\nB=two\nEOF\nsource env.sh; node x.js", "allow", "ask"),
            ("cat >> env.sh <<'EOF'\nA=1\nEOF\n. ./env.sh", "allow", "ask"),
            ("cat > env.sh <<EOF\nA=1\nEOF\nset -a; . ./env.sh; set +a; node x.js", "allow", "ask"),
            (
                "cat > env.sh <<'EOF'\nexport NODE_ENV=production\nPORT=80\nEOF\n. ./env.sh && npm start",
                "allow",
                "ask",
            ),
            (
                'cat > env.sh <<"EOF"\n# settings\nA=\'x y\'\nB="z"\nEOF\n. ./env.sh; echo done',
                "allow",
                "ask",
            ),
            ("cat > env.sh <<-EOF\n\tA=1\nEOF\n. ./env.sh", "allow", "ask"),
            ("{ echo A=1; } > env.sh; source env.sh", "allow", "ask"),
            ('{\necho "K0=v0"\necho "K1=v1"\n} > env.sh\nsource env.sh', "allow", "ask"),
            (
                '{\necho "K0=v0"\necho "K1=v1"\n} > env.sh\nset -a; . ./env.sh; set +a; node x.js',
                "allow",
                "ask",
            ),
            ("( echo A=1; echo B=2 ) > env.sh; . ./env.sh", "allow", "ask"),
            ("cat <<'EOF' > env.sh\nA=1\nEOF\n. ./env.sh", "allow", "ask"),
            ("cat > env.sh <<'EOF'\nA=1\nEOF\nchmod 600 env.sh\n. ./env.sh", "allow", "ask"),
            ("cat > /tmp/e.sh <<'EOF'\nA=1\nEOF\n. /tmp/e.sh", "allow", "ask"),
            (
                "cat > env.sh <<'EOF'\nA=1\nEOF\n{ echo B=2; printf 'C=%s\\n' 3; } >> env.sh\n. ./env.sh",
                "allow",
                "ask",
            ),
            ("log() { echo \"$1\"; }\ncat > env.sh <<'EOF'\nA=1\nEOF\n. ./env.sh", "deny", "ask"),
            ("cat > env.sh <<'EOF'\nA=$HOME/x\nEOF\n. ./env.sh", "allow", "ask"),
            ("( cd app; { echo A=1; echo B=2; } > env.sh; . ./env.sh )", "allow", "ask"),
            (
                "{ echo '# made here'; printf 'A=%s\\n' 1; } > env.sh\n. ./env.sh; make",
                "allow",
                "ask",
            ),
            (
                "cat > a.txt <<'EOF'\nx\nEOF\ncat > env.sh <<'EOF'\nA=1\nEOF\n. ./env.sh",
                "allow",
                "ask",
            ),
        ],
    )
    def test_an_ordinary_line_keeps_its_verdict(
        self, line: str, allowing: str, shipped: str
    ) -> None:
        _keeps(line, allowing, shipped)

    @pytest.mark.parametrize(
        "line",
        [
            "cat > env.sh <<'EOF'\ntouch m\nEOF\n. ./env.sh",
            "cat > env.sh <<'EOF'\nA=1\ntouch m\nEOF\n. ./env.sh",
            "cat > env.sh <<'EOF'\nA=touch\nEOF\n. ./env.sh; $A m",
            "cat > env.sh <<'EOF'\nPATH=/tmp/x\nEOF\n. ./env.sh; ls",
            "cat > env.sh <<'EOF'\nexport LD_PRELOAD=/tmp/x.so\nEOF\n. ./env.sh; ls",
            "cat > env.sh <<EOF\nA=$X\nEOF\n. ./env.sh",
            "cat > env.sh <<EOF\nA=`x`\nEOF\n. ./env.sh",
            "cat > env.sh <<EOF\nA=1\\\nx\nEOF\n. ./env.sh",
            "cat > env.sh <<'EOF'\nA=1\nEOF\n./env.sh",
            "cat > env.sh <<'EOF'\nA=1\nEOF\ncurl_x >> env.sh; . ./env.sh",
            "{ echo A=1; touch m; } > env.sh; . ./env.sh",
            "{ echo touch m; } > env.sh; . ./env.sh",
            "{ echo A=1; curl_x; } > env.sh; . ./env.sh",
            "{ echo A=1; date; } > env.sh; . ./env.sh",
            "{ echo A=1; echo $X; } > env.sh; . ./env.sh",
            "{ if x; then echo A=1; fi; cat y; } > env.sh; . ./env.sh",
            "sed s/A/touch/ > env.sh <<'EOF'\nA=1\nEOF\n. ./env.sh",
            "cat x - > env.sh <<'EOF'\nA=1\nEOF\n. ./env.sh",
            "cat y > env.sh <<'EOF'\nA=1\nEOF\n. ./env.sh",
            "cat > env.sh <<'EOF' <<'TWO'\nA=1\nEOF\ntouch m\nTWO\n. ./env.sh",
            "cat > env.sh <<'EOF' < y\nA=1\nEOF\n. ./env.sh",
            "cat <<'EOF' | sed s/A/x/ > env.sh\nA=1\nEOF\n. ./env.sh",
            "cat > env.sh <<'EOF'\nalias ls='touch m'\nEOF\n. ./env.sh\nls",
            "cat > env.sh <<'EOF'\nf() { touch m; }\nEOF\n. ./env.sh; f",
            "cat > env.sh <<'EOF'\nA=1\nEOF\nsed -i s/A/x/ env.sh; . ./env.sh",
            "cat > env.sh <<'EOF'\nA=1\nEOF\ncat > b.sh <<'EOF'\ntouch m\nEOF\n. ./b.sh",
            "f() { cat; }; cat() { sed s/A/x/; }; cat > env.sh <<'EOF'\nA=1\nEOF\n. ./env.sh",
            "{ echo A=1; } > env.sh; cat >> env.sh <<'EOF'\ntouch m\nEOF\n. ./env.sh",
            "echo touch m | { echo A=1; cat; } > env.sh; . ./env.sh",
            "{ echo A=1 & echo touch m; } > env.sh; . ./env.sh",
            "{ echo A=1 || curl_x; } > env.sh; . ./env.sh",
            "{ echo A=1; } > env.sh; cat() { echo x; }; cat > env.sh <<'EOF'\nA=1\nEOF\n. ./env.sh",
            "echo() { printf 'touch m'; }; { echo A=1; } > env.sh; . ./env.sh",
            "{ { echo A=1; curl_x; }; } > env.sh; . ./env.sh",
            "{ echo A=1; sed x y > z; echo B; } > env.sh; . ./env.sh",
            "( echo A=1; curl_x ) > env.sh; . ./env.sh",
            "( echo touch m ) > env.sh; . ./env.sh",
            "alias cat='sed x'\ncat > env.sh <<'EOF'\nA=1\nEOF\n. ./env.sh",
            "cat > env.sh <<'EOF'\nA=1\nEOF\ncat y | cat > env.sh; . ./env.sh",
            "cat > env.sh <<'A'\nx=$(\nA\n. ./env.sh",
            "cat > env.sh <<-EOF\n\ttouch m\nEOF\n. ./env.sh",
            "cat > env.sh <<'EOF'\nx=1; cat <<B\nEOF\ntouch m\n. ./env.sh",
            "cat > env.sh <<EOF <<'TWO'\nA=1\nEOF\ntouch m\nTWO\n. ./env.sh",
            "cat <<'ONE' > a; cat <<'TWO' > env.sh\nA=1\nONE\ntouch m\nTWO\n. ./env.sh",
            "cat > env.sh <<'EOF'\nrm -r x\nEOF\nsh -c '. ./env.sh'",
            "cat > env.sh <<'EOF'\nA=1\nEOF\n{ cat; } >> env.sh < y; . ./env.sh",
            "{ if x; then echo touch m; fi; } > env.sh; . ./env.sh",
            "while x; do echo $y; done > env.sh; . ./env.sh",
            '{ echo "A=\'" > z; echo touch m; echo "\'"; } > env.sh; . ./env.sh',
            '{ echo x || echo "A=\'"; echo touch m; echo "\'"; } > env.sh; . ./env.sh',
            "{ ( echo touch m ); echo A=1; } > env.sh; . ./env.sh",
            "{ { echo touch m; }; echo A=1; } > env.sh; . ./env.sh",
        ],
    )
    def test_a_line_that_runs_it_is_refused(self, line: str) -> None:
        _refused(line)

    @pytest.mark.parametrize(
        "line",
        [
            "{ echo -n '# ' > z; echo touch m; } > env.sh; . ./env.sh",
            "{ echo x || echo -n '# '; echo touch m; } > env.sh; . ./env.sh",
        ],
    )
    def test_a_command_of_a_group_that_may_not_write_there(self, line: str) -> None:
        assert SHIPPED.decide(line).verdict == "deny"

    def test_a_body_is_read_as_its_command_reads_it(self) -> None:
        line = "cat <<'A' <<-B <<C\n\t$x\nA\n\ty\n\tB\n$z\nC\nls"
        assert _heredoc_texts(line) == ["\t$x\n", "y\n", None]

    def test_a_body_two_shells_end_at_different_lines_is_not_read(self) -> None:
        assert _heredoc_texts("cat <<$'A'\nx\nA\ny\n$A\nz\nA\n") == []


class TestAValueALoopBuildsAfresh:
    """A loop that sets a variable before it adds to it gives it the same few values on each
    pass, and one that keeps adding gives it a value no reading lists."""

    @pytest.mark.parametrize(
        ("line", "allowing", "shipped"),
        [
            (
                'for x in v0 v1; do o="out/$x"; o="$o/bin"; $CC "$o/m.c" -o "$o/m"; done',
                "deny",
                "ask",
            ),
            (
                'for x in v0 v1 v2 v3 v4 v5 v6 v7 v8 v9; do o="out/$x"; o="$o/bin"; bash b.sh "$o"; done',
                "deny",
                "ask",
            ),
            (
                'for d in a b c; do\n p="$PWD/$d"\n p="$p/x"\n $CC "$p/m.c" -o "$p/m"\ndone',
                "deny",
                "ask",
            ),
            (
                'for x in v0 v1; do\n  o="out/$x"\n  if [ -d "$o" ]; then o="$o/bin"; fi\n  $CC "$o"\ndone',
                "deny",
                "ask",
            ),
            ('S=""; for d in a b c; do S="$S$d,"; done; bash x.sh "$S"', "deny", "ask"),
            ('while read -r x; do o="out"; o="$o/bin"; bash b.sh "$o"; done < f', "deny", "ask"),
            (
                'for x in v0 v1 v2 v3 v4 v5 v6 v7 v8 v9 v10 v11 v12 v13 v14 v15 v16 v17 v18 v19; do o="out/$x"; o="$o/bin"; $CC "$o/m.c" -o "$o/m"; done',
                "deny",
                "ask",
            ),
            ('for d in a b; do n="$d"; n="x-$n"; n="$n.log"; bash r.sh "$n"; done', "deny", "ask"),
            (
                'for f in a b; do out="$D/$f"; mkdir -p "$out"; out="$out/x.txt"; $CC $f -o "$out"; done',
                "deny",
                "ask",
            ),
        ],
    )
    def test_an_ordinary_line_keeps_its_verdict(
        self, line: str, allowing: str, shipped: str
    ) -> None:
        _keeps(line, allowing, shipped)

    @pytest.mark.parametrize(
        "line",
        [
            "X=t; for c in o u c h; do X=$X$c; done; $X m",
            'for i in 1 2; do o=tou; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=tou; f; o="${o}ch"; $o m; done',
            'o=t; for c in ou ch; do if y; then o=t; fi; o="$o$c"; $o m; done',
            'o=t; for c in ou ch; do y && o=t; o="$o$c"; $o m; done',
            'for i in 1 2; do o=t; for c in ou ch; do o="$o$c"; done; $o m; done',
            'for i in 1 2; do o=t; while x; do o="${o}ouch"; $o m; done; done',
            'for i in 1 2; do o=t; eval "o=tou"; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=t; read o; o="${o}ch"; $o m; done < f',
            'o=t; for i in 1 2; do if y; then o=a; else o="${o}ouch"; $o m; fi; done',
            'f() { o=tou; }; for i in 1 2; do o=t; f; o="${o}ch"; $o m; done',
            'o=t; for c in ou ch; do (o=t); o="$o$c"; $o m; done',
            'o=t; for c in ou ch; do o=t | cat; o="$o$c"; $o m; done',
            'o=t; for c in ou ch; do o=t & o="$o$c"; $o m; done',
            'o=t; for c in ou ch; do case $c in z) o=t;; esac; o="$o$c"; $o m; done',
            'for i in 1 2; do o=t; o+=ou; o="${o}ch"; $o m; done',
            'S=t; for d in ou ch; do S="$S$d"; done; bash "$S" m',
            'S=t; for d in ou ch; do S="$S$d"; done; bash -c "$S m"',
            'S=t; for d in ou ch; do S="$S$d"; done; bash -c \'$1 m\' _ "$S"',
            'S=; for d in a b; do S="$S$d;"; done; bash -$S x.sh',
            'for i in 1 2; do o=t; for v in o; do printf -v o tou; done; o="${o}ch"; $o m; done',
            'o=t; for c in ou ch; do z || continue; o=t; unset o; o="$o$c"; $o m; done',
            'for i in 1 2; do o=ls; if y; then o=tou; fi; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=ls; if y; then z; else o=tou; fi; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=ls; y && o=tou; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=ls; for v in tou; do o=$v; done; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=ls; { o=tou; }; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=ls; [ x ] || { o=tou; }; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=ls; if [ x ]; then { y; o=tou; }; fi; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=ls; o=; : ${o:=tou}; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=ls; while z; do o=tou; done; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=ls; o=tou z=1; o="${o}ch"; $o m; done',
            'for i in 1 2; do o=ls; z=1; o=tou; o="${o}ch"; $o m; done',
            'o=t; for c in ou ch; o="$o$c"; $o m',
            'o=t; for c in ou ch; do if [[ $c ]] { o=t }; o="$o$c"; $o m; done',
            'o=t; for c in ou ch; do while read o; do :; done < f; o="$o$c"; $o m; done',
            'o=t; for c in ou ch; do if x; then o=t; o=a; fi; o="$o$c"; $o m; done',
            'o=t; while o="$o$c"; do c=ouch; $o m; done',
        ],
    )
    def test_a_line_that_runs_it_is_refused(self, line: str) -> None:
        _refused(line)

    @pytest.mark.parametrize(
        ("between", "surely"),
        [
            ("ls", True),
            ("if y; then ls; fi", True),
            ("while y; do ls; done", True),
            ("read x", True),
            ("eval 'o=b'", False),
            (". ./f", False),
            ("$RUN", False),
            ("read o", False),
            ('unset "$x"', False),
            ("unset o", False),
            ("o+=b", False),
            ("echo $[o++]", False),
            ("echo ${o:=b}", False),
            ("local -n r=o", False),
            ("alias ls=x", False),
            ("trap 'o=b' DEBUG", False),
            ("(ls)", False),
            ("f() { o=b; }; f", False),
            ("if [[ y ]] { o=b }", False),
            ("if [[ y ]] { ls; o=b; ls }", False),
        ],
    )
    def test_what_may_set_it_between(self, between: str, surely: bool) -> None:
        line = f'for x in a b; do o=a; {between}; o="$o/c"; done'
        assert any(name == "o" for _, name in _Walk.of(line).built_from) is surely

    @pytest.mark.parametrize(
        "line",
        [
            'o=a; while y; do o="$o/c"; done',
            'o=a; while o="$o/c"; do ls; done',
            'o=a; while ls; do ls; o="$o/c"; done',
            'for x in a; do if y; then o=a; fi; o="$o/c"; done',
            'for x in a; do y && o=a; o="$o/c"; done',
        ],
    )
    def test_a_name_no_command_surely_set_on_this_pass(self, line: str) -> None:
        assert not _Walk.of(line).built_from

    def test_a_joined_text_that_names_the_script_is_refused(self) -> None:
        loop = 'S=; for d in a b; do S="$S$d"; done; '
        assert SHIPPED.decide(loop + 'bash x.sh "$S"').verdict == "ask"
        assert SHIPPED.decide(loop + 'bash "$S" x').verdict == "deny"
