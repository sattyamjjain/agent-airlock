"""1.3.4: more of the ways the shell gives an interpreter's words their values.

Values the shell gives a word from text the line holds (``$_``, the positional parameters, a
``read`` fed by the line, an array element, a loop's brace words), options the shell spells,
and words that read differently when a variable is unset. Each refusal here is added to
1.3.3's.
"""

from __future__ import annotations

import time

import pytest

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandPolicy
from tests._coverage_state import coverage_active

#: Coverage's instrumentation inflates each call several-fold (tests/_coverage_state.py).
_SLOWDOWN = 6.0 if coverage_active() else 1.0

ALLOW = shell_command_defaults(default="allow")["shell_policy"]
OPEN = ShellCommandPolicy(default="allow")
TRUSTED = ShellCommandPolicy(
    allow=tuple(
        p + " *" for p in ["node", "python3", "perl", "ruby", "true", "set", "read", "sh", "bash"]
    ),
    deny=("rm -*[rR]*",),
    default="deny",
)
POLICIES = [ALLOW, OPEN, TRUSTED]
IDS = ["allow", "open", "trusted"]


def _refused(command: str) -> None:
    for policy in POLICIES:
        decision = policy.decide(command)
        assert decision.verdict == "deny", (command, decision)


def _allowed(command: str) -> None:
    for policy in (ALLOW, OPEN):
        decision = policy.decide(command)
        assert decision.verdict == "allow", (command, decision)


class TestRunTimeValues:
    @pytest.mark.parametrize(
        "command",
        [
            "true -e1; node $_",
            "true -e1; node ${_}",
            "true $Y; node $_",
            "getopts x: o -x -e1; node $OPTARG",
            "read <<< -e1; node $REPLY",
            "read X <<< -e1; node $X",
            "read X <<EOF\n-e1\nEOF\nnode $X",
            "mapfile <<< -e1; node $MAPFILE",
            "Y=-e1; read X <<< $Y; node $X",
            "base64 -d <<< LWUx > f; read X < f; node $X",
            "echo -e1 | while read X; do node $X; done",
            "printf -v X -- -e1; node $X",
            "set -- -e1; node $1",
            'set -- -e1; node "$@"',
            'set -- "$@" -e1; node "$1"',
            "X[0]=-e1; node $X",
            "Y=-e1; X[0]=$Y; node $X",
            "true -e1; X=$_; node $X",
            "true -e1; X[0]=$_; node $X",
            "set -- -e1; X=$1; node $X",
            'set -- -e1; true "$@"; node $_',
            "true -e1; set -- $_; node $1",
            'set -- -e1; for f in "$@"; do node "$f"; done',
            "true -e1; for f in $_; do node $f; done",
            "read Z <<< -e1; X=$Z; node $X",
            "sh -c 'node $1' x -e1",
            "bash -c 'node \"$0\"' -e1",
            "function f { node $1; }; f -e1",
            "[[ -e1 =~ (.*) ]]; node ${BASH_REMATCH[1]}",
            "cd -e1 2>/dev/null; node ${PWD##*/}",
            'for f in {-e1,x}; do node "$f"; done',
        ],
    )
    def test_it_is_refused(self, command: str) -> None:
        _refused(command)

    @pytest.mark.parametrize(
        "command",
        [
            'f() { node "$1"; }; f -e1',
            'f() { node "$1"; }; command f -e1',
            'f() { node "$1"; }; F=f; $F -e1',
            "() { node $1; } -e1",
        ],
    )
    def test_a_function_is_refused(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            decision = policy.decide(command)
            assert decision.verdict == "deny", (command, decision)

    @pytest.mark.parametrize(
        "command",
        [
            "cd /tmp; node $_",
            "cd /tmp; node $_ $Y",
            "X[0]=$Y; node $X",
            'set -- a.js; for f in "$@"; do node "$f"; done',
            "true a.js; set -- $_; node $1",
            "node $_",
            'set -- app.js; node "$1"',
            "sh -c 'node \"$1\"' sh app.js",
            "function f { node $1; }; f app.js",
            'read f <<< app.js; node "$f"',
            'read -r f <<< app.js; node "$f"',
            'for f in {a,b}.js; do node "$f"; done',
            "for f in a.js b.js; do node $f; done",
            'node "$@"',
            "X=-e1; node $_",
            "command python3 $_ x",
            'node app.js "$1"',
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)

    @pytest.mark.parametrize(
        "command",
        [
            'read f; node "$f"',
            "read X < list; node $X",
            'while read f; do node "$f"; done < list',
            'cat list | while read f; do node "$f"; done',
        ],
    )
    def test_a_value_read_from_input_is_refused(self, command: str) -> None:
        _refused(command)

    def test_many_positional_words_are_read_quickly(self) -> None:
        start = time.perf_counter()
        words = " ".join(f"a{i}.js" for i in range(5000))
        calls = "; ".join(['node "$1"'] * 2000)
        decision = OPEN.decide(f"set -- {words}; {calls}")
        assert decision.verdict == "allow", decision
        assert time.perf_counter() - start < 5 * _SLOWDOWN


class TestSpelledOptions:
    @pytest.mark.parametrize(
        "command",
        ["node -$X 1", 'node "-$X" 1', "perl -l$X 1", "python3 -$O x.py", "node --$X 1"],
    )
    @pytest.mark.parametrize("policy", POLICIES, ids=IDS)
    def test_it_is_refused(self, policy: ShellCommandPolicy, command: str) -> None:
        decision = policy.decide(command)
        assert decision.verdict == "deny", (command, decision)

    @pytest.mark.parametrize(
        "command",
        [
            "node --max-old-space-size=$MEM app.js",
            "node --inspect=$PORT app.js",
            "node -r $MOD app.js",
            "node --require=$MOD app.js",
            "python3 -W$W x.py",
            "python3 -m $MOD",
        ],
    )
    def test_a_value_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestUnsetWords:
    @pytest.mark.parametrize(
        "command",
        [
            "node $NOPE-e1",
            "node ${NOPE}-e1",
            'node "$NOPE"-e1',
            "python3 ${NOPE}-cprint",
            "node $NOPE -e1",
            "node ${NOPE:+-e1} x",
            "node $A $B $C -e1",
            "python3 $SCRIPT < in.txt",
        ],
    )
    @pytest.mark.parametrize("policy", POLICIES, ids=IDS)
    def test_it_is_refused(self, policy: ShellCommandPolicy, command: str) -> None:
        decision = policy.decide(command)
        assert decision.verdict == "deny", (command, decision)

    @pytest.mark.parametrize(
        "command",
        [
            "node $X x.js",
            'node "$1" x.js',
            "node $SCRIPT",
            "node app.js $A..$G",
            "python3 $SCRIPT $IN $OUT",
            "node $DIR/app.js -e1",
            "X=a; node $X-e1",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)

    @pytest.mark.parametrize(
        "command",
        [
            "python3 $NOPE -m " + "runpy " * 17 + "timeit -n1 -r1 'print(1)'",
            "python3 $NOPE -m " + "runpy " * 17 + "x",
            'python3 "$NOPE" -m ' + "runpy " * 20 + "x",
            "python3 $A $B -m " + "cProfile -m " * 17 + "x",
            "python3 ${NOPE}-m " + "runpy " * 17 + "x",
        ],
    )
    @pytest.mark.parametrize("policy", POLICIES, ids=IDS)
    def test_a_reading_past_a_nesting_limit_is_refused(
        self, policy: ShellCommandPolicy, command: str
    ) -> None:
        """A reading with the variables unset that nests past a limit is refused as the
        line without them is."""
        decision = policy.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
        assert "nest too deep" in decision.detail, decision

    @pytest.mark.parametrize(
        "command",
        [
            "python3 $SCRIPT -m",
            'python3 "$SCRIPT" -m',
            "python3 $SCRIPT -m ''",
            "python3 $SCRIPT -m cProfile -m",
        ],
    )
    def test_a_reading_where_python_names_no_module_is_allowed(self, command: str) -> None:
        """Python runs nothing for a ``-m`` with no module, so that reading adds no
        refusal; the line as written runs the script."""
        _allowed(command)

    def test_more_readings_than_the_budget_are_refused_quickly(self) -> None:
        start = time.perf_counter()
        decision = OPEN.decide("node " + " ".join(["$X"] * 1300) + " -e1")
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
        assert time.perf_counter() - start < 5 * _SLOWDOWN

    def test_many_unset_words_without_code_are_allowed_quickly(self) -> None:
        start = time.perf_counter()
        decision = OPEN.decide("node " + " ".join(["$X"] * 1300))
        assert decision.verdict == "allow", decision
        assert time.perf_counter() - start < 5 * _SLOWDOWN
