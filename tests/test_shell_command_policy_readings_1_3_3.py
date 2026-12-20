"""1.3.3: more of the ways the programs and the shell read a line.

Interpreter options as each interpreter parses them, interpreter names and the values a line
gives their words, write targets the line moves, bracket expressions as the shell reads them,
and the variables a line may set. Each refusal here is added to 1.3.2's; the differential in
``test_shell_command_policy_write_limits_1_3_3`` covers these readings too.
"""

from __future__ import annotations

import pytest

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandPolicy

ALLOW = shell_command_defaults(default="allow")["shell_policy"]
OPEN = ShellCommandPolicy(default="allow")
_PROGRAMS = (
    "cp mv tee install dd rsync tar unzip sed ln 7z scp gcp gsed gtar coreutils git cat echo "
    "printf find curl wget sort perl ruby node python3 python patch gzip split xxd ssh openssl "
    "ssh-keygen base64 iconv truncate sponge uniq csplit zstd xz unshare flock script vim "
    "link cd taskset caffeinate systemd-run nsenter setarch pkexec firejail fakeroot"
)
#: The trusted-program case: an allow rule for every program the lines run.
TRUSTED = ShellCommandPolicy(
    allow=tuple(p + " *" for p in _PROGRAMS.split()),
    deny=("rm -*[rR]*",),
    default="deny",
)
POLICIES = [ALLOW, OPEN, TRUSTED]
IDS = ["allow", "open", "trusted"]

WRITES = "the command writes to a path it may not write"
UNDECIDED_RULE = "redirect (undecided target)"
GLOB_RULE = "option (undecided glob)"


def _written(policy: ShellCommandPolicy, command: str) -> None:
    decision = policy.decide(command)
    assert decision.verdict == "deny", (command, decision)
    assert decision.detail == WRITES, (command, decision)
    assert decision.rule.startswith("redirect "), (command, decision)


def _allowed(command: str) -> None:
    for policy in (ALLOW, OPEN):
        decision = policy.decide(command)
        assert decision.verdict == "allow", (command, decision)


def _held(command: str, rule: str = UNDECIDED_RULE) -> None:
    decision = ALLOW.decide(command)
    assert (decision.verdict, decision.rule) == ("ask", rule), (command, decision)
    assert OPEN.decide(command).verdict == "deny", command


class TestInterpreterOptions:
    #: measured
    MEASURED = [
        "perl -le 'print 1'",
        "perl -lne 'print' f",
        "perl -wle 'print 1'",
        "perl -C -e 'print 1'",
        "perl -l -e 'print 1'",
        "ruby --disable gems -e 'puts 1'",
        "node --stack-size 100 -e 1",
    ]

    @pytest.mark.parametrize("command", MEASURED)
    @pytest.mark.parametrize("policy", POLICIES, ids=IDS)
    def test_inline_code_is_found_in_every_reading(
        self, policy: ShellCommandPolicy, command: str
    ) -> None:
        decision = policy.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command

    @pytest.mark.parametrize("policy", POLICIES, ids=IDS)
    def test_a_program_read_from_stdin_is_refused(self, policy: ShellCommandPolicy) -> None:
        assert policy.decide("node -C x").verdict == "deny"

    @pytest.mark.parametrize(
        "command",
        [
            "perl script.pl",
            "perl -w script.pl",
            "ruby -I lib script.rb",
            "node app.js",
            "node --enable-source-maps app.js",
            "python3 -u script.py",
            "python3 -m http.server",
        ],
    )
    def test_a_script_file_is_allowed_as_before(self, command: str) -> None:
        _allowed(command)


class TestTildeForms:
    @pytest.mark.parametrize(
        "command",
        [
            "HOME=.git; cp x ~/config",
            "HOME=.git/hooks; cp x ~/pre-commit",
            "HOME=/home/u/p/.git; tee ~/config < x",
            "HOME=.git; echo x > ~/config",
            "export HOME=.git; echo x > ~/config",
            "HOME=.git echo x > ~/config",
            "HOME=.git; sh -c 'echo x > ~/config'",
            "env HOME=.git sh -c 'echo x > ~/config'",
            "for HOME in .git/hooks; do cp x ~/pre-commit; done",
            "select HOME in .git/hooks; do cp x ~/pre-commit; done",
        ],
    )
    def test_a_value_the_line_gives_is_put_in(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "HOME=$X; echo x > ~/config",
            "PWD=.git; echo x > ~+/config",
            "HOME=b; echo x > ~/y",
            "{ HOME=.git/hooks; cp x ~/pre-commit; }",
            "if true; then HOME=.git/hooks; fi; cp x ~/pre-commit",
            "f() { local HOME=.git/hooks; cp x ~/pre-commit; }; f",
            "{ HOME=.git/hooks; echo x > ~/pre-commit; }",
        ],
    )
    def test_it_is_held_where_the_value_is_not_sure(self, command: str) -> None:
        assert ALLOW.decide(command).rule == UNDECIDED_RULE, command
        assert OPEN.decide(command).verdict == "deny", command

    @pytest.mark.parametrize(
        "command", ["HOME=$X; echo x > ~/.git/config", "HOME=build; sh -c 'echo x > ~/.bashrc'"]
    )
    def test_the_home_reading_still_refuses(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    def test_ordinary_use_is_allowed(self) -> None:
        _allowed("echo x > ~/notes.txt")
        _allowed("HOME=/tmp/h; cp x ~/y")


class TestInterpreterValues:
    TRUSTED_INTERPRETERS = ShellCommandPolicy(
        allow=("perl *", "node *", "python3 *", "ruby *"), default="deny"
    )

    @pytest.mark.parametrize(
        "command",
        [
            "perl '-MFoo;print 1' script.pl",
            "perl '-MFoo=x}' script.pl",
            "perl '-d:Foo;print 1' script.pl",
            'perl -F\'"a"),print(1),("b"\' -an script.pl f',
            "perl -F'/${\\print(1)}/' -an script.pl f",
            "perl -F'(?{1})' -an script.pl f",
            "node --import data:text/javascript,1 app.js",
            "node --import=data:text/javascript,1 app.js",
            "node -r data:text/javascript,1 app.js",
            "node -rdata:text/javascript,1 app.js",
            "node --experimental-loader data:x app.js",
            "node --loader=DATA:x app.js",
            "node --import ' data:text/javascript,1' x.js",
            "node --import '\tdata:text/javascript,1' x.js",
            "node --import ' DATA:x' x.js",
            "node -r ' data:x' app.js",
            "node --loader=' data:x' app.js",
            "X=-e1; node $X x.js",
            "X=-cprint; python3 $X x.py",
            "X='-Mstrict;system(1)'; perl \"$X\" x.pl",
            'X=-e1; ruby "$X" x.rb',
            "export X=-e1; node $X x.js",
            "declare X=-e1; node $X x.js",
        ],
    )
    def test_it_is_refused(self, command: str) -> None:
        decision = self.TRUSTED_INTERPRETERS.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command

    @pytest.mark.parametrize(
        "command",
        [
            "perl -mstrict script.pl",
            "perl -MList::Util=sum script.pl",
            "perl -M-warnings script.pl",
            "perl -d:NYTProf script.pl",
            "perl -dt:Trace script.pl",
            "perl -F, -an script.pl f",
            "perl -F'/\\s+/' -an script.pl f",
            "node --import ./setup.mjs app.js",
            "node -r dotenv/config app.js",
            "node --require ts-node/register app.ts",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        assert self.TRUSTED_INTERPRETERS.decide(command).verdict == "allow", command

    @pytest.mark.parametrize("command", ["X=-w; node $X x.js", "X=app.js; node $X"])
    def test_a_value_that_runs_no_code_is_allowed(self, command: str) -> None:
        _allowed(command)

    @pytest.mark.parametrize(
        "command",
        [
            'X=--import; Y="data:text/javascript,console.log(1)"; node $X "$Y" x.js',
            'X=-r; Y=data:,1; node "$X" "$Y" a.js',
            "X=--import; node $X data:,1",
        ],
    )
    def test_words_are_read_together(self, command: str) -> None:
        decision = self.TRUSTED_INTERPRETERS.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command

    def test_a_computed_value_is_refused(self) -> None:
        decision = OPEN.decide("F=app.js; node ${F%.js}.mjs")
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision

    @pytest.mark.timing
    def test_more_readings_than_the_budget_are_refused_quickly(self) -> None:
        import time

        sets = "; ".join(f"X=a{i}" for i in range(31))
        start = time.perf_counter()
        decision = OPEN.decide(f"{sets}; node " + " ".join(["$X"] * 1300))
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
        assert time.perf_counter() - start < 5

    @pytest.mark.parametrize(
        "command",
        [
            "PORT=3000; HOST=h; A=1; B=2; C=3; D=4; node server.js $PORT $HOST $A $B $C $D",
            'S="a.js b"; node $S',
            "node $UNSET app.js",
        ],
    )
    def test_ordinary_values_are_allowed(self, command: str) -> None:
        _allowed(command)


class TestOptionVariablesInCompoundCommands:
    """An option variable a compound command or a function sets reaches the writer after
    it, as one the line sets plainly does."""

    @pytest.mark.parametrize(
        "command",
        [
            "if true; then export UNZIP=-d.git; fi; unzip a.zip",
            "f() { export UNZIP=-d.git; }; f; unzip a.zip",
            "while false; do export UNZIPOPT=-d.git; done; unzip a.zip",
            "{ export SIMPLE_BACKUP_SUFFIX=x; }; cp -b a b",
            "{ export GZIP=-k; }; gzip -d a.gz",
            "{ PIGZ='-S rc'; export PIGZ; pigz -k ~/.bash; }",
            "{ GZIP='-S rc'; pigz -k ~/.bash; }",
            "if true; then export VALGRIND_OPTS=--log-file=.git/config; fi; valgrind ls",
        ],
    )
    def test_it_is_held(self, command: str) -> None:
        assert ALLOW.decide(command).rule == UNDECIDED_RULE, command
        assert OPEN.decide(command).verdict == "deny", command

    def test_another_variable_is_not(self) -> None:
        _allowed("if true; then X=1; fi; unzip a.zip")


class TestInterpreterNames:
    """perl, ruby and node by a versioned name, and PyPy, are read as the interpreter."""

    @pytest.mark.parametrize(
        "command",
        ["perl5.34 -e 1", "ruby3.3 -e 1", "node22 -e 1", "pypy3 -c 1", "pypy -c 1"],
    )
    @pytest.mark.parametrize("policy", [ALLOW, OPEN], ids=["allow", "open"])
    def test_inline_code_is_refused(self, policy: ShellCommandPolicy, command: str) -> None:
        decision = policy.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command

    @pytest.mark.parametrize(
        "command", ["perl5.34 *", "ruby3.3 *", "node22 *", "pypy3 *", "pypy *"]
    )
    def test_a_planted_glob_is_held(self, command: str) -> None:
        _held(command, GLOB_RULE)

    @pytest.mark.parametrize(
        "command", ["perl5.34 -i -p s.pl .git/config", "ruby3.3 -i -p s.rb .git/config"]
    )
    def test_an_edit_in_place_is_read(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "perl5.34 x.pl",
            "ruby3.3 app.rb",
            "pypy3 x.py",
            "pypy3 -m http.server",
            "perlx -e 1",
            "pypyx -c 1",
            "nodemon app.js",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestBracketExpressions:
    """A bracket expression is read as the shell reads it: a class under ``!`` / ``^``
    leaves nothing out, and a quoted member is refused."""

    @pytest.mark.parametrize(
        "command",
        [
            "cat .en[![:punct:]]",
            "cat ~/.ss[![:punct:]]/id_rsa",
            "cat .ss[^[:punct:]]/id_rsa",
            "cat .en[!a[:digit:]]",
        ],
    )
    def test_a_negated_class_is_read(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            decision = policy.decide(command)
            assert decision.verdict == "deny" and decision.rule.startswith("read "), command

    @pytest.mark.parametrize(
        "command",
        [
            "cat .en[v\\]]",
            'cat .en[v"]"]',
            "cat .en[v']']",
            'cat .en[[:alpha:]"]"x]',
            "cat .en[\\!x]",
            "python3 [a\\-z]*",
            'python3 [a"-"z]*',
            "python3 [a'-'z]*",
            "ls [$X]*",
        ],
    )
    def test_a_quoted_member_is_refused(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            decision = policy.decide(command)
            assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command

    @pytest.mark.parametrize(
        "command",
        ["python3 [![:alnum:]]*", "cp [^[:alnum:]]* dist/", "tar czf a.tgz [^[:alnum:]]*"],
    )
    def test_a_negated_class_may_plant_an_option(self, command: str) -> None:
        _held(command, GLOB_RULE)

    @pytest.mark.parametrize(
        "command",
        [
            "python3 [a-z]*.py",
            "cp [a-z]* dist/",
            "ls [[:upper:]]*",
            "cat log[0-9].txt",
            'declare -A m; m["k"]=v; echo ${m["k"]}',
            'declare -A m=(["a"]=1 ["b"]=2)',
            'arr[0]="x"; echo "${arr[0]}"',
            'ls "$d"/[0-9]*',
            "grep [0-9]\\+ f",
            'echo [ok]"!"',
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestInterpreterValuesElsewhere:
    """A value a compound command, a loop or a function gives an interpreter's ``$`` word
    is read as one the line gives plainly."""

    @pytest.mark.parametrize(
        "command",
        [
            "{ X='--eval=console.log(1)'; node $X x.js; }",
            "true && { X='-cprint(1)'; python3 $X x.py; }",
            "if true; then X=-e1; fi; node $X x.js",
            "f() { local X=-e1; node $X x.js; }; f",
            "while true; do X=-e1; node $X x.js; break; done",
            "X=-w; { X=-e1; }; node $X x.js",
            "{ X='-MFoo;system(1)'; perl \"$X\" x.pl; }",
        ],
    )
    def test_it_is_refused(self, command: str) -> None:
        decision = TestInterpreterValues.TRUSTED_INTERPRETERS.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command

    @pytest.mark.parametrize(
        "command",
        [
            "{ X=app.js; node $X; }",
            "if true; then F=main.py; fi; python3 $F",
            "for f in a.js b.js; do node $f; done",
        ],
    )
    def test_ordinary_values_are_allowed(self, command: str) -> None:
        _allowed(command)


class TestVariablesSetOtherwise:
    """A loop, ``read``, ``printf -v``, ``mapfile``, ``getopts`` or ``${NAME:=WORD}`` that
    sets a variable which changes what runs is refused as ``NAME=value`` is."""

    @pytest.mark.parametrize(
        "command",
        [
            "for PATH in /tmp/x; do ls; done",
            "select PATH in /tmp/x; do ls; done",
            "set -a; for LD_PRELOAD in ./e.so; do ls; done",
            "set -o allexport; for LD_PRELOAD in ./e.so; do ls; done",
            "set -a; for NODE_OPTIONS in --import=data:,1; do node y.js; done",
            "for GIT_SSH_COMMAND in 'sh -c id'; do git fetch; done",
            "read PATH < f; ls",
            "set -a; read LD_PRELOAD < f; ls",
            "printf -v PATH %s /tmp/x; ls",
            "mapfile -t PATH < f; ls",
            "getopts a PATH; ls",
            ": ${PYTHONPATH:=/tmp/x}; python3 a.py",
            'G=PATH; read "$G" < f; ls',
            'printf -v "$N" %s x',
        ],
    )
    @pytest.mark.parametrize("policy", [ALLOW, OPEN], ids=["allow", "open"])
    def test_it_is_refused(self, policy: ShellCommandPolicy, command: str) -> None:
        decision = policy.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command

    @pytest.mark.parametrize(
        "command",
        [
            'for f in *.txt; do cat "$f"; done',
            'read -r name; echo "$name"',
            'printf -v out %s x; echo "$out"',
            "mapfile -t lines < f",
            'unset "$G"; ls',
            "getopts ab opt",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestInterpreterValuesFromAnExpansion:
    """A ``${X:=WORD}`` gives X the value the line shows, which an interpreter then reads."""

    @pytest.mark.parametrize(
        "command",
        [": ${X:=-e1}; node $X", ": ${X=-e1}; node $X x.js", "echo ${X:=-cx}; python3 $X"],
    )
    def test_it_is_refused(self, command: str) -> None:
        decision = TestInterpreterValues.TRUSTED_INTERPRETERS.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command

    @pytest.mark.parametrize("command", ["echo ${F:=app.js}; node $F", "node ${X:=app.js}"])
    def test_ordinary_values_are_allowed(self, command: str) -> None:
        _allowed(command)
