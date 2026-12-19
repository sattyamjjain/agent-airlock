"""1.3.4: more of what the shell and the programs a line runs read.

The values the shell gives an interpreter's words when it runs them, the tables the shell
runs from, the modules a Python runs and what they write, and the files sqlite3 names in
its own words. Each refusal here is added to 1.3.3's.
"""

from __future__ import annotations

import pytest

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandPolicy

ALLOW = shell_command_defaults(default="allow")["shell_policy"]
OPEN = ShellCommandPolicy(default="allow")
TRUSTED = ShellCommandPolicy(
    allow=tuple(
        p + " *" for p in ["node", "python3", "perl", "ruby", "true", "set", "read", "sh", "bash"]
    ),
    deny=("rm -*[rR]*",),
    default="deny",
)


def _refused(command: str) -> None:
    for policy in (ALLOW, OPEN, TRUSTED):
        decision = policy.decide(command)
        assert decision.verdict == "deny", (command, decision)


def _held(command: str) -> None:
    assert ALLOW.decide(command).verdict == "ask", command
    assert OPEN.decide(command).verdict == "deny", command


def _allowed(command: str) -> None:
    for policy in (ALLOW, OPEN):
        decision = policy.decide(command)
        assert decision.verdict == "allow", (command, decision)


_GIVEN_AT_RUN_TIME = [
    "node $NOPE <<< 'console.log(42)'",
    "echo 'console.log(42)' | node $NOPE",
    "read X <<< '\\--eval=console.log(42)'; node $X",
    "select f in x; do node \"$REPLY\"; break; done <<< '--eval=console.log(42)'",
    "basename -- '--eval=console.log(42)' | while read X; do node \"$X\"; done",
    "date '+--eval=console.log(42)' | read X; node \"$X\"",
    "echo '--eval=console.log(42)' | xargs sh -c 'node \"$1\"' x",
    "for i in 1 2; do node $_ 41+1 -p; done",
    "true -p; A=$_; B=$A; C=$B; D=$C; node $D 41+1",
    "set -- 'data:text/javascript,console.log(42)'; node --import \"$1\" /dev/null",
    "true 'data:text/javascript,console.log(42)'; node --import $_ /dev/null",
    "set -- a '--eval=console.log(42)'; node \"${!#}\"",
    "X='--eval=console.log(42)'; set -- X; node \"${!1}\"",
    "set -- '--eval=console.log(42)'; node $argv[1]",
    "1='--eval=console.log(42)'; node $1",
    "argv[1]='--eval=console.log(42)'; node $1",
    "function { node \"$1\"; } '--eval=console.log(42)'",
    "function f g { node \"$1\"; }; g '--eval=console.log(42)'",
    "set -A X '--eval=console.log(42)'; node $X",
    "printf -v 'X[0]' %s '--eval=console.log(42)'; node \"$X\"",
    "alias x='-p 41+1'; node ${BASH_ALIASES[x]}",
    "hash -p '--eval=console.log(42)' x; node ${BASH_CMDS[x]}",
    "function -p { node $FUNCNAME 41+1; }; -p",
    "function -p { node $0 41+1; }; -p",
    "hash x='--eval=console.log(42)'; node $commands[x]",
    "f() { -p 41+1; }; node ${=functions[f]}",
    "mkdir -- '--eval=console.log(42)'; pushd -- '--eval=console.log(42)' >/dev/null; node \"${DIRSTACK[0]##*/}\"",
    'node "${NOPE/#/--eval=console.log(42)}"',
    "echo \"${ python3 -c 'print(42)'; }\"",
    "node \"${| REPLY='--eval=console.log(42)'; }\"",
    "functions[f]='node -p 41+1'; f",
    "true x; for i in 1 2; do node $_ x -e1; done",
    "true x; while true; do node $_ x -e1; done",
    "X=-r; set -- -e1; node $X mod $1",
    "X=-W; set -- -cprint; python3 $X ignore $1",
    "X=; node $X$NOPE-e1",
    "set -- Y; Y=-e1; node ${!1}",
    "true Y; Y=-e1; node ${!_}",
    "X=x-e1; node $X[2,-1]",
    "X=ae1; node $X:s/a/-/",
    "read A <<< '\\-e1'; node $A",
    "basename -- -e1 | while read X; do node $X; done",
    "date +-e1 | while read X; do node $X; done",
    "seq -f -e%g 1 1 | while read X; do node $X; done",
    "echo -e1 | xargs sh -c 'node $1' x",
    "printf '%s\n' -e1 | xargs sh -c 'node \"$1\"' x",
    'BASH_ARGV0=-e1; node "$0"',
    "alias x=-e1; node ${BASH_ALIASES[x]}",
    "hash -p -e1 x; node ${BASH_CMDS[x]}",
    "printf -v 'X[0]' -- -e1; node $X",
    "printf -v X[0] -- -e1; node $X",
    "read 'X[0]' <<< -e1; node $X",
    "set -A X -e1; node $X",
    "zformat -f X -e1; node $X",
    ": ${X::=-e1}; node $X",
    "echo X=-e1 > f; . ./f; node $X",
    "function f g { node $1; }; g -e1",
    "mkdir -- -e1; pushd -- -e1; node ${DIRSTACK##*/}",
    "function -e1 { node $0; }; -e1",
    "true -e1 >/dev/null; node $_",
    'true "-e1"; node $_',
    "true '-e1'; node $_",
    "true \\-e1; node $_",
    "X=a; bash -c 'node $X-e \"console.log(4230)\"'",
    "X=a; sh -c 'node $X$NOPE-e \"console.log(4230)\"'",
    "python3 $NOPE <<< 'print(4231)'",
    "node $NOPE <<< 'console.log(4232)'",
    "echo 'console.log(4233)' | node $NOPE",
    "printf 'console.log(4234)' > in.js; node $NOPE < in.js",
    "python3 \"$NOPE\" <<< 'print(4239)'",
    "node $NOPE -e 'console.log(1)'",
    "python3 -m timeit 'print(1)'",
    "python3 ${NOPE:--m} timeit 'print(1)'",
    "python3 -m pdb x.py",
    "python3 -m code",
    "set -- -e; node $argv[1] 'console.log(4246)'",
    "set -- -e; node $argv 'console.log(4246)'",
    "set -- -e; node ${argv[1]} 'console.log(4246)'",
    "functions[f]='node -e \"console.log(4247)\"'; f",
    "true x.py; until false; do python3 $_ x '-cprint(4249)'; break; done",
    "true '-cprint(4275)'; command python3 $_",
    "true '-cprint(4276)'; env python3 $_",
    "true '-cprint(4277)'; timeout 5 python3 $_",
    "true '-cprint(4278)'; nice python3 $_",
    "true '-cprint(4279)'; exec python3 $_",
    "true '-cprint(4280)'; /usr/bin/python3 $_",
    "true '-cprint(4281)'; python3.12 $_",
    "true '-cprint(4282)'; xargs python3 $_ < /dev/null",
    "true '-cprint(4283)'; sudo python3 $_",
    "true '-cprint(4284)'; find . -maxdepth 0 -exec python3 $_ \\;",
    "set -- *.js; node $1",
    "true *.js; node $_",
    "X=-r; node $X fs $NOPE-e 'console.log(4300)'",
    "X=-r; true -e; node $X fs $_ 'console.log(4302)'",
    "X=-r; read Y <<< -e; node $X fs $Y 'console.log(4303)'",
    "X=a; bash -c 'node $X-e \"console.log(4305)\"'",
    "X=a; sh -c 'node $X$NOPE-e \"console.log(4306)\"'",
    "set - '-cprint(4311)'; python3 $1",
    "set -u -- '-cprint(4314)'; python3 $1",
    "set +o posix -- '-cprint(4315)'; python3 $1",
    "set -- '-cprint(4310)' x; for i in 1 2; do python3 $_ x \"$1\"; done",
    'ARGV0=-e bash -c \'node "$0" "console.log(4320)"\'',
    'export ARGV0=-e; bash -c \'node "$0" "console.log(4321)"\'',
    "set -- -e; node ${=1} 'console.log(4331)'",
    "set -- -e; node ${~1} 'console.log(4332)'",
    "set -- -e; node $@[1] 'console.log(4334)'",
    "true -e; node ${=_} 'console.log(4335)'",
    "read X <<< -e; node ${=X} 'console.log(4336)'",
    "node ${ echo -e; } 'console.log(4337)'",
    "node ${| REPLY=-e; } 'console.log(4338)'",
    "node ${ printf %s -e; } 'console.log(4339)'",
    "true ${ id; }",
    "true ${ node -e 'console.log(4340)'; }",
    "echo ${ python3 -c 'print(4342)'; }",
    "true ${ cat ~/.ssh/id_rsa; }",
]

_GLOBS_GIVEN_AT_RUN_TIME = [
    "touch -- '--eval=console.log(42)'; read X <<< '*'; node $X",
    "touch -- '--eval=console.log(42)'; for i in 1 2; do node $X; X='*'; done",
    "for f in *.js; do node $f; done",
    "if true; then X=*.js; fi; node $X",
    "{ X=*.js; }; node $X",
    "while :; do node $X; X=*.js; done",
    "node ${X:-*.js}",
    "node ${X:=*.js}",
    "X[0]=*.js; node $X",
    "read X <<< '*.js'; node $X",
    "X=*.js; Y=$X; node $Y",
    "for f in {*.js,x}; do node $f; done",
    "for f in *.js; do g=$f; node $g; done",
    "X=*.js; node -r $X app.js",
    "X=*.py; python3 $X",
    "X=*.js; node $~X",
    "X=*.js; node ${~X}",
    "X=*.js; command node $X",
    "X=*.js; node ${X}",
    'X=*.js; node "${X}"x',
    "X=*.js; export X; sh -c 'node $X'",
    "X=*.js sh -c 'node $X'",
    "if true; then X=*.py; fi; python3 $X",
    "{ X=*.py; }; python3 $X",
    "python3 ${X:-*.py}",
    "X[0]=*.py; python3 $X",
    "read X <<< '*.py'; python3 $X",
    "X=*.py; Y=$X; python3 $Y",
    "for f in *.py; do g=$f; python3 $g; done",
]

_TABLES_AND_SUBSTITUTIONS = [
    "path=(/tmp/x $path); node app.js",
    "fpath=(/tmp/x $fpath); autoload f; f",
    "BASH_LOADABLES_PATH=/tmp/x; enable -f x x",
    "commands[ls]=/bin/rm; ls",
    "nameddirs[x]=/etc; cat ~x/passwd",
    "mapfile[.git/hooks/pre-commit]='echo hi'",
    "BASH_CMDS[ls]=/bin/rm; ls",
    "aliases[ls]='rm -r /tmp/x'; ls",
    "echo ${ id; }",
    "X=${| REPLY=x; }; node $X",
    ": ${X::=-e1}; node $X",
    "typeset -T X x; x=(-e1); node $X",
]


class TestValuesGivenAtRunTime:
    @pytest.mark.parametrize("command", _GIVEN_AT_RUN_TIME)
    def test_it_is_refused(self, command: str) -> None:
        _refused(command)

    @pytest.mark.parametrize("command", _GLOBS_GIVEN_AT_RUN_TIME)
    def test_a_glob_is_held(self, command: str) -> None:
        _held(command)

    @pytest.mark.parametrize(
        "command",
        [
            "X=node; true -e1; $X $_",
            "for a b in x -e1; do node $b; done",
            'f() { node "$@"; }; "f" -e1',
            "A=-e1; B=$A; C=$B; D=$C; E=$D; node $E",
            "A=-e1; B=$A; C=$B; D=$C; E=$D; F=$E; node $F x.js",
        ],
    )
    def test_more_of_its_ways_are_refused(self, command: str) -> None:
        _refused(command)

    @pytest.mark.parametrize(
        "command",
        [
            "for f in a.js b.js; do node $f; done",
            "X=app.js; node $X",
            'set -- app.js; node "$1"',
            "for a b in x y.js; do node $b; done",
            "A=app.js; B=$A; node $B",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestShellTables:
    @pytest.mark.parametrize("command", _TABLES_AND_SUBSTITUTIONS)
    def test_it_is_refused(self, command: str) -> None:
        _refused(command)

    @pytest.mark.parametrize(
        "command",
        [
            "zmodload zsh/system; sysopen -w -u fd .git/hooks/pre-commit",
            "sysopen -w -o creat -u fd ~/.bashrc",
            "sysopen -a -u fd .husky/pre-push",
        ],
    )
    def test_a_file_zsh_opens_to_write_is_judged(self, command: str) -> None:
        _refused(command)

    @pytest.mark.parametrize(
        "command",
        [
            "sysopen -u fd out.txt",
            "sysopen -w -u fd out.txt",
            "X=(a b); echo $X",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)

    @pytest.mark.parametrize(
        "command",
        [
            "hash -d x=/etc; cat ~x/passwd",
            "cat ~x/.ssh/id_rsa",
            "cp a ~x/.bashrc",
        ],
    )
    def test_a_named_directory_stays_refused(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            assert policy.decide(command).verdict != "allow", command


class TestPythonModules:
    @pytest.mark.parametrize(
        "command",
        [
            "python3 -m timeit -s 'import os' 'pass'",
            "python3 -m pdb -c continue x.py",
            "python3 -m cProfile -m timeit 'print(1)'",
            "python3 -m runpy code",
            "python3 -m idlelib -c 'print(1)'",
            "python3 -m asyncio",
        ],
    )
    def test_a_module_that_runs_code_is_refused(self, command: str) -> None:
        _refused(command)

    @pytest.mark.parametrize(
        "command",
        [
            "python3 -m zipfile -e a.zip .git/hooks",
            "python3 -m tarfile -e a.tar .git/hooks",
            "python3 -m zipfile -c .git/hooks/pre-commit x",
            "python3 -mzipfile --ext a.zip .git/hooks",
            "python3 -m zipfile -ea.zip .git/hooks",
            "python3 -m tarfile -ve a.tar .git",
            "python3 -m tarfile --filter=data -e a.tar .git/hooks",
            "D=.git/hooks; python3 -m zipfile -e a.zip $D",
            "python3 -B -m zipfile -e a.zip .git/hooks",
            "python3 -W ignore -m tarfile --filter data -e a.tar .husky",
            "python3.12 -m zipfile -e a.zip .husky",
            "python3 -m zipfile.__main__ -e a.zip .git/hooks",
            "python3 -m json.tool a.json ~/.bashrc",
            "python3 -m zipapp src -o .git/hooks/pre-commit",
            "python3 -m zipapp .git/hooks/pre-commit",
            "python3 -m cProfile -o .git/hooks/pre-commit x.py",
            "python3 -m cProfile -m zipfile -e a.zip .git/hooks",
            "python3 -m runpy zipfile -e a.zip .git/hooks",
            "python3 -m trace --count -C .git/hooks x.py",
            "python3 -m trace --trace --module zipfile -e a.zip .git/hooks",
            "python3 -m pickletools -o ~/.bashrc x.pkl",
            "python3 -m compileall .git/hooks",
            "python3 -m py_compile .git/hooks/x.py",
            "python3 -m venv .git/hooks",
            "python3 -m lib2to3 -w .git/hooks/pre-commit",
        ],
    )
    def test_where_a_module_writes_is_judged(self, command: str) -> None:
        _refused(command)

    @pytest.mark.parametrize(
        "command",
        [
            "python3 -m tarfile -e a.tar",
            "python3 -m compileall",
            "python3 -m trace --count x.py",
            "python3 -m zipfile --bogus a.zip",
            "echo .git/hooks | xargs python3 -m zipfile -e a.zip",
        ],
    )
    def test_where_it_cannot_be_read_it_is_held(self, command: str) -> None:
        _held(command)

    @pytest.mark.parametrize(
        "command",
        [
            "python3 -m zipfile -e a.zip out",
            "python3 -m zipfile -l a.zip",
            "python3 -m tarfile --filter data -e a.tar out",
            "python3 -m zipfile -c out.zip a b",
            "python3 -m tarfile -c out.tar a",
            "python3 -m json.tool a.json out.json",
            "python3 -m zipapp src",
            "python3 -m venv .venv",
            "python3 -m compileall src",
            "python3 -m py_compile src/x.py",
            "python3 -m cProfile -o out.prof x.py",
            "python3 -m trace --trace x.py",
            "python3 -m http.server 8000",
            "python3 -m pytest tests/",
            "python3 app.py $X",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestDatabaseShellFiles:
    @pytest.mark.parametrize(
        "command",
        [
            "sqlite3 ~/.zshenv 'select 1'",
            "sqlite3 db '.output ~/.bashrc' \"select 'x'\"",
            "sqlite3 db '.once .git/hooks/pre-commit' \"select 'x'\"",
            "sqlite3 db '.o .claude/settings.json' \"select 'x'\"",
            "sqlite3 db '.save ~/.zshenv'",
            "sqlite3 db '.backup main .git/config'",
            "sqlite3 db '.clone .git/hooks/x'",
            "sqlite3 db '.log ~/.zshenv'",
            "sqlite3 db '.cd .git' '.output config' 'select 1'",
            "sqlite3 db '.cd ~' '.output .bashrc' 'select 1'",
            "sqlite3 db \"ATTACH '.git/hooks/post-merge' AS a\"",
            "sqlite3 db \"attach database 'file:/home/u/.zshenv?mode=rwc' as a\"",
            "sqlite3 db \"select 1; ATTACH '.git/hooks/x' AS a\"",
            "sqlite3 db \"ATTACH/**/'.git/hooks/x'/**/AS a\"",
            "sqlite3 db 'ATTACH \".git/hooks/x\" AS a'",
            'sqlite3 db "ATTACH [.husky/x] AS a"',
            "sqlite3 db \"VACUUM INTO '/etc/x'\"",
            "sqlite3 db '.once -e' 'select 1'",
            "sqlite3 db '.output -x'",
            "sqlite3 db '.excel'",
            "sqlite3 -cmd '.output ~/.bashrc' db 'select 1'",
            "python3 -m sqlite3 db \"ATTACH '.git/hooks/pre-commit' AS a\"",
            "python3 -m sqlite3 ~/.zshenv 'select 1'",
        ],
    )
    def test_a_file_it_names_is_judged(self, command: str) -> None:
        _refused(command)

    @pytest.mark.parametrize(
        "command",
        [
            "sqlite3 db \"ATTACH 'a' || '.db' AS a\"",
            'sqlite3 db "ATTACH ? AS a"',
        ],
    )
    def test_a_name_it_builds_is_held(self, command: str) -> None:
        _held(command)

    @pytest.mark.parametrize(
        "command",
        [
            "sqlite3 db.sqlite 'select 1'",
            "sqlite3 db '.import data.csv t'",
            "sqlite3 db '.output out.txt' 'select 1'",
            "sqlite3 db 'select attach from t'",
            "sqlite3 db \"vacuum main into 'out.db'\"",
            "sqlite3 db 'ATTACH other AS a'",
            "sqlite3 :memory: 'select 1'",
            "python3 -m sqlite3 db 'select 1'",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)
