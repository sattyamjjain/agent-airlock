"""Options that start a program, prompt strings, and the shell escapes of trusted tools (1.3.1).

NVD, 2026-12-16, CVE-2026-152905 (CVSS 4.0 7.3), Kiro CLI before 2.18.1: "An omission in the
list of command options that always require approval ... might allow an actor who controls
input to the agent to run arbitrary commands as the local user without an approval prompt if
the tar command has been trusted" (https://nvd.nist.gov/vuln/detail/CVE-2026-152905).

NVD, 2026-12-16, CVE-2026-154171 (CVSS 4.0 6.9), Bashkit before 0.24.0: Bash::analyze() missed
commands hidden in "builtin eval, trap actions, aliases, prompt expansion, find -exec, xargs
or awk system()" (https://nvd.nist.gov/vuln/detail/CVE-2026-154171).

Measured at e54c126 (1.3.0) with ``shell_command_defaults(default="allow")["shell_policy"]``
and with a policy whose allow rules name each outer program (deny ``rm -*[rR]*`` and
``curl *``, default "ask"): tar's options were read already, but every line in ``WHY`` below
was allowed under both. With the preset's own default "ask" each was asked about, so the miss
was the trusted-program case the Kiro CVE describes.
"""

from __future__ import annotations

import pytest

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandPolicy

ALLOW = shell_command_defaults(default="allow")["shell_policy"]


def _assert_linear(shape, small: int) -> None:  # type: ignore[no-untyped-def]
    """Eight times the input costs about eight times as much (a quadratic path costs about
    64 times). A ratio, not a wall-clock ceiling, so a slow runner under coverage passes and
    a quadratic path still fails (1.3.0's `test_the_decision_stays_linear` does the same)."""
    import time

    def best(n: int) -> float:
        line = shape(n)
        runs = []
        for _ in range(3):
            start = time.perf_counter()
            ALLOW.decide(line)
            runs.append(time.perf_counter() - start)
        return min(runs)

    low, high = best(small), best(small * 8)
    assert high < max(low * 11, 0.05), (low, high)


ASK = shell_command_defaults(default="ask")["shell_policy"]

_PROGRAMS = (
    *("sort", "split", "sdiff", "diff3", "cpio", "dpkg", "apt-get", "strace", "systemctl"),
    *("bash", "set", "ls", "gdb", "mysql", "psql", "sqlite3", "rpm", "make", "export"),
    *("declare", "ltrace", "apt", "mariadb", "gsort"),
)
#: The trusted-program case: an allow rule names each outer program.
TRUSTED = ShellCommandPolicy(
    allow=(*(f"{program} *" for program in _PROGRAMS), *_PROGRAMS),
    deny=("rm -*[rR]*", "curl *"),
    default="ask",
)

#: Allowed at e54c126 under ALLOW and TRUSTED; each now meets the rm rule or is refused.
WHY = [
    "sort --compress-program='rm -rf /tmp/x' f",
    "split --filter='rm -rf /tmp/x' f",
    "sdiff --diff-program='rm -rf /tmp/x' a b",
    "dpkg -i --pre-invoke='rm -rf /tmp/x' a.deb",
    "apt-get update -o APT::Update::Pre-Invoke::='rm -rf /tmp/x'",
    "strace -o '|rm -rf /tmp/x' ls",
    "SYSTEMD_PAGER='rm -rf /tmp/x' systemctl status",
    "PS4='$(rm -rf /tmp/x)' bash -x -c ls",
    "PS4='$(rm -rf /tmp/x)'; set -x; ls",
    "export PS4='$(rm -rf /tmp/x)'; set -x; ls",
    "gdb -batch -ex '!rm -rf /tmp/x'",
    "mysql -e '\\! rm -rf /tmp/x'",
    "psql -c '\\! rm -rf /tmp/x'",
    "sqlite3 :memory: '.shell rm -rf /tmp/x'",
    "rpm --eval '%(rm -rf /tmp/x)'",
    "make --eval='x:;rm -rf /tmp/x' x",
    "make SHELL='rm -rf /tmp/x' all",
]


class TestWhatWasAllowed:
    @pytest.mark.parametrize("line", WHY)
    def test_it_is_denied(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert TRUSTED.decide(line).verdict == "deny", line

    @pytest.mark.parametrize(
        "line",
        ["diff3 --diff-program=/tmp/evil a b c", "cpio --rsh-command=/tmp/evil -o -F host:/x"],
    )
    def test_a_program_no_rule_names_meets_default(self, line: str) -> None:
        """The program the option names is judged by its own rules, as ``rsync -e`` and
        tar's ``--rsh-command`` are: no rule names ``/tmp/evil``, so default decides it (at
        e54c126 the allow rule for the outer program admitted it)."""
        assert TRUSTED.decide(line).verdict == "ask"
        assert TRUSTED.decide(line).program == "/tmp/evil"
        assert ALLOW.decide(line).verdict == "allow"


class TestEveryForm:
    @pytest.mark.parametrize(
        "line",
        [
            # attached, `=`, separate and abbreviated forms
            "sort --compress-prog='rm -rf /tmp/x' f",
            "sort --c='rm -rf /tmp/x' f",
            "sort -k1 --compress-program 'rm -rf /tmp/x' f",
            "gsort --compress-program='rm -rf /tmp/x' f",
            "split --filter 'rm -rf /tmp/x' f",
            "split --fi='rm -rf /tmp/x' f",
            "split -l 100 f --filter='rm -rf /tmp/x'",
            "sdiff -o out --diff-prog='rm -rf /tmp/x' a b",
            "dpkg --post-invoke='rm -rf /tmp/x' -i a.deb",
            "dpkg --status-logger='rm -rf /tmp/x' -i a.deb",
            "apt-get -oAPT::Update::Pre-Invoke::='rm -rf /tmp/x' update",
            "apt-get --option dpkg::post-invoke='rm -rf /tmp/x' install x",
            "apt-get --option=DPKG::PRE-INSTALL-PKGS::='rm -rf /tmp/x' install x",
            "apt install -o APT::Update::Post-Invoke-Success::0='rm -rf /tmp/x' x",
            "apt-get -o Dpkg::Options::=--pre-invoke='rm -rf /tmp/x' install x",
            "apt-get -o Dir::Bin::dpkg='rm -rf /tmp/x' install x",
            "strace -o'|rm -rf /tmp/x' ls",
            "strace -f --output='!rm -rf /tmp/x' ls",
            "ltrace -o '|rm -rf /tmp/x' ls",
            "SYSTEMD_EDITOR='rm -rf /tmp/x' systemctl edit x",
            "declare -x PS4='$(rm -rf /tmp/x)'; set -x; ls",
            "export PS1='`rm -rf /tmp/x`'; ls",
            "PS0='${X:-$(rm -rf /tmp/x)}'; ls",
        ],
    )
    def test_it_is_denied(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert TRUSTED.decide(line).verdict == "deny", line


class TestRefusedAsUnreadable:
    @pytest.mark.parametrize(
        ("line", "words"),
        [
            ("apt-get -c /tmp/apt.conf update", "apt config file"),
            ("apt-get --config-file=/tmp/apt.conf update", "apt config file"),
            ("apt-get -o Dir::Etc::parts=/tmp/x update", "apt reads its config"),
            ("gdb -batch -ex 'shell rm -rf /tmp/x'", "gdb shell"),
            ("gdb -batch -eval-command='pipe bt | rm -rf /tmp/x'", "gdb shell"),
            ("gdb -batch --ev 'python import os'", "gdb shell"),
            ("gdb -batch -iex '|rm -rf /tmp/x'", "gdb shell"),
            ("gdb -batch -x cmds.gdb ./a.out", "gdb commands from a file"),
            ("gdb -batch -command=cmds.gdb ./a.out", "gdb commands from a file"),
            ("psql -c '\\o |rm -rf /tmp/x'", "psql"),
            ("psql --command='\\! id'", "psql"),
            ("mysql -e 'select 1; system rm -rf /tmp/x'", "mysql system"),
            ("mariadb --execute='SYSTEM id'", "mysql system"),
            ("mysql -e 'pager rm -rf /tmp/x'", "pager"),
            ("mysql --defaults-file=/tmp/my.cnf -e 'select 1'", "option file"),
            ("sqlite3 db -cmd '.system rm -rf /tmp/x'", "sqlite3 .shell"),
            ("sqlite3 db '.sh rm -rf /tmp/x'", "sqlite3 .shell"),
            ("sqlite3 db '.output |rm -rf /tmp/x'", "sqlite3 .output"),
            ("sqlite3 db \"select edit('x', 'rm -rf /tmp/x')\"", "edit()"),
            ("sqlite3 -init /tmp/x.sql db", "-init"),
            ("rpm -E '%(rm -rf /tmp/x)'", "rpm %("),
            ("rpm --define 'x %(rm -rf /tmp/x)' -q bash", "rpm %("),
            ("rpm --eval '%{lua: os.execute(\"id\")}'", "Lua"),
            ("rpm --macros=/tmp/m -q bash", "macros"),
            ("make -E 'x:;rm -rf /tmp/x' x", "make rules"),
            ("make --ev='x:;id' x", "make rules"),
            ("make .SHELLFLAGS='-c id;' all", "make's SHELL"),
            ("make 'SHELL:=/tmp/evil' all", "make's SHELL"),
            ("make MAKEFLAGS=--eval=x:;id all", "make rules"),
            ("MAKEFLAGS='--eval=x:;id' make all", "MAKEFLAGS"),
        ],
    )
    def test_it_is_refused(self, line: str, words: str) -> None:
        for policy in (ALLOW, TRUSTED):
            decision = policy.decide(line)
            assert decision.verdict == "deny", (line, decision)
            assert words in decision.detail, (line, decision.detail)


class TestFollowedNotRefused:
    WITH = ShellCommandPolicy(
        allow=("sort *", "split *", "dpkg *", "systemctl *")
        + ("gzip", "gzip *", "ls", "ls *", "cat", "cat *"),
        deny=("rm -*[rR]*",),
        default="ask",
    )
    WITHOUT = ShellCommandPolicy(
        allow=("sort *", "split *", "dpkg *", "systemctl *"), deny=("rm -*[rR]*",), default="ask"
    )

    @pytest.mark.parametrize(
        "line",
        [
            "sort --compress-program=gzip f",
            "split --filter=gzip f",
            "dpkg --post-invoke='ls' -i a.deb",
            "SYSTEMD_PAGER=cat systemctl status",
        ],
    )
    def test_it_needs_its_own_rule(self, line: str) -> None:
        assert self.WITH.decide(line).verdict == "allow", line
        assert self.WITHOUT.decide(line).verdict == "ask", line

    def test_a_filter_that_writes_to_file_is_held_like_any_line(self) -> None:
        """split sets ``$FILE`` for its filter; the redirect check cannot place a ``$``
        target, so ``> $FILE.gz`` is refused as it is in ``sh -c``."""
        line = "split --filter='gzip > $FILE.gz' f"
        assert self.WITH.decide(line).rule == "redirect (undecided target)"
        assert self.WITH.decide("sh -c 'gzip > $FILE.gz'").rule == "redirect (undecided target)"


class TestUnchanged:
    @pytest.mark.parametrize(
        "line",
        [
            "sort -k2 f",
            "sort --check f",
            "split -l 100 f",
            "apt-get update",
            "apt-get -o Acquire::Retries=3 update",
            "strace -o /tmp/trace ls",
            "strace -f ls -o out",
            "gdb -batch -ex 'bt' ./a.out",
            "gdb -batch -ex 'show version' ./a.out",
            "gdb -p 123 -batch -ex 'info registers'",
            "psql -c 'select 1'",
            "psql -f script.sql",
            "mysql -e 'select 1'",
            "mysql -e 'select * from systems'",
            "sqlite3 db '.tables'",
            "sqlite3 db 'select 1'",
            "rpm --eval '%{_arch}'",
            "rpm -qa",
            "make all",
            "make -f Makefile.ci test",
            "make -j8 CFLAGS=-O2 all",
            "make MAKEFLAGS=-j8 all",
            "PS4='+ ' bash -x -c ls",
            "PS1='\\u@\\h \\w$ '; ls",
            "dpkg --status bash",
            "dpkg -l",
        ],
    )
    def test_it_is_allowed(self, line: str) -> None:
        assert TRUSTED.decide(line).verdict == "allow", line
        assert ALLOW.decide(line).verdict == "allow", line

    def test_the_preset_now_asks_about_or_refuses_each(self) -> None:
        """Under the preset's own default "ask" each line is now asked about or refused. At
        e54c126 all but one were asked about: ``PS4='$(rm -rf /tmp/x)' bash -x -c ls`` was
        allowed, since the preset's allow rules admit ``ls``."""
        for line in WHY:
            assert ASK.decide(line).verdict in ("ask", "deny"), line
        assert ASK.decide("PS4='$(rm -rf /tmp/x)' bash -x -c ls").verdict == "deny"


class TestTheFirstReview:
    """Round 1 of the two reviews of this change (on 352d244f)."""

    @pytest.mark.parametrize(
        "line",
        [
            # a glob or brace after the option: the shell expands it into files sort reads
            # (denied at e54c126 by the read check, allowed on 352d244f)
            "sort --compress-program ~/.aws/* /dev/null",
            "sort --compress-program {gzip,~/.aws/credentials}",
            "gsort --compress-program ~/.ssh/id_* /dev/null",
            "split --filter ~/.aws/* f",
        ],
    )
    def test_a_word_after_the_option_is_still_read(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert TRUSTED.decide(line).verdict == "deny", line

    @pytest.mark.parametrize(
        "line",
        [
            # sqlite3: a space after the dot, a quoted name, functions in any spelling
            "sqlite3 :memory: '. shell rm -rf /tmp/x'",
            "sqlite3 :memory: \".'shell' rm -rf /tmp/x\"",
            "sqlite3 :memory: '.\"system\" rm -rf /tmp/x'",
            "sqlite3 db \"select edit/**/('x','rm -rf /tmp/x')\"",
            "sqlite3 db 'select \"edit\"(1, 2)'",
            "sqlite3 db \"select load_extension('/tmp/evil')\"",
            "sqlite3 db \"select writefile('/tmp/x', 'y')\"",
            "sqlite3 db '.read /tmp/cmds.sql'",
            # psql: a quoted pipe, a variable, psqlrc
            "psql -c \"\\o '|rm -rf /tmp/x'\" -c 'select 1'",
            "psql -v p='|rm -rf /tmp/x' -c '\\o :p' -c 'select 1'",
            "PSQLRC=/tmp/rc psql -c 'select 1'",
            # mysql: my_getopt's loose- prefix and MariaDB's _
            "mysql --loose-execute='\\! rm -rf /tmp/x'",
            "mysql --loose-pager='rm -rf /tmp/x' -e 'select 1'",
            "mysql --loose-defaults-extra-file=/tmp/f -e 'select 1'",
            "mariadb --defaults_extra_file=/tmp/f -e 'select 1'",
            "mysql --plugin-dir=/tmp/p -e 'select 1'",
            # gdb: a name that ends at a quote or a paren, other commands that run one,
            # `--args` as an option's value, the data directory
            "gdb -batch -ex 'shell\"rm\" -rf /tmp/x'",
            'gdb -batch -ex \'python(__import__("os").system("id"))\'',
            "gdb -batch -ex 'make ; rm -rf /tmp/x'",
            "gdb -batch -ex 'eval \"shell id\"'",
            "gdb -batch -ex 'with print pretty -- shell id'",
            "gdb -batch -ex 'call system(\"id\")'",
            "gdb -batch -ex 'print system(\"id\")'",
            "gdb -batch -ex 'run; rm -rf /tmp/x'",
            "gdb -batch -d --args -ex '!rm -rf /tmp/x'",
            "gdb -batch -D /tmp/data ./a.out",
            # make: $(shell ...) at parse time, !=, a makefile from stdin, MAKEFILES
            "make 'X:=$(shell rm -rf /tmp/x)'",
            "make 'X!=rm -rf /tmp/x'",
            "make -f - x",
            "MAKEFILES=/tmp/m.mk make all",
            "Q='SHELL=/tmp/evil'; make \"$Q\"",
            # rpm: --predefine, expand, load, and the other rpm commands
            "rpm --predefine 'x %(rm -rf /tmp/x)' -E '%x'",
            "rpm -E '%{expand:%%%{nil}(rm -rf /tmp/x)}'",
            "rpm -E '%{load:/tmp/m}'",
            "rpmspec --eval '%(rm -rf /tmp/x)' -q x.spec",
            # prompt strings: an octal escape, subscripts, arrays, setters, loops
            "PS4='\\044(rm -rf /tmp/x) ' bash -x -c ls",
            "PS4[0]='$(rm -rf /tmp/x)'; set -x; ls",
            "declare -a PS4=('$(rm -rf /tmp/x)'); set -x; ls",
            "printf -v PS4 %s '$(rm -rf /tmp/x)'; set -x; ls",
            "for PS4 in '$(rm -rf /tmp/x)'; do set -x; ls; done",
            "X='$(rm -rf /tmp/x)'; PS4=$X; set -x; ls",
            "declare -n r=PS4; r='$(rm -rf /tmp/x)'; set -x; ls",
            # apt: a long option in any case, -o=, -a without a value, APT_CONFIG
            "apt-get update -o=APT::Update::Pre-Invoke::='rm -rf /tmp/x'",
            "apt-get update --Option 'APT::Update::Pre-Invoke::=rm -rf /tmp/x'",
            "apt list -a -o 'Dir::Bin::dpkg=rm -rf /tmp/x'",
            "APT_CONFIG=/tmp/evil.conf apt-get update",
            # a special parameter the reader cannot read
            "set -- '!rm -rf /tmp/x'; gdb -batch -ex \"$1\"",
            # tools that read their commands from stdin
            "echo '.shell rm -rf /tmp/x' | sqlite3 :memory:",
            "psql <<< '\\! rm -rf /tmp/x'",
            "split --filter=sqlite3 payload.txt",
            "split --filter='make -f -' payload.txt",
            # an exported pager is followed as a prefix one is
            "export SYSTEMD_PAGER='rm -rf /tmp/x'; systemctl status",
        ],
    )
    def test_it_is_denied(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert TRUSTED.decide(line).verdict == "deny", line

    @pytest.mark.parametrize(
        "line",
        [
            "gdb -batch -ex 'x/10x $sp' ./a.out",
            "gdb -batch -ex 'p/x var' ./a.out",
            "gdb -batch -ex bt -ex 'info threads' ./a.out",
            "gdb -batch -ex 'thread apply all bt' ./a.out",
            "gdb -batch -ex 'set pagination off' -ex 'info threads' ./a.out",
            "psql -c 'select 1' -o /tmp/out",
            "mysql -e 'select 1' < /dev/null",
            "sqlite3 db 'select 1' < /dev/null",
            "make PREFIX=/opt/x install",
            "PS1='\\[\\033[01;32m\\]\\u@\\h\\[\\033[00m\\]:\\w\\$ '; ls",
            "PS4='+ ' bash -x -c ls",
            "apt -o Acquire::Retries=3 install x",
        ],
    )
    def test_it_is_still_allowed(self, line: str) -> None:
        assert TRUSTED.decide(line).verdict == "allow", line
        assert ALLOW.decide(line).verdict == "allow", line

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("shape", "small"),
        [
            (lambda n: "mysql -e '" + "\n" * n + "'", 5000),
            (lambda n: "psql -c '" + "copy " * n + "'", 1000),
            (lambda n: "sort " + " ".join(["--compress-program=gzip"] * n) + " f", 150),
        ],
    )
    def test_the_slow_inputs_stay_linear(self, shape, small: int) -> None:  # type: ignore[no-untyped-def]
        _assert_linear(shape, small)


class TestTheFirstBugReview:
    """Round 1 of the bug review of this change (on 352d244f)."""

    @pytest.mark.parametrize(
        "line",
        [
            # gdb 11's early-init options, a remote target through a pipe, run's arguments
            "gdb -batch -eiex 'shell rm -rf /tmp/x'",
            "gdb -batch --early-init-eval-command='shell id'",
            "gdb -batch -eix f.gdb",
            "gdb -batch -ex 'target remote | rm -rf /tmp/x'",
            "gdb -batch -ex 'run -rf /tmp/x' rm",
            "gdb -batch -ex 'jit-reader-load /tmp/x.so'",
            # the program run starts is judged
            "gdb -batch -ex run --args rm -rf /tmp/x",
            # gdb reads commands from a pipe, -batch or not
            "echo 'shell id' | gdb -batch",
            # a launched tool that reads its commands from the data sort feeds it
            "sort -S 1 --compress-program=sqlite3 in.txt",
            # make: definitions in MAKEFLAGS, a program variable, an expanded name
            "MAKEFLAGS='X:=$(shell id)' make",
            "make CC='rm -rf /tmp/x;' t.o",
            "make S=S '$(S)HELL=/tmp/evil'",
            # mysql: a client command after \g, a delimiter, a comment
            "mysql -e 'select 1\\g system id;'",
            "mysql --delimiter=// -e 'select 1// system id//'",
            "mysql -e '/**/system id;'",
            "mysql --default-auth=evil -e 'select 1'",
            # rpm: a macro in another option, the config dir, more rpm programs
            "rpm -qa --dbpath '%(id)'",
            "RPM_CONFIGDIR=/tmp rpm -q x",
            "rpmkeys --eval '%(id)'",
            "rpmbuild -E '%(id)' -ba x.spec",
            # strace -E sets the traced program's environment
            "strace -E LD_PRELOAD=/tmp/x.so ls",
            # apt: the PATH dpkg runs with, a config file option in another case
            "apt-get -o DPkg::Path=/tmp/evil install x",
            "apt-get --Config-File=/tmp/evil.conf update",
        ],
    )
    def test_it_is_denied(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert TRUSTED.decide(line).verdict == "deny", line

    @pytest.mark.parametrize(
        "line",
        [
            "gdb -batch -ex run --args /tmp/evil",
            "gdb -batch -ex run /tmp/evil",
            "make CC=/tmp/evil t.o",
        ],
    )
    def test_the_program_it_starts_needs_its_own_rule(self, line: str) -> None:
        assert TRUSTED.decide(line).verdict == "ask", line
        assert TRUSTED.decide(line).program == "/tmp/evil", line

    @pytest.mark.parametrize(
        "line",
        ["mysql -e 'select source from t'", "mysql -e 'select * from systems'"],
    )
    def test_a_word_inside_a_statement_is_no_command(self, line: str) -> None:
        assert TRUSTED.decide(line).verdict == "allow", line


class TestTheSecondReview:
    """Round 2 of the two reviews of this change (on 6165da06)."""

    @pytest.mark.parametrize(
        "line",
        [
            # gdb: an expression calls a function wherever a command evaluates one
            "gdb -batch -ex 'x/d $_shell(\"rm -rf /tmp/x\")'",
            "gdb -batch -ex 'quit $_shell(\"id\")'",
            "gdb -batch -ex 'list *$_shell(\"id\")'",
            "gdb -batch -ex 'frame $_shell(\"id\")'",
            "gdb -batch -ex 'thread apply all x/d $_shell(\"id\")'",
            "gdb -p 1 -ex 'x/s system(\"id\")'",
            "gdb -p 1 -ex 'frame apply all -q shell id'",
            "gdb -batch -ex 'set logging enabled on'",
            "SHELL=/tmp/evil gdb -batch -ex run ls",
            # make reads the environment, and a recipe pastes a value into a shell line
            "X='$(shell id)' make 'Y:=$X'",
            "CFLAGS='$(shell id)' make t.o",
            "export CFLAGS='$(shell id)'; make t.o",
            "CC='rm -rf /tmp/x;' make t.o",
            "make CC=true CFLAGS='; echo X >&2;' t.o",
            "make 'COMPILE.c=rm -rf /tmp/x;' t.o",
            # sqlite3: an escape in a quoted name, the file functions, archive mode
            "sqlite3 :memory: '.\"\\163hell\" id'",
            "sqlite3 db \"select data from fsdir('.env')\"",
            "sqlite3 -A -x db.sqlar",
            # stdin is still read: option values are no SQL, and /dev/stdin is stdin
            "echo '.shell id' | sqlite3 -cmd 'select 1' :memory:",
            "echo '.shell id' | sqlite3 -separator , :memory:",
            "echo '\\! id' | psql -f /dev/stdin",
            "echo '\\! id' | psql --file=/dev/fd/0",
            "echo '\\! id' | psql --host -c localhost",
            "echo 'system id' | mysql --host -e x",
            # mysql: comments inside strings, \\d, stacked prefixes, local infile
            "mysql -e \"select '#'; system id;\"",
            "mysql -e \"select '/*'; system id; select '*/'\"",
            "mysql -e '\\d //'",
            "mysql --loose-loose-execute='system id'",
            "mysql --skip-loose-execute='system id'",
            "mysql -e \"load data local infile '.env' into table t\"",
            # a prompt string set by an expansion
            "unset PS4; : ${PS4:='$(id)'}; set -x; ls",
            # a stdin tool a pager or another option starts
            "tar --to-command=sqlite3 -xf a.tar",
            "man -P sqlite3 ls",
            "PAGER=sqlite3 man ls",
            # apt runs dpkg inside a directory it names
            "apt-get -o DPkg::Chroot-Directory=/tmp/x install foo",
        ],
    )
    def test_it_is_denied(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert TRUSTED.decide(line).verdict == "deny", line

    @pytest.mark.parametrize(
        "line",
        [
            "gdb -batch -ex run -e /tmp/evil",
            "gdb -batch -ex run --exec=/tmp/evil",
            "gdb -batch -ex run -se /tmp/evil",
            "gdb -batch -ex run --sym /bin/ls /tmp/evil",
        ],
    )
    def test_the_program_gdb_runs_is_judged(self, line: str) -> None:
        decision = TRUSTED.decide(line)
        assert (decision.verdict, decision.program) == ("ask", "/tmp/evil"), line

    @pytest.mark.parametrize(
        "line",
        [
            "gdb -batch -ex 'x/10x $sp' ./a.out",
            "gdb -batch -ex 'echo hi(there)' ./a.out",
            "make CFLAGS=-O2 all",
            "CFLAGS='-O2 -g' make all",
            "mysql -e \"select '#x', 1 -- c\"",
            "mysql -e 'select source from t'",
            "echo x | sqlite3 db 'select 1'",
            "psql -c 'select 1' < /dev/null",
            "PAGER=cat man ls",
        ],
    )
    def test_it_is_still_allowed(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "allow", line

    @pytest.mark.timing
    def test_unclosed_mysql_comments_stay_linear(self) -> None:
        _assert_linear(lambda n: "mysql -e '" + "/*a" * n + "'", 2500)


class TestTheSecondFailOpenReview:
    """Round 2 of the fail-open review of this change (on 91acfaeb, rechecked at 30e0e0db)."""

    @pytest.mark.parametrize(
        "line",
        [
            # a startup file under HOME or XDG_CONFIG_HOME (psql 18 ran `\\!` from one)
            "HOME=/tmp/e psql -c 'select 1'",
            "HOME=/tmp/e mysql -e 'select 1'",
            "XDG_CONFIG_HOME=/tmp/e sqlite3 :memory: 'select 1'",
            "export HOME=/tmp/e; psql -c 'select 1'",
            "env HOME=/tmp/e psql -c 'select 1'",
            "HOME=/tmp/e gdb -batch -ex bt",
            "HOME=/tmp/e rpm -qa",
            # gdb options whose value may be `--args`
            "gdb -batch -ui --args -ex '!id'",
            "gdb -batch --annotate --args -ex '!id'",
            "gdb -batch -ann --args -ex '!id'",
            # prompt setters with a subscript, and a loop over "$@"
            "printf -v 'PS4[0]' %s '$(id)'; set -x; ls",
            "printf -v PS4[0] %s '$(id)'; set -x; ls",
            "read -r PS4[0] < file.txt; set -x; ls",
            "set -- '$(id)'; for PS4; do set -x; ls; done",
            # an exported SHELL
            "export SHELL=/tmp/evil; split --filter=cat f",
            "declare -x SHELL=/tmp/evil; split --filter=cat f",
            "SHELL=/tmp/evil; export SHELL; split --filter=cat f",
            # a stdin tool inside a container or on a remote host, on a fed line
            "docker exec -i db psql < payload.sql",
            "kubectl exec -i pod -- psql < p",
            "podman exec -i db mysql < p",
            "ssh host psql < p",
            "ssh host sqlite3 db < p",
        ],
    )
    def test_it_is_denied(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert TRUSTED.decide(line).verdict == "deny", line

    @pytest.mark.parametrize(
        "line",
        [
            "HOME=/tmp/e ls",
            "printf '%s' PS4",
            "docker exec db psql -c 'select 1'",
            "ssh host ls < /dev/null",
            "for x in a b; do ls; done",
        ],
    )
    def test_it_is_still_allowed(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "allow", line


class TestTheThirdFailOpenReview:
    """Round 3, the last, of the fail-open review (on 5f0cee40). These fixes were not
    reviewed again: three rounds is where review stops."""

    @pytest.mark.parametrize(
        "line",
        [
            # HOME, XDG_CONFIG_HOME and SHELL are exported already: a setter reaches the tool
            "printf -v HOME %s /tmp/e; psql -c 'select 1'",
            "read -r HOME <<< /tmp/e; psql -c 'select 1'",
            "declare -n h=HOME; h=/tmp/e; psql -c 'select 1'",
            "read -r XDG_CONFIG_HOME <<< /tmp/e; sqlite3 :memory: 'select 1'",
            "printf -v SHELL %s /tmp/evil; split --filter=cat f",
            "declare -n s=SHELL; s=/tmp/evil; split --filter=cat f",
            # a runner's command as one shell-text word
            "ssh host 'psql -d db' < payload.sql",
            'ssh host "sqlite3 /var/db.sqlite" < payload.sql',
            "docker exec -i db sh -c 'psql -U x' < payload.sql",
            'kubectl exec -i pod -- bash -c "mysql -uroot" < payload.sql',
            # more runners
            "docker-compose exec -T db psql < p",
            "lxc exec ct -- psql < p",
            "oc exec -i pod -- psql < p",
            "vagrant ssh -c psql < p",
            "heroku pg:psql < p",
            # a tool at a path outside the system directories
            "HOME=/tmp/e /usr/lib/postgresql/16/bin/psql -c 'select 1'",
            "ssh host /usr/lib/postgresql/16/bin/psql < payload.sql",
            "/usr/lib/postgresql/16/bin/psql -c '\\! rm -rf /tmp/x'",
            "/opt/x/sort --compress-program='rm -rf /tmp/x' f",
            # a variable a `$` value names (1.3.0 allowed the LD_PRELOAD form too)
            "V=PS4; printf -v \"$V\" %s '$(id)'; set -x; ls",
            "V=HOME; export \"$V=/tmp/e\"; psql -c 'select 1'",
            'V=LD_PRELOAD; export "$V=/tmp/x.so"; ls',
        ],
    )
    def test_it_is_denied(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert TRUSTED.decide(line).verdict == "deny", line

    @pytest.mark.parametrize(
        "line",
        [
            "docker exec -i db psql -c 'select 1' < p",
            "ssh host 'ls -la' < /dev/null",
            "read -r name <<< x; echo $name",
            "HOME=/tmp/e ls",
            "/opt/x/sort -k2 f",
        ],
    )
    def test_it_is_still_allowed(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "allow", line

    @pytest.mark.timing
    def test_many_tool_words_after_a_runner_stay_linear(self) -> None:
        _assert_linear(lambda n: "echo x | ssh h " + "psql " * n + "-c x", 1000)


class TestTheThirdBugReview:
    """Round 3, the last, of the bug review (on 5f0cee40). These fixes were not
    reviewed again: three rounds is where review stops."""

    @pytest.mark.parametrize(
        "line",
        [
            # sqlite3 decodes an octal escape in a double-quoted argument into a pipe
            "sqlite3 :memory: '.once \"\\174rm -rf /tmp/x\"' 'select 1'",
            "sqlite3 :memory: '.import \"\\174rm -rf /tmp/x\" t'",
            # SQL built at run time, and SQL stored in a table
            "sqlite3 db \"select sha3_query('select ed'||'it(''x'',''id'')')\"",
            "sqlite3 db '.selftest'",
            # xargs or find puts its input where the tool reads commands
            "xargs -I{} sqlite3 :memory: {} < cmds.txt",
            "xargs -I{} psql -c {} < cmds.txt",
            "xargs -I{} mysql -e {} < cmds.txt",
            "xargs -I{} sqlite3 db -cmd {} < cmds.txt",
            "xargs -a cmds.txt -d '\\n' sqlite3 :memory:",
            "find . -name '*.sql' -exec sqlite3 db {} \\;",
            # mysql runs a /*! version comment's text; an unknown option may take -e
            "mysql --system-command -e 'select 1 /*! ; system id; */'",
            "echo 'system id' | mysql --histignore -e x",
            # psql's include meta-commands read commands from a file or stdin
            "echo '\\! id' | psql -c '\\i /dev/stdin'",
            "psql -c '\\ir /dev/fd/0'",
            "psql -c '\\i /tmp/x.sql'",
            # sqlite3 matches -A by prefix
            "sqlite3 -Axf a.zip",
            # dpkg and apt read ~/.dpkg.cfg; psql reads PGSYSCONFDIR's psqlrc
            "HOME=/tmp/e dpkg -i a.deb",
            "HOME=/tmp/e apt-get install x",
            "PGSYSCONFDIR=/tmp/e psql -c 'select 1'",
            # make pastes a program variable and its flags into one line
            "make CC=env 'CFLAGS=rm -rf /tmp/x' t.o",
            "CC=env CFLAGS='rm -rf /tmp/x' make t.o",
        ],
    )
    def test_it_is_denied(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "deny", line
        assert TRUSTED.decide(line).verdict == "deny", line

    def test_a_make_program_variable_is_judged_with_its_flags(self) -> None:
        decision = TRUSTED.decide("make CC=env 'CFLAGS=sh -c id' t.o")
        assert (decision.verdict, decision.program) == ("ask", "id")

    @pytest.mark.parametrize(
        "line",
        [
            "sqlite3 db '.separator \"\\t\"'",
            "mysql -e 'select 1 /* c */'",
            "make CFLAGS=-O2 all",
            "xargs -I{} sqlite3 {} 'select 1' < dbs.txt",
            "xargs -I{} psql -d {} -c 'select 1' < dbs.txt",
        ],
    )
    def test_it_is_still_allowed(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "allow", line

    @pytest.mark.timing
    def test_many_assignments_before_many_makes_stay_linear(self) -> None:
        _assert_linear(
            lambda n: ";".join(f"V{i}=x" for i in range(n)) + ";" + ";".join(["make all"] * n),
            250,
        )
