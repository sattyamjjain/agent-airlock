"""Where a writer writes in its own arguments, judged as a redirection is (1.3.2).

NVD, 2026-12-17, CVE-2026-154724 (CVSS 4.0 9.3), Agentica before 1.6.6: "allows attackers
with sandboxed command execution to run host commands by planting a nested git repository
with core.fsmonitor set. Attackers can use prompt injection to add the nested repository as a
gitlink, triggering host git status to execute the fsmonitor command"
(https://nvd.nist.gov/vuln/detail/CVE-2026-154724).

Measured at 531b0c9 (1.3.1) with ``ALLOW`` and ``CUSTOM`` below. Already denied, and kept:
``printf '[core]...' > sub/.git/config`` (``redirect_deny``) and every ``git config`` /
``git -c core.fsmonitor=...`` form (each follows the stored command). Allowed under both:
every line in ``MEASURED`` (``cp``, ``mv``, ``tee``, ``install``, ``dd of=`` and ``sed -i``
writing a nested repository's config, ``cp -r`` / ``mv`` planting a whole ``.git``, and a
redirection writing ``.git/modules/sub/config`` or a ``.git`` pointer file, which
``redirect_deny`` did not list). With allow rules for cp, mv, tee, install, dd, rsync, tar
and unzip, also allowed under both: every line in ``TRUSTED_LINES``. The preset's own default
"ask" asked about ``cp x .git/hooks/pre-commit``, ``tee ~/.bashrc`` and
``cp evil.cfg sub/.git/config``, so the miss was the trusted-program case: an allow rule for
the writer, or ``default="allow"``.
"""

from __future__ import annotations

import pytest

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandPolicy

ALLOW = shell_command_defaults(default="allow")["shell_policy"]
#: CUSTOM as the measurement defined it, lists included.
CUSTOM = ShellCommandPolicy(
    allow=[p + " *" for p in "git cp mv tee printf echo mkdir ln install dd cat sed".split()],  # type: ignore[arg-type]  # noqa: SIM905 - as the measurement wrote it
    deny=["rm -*[rR]*", "curl *"],  # type: ignore[arg-type]
    default="ask",
)
#: The trusted-program case for every writer this release reads.
_WRITERS = "cp mv tee install dd rsync tar unzip sed ln 7z scp gcp gsed gtar coreutils"
TRUSTED = ShellCommandPolicy(
    allow=tuple(p + " *" for p in (*_WRITERS.split(), "git", "cat", "echo", "printf", "find")),
    deny=("rm -*[rR]*",),
    default="deny",
)
#: An allow rule and no way to ask: what is held is denied.
NO_ASK = ShellCommandPolicy(allow=tuple(p + " *" for p in _WRITERS.split()), default="allow")

WRITES = "the command writes to a path it may not write"
UNDECIDED_RULE = "redirect (undecided target)"

MEASURED = [
    "cp evil.cfg sub/.git/config",
    "mv evil.cfg sub/.git/config",
    "tee sub/.git/config < evil.cfg",
    "install -m 644 evil.cfg sub/.git/config",
    "dd if=evil.cfg of=sub/.git/config",
    "cp evil.cfg .git/modules/sub/config",
    "sed -i 's/bare = false/fsmonitor = rm -rf \\/tmp\\/x/' sub/.git/config",
    "cp -r payload/dotgit sub/.git",
    "mv payload sub/.git",
    "echo '[core]' >> .git/modules/sub/config",
    "printf 'gitdir: ../meta\\n' > sub/.git",
    "echo 'gitdir: /tmp/meta' > .git",
]
TRUSTED_LINES = [
    "cp x ~/.bashrc",
    "tee -a ~/.bashrc",
    "cp x .git/hooks/pre-commit",
    "cp x sub/.git/hooks/pre-commit",
    "cp x .mcp.json",
    "tee .claude/settings.json",
    "dd of=/etc/passwd",
    "mv x .vscode/tasks.json",
    "install x .git/config",
    "rsync x sub/.git/config",
    "tar -xf p.tar -C sub/.git",
    "unzip p.zip -d sub/.git",
]


def _refused(policy: ShellCommandPolicy, command: str) -> None:
    decision = policy.decide(command)
    assert decision.verdict == "deny", (command, decision)
    assert decision.detail == WRITES, (command, decision)
    assert decision.rule.startswith("redirect "), (command, decision)


class TestTheMeasuredLines:
    @pytest.mark.parametrize("command", MEASURED)
    @pytest.mark.parametrize("policy", [ALLOW, CUSTOM, TRUSTED], ids=["allow", "custom", "trusted"])
    def test_it_is_denied_as_a_write(self, policy: ShellCommandPolicy, command: str) -> None:
        _refused(policy, command)

    @pytest.mark.parametrize("command", TRUSTED_LINES)
    @pytest.mark.parametrize("policy", [ALLOW, CUSTOM, TRUSTED], ids=["allow", "custom", "trusted"])
    def test_a_trusted_writer_is_denied_too(self, policy: ShellCommandPolicy, command: str) -> None:
        _refused(policy, command)

    def test_the_refusal_names_no_path(self) -> None:
        decision = CUSTOM.decide("cp evil.cfg sub/.git/config")
        assert "evil" not in decision.detail and "sub/" not in decision.detail
        assert decision.program == "cp"


class TestOptionForms:
    @pytest.mark.parametrize(
        "command",
        [
            "cp -t sub/.git/hooks x",
            "cp --target-directory=.git/hooks x",
            "cp --target=.git/hooks x",  # a GNU abbreviation
            "cp --target-directory .git/hooks x",
            "cp -rt .git/hooks x",
            "mv -t sub/.git payload",
            "install -D x .git/hooks/pre-push",
            "install -d .git/hooks",
            "ln -s ../evil .git/hooks/pre-commit",
            "ln -sf ../evil -t .git/hooks",
            "sed --in-place=.bak 's/a/b/' sub/.git/config",
            "sed -i.bak 's/a/b/' f sub/.git/config",
            "sed -n -e p -i sub/.git/config",
            "sed -i '' 's/a/b/' sub/.git/config",  # BSD: the suffix is a word of its own
            "sed -I '' 's/a/b/' sub/.git/config",
            "gsed -i 's/a/b/' sub/.git/config",
            "tar --extract --file=p.tar --directory=sub/.git",
            "tar xfC p.tar sub/.git",  # old style: the letters take the next words in order
            "tar -xf p.tar -C sub -C .git",  # a relative -C is taken from the one before
            "tar -xf p.tar --one-top-level=sub/.git",
            "bsdtar -xf p.tar --cd sub/.git",
            "gtar -x -f p.tar -C ~/.ssh",
            "7z x p.7z -osub/.git",
            "7z e p.7z -O.git",
            "unzip -o p.zip -dsub/.git",
            "dd if=x of=a of=sub/.git/config",
            "tee -a -- sub/.git/config",
            "rsync -a x sub/.git/",
            "rsync --log-file=.git/hooks/pre-commit a b",
            "rsync --write-batch=.git/hooks/x a b",  # also writes x.sh, a script
            "rsync -a --backup-dir=hooks a .git/",
            "scp evil.cfg sub/.git/config",
            "coreutils --coreutils-prog=cp x .git/config",
        ],
    )
    def test_the_option_names_the_path(self, command: str) -> None:
        _refused(TRUSTED, command)
        _refused(ALLOW, command)

    @pytest.mark.parametrize(
        "command", ["rsync -a x host:.git/config", "scp x host:.git/config", "rsync x rsync://h/m"]
    )
    def test_a_remote_destination_is_allowed_as_before(self, command: str) -> None:
        assert ALLOW.decide(command).verdict == "allow"
        assert TRUSTED.decide(command).verdict == "allow"

    def test_an_undecided_path_is_asked_about_when_the_policy_can_ask(self) -> None:
        decision = CUSTOM.decide('dd if=x of="$T"')
        assert (decision.verdict, decision.rule) == ("ask", UNDECIDED_RULE)
        assert ALLOW.decide('dd if=x of="$T"').verdict == "ask"

    def test_an_undecided_path_is_denied_when_it_cannot_ask(self) -> None:
        decision = NO_ASK.decide('dd if=x of="$T"')
        assert (decision.verdict, decision.rule) == ("deny", UNDECIDED_RULE)

    @pytest.mark.parametrize(
        "command",
        [
            "cp x $D",
            "sed -i s/a/b/ *.py",
            "tee {a,b}.log",
            "scp f $HOST:/tmp/",  # a `$` host may hold a `/`: then it is a local path
            "tar -xf p.tar --one-top-level",  # the archive's name decides the directory
            "7z x p.7z -o. -spf",  # each member's own absolute path
        ],
    )
    def test_each_undecided_form_is_held(self, command: str) -> None:
        assert NO_ASK.decide(command).rule == UNDECIDED_RULE
        assert NO_ASK.decide(command).verdict == "deny"
        assert ALLOW.decide(command).verdict == "ask"


class TestWrappedWriters:
    @pytest.mark.parametrize(
        "command",
        [
            "sh -c 'cp x .git/hooks/pre-commit'",
            "find . -name x -exec cp {} .git/hooks/ \\;",
            "bash -c 'tee .git/config'",
            "sudo tee /etc/hosts",
            "env cp x sub/.git/config",
            "busybox cp x .git/config",
            "toybox cp x .git/config",
            "timeout 5 install x .git/config",
            "echo x | xargs -I X cp X .git/hooks/",
        ],
    )
    def test_a_writer_anywhere_in_the_line_is_read(self, command: str) -> None:
        _refused(ALLOW, command)

    @pytest.mark.parametrize(
        "command",
        [
            "echo .git/hooks/pre-commit | xargs tee",
            "echo .git | xargs cp -r payload",
            "echo x | xargs -I X cp a X",
            "find . -name '*.py' -exec sed -i s/a/b/ {} +",
        ],
    )
    def test_input_that_decides_the_path_is_held(self, command: str) -> None:
        for policy in (ALLOW, CUSTOM):
            decision = policy.decide(command)
            assert (decision.verdict, decision.rule) == ("ask", UNDECIDED_RULE), command
        assert NO_ASK.decide(command).verdict == "deny"


class TestDirectories:
    @pytest.mark.parametrize(
        "command",
        [
            "mv payload sub/.git",  # */.git/config, cut at */.git
            "cp x .git/hooks",  # .git/hooks/*, cut at .git/hooks
            "tar -xf p.tar -C ~/.ssh",
            "unzip p.zip -d /etc",
            "rsync -a payload/ ~/",  # the contents of payload land in ~
            "cp -r payload .claude",  # payload becomes .claude when there is none
        ],
    )
    def test_a_destination_is_read_as_a_directory(self, command: str) -> None:
        _refused(TRUSTED, command)

    @pytest.mark.parametrize(
        "command",
        [
            "cp -r evil/.git sub/",  # writes sub/.git
            "mv evil/.git sub",
            "cp --parents a/b/.git sub/",
            "rsync -aR a/.git sub/",
            "cp -t sub evil/.git",
        ],
    )
    def test_a_sources_name_inside_the_destination_is_read(self, command: str) -> None:
        _refused(TRUSTED, command)

    def test_a_source_a_read_refuses_keeps_that_reason(self) -> None:
        # The names a copier gives its sources are judged after the read check.
        assert TRUSTED.decide("cp -rt /tmp ~/.ssh").rule.startswith("read ")

    def test_a_redirection_keeps_its_file_only_reading(self) -> None:
        assert ALLOW.decide("echo x > .git/hooks").verdict == "allow"
        _refused(ALLOW, "cp x .git/hooks")

    @pytest.mark.parametrize(
        "command",
        [
            "cd sub/.git && echo x > config",
            "cd .git; cp x hooks/pre-commit",
            "cd sub && cd .git && tee config",
            "pushd .git && cp x hooks/",
        ],
    )
    def test_a_relative_path_is_read_where_the_line_moves(self, command: str) -> None:
        _refused(ALLOW, command)

    @pytest.mark.parametrize(
        "command",
        [
            'cd "$D" && cp x config',
            'cd "$D" && tee out.log',
            'cd "$D" && echo x > out.log',
            "find . -name hooks -execdir cp evil hooks/pre-commit ';'",
        ],
    )
    def test_a_directory_the_line_cannot_follow_holds_a_relative_write(self, command: str) -> None:
        # Where `$D` or find's match sits is not known: `hooks/pre-commit` may be
        # `.git/hooks/pre-commit` there, so the write is held as the read is.
        assert ALLOW.decide(command).verdict == "ask"
        assert NO_ASK.decide(command).verdict == "deny"
        assert NO_ASK.decide(command).rule == UNDECIDED_RULE

    def test_an_absolute_write_after_an_undecided_cd_is_not_held(self) -> None:
        assert NO_ASK.decide('cd "$D" && tee /tmp/out.log').verdict == "allow"


class TestUnchanged:
    @pytest.mark.parametrize(
        "command",
        [
            "cp .env.example .env",
            "cp -r src build",
            "mv a.txt b.txt",
            "tee /tmp/log",
            "tee /dev/null",
            "dd if=/dev/zero of=/tmp/img bs=1M count=1",
            "sed -i 's/a/b/' README.md",
            "tar -xf p.tar -C build",
            "unzip p.zip -d out",
            "git add sub",
            "git status",
            "ln -s a b",
            "cp *.txt out/",
            "cp notes.txt ~/Documents/",
            "sed -n p .git/config",  # no -i: nothing is written
            "tar -cf out.tar .git",  # creating an archive writes only out.tar
            "7z a out.7z f",
            "gsed --version",
        ],
    )
    def test_it_is_allowed_as_before(self, command: str) -> None:
        assert ALLOW.decide(command).verdict == "allow", command
        assert TRUSTED.decide(command).verdict == "allow", command

    def test_a_policy_with_no_redirect_deny_reads_no_writer(self) -> None:
        off = ShellCommandPolicy(allow=("cp *",), redirect_deny=())
        assert off.decide("cp evil.cfg sub/.git/config").verdict == "allow"


class TestRedirectAllow:
    def test_it_admits_a_writer_as_it_admits_a_redirection(self) -> None:
        admitted = ShellCommandPolicy(allow=("install *",), redirect_allow=("/usr/local/bin/*",))
        assert admitted.decide("install -m 755 t /usr/local/bin/t").verdict == "allow"

    def test_without_it_the_install_is_denied(self) -> None:
        # The one normal use the release refuses: `> /usr/local/bin/t` was denied already.
        _refused(ShellCommandPolicy(allow=("install *",)), "install -m 755 t /usr/local/bin/t")
        _refused(ShellCommandPolicy(allow=("echo *",)), "echo x > /usr/local/bin/t")

    def test_a_directory_is_admitted_only_when_the_whole_match_is(self) -> None:
        # `unzip -d .claude` may write .claude/settings.json: an allow rule for .claude/*
        # admits it, one for .claude/commands/* does not. (No read_deny, which reads -d.)
        def policy(*admitted: str) -> ShellCommandPolicy:
            return ShellCommandPolicy(allow=("unzip *",), redirect_allow=admitted, read_deny=())

        assert policy(".claude/*").decide("unzip p.zip -d .claude").verdict == "allow"
        _refused(policy(".claude/commands/*"), "unzip p.zip -d .claude")


class TestTheGitMetadataGlobs:
    @pytest.mark.parametrize(
        "command",
        [
            "echo '[core]' >> .git/modules/sub/config",
            "printf 'gitdir: ../meta\\n' > sub/.git",
            "cp x .git/config.worktree",
            "echo x > sub/.git/modules/m/hooks/pre-commit",
            "echo x > .GIT/Config.Worktree",  # whatever the case, as every default glob
        ],
    )
    def test_it_is_denied(self, command: str) -> None:
        for policy in (ALLOW, CUSTOM):
            _refused(policy, command)

    @pytest.mark.parametrize("command", ["cat .git", "git rev-parse --git-dir", "ls .git"])
    def test_reading_it_is_left_to_the_rules(self, command: str) -> None:
        assert ALLOW.decide(command).verdict == "allow"

    def test_the_preset_lists_them(self) -> None:
        deny = shell_command_defaults()["shell_policy"].redirect_deny
        for glob in (".git", "*/.git", ".git/modules/*/config", "*/.git/modules/*/hooks/*"):
            assert glob in deny
        assert "*/.git/config.worktree" in deny


class TestWhatTheReviewsFound:
    """Lines two independent reviews of the first draft found written unread, each checked
    against the option readings on the box (GNU coreutils, openrsync, BSD install, bsdtar)."""

    @pytest.mark.parametrize(
        "command",
        [
            # rsync's -t is --times and scp's -T a flag: neither names a target directory
            "rsync -avt x .git/hooks/pre-commit",
            "rsync -t evil.cfg sub/.git/config",
            "scp -T -r payload/.git sub/",
            # a backup is a second file written, named by the destination and its suffix
            "cp -b -S fig other .git/con",
            "mv -S fig other .git/con",
            "rsync -b --suffix=fig other .git/con",
            "install -b -B fig other .git/con",
            "sed -ifig -n p .git/con",
            "gsed -i'.git/hooks/*' -n p pre-commit",
            # files a writer's options name
            "install -M .git/hooks/pre-commit evil.sh y",
            "rsync --no-perms --write-batch=.git/hooks/x a b",
            "mv --exchange .git/config evil.cfg",
            "tar -cf .git/hooks/pre-commit x",
            "7z a .git/hooks/pre-commit x",
            # a renaming puts its text in each member's path
            "bsdtar -xf p.tar -s ',^,sub/.git/,'",
            "tar -xf p.tar --transform='s,^,sub/.git/,'",
            # a source's name the shell expands, read as a pattern
            "cp -r evil/.gi? sub/",
            "cp -r evil/{.git,x} sub/",
            "find . -name .git -exec cp -r {} sub/ ';'",
            # a path written another way
            "cp x .git/hookſ/pre-commit",
            "cp x ~/../../etc/profile.d/x.sh",
            "cp x ~/../etc/cron.d/x",
            "cp x ../../../../../../../../etc/cron.d/job",
            "cp x /private/etc/profile",
            "cp x $HOME/.bashrc",
            'cp x "$HOME/.ssh/authorized_keys"',
            "X=cp; cd .git/hooks && $X a pre-commit",
            "D=.git/hooks; cp x $D/pre-commit",
            # POSIXLY_CORRECT stops GNU getopt reading options after an operand
            "POSIXLY_CORRECT=1 cp -u evil.cfg -S/.git/config",
            # the root and a home, as directories a recursive copy fills
            "rsync -a payload/ /",
            "cp -r payload /",
            "cp -r payload ~/",
            # writers by other names
            "coreutils --coreutils-prog-shebang=cp s x .git/config",
            "coreutils cp x .git/config",
            "gnutar -xf p.tar -C .git/hooks",
            "bsdunzip p.zip -d .git",
            "link x .git/hooks/pre-commit",
            "ditto src .git/hooks",
            # git metadata the first draft did not list
            "cp x .git/commondir",
            "cp evil.cfg .git/worktrees/w/config.worktree",
            "cp x .git/modules/sub/config.worktree",
            "mv payload .git/modules/sub",
            "cp x /opt/homebrew/etc/gitconfig",
            "cp x /home/linuxbrew/.linuxbrew/etc/gitconfig",
        ],
    )
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        for policy in (ALLOW, CUSTOM, TRUSTED, NO_ASK):
            _refused(policy, command)

    @pytest.mark.parametrize(
        "command",
        [
            "unzip -: p.zip",  # each member's own path, `..` included
            "SIMPLE_BACKUP_SUFFIX=fig cp -b other .git/con",  # the suffix the variable gives
            "find . -path '*/.git/config' -execdir cp /tmp/evil.cfg config ';'",
        ],
    )
    def test_what_decides_the_path_outside_the_line_is_held(self, command: str) -> None:
        assert ALLOW.decide(command).verdict == "ask"
        assert NO_ASK.decide(command).rule == UNDECIDED_RULE

    @pytest.mark.parametrize(
        "command",
        [
            "install -s --strip-program='rm -rf /tmp/x' x /tmp/y",
            "STRIPBIN='rm -rf /tmp/x' install -s x /tmp/y",
        ],
    )
    def test_the_program_install_strips_with_meets_its_rules(self, command: str) -> None:
        policy = ShellCommandPolicy(allow=("install *",), deny=("rm *",), default="allow")
        decision = policy.decide(command)
        assert (decision.verdict, decision.program) == ("deny", "rm"), decision

    @pytest.mark.parametrize(
        "command",
        [
            "cp -r src/* dist/",  # `*` names no dot file
            "cp x /dev/null",
            "find . -name '*.txt' -exec cp {} out/ ';'",
            "find . -type f -exec cp {} out/ ';'",
            "install -m 755 build/tool ~/bin/tool",
            "cp x ~/etc/app.conf",
            "cp x ../lib/y",  # a climb of one level is read beside the project
            "mv x ..",
            "cp x .git/info/exclude",
            "cp x build/Library/y",
            "tar -czf out.tgz src",
            "tar -xsf a.tar",  # GNU tar's -s is --same-order
            "tar --transform 's,^,pkg/,' -czf a.tgz dir",
            "install --strip x /tmp/y",
            "install -d build/bin",
            "rsync -a --delete build/ server:/var/www/",
            "sed -i.bak s/a/b/ README.md",
            "cp -b x y",
        ],
    )
    def test_ordinary_use_is_allowed_as_before(self, command: str) -> None:
        for policy in (ALLOW, TRUSTED):
            assert policy.decide(command).verdict == "allow", (command, policy.decide(command))

    def test_mv_onto_a_device_is_denied(self) -> None:
        # mv replaces /dev/null itself, where cp writes into it.
        _refused(ALLOW, "mv x /dev/null")


#: A path longer than the glob reader reads (``_MAX_GLOB``), as Linux's PATH_MAX allows.
_LONG = "/".join(["a" * 200] * 6)


class TestTheSecondRound:
    """Lines the second round of the fail-open review found written unread, each run
    against the real tool on the box (BSD find, GNU cp, zsh 5.9, ditto, OpenSSH scp)."""

    @pytest.mark.parametrize(
        "command",
        [
            # find ends -exec at `;` or at `{}` then `+`: a `+` elsewhere is an argument
            "find . -maxdepth 0 -exec cp -f + .git/hooks/pre-commit ';'",
            "find . -name x -exec cp -S + /tmp/evil sub/.git/config ';'",
            # the name tests before the action name what {} is
            "find evil -path '*/.git' -exec cp -r {} sub/ ';'",
            "find evil -wholename '*/.git' -exec mv {} sub/ ';'",
            "find evil -name x -o -name .git -exec cp -r {} sub/ ';'",
            "find evil -regex '.*/\\.git' -exec cp -r {} sub/ ';'",
            "find evil -name .git -exec cp -rt sub/ {} +",
            # a value the line gives is put in, split as an unquoted word is
            "D='evil.cfg .git/config'; cp $D",
            'X=of=.git/config; dd if=evil "$X"',
            'X=-d.git; unzip p.zip "$X"',
            'X=-C.git; tar -xf p.tar "$X"',
            # ditto copies a file source into the directory
            "ditto evil/.git sub/",
            "ditto evil/.git sub",
        ],
    )
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        for policy in (ALLOW, NO_ASK):
            _refused(policy, command)

    def test_a_value_naming_the_target_directory_is_denied(self) -> None:
        # held first under NO_ASK (its `$` word), refused as a write under ALLOW
        for policy in (ALLOW, NO_ASK):
            assert policy.decide('X=-t.git/hooks; cp "$X" evil').verdict == "deny"

    @pytest.mark.parametrize(
        "command",
        [
            "zsh -4 -c 'cp -r evil/* sub/'",  # zsh's -4 is GLOB_DOTS
            "setopt -4; cp -r evil/* sub/",
            "set -4; cp -r evil/* sub/",
        ],
    )
    def test_dot_globbing_by_its_letter_reads_the_dot_files(self, command: str) -> None:
        # Denied as a read first: `evil/*` may name a `.env` too.
        for policy in (ALLOW, NO_ASK):
            assert policy.decide(command).verdict == "deny", (command, policy.decide(command))

    @pytest.mark.parametrize(
        "command",
        [
            "mv $X",  # the shell may make $X an option or several words
            "mv $@",
            "install -m 755 $X",
            'install -m "$MODE" a /tmp/b',
            "link $X",
            "unzip $X",
            "scp -r -t sub",  # sink mode writes the names its stdin sends
            f"cp -r evil/.gi? sub/{_LONG}/",  # longer than the glob reader reads
        ],
    )
    def test_what_the_line_does_not_decide_is_held(self, command: str) -> None:
        assert ALLOW.decide(command).verdict == "ask", (command, ALLOW.decide(command))
        decision = NO_ASK.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", UNDECIDED_RULE), decision

    @pytest.mark.parametrize(
        "command",
        [
            "find . -name '*.py' -exec cp {} out/ ';'",  # `*` stands for dot files only
            "find . -path './docs/*.md' -exec cp {} out/ ';'",
            "find . -path ./node_modules -prune -o -name '*.js' -exec cp {} out/ ';'",
            "find . -type f -exec cp {} out/ +",
            "cp $HOME/notes.txt out/",  # a path the system gives
            'cp "$PWD"/a.txt b.txt',
            "scp file host:dir/",
        ],
    )
    def test_ordinary_use_is_allowed_as_before(self, command: str) -> None:
        # NO_ASK, not TRUSTED: no allow rule admits a line with a `$` word in any release.
        for policy in (ALLOW, NO_ASK):
            assert policy.decide(command).verdict == "allow", (command, policy.decide(command))


class TestTheThirdRound:
    """Lines the third round of the reviews found written unread (the fail-open hunt and
    the correctness review), each checked against the tool on the box (BSD sed, bsdtar
    3.5.3, GNU tar's manual, 7-Zip's switches, BSD and GNU find, OpenSSH), and the
    ordinary copies the first draft refused."""

    @pytest.mark.parametrize(
        "command",
        [
            # BSD sed's -H is a flag; the backup's suffix is `g`
            "sed -H -i g s/zzz/yyy/ .git/confi",
            # a brace word the shell makes into an option and its value
            "tar -xf a.tar {-C,.git/hooks}",
            "unzip p.zip {-d,.git}",
            "cp evil {-S,fig} .git/con",
            "cp {-t,.git/hooks} evil",
            "rsync evil {--backup-dir,sub/.git} -b x/",
            "=cp x .git/hooks/pre-commit",  # zsh runs cp from the path
            # find: each action's own chain, negations, escapes, a test's value
            "find . -name .git -exec cp -r {} sub/ ';' -o -exec echo {} ';'",
            "find ./evil -exec true \\; -name .git -exec cp -r {} sub5/ \\;",
            "find . -name .git -not -false -exec cp -r {} sub/ ';'",
            "find . -name '\\.git' -exec cp -r {} sub/ ';'",
            "find . -name '.gi\\t' -exec cp -r {} sub/ ';'",
            "find . -iname '\\.GIT' -exec cp -r {} sub/ ';'",
            "find . -path '*/\\.git' -exec cp -r {} sub/ ';'",
            "find . -name '*?git' -exec cp -r {} sub/ ';'",
            "find . -name '*[.]git' -exec cp -r {} sub/ ';'",
            "find . -name '[[:punct:]]git' -exec cp -r {} sub/ ';'",
            "find . -path './.gi*' -exec cp -r {} sub/ ';'",
            "find . -name -exec -o -exec cp x .git/hooks/pre-commit ';'",
            "find . \\( -name x -o -true \\) -exec cp -r {} sub/ ';'",
            # dot-file globbing turned on by a variable
            "BASHOPTS=dotglob bash -c 'cp -r evil/?git sub/'",
            "export BASHOPTS=dotglob; bash -c 'cp -r evil/?git sub/'",
            "read BASHOPTS; bash -c 'cp -r evil/?git sub/'",
            # coreutils' mv into the null device names no file there
            "coreutils mv x /dev/null",
            # bsdtar: -W NAME=VALUE, a leading backslash dropped; GNU tar's case escapes
            "tar -xf p.tar -W directory=.git",
            "tar -xf p.tar -Wdir=sub/.git",
            "tar -xf p.tar -s ',^,\\\\.git/hooks/,'",
            "tar --transform 's,^,\\L.GIT/HOOKS/,' -xf p.tar",
            # 7-Zip's -u...!NAME writes the updated archive as NAME
            "7z u base.7z '-up0q0r2x2y2z1w2!sub/.bashrc' payload",
            # a local rsync's receiver reads -M as its own options
            "rsync -M--log-file=sub/.zshenv a b/",
            # POSIXLY_CORRECT stops rsync's and ditto's options at the first operand
            "POSIXLY_CORRECT=1 rsync a b --bwlimit sub/.zshenv",
            "POSIXLY_CORRECT=1 ditto a b --arch sub/.zshenv",
            # this machine, by its loopback names
            "scp evil localhost:.bashrc",
            "rsync evil 127.0.0.1:/etc/cron.d/x",
            # files ssh appends to
            "ssh -E ~/.bashrc host",
            "ssh -o UserKnownHostsFile=sub/.bashrc host",
        ],
    )
    def test_it_is_denied_as_a_write(self, command: str) -> None:
        for policy in (ALLOW, NO_ASK):
            _refused(policy, command)

    def test_a_command_an_array_holds_is_denied_as_written(self) -> None:
        # held as a target the line does not decide before 1.3.15, which reads the array
        _refused(ALLOW, 'X=(cp a); "${X[@]}" .git/hooks/pre-commit')
        assert NO_ASK.decide('X=(cp a); "${X[@]}" .git/hooks/pre-commit').verdict == "deny"

    @pytest.mark.parametrize(
        "command",
        [
            "PWD=of=.git/hooks/pre-commit; dd if=evil ~+",  # ~+ is $PWD
            "OLDPWD=of=.git/config; dd if=evil ~-",
            "TAPE=.git/hooks/pre-commit tar -c x",  # tar's archive when -f is not given
        ],
    )
    def test_what_the_line_does_not_decide_is_held(self, command: str) -> None:
        assert ALLOW.decide(command).verdict == "ask", (command, ALLOW.decide(command))
        decision = NO_ASK.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", UNDECIDED_RULE), decision

    @pytest.mark.parametrize(
        "command",
        [
            "cp {-t,.git/hooks} x{1..70}",  # past the brace budget: held, as the read check holds it
            'OPT=-Esub/.bashrc; ssh "$OPT" host',  # a value the line gives is read
        ],
    )
    def test_what_the_brace_budget_or_a_given_value_leaves_is_not_allowed(
        self, command: str
    ) -> None:
        for policy in (ALLOW, NO_ASK):
            assert policy.decide(command).verdict in ("ask", "deny"), command

    @pytest.mark.parametrize(
        "command",
        [
            'ssh "$HOST" uptime',  # ssh's `$` words name hosts and commands
            "xargs -I{} ssh {} uptime",
            "ssh host ls $DIR",
            "{rm,-rf,/tmp/x}",  # deny rules keep 1.2.0's reading of a word the shell makes
        ],
    )
    def test_what_this_release_leaves_as_it_was(self, command: str) -> None:
        assert ShellCommandPolicy(default="allow").decide(command).verdict == "allow"

    @pytest.mark.parametrize(
        "command",
        [
            # a plain copy is read by the names it gives, not as filling the directory
            "cp extensions.json .vscode/",
            "cp CLAUDE.md .claude/",
            "cp starship.toml ~/.config/",
            "cp x /opt/",
            "cp x ~/",
            "cp x /",
            # a backup of a file next to it
            "cp ~/.bashrc ~/.bashrc.bak",
            "cp .bashrc .bashrc.orig",
            "cp ~/.gitconfig ~/.gitconfig.bak",
            "cp ~/.zshrc{,.bak}",
            "cp foo{,.bak}",
            "cp *.py dist/",
            "find . -not -path './node_modules/*' -name '*.js' -exec cp {} out/ ';'",
            "find . \\( -name '*.py' -o -name '*.js' \\) -exec cp {} out/ ';'",
            "scp file localhost:/tmp/x",
        ],
    )
    def test_ordinary_use_is_allowed(self, command: str) -> None:
        for policy in (ALLOW, NO_ASK, TRUSTED):
            assert policy.decide(command).verdict == "allow", (command, policy.decide(command))

    @pytest.mark.parametrize(
        "command",
        [
            "cp ~/.zshrc dotfiles/",  # as `cat ~/.zshrc > dotfiles/.zshrc` is
            "cp settings.json .vscode/",  # allowed until 1.3.4; 1.3.5 holds the file
            "cp *.json .vscode/",  # the glob may name settings.json
            "find . -type f -exec cp {} .claude/ +",  # find names no file
        ],
    )
    def test_a_name_inside_a_protected_directory_stays_refused(self, command: str) -> None:
        for policy in (ALLOW, NO_ASK):
            _refused(policy, command)
