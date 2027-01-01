"""1.3.15: a glob a search program may read as one of its options.

A glob before ``--`` may expand to a file named like an option. ``rg foo *`` beside a file
named ``--pre=sh`` runs ``sh`` on every file it searches (ripgrep 14.1.1), as ``fd foo *``
does with ``-xsh`` (fd 10.2.0) and ``ag foo *`` with ``--pager=PROGRAM`` (ag 2.2.0).
``git grep`` (2.47.3) refuses an option after its first plain word, so ``git grep foo *`` is
allowed and ``git grep -e foo *``, whose glob comes first, is held. ``git diff *`` and the
other git commands with an ``--output`` option write the file a planted ``--output=NAME``
names.
"""

from __future__ import annotations

import io
import json
import time
from pathlib import Path

import pytest

from agent_airlock import Airlock
from agent_airlock.cli.hook import main as hook_main
from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandPolicy

GLOB_RULE = "option (undecided glob)"
PRESET = shell_command_defaults()["shell_policy"]
STRICT = shell_command_defaults(default="deny")["shell_policy"]
OPEN = ShellCommandPolicy(default="allow")

RG_HELD = [
    "rg foo *",
    "rg foo --pr*",
    "rg foo *.py",
    "rg foo {*,}",
    "rg foo [-a]*",
    "rg foo ?-pre*",
    "rg *",
    "rg -e -- *",
    "rg -g -- foo *",
    "rg -n foo *",
    "/usr/bin/rg foo *",
    "cd src && rg foo *",
    "rg -e {,} -- foo *",
    "rg -n -e {,}{,} -- *",
    "rg -t -- foo *",
    "rg -nt -- foo *",
    "rg --type -- foo *",
    "rg foo -g *.py",
    "rg foo --hostname-b*",
    "rg foo -n*",
    "rg {foo,-e} -- *",
    "rg -e{,,} -- *",
    "rg -e{1,} -- *",
    "rg -ne{,x} -- *",
    "rg -e* -- *",
    "rg foo -g* -- *",
]
RG_ALLOWED = [
    "rg foo ./*",
    "rg foo -- *",
    "rg -- foo *",
    "rg -n -- foo *",
    "rg --hidden -- foo *",
    "rg -e foo -- *",
    "rg foo src/",
    "rg foo src/*.py",
    "rg foo",
    "rg 'foo.*bar'",
    "rg foo -g '*.py'",
    "rg foo -C3 -- *",
    "rg -tpy -- foo *",
    "rg -nC3 -- foo *",
    "rg -g'*.py' -- foo *",
    "rg --files -- *",
    "rg --no-mmap -- foo *",
    "rg --type=py -- foo *",
    "rg {,} foo -- *",
    "rg foo -g*.py",
    "rg --glob=*.{ts,tsx} foo",
    "rg -ng*.py foo",
    "rg --glob=* foo",
    "rg --ignore-vcs -- foo *",
    "rg --glob=*.py foo",
    'rg "a*" src',
]
OTHERS_HELD = [
    "fd foo *",
    "fd *",
    "fdfind foo *",
    "ag foo *",
    "ag *",
    "git grep *",
    "git grep -n *",
    "git grep -e foo *",
    "git grep -ne foo *",
    "git grep -A 1 *",
    "git grep -m1 -e foo *",
    "git grep --max-depth 1 -e foo *",
    "git grep --max-d 1 *",
    "git grep -f pats *",
    "git grep -e -- *",
    "git grep \\( -e foo \\) *",
    "git --no-pager grep -e foo *",
    "git -C sub grep -e foo *",
    "X=-n; git grep $X -e foo *",
    "git grep -e {,} foo *",
    'X=-n; git grep "$X" -e foo *',
    'for i in 1 2; do git grep "$X" -e foo *; X=-n; done',
    'for X in foo -n; do git grep "$X" -e foo *; done',
    "X=' -n'; git grep $X -e foo *",
    "X=; git grep $X -e foo *",
    'git grep "$X-n" -e foo *',
    'for i in 1 2; do git grep "$X-n" -e foo *; X=foo; done',
    "for i in 1 2; do git grep $X -e foo *; X=foo; done",
    "git grep $X -e foo *",
    "ag -G{,,} -- *",
    "ag -G* -- *",
    'git grep -A"$N" 1 -e foo *',
    "N=max-depth; git grep --$N 1 -e foo *",
    "git grep -e$X foo *",
    'fd foo "$X"*',
    "X=pre; rg foo --$X=*",
    "X=re; rg foo --p$X=*",
    "X=pager; ag foo --$X=*",
    "X=; rg foo -g*$X -- *",
    'git grep "$X"{-n,-e} foo *',
    'git grep "$X"[-]* -e foo',
    'git grep -e foo "$X"*',
    'git grep -n "${PAT:-}-n" -e foo *',
    'setopt extendedglob; for p in ^x; do git grep "$p" -e foo *; done',
    'for p in *; do git grep "$p" *; done',
    "git grep -e {,''} -e foo *",
    "/usr/lib/git-core/git-gre[p] -e foo *",
    "shopt -s nullglob\nrg -e -g*.py -- *",
    "shopt -s nullglob\nrg -e {zz*,} -- *",
    "shopt -s nullglob\ngit grep -e {zz*,} foo *",
    "shopt -s nullglob\ngit grep -e a* -e zz* foo *",
    'read X <<< -n; git grep "$X" -e foo *',
    'read <<< -n; git grep "$REPLY" -e foo *',
    ': ${X:=-n}; git grep "$X" -e foo *',
    'f(){ X=-n; }; f; git grep "$X" -e foo *',
    'let X=-1; git grep "$X" -e foo *',
    'X=5; ((X=X-9)); git grep "$X" -e foo *',
    ': -n; git grep "$_" -e foo *',
    'X=0; ((X--)); git grep "$X" -e foo *',
    '. ./x; git grep "$X" -e foo *',
    'git grep "$1" -e foo *',
    "git grep [^a]* *",
    "setopt extendedglob; git grep ^x* *",
    "git grep ${PAT:--n} -e foo *",
    "rg foo --pre=*",
    "fd foo --exec=*",
    "fd foo -x*",
    "fd foo -Hx*",
    "ag --pager=* foo",
    "git grep -e {,} -- *",
    "git grep [-a]* -e foo *",
    "/usr/lib/git-core/git-grep -e foo *",
    "fd -E -- foo *",
    "fd . -x echo {} -- \\; *",
    "fd . -Hx true -- ';' *",
    "fd . --exec echo -- ';' *",
    "ag -G {,} -- foo *",
    "ag -G -- foo *",
    "/usr/bin/r[g] foo *",
    "/usr/bin/a[g] foo *",
    "/usr/bin/fdfin[d] foo *",
    "tar -f {,} -- *",
    "shopt -s nullglob\nrg -e nomatch* -- foo *",
    "shopt -s nullglob\nag -G nomatch* -- foo *",
    "shopt -s nullglob\ngit grep -e nomatch* foo *",
    "shopt -s nullglob\ngit grep nomatch* *",
]
OTHERS_ALLOWED = [
    "fd foo ./*",
    "fd foo -- *",
    "fd '*.py'",
    "ag foo ./*",
    "ag foo -- *",
    "git grep foo *",
    "git grep -n foo *",
    "git grep -A 1 foo *",
    "git grep --color foo *",
    "git grep -e foo -- *",
    "git grep -e foo ./*",
    "git grep -e foo src/*.py",
    "git grep foo -- '*.py'",
    "git grep 'foo$' *.py",
    "git grep -nE 'a.*b$' *.py",
    'git grep -n "foo$" *.py',
    "git grep '$(' *.sh",
    "git grep 'a`b' *.py",
    "git grep '`foo`' *.md",
    "git grep 'foo' {,} *",
    "git grep foo.*bar *.py",
    "git grep [Ff]oo *.c",
    "git grep -n f{oo,ee} *",
    "git grep '' *",
    'git grep -n "$PAT" *.py',
    'PAT=foo; git grep -n "$PAT" *.py',
    'for p in foo bar; do git grep -n "$p" *.py; done',
    'git grep -n "${PAT:-foo}" *.py',
    'git grep -n "${PAT:-^foo}" *.py',
    "for p in '^def' '^class'; do git grep -n \"$p\" *; done",
    "PAT='\\.get('; git grep -nF \"$PAT\" *.py",
    'PAT="@app.route"; git grep -n "$PAT" *.py',
    'PAT=; git grep -n "$PAT" *.py',
    'git grep -e foo "$D"/*.py',
    "fd --ignore-vcs -- foo *",
    'fd foo "$D"/*',
    "D=src; rg foo --glob=$D/*.py",
    "ag --no-numbers -- foo *",
    "ag --parallel -- foo *",
    "git grep ^class.*Foo *.py",
    "git grep foo.*# *",
    "fd --no-ignore-vcs -- foo *",
    "fd --hyperlink -- foo *",
    "ag -n -- foo *",
    "ag --nopager -- foo *",
    "fd --exclude=*.pyc foo",
    "fd -E*.pyc foo",
    "git-grep foo *",
    "rg -e nomatch* -- foo *",
    "fd -H -- foo *",
    "fd foo -HI -- *",
    "fd -epy -- foo *",
    "fd --hidden -- foo *",
    "fd foo -x rm {}",
    "ag -l -- foo *",
    "ag foo -C3 -- *",
    "ag --hidden -- foo *",
    "git add *",
    "git status *",
]


GIT_OUTPUT_PRESET_HELD = [
    "git diff *",
    "git diff *.py",
    "git diff HEAD *",
    "git diff HEAD~1 a.txt *",
    "git log --oneline *",
    "git --no-pager log -5 *",
    "git log -L -- *",
    "git log --decorate-refs -- *",
    "git diff --no-index -S -- *",
    "git diff -pS -- *",
    "git diff --src -- *",
]
GIT_OUTPUT_HELD = [
    *("git show *", "git whatchanged *", "git format-patch *", "git reflog *"),
    *("git diff-tree HEAD *", "git diff-index HEAD *", "git diff-files *", "git rev-list *"),
    *("git blame *", "git annotate *", "git shortlog *", "git archive HEAD *"),
    *("git range-diff *", "git archive -o -- *", "git format-patch -o -- *"),
    *("git difftool -y *", "git difftool HEAD *", "git difftool -x -- *"),
    *("git format-patch --suffix -- *", "git blame -L -- *", "git archive --exec -- *"),
    "git shortlog --grep -- *",
    "/usr/lib/git-core/git-diff *",
    "git log --decorate-refs {,} -- *",
    "shopt -s nullglob\ngit log --decorate-refs x* -- *",
]
GIT_OUTPUT_ALLOWED = [
    "git diff",
    "git diff -- *",
    "git diff -- '*.py'",
    "git diff '*.py'",
    "git diff ./*",
    "git diff HEAD~1 -- *.py",
    "git diff --stat -- *",
    "git log --oneline -- src/*.py",
    "git log --oneline src/*",
    "git log -S -- *",
    "git log --grep='x*' -5",
    "git log --branches=feature/*",
    "git log --author=*bob* -5",
    "git log -Sfoo -- *",
    "git log -SHELL -- *",
    "git diff -Sfoo -- *",
    "git diff -p --word-diff -- *",
    "git diff --name-only --cached -- *",
    "git diff --no-index -- a.txt b.txt",
]
GIT_OUTPUT_OPEN_ALLOWED = [
    "git shortlog -sn -- *",
    "git blame -w -- a.txt",
    "git blame -w -- *",
    "git archive -o a.tar HEAD -- *",
    "git format-patch --stdout -- *",
    "git difftool -y -- *",
    'git grep --context="$N" foo *',
]


class TestAGlobGitMayReadAsItsOutput:
    @pytest.mark.parametrize("command", GIT_OUTPUT_PRESET_HELD)
    def test_the_preset_asks(self, command: str) -> None:
        decision = PRESET.decide(command)
        assert (decision.verdict, decision.rule) == ("ask", GLOB_RULE)

    @pytest.mark.parametrize("command", [*GIT_OUTPUT_PRESET_HELD, *GIT_OUTPUT_HELD])
    def test_it_is_refused_where_nothing_can_be_asked(self, command: str) -> None:
        decision = OPEN.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", GLOB_RULE)

    @pytest.mark.parametrize("command", GIT_OUTPUT_ALLOWED)
    def test_with_no_such_glob_the_preset_allows_it(self, command: str) -> None:
        assert PRESET.decide(command).verdict == "allow", PRESET.decide(command)

    @pytest.mark.parametrize("command", GIT_OUTPUT_OPEN_ALLOWED)
    def test_with_no_such_glob_the_others_are_allowed(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", OPEN.decide(command)

    @pytest.mark.parametrize("command", ["git add *", "git checkout *.py", "git status *"])
    def test_a_command_with_no_output_option_is_unchanged(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", OPEN.decide(command)


class TestThePresetRefusesTheHostnameProgram:
    @pytest.mark.parametrize(
        "command", ["rg --hostname-bin=./x foo", "rg --hostname-bin ./x foo", "rg foo --pre=./x"]
    )
    def test_rg_does_not_run_a_program(self, command: str) -> None:
        assert PRESET.decide(command).verdict == "deny"


class TestAGlobASearchProgramMayReadAsAnOption:
    @pytest.mark.parametrize("command", RG_HELD)
    def test_rg_is_held_through_the_preset(self, command: str) -> None:
        asked = PRESET.decide(command)
        assert (asked.verdict, asked.rule) == ("ask", GLOB_RULE), asked
        assert "`./*`" in asked.detail

    @pytest.mark.parametrize("command", RG_ALLOWED)
    def test_rg_with_no_such_glob_is_allowed(self, command: str) -> None:
        for policy in (PRESET, STRICT, OPEN):
            decision = policy.decide(command)
            assert decision.verdict == "allow", (command, decision)

    @pytest.mark.parametrize("command", [*RG_HELD, *OTHERS_HELD])
    def test_it_is_refused_where_nothing_can_be_asked(self, command: str) -> None:
        decision = OPEN.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", GLOB_RULE), decision

    @pytest.mark.parametrize("command", OTHERS_ALLOWED)
    def test_the_other_programs_keep_their_ordinary_lines(self, command: str) -> None:
        decision = OPEN.decide(command)
        assert decision.verdict == "allow", (command, decision)

    @pytest.mark.parametrize("default", ["ask", "deny"])
    def test_the_tool_does_not_run_with_no_approver(self, default: str) -> None:
        ran: list[str] = []

        @Airlock(policy=shell_command_defaults(default=default)["policy"])  # type: ignore[arg-type] - parametrized str
        def run_shell(command: str) -> str:
            ran.append(command)
            return "ok"

        refused = run_shell(command="rg foo *")
        assert isinstance(refused, dict) and refused["success"] is False, refused
        assert ran == []
        assert run_shell(command="rg foo ./*") == "ok"

    @pytest.mark.parametrize(
        ("command", "code"), [("rg foo *", 2), ("rg foo ./*", 0), ("git grep foo *", 0)]
    )
    def test_the_hook_refuses_it(
        self,
        command: str,
        code: int,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
        monkeypatch.delenv("AIRLOCK_SERVE_URL", raising=False)
        policy = tmp_path / "policy.toml"
        policy.write_text(
            'schema_version = 1\nallowed_tools = ["*"]\n[shell_command_policy]\ndefault = "allow"\n'
        )
        policy.chmod(0o600)
        payload = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(tmp_path)}
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
        assert hook_main(["--host", "claude-code", "--policy", str(policy)]) == code
        out, err = capsys.readouterr()
        assert (GLOB_RULE in out + err or "`./*`" in out + err) is (code == 2)

    @pytest.mark.timing
    @pytest.mark.parametrize("unit", ["-E -- ", "a ", "-x -- "])
    def test_a_long_line_is_read_in_linear_time(self, unit: str) -> None:
        def best(size: int) -> float:
            line = "fd " + unit * (size // len(unit)) + "*"
            taken = []
            for _ in range(3):
                start = time.perf_counter()
                OPEN.decide(line)
                taken.append(time.perf_counter() - start)
            return min(taken)

        assert best(28_000) < 10 * best(7_000)  # 4 times the text; quadratic is 16
