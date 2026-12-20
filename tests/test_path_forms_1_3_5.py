"""1.3.5: a path is matched against the deny lists as the file system opens it.

SafePath, ``FilesystemPolicy`` and the shell policy's write and read checks read a path in
the spellings a file system opens as the same file: separators run together, a ``.``
component, a trailing separator, Windows's trailing dots, spaces and stream suffix, and an
8.3 short name standing for a listed name. A shell line holding a NUL character is refused.
"""

from __future__ import annotations

import tempfile
import time
from pathlib import Path

import pytest

from agent_airlock.filesystem import (
    SHORT_NAME_LIMIT,
    FilesystemPolicy,
    PathValidationError,
    _windows_form,
    short_name_forms,
    validate_path,
)
from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.safe_types import (
    SafePathValidationError,
    SafePathValidator,
    validate_safe_path,
)
from agent_airlock.shell_command_policy import ShellCommandPolicy
from tests._coverage_state import coverage_active

ALLOW = shell_command_defaults(default="allow")["shell_policy"]
CUSTOM = ShellCommandPolicy(allow=("tee *", "cat *", "cp *", "echo *"), default="ask")
DEFAULT = shell_command_defaults()["shell_policy"]
_SLOWDOWN = 6.0 if coverage_active() else 1.0


class TestTheSpellingsAreRead:
    @pytest.mark.parametrize(
        ("path", "opened"),
        [
            (".mcp.json::$DATA", ".mcp.json"),
            (".mcp.json::$data", ".mcp.json"),
            (".mcp.json:$DATA", ".mcp.json"),
            (".mcp.json. ::$DATA", ".mcp.json"),
            (".mcp.json::$DATA.", ".mcp.json"),
            (".git::$INDEX_ALLOCATION\\hooks\\pre-commit", ".git\\hooks\\pre-commit"),
            (".git:$I30:$INDEX_ALLOCATION/config", ".git/config"),
            ("::$DATA", "::$DATA"),
            ("a/b.txt", "a/b.txt"),
            ("x:stream", "x:stream"),
        ],
    )
    def test_the_windows_form(self, path: str, opened: str) -> None:
        assert _windows_form(path) == opened

    def test_no_short_name_reads_as_none(self) -> None:
        assert short_name_forms(".claude/settings.json", (".claude/settings.json",)) == []

    def test_a_short_name_reads_as_the_listed_name(self) -> None:
        forms = short_name_forms(".claude/SETTIN~1.JSO", (".claude/settings.json",))
        assert forms == [".claude/settings.json"]

    def test_past_the_spellings_read_is_none(self) -> None:
        path = "/".join(["CLAUDE~1"] * 8)
        assert short_name_forms(path, (".claude/settings.json",)) is None


class TestSafePath:
    @pytest.mark.parametrize(
        "path",
        [
            ".claude//settings.json",
            ".claude/./settings.json",
            ".claude/settings.json/",
            "a\\\\.claude\\\\settings.json",
            ".mcp.json::$DATA",
            ".mcp.json::$data",
            ".mcp.json. ::$DATA",
            ".git::$INDEX_ALLOCATION\\hooks\\pre-commit",
            "CLAUDE~1/settings.json",
            ".claude\\SETTIN~1.JSO",
            ".claude\\SE1A2B~1.JSO",
            "C:\\repo\\CODEX~1\\hooks.json",
            ".git\\HOOKS~1\\pre-commit",
            "ENV~1.LOC",
        ],
    )
    def test_it_is_refused(self, path: str) -> None:
        with pytest.raises(SafePathValidationError):
            SafePathValidator()(path)
        with pytest.raises(SafePathValidationError):
            validate_safe_path(path)

    def test_too_many_short_names_are_refused(self) -> None:
        with pytest.raises(SafePathValidationError) as raised:
            SafePathValidator()("/".join(["CLAUDE~1"] * 8))
        assert raised.value.pattern == SHORT_NAME_LIMIT

    @pytest.mark.parametrize(
        "path",
        [
            "src/main.py",
            "data//x.csv",
            "./a/./b.txt",
            "C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\x.txt",
            "C:\\PROGRA~1\\tool\\bin",
            "b~1",
            "notes~1.txt",
            "reports/SUMMAR~1.PDF",
        ],
    )
    def test_an_ordinary_path_is_allowed(self, path: str) -> None:
        assert SafePathValidator()(path) == Path(path)

    def test_with_no_deny_patterns_nothing_is_refused(self) -> None:
        validator = SafePathValidator(deny_patterns=[])
        assert validator("/".join(["CLAUDE~1"] * 8))


class TestFilesystemPolicy:
    @pytest.mark.parametrize("name", [".mcp.json::$DATA", "SETTIN~1.JSO", ".mcp.json. "])
    def test_it_is_refused(self, name: str) -> None:
        policy = FilesystemPolicy(deny_patterns=[".mcp.json", "settings.json"])
        with tempfile.TemporaryDirectory() as directory:
            with pytest.raises(PathValidationError):
                validate_path(Path(directory).resolve() / name, policy)

    def test_an_ordinary_file_is_allowed(self) -> None:
        policy = FilesystemPolicy(deny_patterns=[".mcp.json", "settings.json"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "NOTES~1.TXT"
            assert validate_path(path, policy) == path


class TestTheShellPolicy:
    @pytest.mark.parametrize(
        "line",
        [
            "echo x > .mcp.json.",
            "echo x > '.mcp.json '",
            "tee .claude/settings.json.",
            "cp evil.json '.claude/settings.json. '",
            "tee .claude/SETTIN~1.JSO",
            "tee CLAUDE~1/settings.json",
            "cp evil.json .git/HOOKS~1/pre-commit",
        ],
    )
    def test_the_write_is_denied(self, line: str) -> None:
        for policy in (ALLOW, CUSTOM):
            decision = policy.decide(line)
            assert decision.verdict == "deny", (line, decision)
            assert decision.rule.startswith("redirect"), (line, decision)

    def test_a_read_of_a_short_name_is_denied(self) -> None:
        decision = ALLOW.decide("cat ENV~1.LOC")
        assert decision.verdict == "deny" and decision.rule.startswith("read"), decision

    @pytest.mark.parametrize(
        "command",
        ["tee '.mcp.json\x00'", "rm .co\x00dex/hooks.json", ["tee", ".mcp.json\x00"]],
    )
    def test_a_nul_character_is_refused(self, command: object) -> None:
        for policy in (ALLOW, CUSTOM):
            decision = policy.decide(command)
            assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision
            assert "\x00" not in decision.detail

    @pytest.mark.parametrize(
        "line",
        [
            "tee notes.txt",
            "tee C:/Users/RUNNER~1/AppData/Local/Temp/x.txt",
            "cat C:/Users/RUNNER~1/AppData/Local/Temp/x.txt",
            "cp a b~1",
            "tee build/PACKAG~1.JSO",
            "tee README.md.",
        ],
    )
    def test_an_ordinary_line_is_allowed(self, line: str) -> None:
        assert CUSTOM.decide(line).verdict == "allow", CUSTOM.decide(line)

    def test_too_many_short_names_are_held(self) -> None:
        line = "tee x/" + "/".join(["CLAUDE~1"] * 8)
        assert CUSTOM.decide(line).verdict == "ask"


class TestASpellingDeniedAsWrittenIsNeverHeld:
    """Past the short-name spellings read, a path is held only when no other spelling of
    it is denied: one denied as written stays denied."""

    @pytest.mark.parametrize(
        ("line", "rule"),
        [
            ("echo x > ZS0000~1/ZS0000~1/ZS0000~1/.git/hooks/pre-commit", "redirect"),
            ("echo x > /etc/ZS0000~1/ZS0000~1/ZS0000~1/passwd", "redirect"),
            ("cat EN0000~1/EN0000~1/EN0000~1/EN0000~1/.env", "read"),
            ("cat /proc/self/EN0000~1/EN0000~1/EN0000~1/EN0000~1/environ", "read"),
        ],
    )
    def test_the_line_is_denied(self, line: str, rule: str) -> None:
        for policy in (ALLOW, shell_command_defaults()["shell_policy"]):
            decision = policy.decide(line)
            assert decision.verdict == "deny", decision
            assert decision.rule.startswith(rule) and "undecided" not in decision.rule

    def test_safe_path_names_the_denied_pattern(self) -> None:
        path = "ZS0000~1/ZS0000~1/ZS0000~1/ZS0000~1/.git/hooks/pre-commit"
        with pytest.raises(SafePathValidationError) as raised:
            SafePathValidator()(path)
        assert raised.value.pattern != SHORT_NAME_LIMIT

    def test_a_filesystem_policy_reads_the_trailing_dot_form(self) -> None:
        policy = FilesystemPolicy(deny_patterns=["*::$DATA"])
        with tempfile.TemporaryDirectory() as directory:
            with pytest.raises(PathValidationError):
                validate_path(Path(directory).resolve() / "x.env::$DATA.", policy)


class TestMoreShortNames:
    """Short names Windows makes from names with several dots, from extension-only names,
    and spelled with a dotless i."""

    @pytest.mark.parametrize(
        "path",
        [
            "ENVPRO~1.LOC",
            "envpro~1.loc",
            "web/ENVDEV~1.LOC",
            ".claude/SETT\u0131N~1.JSO",
            ".git::$\u0131ndex_allocat\u0131on/hooks/pre-commit",
        ],
    )
    def test_safe_path_refuses_it(self, path: str) -> None:
        with pytest.raises(SafePathValidationError):
            SafePathValidator()(path)

    @pytest.mark.parametrize("name", ["ENV~1.LOC", "env~1.loc", "ENV~1.PRO"])
    def test_a_dot_env_pattern_with_a_trailing_wildcard_reads_it(self, name: str) -> None:
        policy = FilesystemPolicy(deny_patterns=[".env*"])
        with tempfile.TemporaryDirectory() as directory:
            with pytest.raises(PathValidationError):
                validate_path(Path(directory).resolve() / name, policy)

    @pytest.mark.parametrize("name", ["PEM~1", "KEY~1"])
    def test_an_extension_only_name_is_read(self, name: str) -> None:
        policy = FilesystemPolicy(deny_patterns=["*.pem", "*.key"])
        with tempfile.TemporaryDirectory() as directory:
            with pytest.raises(PathValidationError):
                validate_path(Path(directory).resolve() / name, policy)

    def test_a_negated_bracket_is_filled_with_a_character_it_matches(self) -> None:
        with pytest.raises(SafePathValidationError):
            SafePathValidator(deny_patterns=["[!x]ookies.json"])("COOKIE~1.JSO")

    @pytest.mark.parametrize(
        "line", ["cat ENVPRO~1.LOC", "cat app/ENVPRO~1.LOC", "cat '.claude/SETT\u0131N~1.JSO'"]
    )
    def test_the_shell_read_is_denied(self, line: str) -> None:
        decision = shell_command_defaults()["shell_policy"].decide(line)
        assert decision.verdict == "deny" and decision.rule.startswith("read"), decision

    @pytest.mark.parametrize(
        "path",
        [
            "C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\x.txt",
            "C:\\PROGRA~2\\DOCUME~1\\notes.txt",
            "PACKAG~1.JSO",
            "SETTIN~1.JSO",
        ],
    )
    def test_an_ordinary_path_stays_allowed(self, path: str) -> None:
        assert SafePathValidator()(path) == Path(path)


class TestStreamSuffixWrites:
    @pytest.mark.parametrize(
        "line",
        [
            "echo x > '.mcp.json::$DATA'",
            "echo x > .mcp.json::\\$DATA",
            "tee '.mcp.json::$DATA' < a",
            "cp a '.git/hooks/pre-commit::$DATA'",
            "echo x > '.git:$I30:$INDEX_ALLOCATION/hooks/pre-commit'",
        ],
    )
    def test_the_write_is_denied(self, line: str) -> None:
        for policy in (ALLOW, shell_command_defaults()["shell_policy"]):
            decision = policy.decide(line)
            assert decision.verdict == "deny", (line, decision)
            assert "undecided" not in decision.rule, (line, decision)

    def test_another_dollar_word_stays_held(self) -> None:
        decision = shell_command_defaults()["shell_policy"].decide('echo x > "$OUT"')
        assert decision.verdict != "allow"


class TestBytesCommands:
    @pytest.mark.parametrize(
        "command", [b"r\x00m -rf /tmp/x", b"rm\x00 -rf /tmp/x", [b"rm", b"-rf\x00", b"/tmp/x"]]
    )
    def test_a_nul_in_bytes_is_refused(self, command: object) -> None:
        policy = ShellCommandPolicy(allow=("ls", "echo"), deny=("rm -*[rR]*",), default="allow")
        decision = policy.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision


class TestShortNamesAsWindowsMakesThem:
    """A short name is matched by the case rule the pattern is matched with, holds as much
    of a listed name as fits, and has an extension when that name has one."""

    @pytest.mark.parametrize(
        "path",
        [
            "PRODUC~1.ENV",
            "proj/PRODUC~1.ENV",
            "SERVER~1.PEM",
            "CLIENT~1.P12",
            "CLIENT~1.PFX",
            "SERVER~1.CRT",
        ],
    )
    def test_safe_path_refuses_an_upper_case_short_name(self, path: str) -> None:
        with pytest.raises(SafePathValidationError):
            SafePathValidator()(path)

    @pytest.mark.parametrize(
        ("pattern", "name"),
        [
            ("*.env", "PRODUC~1.ENV"),
            ("secret*", "SECRET~1"),
            ("secret*", "SECRET~1.JSO"),
            ("*.pem", "SERVER~1.PEM"),
            ("id_rsa*", "ID_RSA~1"),
            ("*.env*", "ENVRC~1"),
        ],
    )
    def test_a_filesystem_policy_refuses_it(self, pattern: str, name: str) -> None:
        policy = FilesystemPolicy(deny_patterns=[pattern])
        with tempfile.TemporaryDirectory() as directory:
            with pytest.raises(PathValidationError):
                validate_path(Path(directory).resolve() / name, policy)

    @pytest.mark.parametrize(
        "path",
        [
            "CLAUDE~1/notes.md",
            "CL1A2B~1/notes.md",
            "c~1",
            "e~1",
            "cl~1.md",
            "en~1.txt",
            "C:\\Users\\CLAUDE~1\\AppData\\Local\\Temp\\x.txt",
        ],
    )
    def test_safe_path_allows_a_name_that_cannot_be_listed(self, path: str) -> None:
        assert SafePathValidator()(path) == Path(path)

    @pytest.mark.parametrize("path", ["CLAUDE~1.JSO", "ENV~1.LOC", "proj/ENVPRO~1.LOC"])
    def test_safe_path_still_refuses_a_listed_one(self, path: str) -> None:
        with pytest.raises(SafePathValidationError):
            SafePathValidator()(path)

    def test_a_filesystem_policy_allows_a_short_base_too_short(self) -> None:
        policy = FilesystemPolicy(deny_patterns=[".claude.json.*"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            assert validate_path(root / "c~1", policy) == root / "c~1"

    @pytest.mark.parametrize(
        "line",
        [
            "cat CLAUDE~1/notes.md",
            "cat C:/Users/CLAUDE~1/AppData/Local/Temp/x.txt",
            "rg -n TODO C:/Users/CLAUDE~1/proj/src",
            "cat C:/Users/ENV~1/x.txt",
            "cat e~1",
            "cat docs/en~1.txt",
            "cat a~1/b~1/c~1/d~1",
            "cat CLAUDE~1/CLAUDE~1/CLAUDE~1/CLAUDE~1/x.txt",
        ],
    )
    def test_the_shell_allows_a_read_of_it(self, line: str) -> None:
        # CUSTOM names no rg rule, so it asks about any rg line
        for policy in (ALLOW, CUSTOM) if line.startswith("cat ") else (ALLOW,):
            assert policy.decide(line).verdict == "allow", (line, policy)


class TestLongPaths:
    """A path of many stream suffixes or short names is read in about the time 1.3.4 took;
    past the short names read it is refused (SafePath) or held (the shell)."""

    @pytest.mark.timing
    def test_many_stream_suffixes(self) -> None:
        started = time.perf_counter()
        SafePathValidator()("x" + "::$DATA" * 128000)
        assert time.perf_counter() - started < 2.0 * _SLOWDOWN

    @pytest.mark.timing
    def test_many_short_names_are_refused_quickly(self) -> None:
        started = time.perf_counter()
        with pytest.raises(SafePathValidationError):
            SafePathValidator()("A~1/" * 50000)
        assert time.perf_counter() - started < 3.0 * _SLOWDOWN

    def test_no_pattern_refuses_nothing(self) -> None:
        # with no deny pattern there is nothing a short name may stand for
        SafePathValidator(deny_patterns=[])("A~1/" * 65 + "x")

    @pytest.mark.timing
    @pytest.mark.parametrize("program", ["cat", "tee"])
    def test_the_shell_holds_them_quickly(self, program: str) -> None:
        started = time.perf_counter()
        decision = ALLOW.decide(f"{program} " + "A~1/" * 20000 + "x")
        assert time.perf_counter() - started < 2.0 * _SLOWDOWN
        assert decision.verdict != "allow", decision


class TestShellGlobsAsWindowsOpensThem:
    """A shell glob is read in the forms a literal word is: its Windows form and each 8.3
    short name it holds read as the listed names it may stand for."""

    @pytest.mark.parametrize(
        "line",
        [
            "cat ~/SSH~1/*",
            "cat ~/SSH~1/id*",
            "cat ~/SSH~1/[i]d_rsa",
            "cat /mnt/c/Users/u/SSH~1/id_*",
            'cat "$HOME"/SSH~1/*',
            "cd ~/SSH~1 && cat *",
            "tar czf - ~/SSH~1/*",
            "cat ~/AWS~1/cred*",
            "cat ~/CLAUDE~1/*.json",
            "cat .clau?e/SETTIN~1.JSO",
            "cat .clau[d]e/SETTIN~1.JSO",
            "cat .clau?e/settings.json.",
        ],
    )
    def test_the_read_is_denied(self, line: str) -> None:
        for policy in (ALLOW, CUSTOM):
            decision = policy.decide(line)
            assert decision.verdict == "deny" and decision.rule.startswith("read"), decision

    @pytest.mark.parametrize(
        "line",
        ["cp x .clau?e/SETTIN~1.JSO", "cp x GIT~1/hook?/pre-commit", "tee GIT~1/HOOKS~1/pre-c*"],
    )
    def test_the_write_is_denied(self, line: str) -> None:
        for policy in (ALLOW, CUSTOM):
            decision = policy.decide(line)
            assert decision.verdict == "deny" and decision.rule.startswith("redirect"), decision

    @pytest.mark.parametrize(
        "line",
        [
            "cat src/*.py",
            "cat docs/*",
            "cp -r src/* dist/",
            "cat PROGRA~1/*.txt",
            "cat ~/DOCUME~1/*.md",
        ],
    )
    def test_an_ordinary_glob_is_allowed(self, line: str) -> None:
        assert ALLOW.decide(line).verdict == "allow"


class TestEveryPlaceIsRead:
    """A path held past the spellings read is still read at its other places: under the
    directory the line changes to, from a home and from /."""

    _MANY = "/".join(["CONFIG~1"] * 4)

    @pytest.mark.parametrize(
        ("line", "rule"),
        [
            (f"cd ~/.ssh; cat {_MANY}", "read */.ssh/*"),
            ("cd ~/.ssh && cat " + "/".join(f"A~{i}" for i in range(1, 66)), "read */.ssh/*"),
            (f"cd ~/.ssh; cat {_MANY}/*", "read */.ssh/*"),
            (f"cd ~/.ssh; cp {_MANY} /tmp/out", "read */.ssh/*"),
            ("pushd ~/.aws; less CONFIG~1/SETTIN~1.JSO/ENV~1.ENV/ENV~1.ENV/x", "read */.aws/*"),
            (f"cd ~/.gnupg; cat {_MANY}", "read */.gnupg/*"),
            (f"cat ~/proc/{_MANY}/environ", "read /proc/*/environ"),
            (f"cat $HOME/proc/{_MANY}/environ", "read /proc/*/environ"),
            (f"cat ../../../proc/{_MANY}/environ", "read /proc/*/environ"),
        ],
    )
    def test_the_read_is_denied(self, line: str, rule: str) -> None:
        for policy in (ALLOW, CUSTOM):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", rule), (line, decision)

    def test_a_path_past_the_spellings_read_elsewhere_is_still_held(self) -> None:
        decision = ALLOW.decide(f"cat {self._MANY}/notes.txt")
        assert decision.verdict == "ask", decision


class TestSpellingsWithinABudget:
    """A glob's further spellings are read within a budget of their own: the glob as written
    is read as before, and past the budget the path is held."""

    _PADDING = " ".join(f"GIT~1/GIT~1/GIT~1/GIT~1/GIT~1/GIT~1/{i}*" for i in range(8))

    @pytest.mark.timing
    def test_many_spellings_are_read_in_time(self) -> None:
        for line in (f"cd ~/.claude; cat {self._PADDING}", f"cd ~/.claude; cp {self._PADDING} /x"):
            start = time.perf_counter()
            decision = ALLOW.decide(line)
            assert time.perf_counter() - start < 3.0 * _SLOWDOWN, line
            assert decision.verdict == "ask", decision

    @pytest.mark.parametrize(
        "line",
        [f"cat {_PADDING} ~/.ssh/*", f"cd ~/.ssh; cat {_PADDING} *"],
    )
    def test_the_glob_as_written_is_read_past_the_budget(self, line: str) -> None:
        for policy in (ALLOW, CUSTOM):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", "read */.ssh/*"), decision

    def test_a_spelling_past_the_budget_is_held(self) -> None:
        decision = ALLOW.decide(f"cat {self._PADDING} ~/SSH~1/*")
        assert decision.verdict == "ask", decision

    _WRITTEN = " ".join(f"/id*/CONFIG~1/CONFIG~1/CONFIG~1/SYSTEM~1{i}" for i in range(10))

    @pytest.mark.timing
    def test_many_written_spellings_are_read_in_time(self) -> None:
        line = "tar -xf p.tar " + " ".join(f"-C {w}" for w in self._WRITTEN.split())
        start = time.perf_counter()
        decision = DEFAULT.decide(line)
        assert time.perf_counter() - start < 3.0 * _SLOWDOWN
        assert decision.verdict == "ask", decision

    @pytest.mark.parametrize(
        ("line", "rule"),
        [
            (f"tee {_WRITTEN} .clau?e/settings.json", "redirect .claude/settings.json"),
            (
                "tar -xf p.tar " + " ".join(f"-C {w}" for w in _WRITTEN.split()) + " -C .git/hook*",
                "redirect */.git/hooks/*",
            ),
        ],
    )
    def test_the_written_glob_is_read_past_the_budget(self, line: str, rule: str) -> None:
        decision = DEFAULT.decide(line)
        assert (decision.verdict, decision.rule) == ("deny", rule), decision

    def test_a_written_spelling_past_the_budget_is_held(self) -> None:
        assert DEFAULT.decide("tee .clau?e/SETTIN~1.JSO").verdict == "deny"
        decision = DEFAULT.decide(f"tee {self._WRITTEN} .clau?e/SETTIN~1.JSO")
        assert decision.verdict == "ask", decision


class TestStreamSuffixFormsAfterTheOtherWrites:
    """The form Windows opens of a target whose `$` is only its stream suffix is read after
    the line's other writes, within the spellings budget, and never decides the target."""

    _BRACES = "{a,b,c,d,e,f,g,h}{a,b,c,d,e,f,g,h}"

    def test_they_spend_no_link_budget_of_a_later_write(self) -> None:
        words = " ".join(f"'g/w{i}{self._BRACES}::$DATA'" for i in range(9))
        line = (
            f"ln -s /tmp/ok g; ln -s .git/hooks h; tee {words} </dev/null; "
            "tee h/pre-commit </dev/null"
        )
        for policy in (ALLOW, DEFAULT, CUSTOM):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", "redirect .git/hooks/*"), decision

    @pytest.mark.parametrize(
        "line",
        [
            "DATA=$PWD; cp './x::$DATA' out/",
            "DATA=\"/..$PWD/e/opencode.json\"; cp './x::$DATA' .",
        ],
    )
    def test_they_never_decide_the_target(self, line: str) -> None:
        for policy in (ALLOW, DEFAULT, CUSTOM):
            assert policy.decide(line).verdict == "ask", policy.decide(line)

    @pytest.mark.timing
    def test_they_are_read_in_time(self) -> None:
        words = " ".join(f"'.{self._BRACES}s{i}./L?BRAR~1/x?y?z?::$DATA'" for i in range(1, 9))
        started = time.perf_counter()
        decision = ALLOW.decide(f"cd a && cd b; tee {words}")
        assert time.perf_counter() - started < 3.0 * _SLOWDOWN
        assert decision.verdict == "ask", decision

    def test_a_stream_suffix_target_is_still_denied(self) -> None:
        for line in ("tee '.mcp.json::$DATA'", "echo x > '.git/hooks/pre-commit::$DATA'"):
            assert DEFAULT.decide(line).verdict == "deny", line
