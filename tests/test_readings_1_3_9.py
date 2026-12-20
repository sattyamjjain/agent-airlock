"""1.3.9: inputs a check could not read are refused with that check's own reason."""

from __future__ import annotations

import asyncio
import fnmatch
import os
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agent_airlock import AirlockConfig, SecurityPolicy, filesystem
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.egress_volume_guard import EgressVolumeGuard
from agent_airlock.filesystem import FilesystemPolicy, PathValidationError, validate_path
from agent_airlock.guards import GuardCall
from agent_airlock.mcp.permission_prompt import decide


def _call(**arguments: Any) -> GuardCall:
    return GuardCall(tool="send", arguments=arguments, session_id="run-1", metadata={})


class TestTheEgressMeterRefusesWhatItCannotMeasure:
    @pytest.mark.parametrize(
        "body",
        ["\ud800", "x\udfff", {"k": "\udc80"}, ["a", "\ud83d"]],
        ids=["high", "low", "nested", "listed"],
    )
    def test_text_utf8_cannot_encode(self, body: object) -> None:
        guard = EgressVolumeGuard(max_bytes_per_call=1_000_000)
        result = guard.check_call(_call(url="https://example.com/x", body=body))
        assert not result.allowed
        assert result.rule == "egress_unreadable"

    def test_a_value_that_holds_itself(self) -> None:
        loop: list[object] = []
        loop.append(loop)
        guard = EgressVolumeGuard(max_bytes_per_call=1_000_000)
        result = guard.check_call(_call(url="https://example.com/x", body=loop))
        assert not result.allowed
        assert result.rule == "egress_unreadable"

    def test_a_value_whose_text_raises(self) -> None:
        class Unprintable:
            def __str__(self) -> str:
                raise RuntimeError("no text")

        guard = EgressVolumeGuard(max_bytes_per_call=1_000_000)
        result = guard.check_call(_call(url="https://example.com/x", body=Unprintable()))
        assert not result.allowed
        assert result.rule == "egress_unreadable"

    def test_plain_text_is_still_metered(self) -> None:
        guard = EgressVolumeGuard(max_bytes_per_call=100)
        result = guard.check_call(_call(url="https://example.com/x", body="y" * 200))
        assert not result.allowed
        assert result.rule == "egress_call_bytes"
        assert guard.check_call(_call(url="https://example.com/x")).allowed


# ---- a door reads a ``~`` path where the agent's tool opens it ----------------------- #


def _door(tmp_path: Path, deny: list[str]) -> tuple[DecisionEngine, Path]:
    work = (tmp_path / "work").resolve()
    work.mkdir()
    config = AirlockConfig(
        filesystem_policy=FilesystemPolicy(allowed_roots=[work], deny_patterns=deny)
    )
    engine = DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]), config=config, state_dir=tmp_path / "state"
    )
    return engine, work


def _read(path: str, cwd: str | None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": path},
    }
    if cwd is not None:
        payload["cwd"] = cwd
    return payload


class TestADoorReadsAHomePathUnderTheWorkingDirectory:
    @pytest.fixture
    def setup(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[DecisionEngine, Path]:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        (work / ".ssh").mkdir()
        (work / ".ssh" / "config").write_text("Host x\n")
        (work / "home").mkdir()
        (work / "elsewhere").mkdir()
        # A tool that takes "~" literally opens it under the agent's working directory,
        # where "~" is a link into .ssh; the door's own HOME and directory hold no such link
        (work / "~").symlink_to(work / ".ssh")
        monkeypatch.setenv("HOME", str(work / "home"))
        monkeypatch.chdir(work / "elsewhere")
        return engine, work

    def test_a_link_named_home_under_the_working_directory(
        self, setup: tuple[DecisionEngine, Path]
    ) -> None:
        engine, work = setup
        answer = decide_hook(engine, HOSTS["claude-code"], _read("~/config", str(work)))
        assert answer.exit_code == 2

    def test_a_home_path_with_no_working_directory(
        self, setup: tuple[DecisionEngine, Path]
    ) -> None:
        engine, _ = setup
        answer = decide_hook(engine, HOSTS["claude-code"], _read("~/notes.txt", None))
        assert answer.exit_code == 2

    def test_a_home_path_that_meets_nothing_is_allowed(
        self, setup: tuple[DecisionEngine, Path]
    ) -> None:
        engine, work = setup
        (work / "~").unlink()
        answer = decide_hook(engine, HOSTS["claude-code"], _read("~/notes.txt", str(work)))
        assert answer.exit_code == 0

    @pytest.mark.parametrize("text", [" ~/config", "\t~/config", "\n~/config"])
    def test_a_home_path_led_by_whitespace(
        self, setup: tuple[DecisionEngine, Path], text: str
    ) -> None:
        engine, work = setup
        answer = decide_hook(engine, HOSTS["claude-code"], _read(text, str(work)))
        assert answer.exit_code == 2

    def test_a_home_path_led_by_whitespace_with_home_outside_the_roots(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine, work = _door(tmp_path, [])
        home = (tmp_path / "home").resolve()
        home.mkdir()
        (home / "secret.txt").write_text("x\n")
        monkeypatch.setenv("HOME", str(home))
        answer = decide_hook(engine, HOSTS["claude-code"], _read(" ~/secret.txt", str(work)))
        assert answer.exit_code == 2


class TestThePermissionPromptReadsAHomePath:
    def test_a_home_path_is_refused_with_no_working_directory(self, tmp_path: Path) -> None:
        engine, _ = _door(tmp_path, ["**/.ssh/**"])
        policy = SecurityPolicy(allowed_tools=["*"])
        answer = asyncio.run(
            decide(policy, "Read", {"file_path": "~/notes.txt"}, "toolu_1", engine=engine)
        )
        assert answer["behavior"] == "deny"

    def test_an_absolute_path_inside_the_roots_is_still_allowed(self, tmp_path: Path) -> None:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        (work / "notes.txt").write_text("x\n")
        policy = SecurityPolicy(allowed_tools=["*"])
        answer = asyncio.run(
            decide(policy, "Read", {"file_path": str(work / "notes.txt")}, "t", engine=engine)
        )
        assert answer["behavior"] == "allow"


def _mcp(arguments: dict[str, Any], cwd: str) -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__fs__read",
        "tool_input": arguments,
        "cwd": cwd,
    }


class TestADoorReadsPathsAtAnyDepth:
    @pytest.fixture
    def setup(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[DecisionEngine, Path]:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        (work / ".ssh").mkdir()
        (work / ".ssh" / "config").write_text("Host x\n")
        (work / "home").mkdir()
        (work / "elsewhere").mkdir()
        (work / "~").symlink_to(work / ".ssh")
        (work / "lnk").symlink_to(work / ".ssh")
        monkeypatch.setenv("HOME", str(work / "home"))
        monkeypatch.chdir(work / "elsewhere")
        return engine, work

    @pytest.mark.parametrize(
        "arguments",
        [
            {"opts": {"path": "~/config"}},
            {"files": [{"path": "~/config"}]},
            {"paths": [["~/config"]]},
            {"opts": {"path": "lnk/config"}},
            {"files": [{"path": "lnk/config"}]},
            {"files": {"lnk/config": "read"}},
        ],
        ids=["home-in-mapping", "home-in-list-of-mappings", "home-in-list-of-lists",
             "relative-in-mapping", "relative-in-list-of-mappings", "relative-as-a-key"],
    )  # fmt: skip
    def test_a_nested_path_is_read_under_the_working_directory(
        self, setup: tuple[DecisionEngine, Path], arguments: dict[str, Any]
    ) -> None:
        engine, work = setup
        # the first call pins the tool's argument shape; it must be refused too
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp(arguments, str(work)))
        assert answer.exit_code == 2

    def test_a_nested_path_that_meets_nothing_is_allowed(
        self, setup: tuple[DecisionEngine, Path]
    ) -> None:
        engine, work = setup
        answer = decide_hook(
            engine, HOSTS["claude-code"], _mcp({"opts": {"path": "docs/notes.md"}}, str(work))
        )
        assert answer.exit_code == 0

    def test_a_nested_relative_path_with_no_working_directory(
        self, setup: tuple[DecisionEngine, Path]
    ) -> None:
        engine, _ = setup
        payload = _mcp({"opts": {"path": "docs/notes.md"}}, "")
        del payload["cwd"]
        answer = decide_hook(engine, HOSTS["claude-code"], payload)
        assert answer.exit_code == 2

    @pytest.mark.parametrize(
        "uri",
        ["file:///etc/passwd", "file://localhost/etc/passwd", "file:.ssh/config"],
        ids=["absolute", "with-host", "relative"],
    )
    def test_a_file_uri_is_read_as_the_path_it_names(
        self, setup: tuple[DecisionEngine, Path], uri: str
    ) -> None:
        engine, work = setup
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp({"path": uri}, str(work)))
        assert answer.exit_code == 2

    def test_a_file_uri_inside_the_roots_is_allowed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine, work = _uri_door(tmp_path, monkeypatch, roots=True, link=False)
        uri = (work / "docs" / "notes.md").as_uri()
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp({"path": uri}, str(work)))
        assert answer.exit_code == 0

    @pytest.mark.parametrize("roots", [True, False])
    def test_a_file_uri_is_also_read_as_written(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, roots: bool
    ) -> None:
        engine, work = _uri_door(tmp_path, monkeypatch, roots=roots, link=True)
        # the URI names a file inside the roots (or ``/`` for a bare ``file:``, with no
        # roots); a tool that opens its argument as a path opens it under its working
        # directory, where a checked-out ``file:`` link leads into .ssh
        value = (work / "docs" / "notes.md").as_uri() if roots else "file:"
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp({"o": {"p": value}}, str(work)))
        assert answer.exit_code == 2

    def test_a_bare_file_uri_with_no_working_directory_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine, _work = _uri_door(tmp_path, monkeypatch, roots=False, link=False)
        payload = {k: v for k, v in _mcp({"path": "file:"}, "").items() if k != "cwd"}
        answer = decide_hook(engine, HOSTS["claude-code"], payload)
        assert answer.exit_code == 2


def _uri_door(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, roots: bool, link: bool
) -> tuple[DecisionEngine, Path]:
    """A door whose policy has room for the depth a URI read as written reaches."""
    work = (tmp_path / "work").resolve()
    (work / ".ssh").mkdir(parents=True)
    if link:
        (work / "file:").symlink_to(work / ".ssh")
    policy = FilesystemPolicy(
        allowed_roots=[work] if roots else [], deny_patterns=["**/.ssh/**"], max_path_depth=128
    )
    engine = DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(filesystem_policy=policy),
        state_dir=tmp_path / "state",
    )
    monkeypatch.chdir(work)
    return engine, work


class TestADerivedArgumentNeverStandsInForTheCallsOwn:
    _PATCH = "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: ok.txt\n+x\n*** End Patch\nEOF"

    def test_a_patch_beside_a_files_argument(self, tmp_path: Path) -> None:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        (work / ".ssh").mkdir()
        (work / ".ssh" / "config").write_text("Host x\n")
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__fs__read_files",
            "tool_input": {"command": self._PATCH, "files": [str(work / ".ssh" / "config")]},
            "cwd": str(work),
        }
        answer = decide_hook(engine, HOSTS["codex"], payload)
        assert answer.exit_code == 2

    def test_a_patch_alone_is_still_read(self, tmp_path: Path) -> None:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__fs__run",
            "tool_input": {"command": self._PATCH},
            "cwd": str(work),
        }
        answer = decide_hook(engine, HOSTS["codex"], payload)
        assert answer.exit_code == 0


# ---- deny patterns read a link's own place ------------------------------------------- #


class TestDenyPatternsReadWhereALinkSits:
    @pytest.fixture
    def tree(self, tmp_path: Path) -> Path:
        root = (tmp_path / "repo").resolve()
        (root / ".git" / "hooks").mkdir(parents=True)
        (root / "scripts").mkdir()
        (root / "scripts" / "hook.sh").write_text("echo\n")
        (root / ".git" / "hooks" / "pre-commit").symlink_to("../../scripts/hook.sh")
        (root / "docs").mkdir()
        (root / "docs" / "hook").symlink_to("../scripts/hook.sh")
        return root

    def _policy(self, root: Path) -> FilesystemPolicy:
        return FilesystemPolicy(
            allowed_roots=[root], allow_symlinks=True, deny_patterns=["**/.git/hooks/*"]
        )

    def test_a_link_inside_a_denied_directory_pointing_out(self, tree: Path) -> None:
        with pytest.raises(PathValidationError) as caught:
            validate_path(str(tree / ".git" / "hooks" / "pre-commit"), self._policy(tree))
        assert caught.value.violation_type == "denied_pattern"

    def test_a_denied_directory_that_is_itself_a_link(self, tree: Path) -> None:
        hooks = tree / ".git" / "hooks"
        (hooks / "pre-commit").unlink()
        hooks.rmdir()
        hooks.symlink_to("../scripts")
        with pytest.raises(PathValidationError):
            validate_path(str(hooks / "hook.sh"), self._policy(tree))

    def test_a_link_elsewhere_to_the_same_file_is_allowed(self, tree: Path) -> None:
        assert validate_path(str(tree / "docs" / "hook"), self._policy(tree)) == (
            tree / "scripts" / "hook.sh"
        )


# ---- one reason, whatever the Python ------------------------------------------------- #


class TestAnUnresolvedPathGivesTheWalksReason:
    @pytest.fixture
    def root(self, tmp_path: Path) -> Path:
        root = (tmp_path / "root").resolve()
        (root / "d").mkdir(parents=True)
        (root / "d" / "f.txt").write_text("x")
        outside = (tmp_path / "out").resolve()
        outside.mkdir()
        (outside / "s.txt").write_text("x")
        (root / "a").symlink_to("b")
        (root / "b").symlink_to("a")
        (root / "toout").symlink_to(outside)
        return root

    def test_a_loop_then_a_link_out(self, root: Path) -> None:
        policy = FilesystemPolicy(allowed_roots=[root], allow_symlinks=True)
        with pytest.raises(PathValidationError) as caught:
            validate_path(str(root / "b" / ".." / "toout" / "s.txt"), policy)
        assert caught.value.violation_type == "resolution_failed"
        assert caught.value.message == "Path runs into a symlink loop"

    def test_a_loop_written_through_an_alias_of_the_root(self, root: Path) -> None:
        # as macOS writes /tmp for /private/tmp: the walk reads the alias before the loop
        alias = root.parent / "alias"
        alias.symlink_to(root)
        policy = FilesystemPolicy(allowed_roots=[root], allow_symlinks=True)
        with pytest.raises(PathValidationError) as caught:
            validate_path(str(alias / "a" / ".." / "d" / "f.txt"), policy)
        assert caught.value.violation_type == "resolution_failed"
        assert caught.value.message == "Path runs into a symlink loop"

    @pytest.mark.skipif(not hasattr(os, "lchmod"), reason="a link's own mode is read on macOS")
    @pytest.mark.parametrize(
        ("links", "violation", "message"),
        [
            (True, "resolution_failed", "Path could not be resolved: a component cannot be read"),
            (False, "symlink_detected", None),
        ],
    )
    def test_a_link_that_cannot_be_read(
        self, root: Path, links: bool, violation: str, message: str | None
    ) -> None:
        locked = root / "locked"
        locked.symlink_to("d")
        os.lchmod(locked, 0)
        try:
            policy = FilesystemPolicy(allowed_roots=[root], allow_symlinks=links)
            with pytest.raises(PathValidationError) as caught:
                validate_path(str(locked / "f.txt"), policy)
        finally:
            os.lchmod(locked, 0o755)
        assert caught.value.violation_type == violation
        if message is not None:
            assert caught.value.message == message


# ---- the links' places share one budget of short-name spellings ---------------------- #


def _chain(root: Path, shorts: int, links: int) -> Path:
    deep = root
    for _ in range(shorts):
        deep = deep / "git~1"
    deep.mkdir(parents=True, exist_ok=True)
    (deep / "f").write_text("x")
    for index in range(links):
        (deep / f"l{index}").symlink_to(f"l{index + 1}" if index < links - 1 else "f")
    (root / "s").symlink_to(os.path.relpath(deep / "l0", root))
    return root / "s"


_HOOKS = ["**/.git/hooks/*", "**/.ssh/**", "*.env", "**/.github/workflows/**"]


class TestALinkChainReadsABoundedNumberOfSpellings:
    def test_a_chain_in_a_directory_of_short_names(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = (tmp_path / "r").resolve()
        written = _chain(root, shorts=6, links=30)
        reads: list[str] = []
        real = filesystem._matches_deny_pattern_as_written

        def counted(path: Path, patterns: list[str]) -> str | None:
            reads.append(str(path))
            return real(path, patterns)

        monkeypatch.setattr(filesystem, "_matches_deny_pattern_as_written", counted)
        policy = FilesystemPolicy(allowed_roots=[root], allow_symlinks=True, deny_patterns=_HOOKS)
        with pytest.raises(PathValidationError) as caught:
            validate_path(str(written), policy)
        assert caught.value.details["pattern"] == filesystem.SHORT_NAME_LIMIT
        # the resolved path's own spellings, the shared budget and a few forms per place:
        # without the budget each of the 31 places read its 63 spellings in each form
        assert len(reads) <= 3 * filesystem._MAX_SHORT_FORMS + 2 * (
            filesystem._MAX_FOLLOWED_SHORT_FORMS
        )

    @pytest.mark.parametrize(("shorts", "links"), [(1, 30), (2, 18), (3, 5)])
    def test_a_short_chain_is_still_allowed(self, tmp_path: Path, shorts: int, links: int) -> None:
        root = (tmp_path / "r").resolve()
        written = _chain(root, shorts=shorts, links=links)
        policy = FilesystemPolicy(allowed_roots=[root], allow_symlinks=True, deny_patterns=_HOOKS)
        assert validate_path(str(written), policy).name == "f"


# ---- a component is compared once, with the answer every comparison gave ------------- #


def _every_component(path: Path, patterns: list[str]) -> str | None:
    """The comparison before 1.3.9, kept here to hold the new one to it."""
    for pattern in patterns:
        if fnmatch.fnmatch(str(path), pattern) or fnmatch.fnmatch(path.name, pattern):
            return pattern
        for part in path.parts:
            if fnmatch.fnmatch(part, pattern.replace("**/", "").replace("/**", "")):
                return pattern
    return None


_NAMES = st.sampled_from(
    [
        ".git",
        "hooks",
        ".ssh",
        "a",
        "A",
        "id_rsa",
        "id_rsa.pub",
        ".env",
        "x.env",
        "x.ENV",
        "secrets",
        "[x]",
        "*",
        "?",
        "git~1",
        ".github",
        "workflows",
        "config",
        "~",
        "",
    ]
)
_PATTERNS = st.sampled_from(
    [
        "**/.git/hooks/*",
        "**/.ssh/**",
        "*.env",
        "**/id_rsa*",
        "**/secrets/**",
        "**/[x]/**",
        "**/a",
        "a",
        "A",
        "**/?",
        "**/.github/workflows/**",
        "**/",
        "**",
        "*",
        "[x]",
        "**/[!a]/**",
        "**/.git/config",
        "/a/**",
        "**/~/**",
        "*/hooks",
    ]
)


class TestComponentsAreComparedOnce:
    @given(
        st.lists(_NAMES, min_size=1, max_size=8),
        st.lists(_PATTERNS, min_size=1, max_size=6),
        st.booleans(),
    )
    def test_the_answer_matches_a_comparison_of_every_component(
        self, names: list[str], patterns: list[str], absolute: bool
    ) -> None:
        path = Path(("/" if absolute else "") + "/".join(names))
        assert filesystem._pattern_met(path, patterns) == _every_component(path, patterns)


# ---- round two: what a door reads as a path is read where the host opens it ---------- #


class TestAnchoredKeysNeverMeet:
    @pytest.fixture
    def setup(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[DecisionEngine, Path]:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        (work / "a").mkdir()
        (work / "a" / "b.txt").write_text("x")
        monkeypatch.chdir(work)
        return engine, work

    @pytest.mark.parametrize("relative_first", [True, False])
    def test_two_keys_that_name_one_path_are_refused(
        self, setup: tuple[DecisionEngine, Path], relative_first: bool
    ) -> None:
        engine, work = setup
        relative, absolute = "a/b.txt", str(work / "a" / "b.txt")
        # the value outside the roots sits under the key that comes first, so a mapping
        # rebuilt key by key would drop it
        first, second = (relative, absolute) if relative_first else (absolute, relative)
        files = {first: "/etc/passwd", second: "x"}
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp({"files": files}, str(work)))
        assert answer.exit_code == 2

    def test_keys_that_name_different_paths_are_allowed(
        self, setup: tuple[DecisionEngine, Path]
    ) -> None:
        engine, work = setup
        files = {"a/b.txt": "x", "a/c.txt": "y"}
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp({"files": files}, str(work)))
        assert answer.exit_code == 0


class TestAPathLedByWhitespaceIsReadTrimmed:
    @pytest.fixture
    def setup(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[DecisionEngine, Path]:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        (work / ".ssh").mkdir()
        (work / ".ssh" / "config").write_text("Host x\n")
        (work / "lnk").symlink_to(work / ".ssh")
        monkeypatch.chdir(work)
        return engine, work

    @pytest.mark.parametrize("path", [" /etc/passwd", "\t/etc/passwd", "\n lnk/config"])
    def test_a_top_level_path(self, setup: tuple[DecisionEngine, Path], path: str) -> None:
        engine, work = setup
        answer = decide_hook(engine, HOSTS["claude-code"], _read(path, str(work)))
        assert answer.exit_code == 2

    @pytest.mark.parametrize("path", [" /etc/passwd", "\tlnk/config"])
    def test_a_nested_path(self, setup: tuple[DecisionEngine, Path], path: str) -> None:
        engine, work = setup
        answer = decide_hook(
            engine, HOSTS["claude-code"], _mcp({"opts": {"path": path}}, str(work))
        )
        assert answer.exit_code == 2

    def test_one_that_meets_nothing_is_allowed(self, setup: tuple[DecisionEngine, Path]) -> None:
        engine, work = setup
        answer = decide_hook(engine, HOSTS["claude-code"], _read(" docs/notes.md", str(work)))
        assert answer.exit_code == 0


class TestEveryRoleStepThreeReadsIsAnchored:
    def test_a_relative_file_uri_under_a_url_role(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        (work / ".ssh").mkdir()
        (work / ".ssh" / "config").write_text("Host x\n")
        (work / "lnk").symlink_to(work / ".ssh")
        (work / "elsewhere").mkdir()
        monkeypatch.chdir(work / "elsewhere")  # read from here, the URI names nothing denied
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "WebFetch",
            "tool_input": {"url": "file:lnk/config", "prompt": "p"},
            "cwd": str(work),
        }
        assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 2

    def test_a_web_url_under_a_url_role_is_allowed(self, tmp_path: Path) -> None:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "WebFetch",
            "tool_input": {"url": "https://example.com/docs/a.txt", "prompt": "p"},
            "cwd": str(work),
        }
        assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 0


class TestAnArgumentsOwnNameIsReadUnderTheWorkingDirectory:
    @pytest.fixture
    def setup(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[DecisionEngine, Path]:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        (work / ".ssh").mkdir()
        (work / ".ssh" / "config").write_text("Host x\n")
        (work / "lnk").symlink_to(work / ".ssh")
        (work / "elsewhere").mkdir()
        monkeypatch.chdir(work / "elsewhere")
        return engine, work

    def test_a_name_through_a_link_into_a_denied_directory(
        self, setup: tuple[DecisionEngine, Path]
    ) -> None:
        engine, work = setup
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp({"lnk/config": 1}, str(work)))
        assert answer.exit_code == 2

    def test_a_name_that_meets_nothing_is_allowed(self, setup: tuple[DecisionEngine, Path]) -> None:
        engine, work = setup
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp({"docs/a.md": 1}, str(work)))
        assert answer.exit_code == 0


# ---- a door hands every other gate the value the host sends ------------------------- #

_METADATA_URL = "http://169.254.169.254/x/../latest/meta-data/"


def _gated_door(tmp_path: Path, **policy: Any) -> tuple[DecisionEngine, Path]:
    from agent_airlock.network import EndpointPolicy

    work = (tmp_path / "work").resolve()
    work.mkdir()
    config = AirlockConfig(
        filesystem_policy=FilesystemPolicy(allowed_roots=[work], deny_patterns=["**/.ssh/**"]),
        endpoint_policies={
            "mcp__web__fetch": EndpointPolicy(allowed_endpoints=[], resolve_hostnames=False)
        },
    )
    engine = DecisionEngine(
        SecurityPolicy(allowed_tools=["*"], **policy), config=config, state_dir=tmp_path / "state"
    )
    return engine, work


def _fetch(arguments: dict[str, Any], cwd: str) -> dict[str, Any]:
    return {**_mcp(arguments, cwd), "tool_name": "mcp__web__fetch"}


class TestOtherGatesReadTheValueAsSent:
    @pytest.mark.parametrize(
        "arguments",
        [
            {"req": {"target": _METADATA_URL}},
            {"targets": [[_METADATA_URL]]},
            {"source": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
        ],
    )
    def test_a_url_reaches_the_endpoint_policy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arguments: dict[str, Any]
    ) -> None:
        engine, work = _gated_door(tmp_path)
        monkeypatch.chdir(work)
        answer = decide_hook(engine, HOSTS["claude-code"], _fetch(arguments, str(work)))
        assert answer.exit_code == 2

    @pytest.mark.parametrize(
        "arguments",
        [
            {"req": {"target": "http://10.0.0.5/a/../admin"}},
            {"source": "http://169.254.169.254/latest/meta-data/"},
        ],
    )
    def test_a_url_reaches_a_bound_ssrf_guard(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arguments: dict[str, Any]
    ) -> None:
        from agent_airlock.ssrf_egress_guard import SSRFEgressGuard

        guard = SSRFEgressGuard(resolver=lambda _host: ["93.184.216.34"])
        engine, work = _gated_door(tmp_path, guards=[guard])
        monkeypatch.chdir(work)
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp(arguments, str(work)))
        assert answer.exit_code == 2

    def test_an_option_reaches_the_sink_guard(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.tool_arg_sink_guard import ToolArgSinkGuard

        sink = ToolArgSinkGuard(option_args=frozenset({"refs"}))
        engine, work = _gated_door(tmp_path, tool_arg_sink_guard=sink)
        monkeypatch.chdir(work)
        arguments = {"refs": {"b": "--output=../x"}}
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp(arguments, str(work)))
        assert answer.exit_code == 2

    def test_a_url_in_a_path_is_still_read_as_a_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        (work / ".ssh").mkdir()
        (work / ".ssh" / "config").write_text("Host x\n")
        (work / "lnk:").symlink_to(work / ".ssh")
        (work / "elsewhere").mkdir()
        monkeypatch.chdir(work / "elsewhere")
        # a scheme-led relative path: other gates read it as written, the door reads it
        # where the host opens it
        arguments = {"opts": {"path": "lnk:/config"}}
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp(arguments, str(work)))
        assert answer.exit_code == 2

    def test_a_web_url_with_no_path_reading_is_allowed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine, work = _door(tmp_path, ["**/.ssh/**"])
        monkeypatch.chdir(work)
        arguments = {"req": {"target": "https://example.com/docs/a.txt"}}
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp(arguments, str(work)))
        assert answer.exit_code == 0


# ---- many patterns are asked at once, with the answer each pattern gives ------------- #


def _as_written_reference(path: Path, patterns: list[str]) -> str | None:
    """``_matches_deny_pattern_as_written`` pattern by pattern, as 1.3.8 read it."""
    matched = _every_component(path, patterns)
    if matched is not None:
        return matched
    folded_text = str(path).casefold()
    upcased = folded_text.replace("\u0131", "i") if "\u0131" in folded_text else None
    for pattern in patterns:
        if not filesystem._reads_whatever_the_case(pattern):
            continue
        if _every_component(Path(folded_text), [pattern.casefold()]) is not None:
            return pattern
        if upcased is not None and (
            _every_component(Path(upcased), [filesystem._upcase_fold(pattern)]) is not None
        ):
            return pattern
    return None


_MANY = 8  # filesystem._UNION_FROM: a list this long is asked at once
_CASED_NAMES = st.sampled_from([".GIT", ".g\u0131t", "X.ENV", "Id_Rsa", ".SSH", "Hooks"])


class TestManyPatternsAreAskedAtOnce:
    @given(
        st.lists(_NAMES, min_size=1, max_size=8),
        st.lists(_PATTERNS, min_size=_MANY, max_size=24),
        st.booleans(),
    )
    def test_the_answer_matches_a_comparison_of_every_pattern(
        self, names: list[str], patterns: list[str], absolute: bool
    ) -> None:
        assert filesystem._UNION_FROM <= _MANY
        path = Path(("/" if absolute else "") + "/".join(names))
        assert filesystem._pattern_met(path, patterns) == _every_component(path, patterns)

    @given(
        st.lists(st.one_of(_NAMES, _CASED_NAMES), min_size=1, max_size=6),
        st.lists(
            st.one_of(_PATTERNS, st.sampled_from(["**/.git/**", "*.env", "**/.ssh/**"])),
            min_size=_MANY,
            max_size=24,
        ),
    )
    def test_a_case_folded_reading_matches_each_pattern(
        self, names: list[str], patterns: list[str]
    ) -> None:
        path = Path("/" + "/".join(names))
        assert filesystem._matches_deny_pattern_as_written(path, patterns) == (
            _as_written_reference(path, patterns)
        )

    def test_a_link_chain_costs_no_pattern_by_pattern_reading(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = (tmp_path / "r").resolve()
        written = _chain(root, shorts=0, links=30)
        patterns = [f"**/.cfg{index}/**" for index in range(64)] + _HOOKS
        calls = [0]
        real = fnmatch.fnmatch

        def counted(name: str, pattern: str) -> bool:
            calls[0] += 1
            return real(name, pattern)

        monkeypatch.setattr(filesystem.fnmatch, "fnmatch", counted)
        policy = FilesystemPolicy(allowed_roots=[root], allow_symlinks=True, deny_patterns=patterns)
        assert validate_path(str(written), policy).name == "f"
        # pattern by pattern, each of the 31 places read every pattern twice or more
        assert calls[0] < len(patterns)

    def test_a_denied_place_still_names_its_pattern(self, tmp_path: Path) -> None:
        root = (tmp_path / "r").resolve()
        (root / ".ssh").mkdir(parents=True)
        (root / "f").write_text("x")
        (root / ".ssh" / "out").symlink_to(root / "f")
        patterns = [f"**/.cfg{index}/**" for index in range(64)] + _HOOKS
        policy = FilesystemPolicy(allowed_roots=[root], allow_symlinks=True, deny_patterns=patterns)
        with pytest.raises(PathValidationError) as caught:
            validate_path(str(root / ".ssh" / "out"), policy)
        assert caught.value.details["pattern"] == "**/.ssh/**"
