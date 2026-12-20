"""1.3.9: inputs a check could not read are refused with that check's own reason."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.egress_volume_guard import EgressVolumeGuard
from agent_airlock.filesystem import FilesystemPolicy, PathValidationError, validate_path
from agent_airlock.guards import GuardCall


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
