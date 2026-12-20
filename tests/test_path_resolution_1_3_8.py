"""Path checks that resolve a path read all of it, on every Python (1.3.8).

``os.path.realpath`` leaves a symlink loop unresolved without a word, and from Python 3.13
``Path.resolve`` does too: what such a path names was never read. And ``realpath``
rebuilds the path at each component, so a path past ``PATH_MAX`` cost time that grew with
the square of its length once ``max_path_depth`` was raised.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agent_airlock import filesystem
from agent_airlock.filesystem import (
    FilesystemPolicy,
    PathValidationError,
    _resolution_limit,
    validate_path,
)
from agent_airlock.safe_types import SafePathValidationError, SafePathValidator

LOOPED = ["loop", "loop/x", "a1", "a1/x"]
#: Past a loop ``realpath`` reads the rest by its text; SafePath refuses ``..`` before that.
THROUGH_A_LOOP = ["a1/../d/f.txt", "loop/../d/f.txt"]


def _tree(tmp_path: Path) -> Path:
    root = tmp_path.resolve()
    (root / "loop").symlink_to("loop")
    (root / "a1").symlink_to("a2")
    (root / "a2").symlink_to("a1")
    (root / "d").mkdir()
    (root / "d" / "f.txt").write_text("x")
    (root / "lnk").symlink_to("d")
    return root


class TestALoopIsUnread:
    @pytest.mark.parametrize("value", LOOPED + THROUGH_A_LOOP)
    @pytest.mark.parametrize("depth", [20, 1_000_000])
    def test_validate_path_with_links_allowed(self, tmp_path: Path, value: str, depth: int) -> None:
        root = _tree(tmp_path)
        policy = FilesystemPolicy(allowed_roots=[root], allow_symlinks=True, max_path_depth=depth)
        with pytest.raises(PathValidationError) as refused:
            validate_path(f"{root}/{value}", policy)
        assert refused.value.violation_type == "resolution_failed"

    @pytest.mark.parametrize("value", LOOPED)
    @pytest.mark.parametrize("patterns", [None, []])
    def test_a_rooted_safe_path(
        self, tmp_path: Path, value: str, patterns: list[str] | None
    ) -> None:
        root = _tree(tmp_path)
        with pytest.raises(SafePathValidationError) as refused:
            SafePathValidator(root_dir=root, deny_patterns=patterns)(value)
        assert str(refused.value).startswith("Path resolution failed")
        assert str(root) not in str(refused.value)

    @pytest.mark.parametrize("value", LOOPED)
    def test_an_unrooted_safe_path_that_resolves(
        self, tmp_path: Path, value: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _tree(tmp_path)
        monkeypatch.chdir(root)
        with pytest.raises(SafePathValidationError) as refused:
            SafePathValidator()(value)
        assert str(refused.value).startswith("Path resolution failed")

    def test_an_ordinary_link_still_resolves(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _tree(tmp_path)
        policy = FilesystemPolicy(allowed_roots=[root], allow_symlinks=True)
        assert validate_path(f"{root}/lnk/f.txt", policy) == root / "d" / "f.txt"
        assert validate_path(f"{root}/missing/x", policy) == root / "missing" / "x"
        SafePathValidator(root_dir=root)("lnk/f.txt")
        monkeypatch.chdir(root)
        SafePathValidator()("lnk/f.txt")

    def test_with_links_refused_the_reason_is_the_link(self, tmp_path: Path) -> None:
        root = _tree(tmp_path)
        with pytest.raises(PathValidationError) as refused:
            validate_path(f"{root}/loop", FilesystemPolicy(allowed_roots=[root]))
        assert refused.value.violation_type == "symlink_detected"


class TestAPathTooLongToResolve:
    @pytest.mark.parametrize("unit", ["x/", "\u00e9/", "a/../", "n" * 200 + "/"])
    def test_refused_before_it_resolves(
        self, tmp_path: Path, unit: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        policy = FilesystemPolicy(
            allowed_roots=[root], allow_symlinks=True, max_path_depth=1_000_000
        )
        text = f"{root}/" + unit * (_resolution_limit() // len(unit.encode()) + 1)

        def resolved(path: object) -> str:
            raise AssertionError("resolved a path too long to resolve")

        monkeypatch.setattr(filesystem.os.path, "realpath", resolved)
        with pytest.raises(PathValidationError) as refused:
            validate_path(text, policy)
        assert refused.value.violation_type == "resolution_failed"
        assert refused.value.details["error"] == "too long to resolve"

    def test_a_path_under_the_limit_still_resolves(self, tmp_path: Path) -> None:
        root = tmp_path.resolve()
        policy = FilesystemPolicy(allowed_roots=[root], max_path_depth=1_000_000)
        units = (_resolution_limit() - len(os.fsencode(str(root))) - 8) // 2
        assert validate_path(f"{root}/" + "x/" * units, policy) == root.joinpath(*["x"] * units)

    def test_the_default_depth_still_refuses_first(self, tmp_path: Path) -> None:
        root = tmp_path.resolve()
        with pytest.raises(PathValidationError) as refused:
            validate_path(f"{root}/" + "x/" * 5000, FilesystemPolicy(allowed_roots=[root]))
        assert refused.value.violation_type == "max_depth_exceeded"
