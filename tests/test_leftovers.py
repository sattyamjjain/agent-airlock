"""A run's temporary folders are left removable: ``tests/_leftovers.py`` and its hook."""

from __future__ import annotations

import os
import socket
import stat
import sys
import tomllib
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests import conftest
from tests._leftovers import LONG_PATH, make_removable

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file types and modes")


def _deep(root: Path) -> list[str]:
    """Folders of 200-character names under ``root`` until the path passes ``LONG_PATH``
    by 300, made through a descriptor as the path tests do; a file at the bottom."""
    names: list[str] = []
    fd = os.open(root, os.O_RDONLY)
    try:
        while len(str(root.joinpath(*names))) < LONG_PATH + 300:
            names.append(f"{len(names):03d}" + "d" * 197)
            os.mkdir(names[-1], dir_fd=fd)
            inner = os.open(names[-1], os.O_RDONLY, dir_fd=fd)
            os.close(fd)
            fd = inner
        os.close(os.open("bottom.txt", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fd))
    finally:
        os.close(fd)
    return names


def _everything(root: Path) -> list[tuple[str, int]]:
    return [
        (os.path.join(directory, name), os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)
        for directory, folders, files, fd in os.fwalk(root, follow_symlinks=False)
        for name in folders + files
    ]


@pytest.fixture
def tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    root = tmp_path / "root"
    (root / "sub").mkdir(parents=True)
    os.mkfifo(root / "pipe")
    monkeypatch.chdir(root / "sub")  # a socket path is short: bind a relative name
    with socket.socket(socket.AF_UNIX) as server:
        server.bind("s.sock")
    (root / "locked").mkdir()
    (root / "locked" / "keep.txt").write_text("k")
    os.chmod(root / "locked", 0)
    outside = tmp_path / "outside"
    outside.mkdir()
    os.mkfifo(outside / "theirs")
    (root / "link").symlink_to(outside)
    (root / "file.txt").write_text("f")
    (root / "file-link").symlink_to(root / "file.txt")
    # U+0390 is two UTF-8 bytes and three units decomposed: a name every system takes
    # (254 bytes) that is past the Finder's 255 units.
    accented = root / ("\u0390" * 127)
    accented.mkdir()
    (accented / ("\u0390" * 125 + ".txt")).write_text("kept")
    (root / "a\rb").write_text("cr")
    deep = _deep(root)
    yield SimpleNamespace(root=root, outside=outside, deep=deep)
    os.chmod(root / "locked", 0o700)
    (outside / "theirs").unlink(missing_ok=True)


def _units(name: str) -> int:
    return len(unicodedata.normalize("NFD", name).encode("utf-16-le")) // 2


class TestMakeRemovable:
    def test_a_name_the_finder_cannot_move_is_renamed_and_kept(self, tree: SimpleNamespace) -> None:
        make_removable(tree.root)
        names = [os.path.basename(p) for p, _ in _everything(tree.root)]
        assert max(_units(n) for n in names) <= 255
        assert not [n for n in names if any(ord(c) < 32 for c in n)]
        texts = {Path(p).read_text() for p, mode in _everything(tree.root) if stat.S_ISREG(mode)}
        assert {"kept", "cr"} <= texts

    def test_no_pipe_socket_or_long_path_is_left(self, tree: SimpleNamespace) -> None:
        make_removable(tree.root)
        left = _everything(tree.root)
        assert not [p for p, mode in left if stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)]
        assert max(len(p) for p, _ in left) < LONG_PATH

    def test_a_locked_folder_opens_and_keeps_its_file(self, tree: SimpleNamespace) -> None:
        make_removable(tree.root)
        assert stat.S_IMODE((tree.root / "locked").stat().st_mode) & stat.S_IRWXU == stat.S_IRWXU
        assert (tree.root / "locked" / "keep.txt").read_text() == "k"

    def test_regular_files_and_links_stay_and_no_link_is_followed(
        self, tree: SimpleNamespace
    ) -> None:
        make_removable(tree.root)
        assert (tree.root / "file.txt").read_text() == "f"
        assert (tree.root / "link").is_symlink()
        assert (tree.root / "file-link").is_symlink()
        assert stat.S_ISFIFO((tree.outside / "theirs").lstat().st_mode)

    def test_the_short_part_of_a_deep_folder_stays(self, tree: SimpleNamespace) -> None:
        make_removable(tree.root)
        assert (tree.root / tree.deep[0]).is_dir()

    def test_a_walk_by_path_then_meets_no_error(self, tree: SimpleNamespace) -> None:
        # The Finder works by path: a locked folder or a path past the limit stops it, as it
        # stops os.walk, which reports both through onerror.
        before: list[OSError] = []
        for _ in os.walk(tree.root, onerror=before.append):
            pass
        assert before  # the tree as the tests leave it does stop a walk by path
        make_removable(tree.root)
        after: list[OSError] = []
        for _ in os.walk(tree.root, onerror=after.append):
            pass
        assert after == []

    def test_a_missing_folder_or_a_file_is_left_alone(self, tmp_path: Path) -> None:
        make_removable(tmp_path / "absent")
        (tmp_path / "f").write_text("x")
        make_removable(tmp_path / "f")
        assert (tmp_path / "f").read_text() == "x"


class TestTheRunSetsItUp:
    def test_the_session_end_sweeps_the_base_folder(self, tmp_path: Path) -> None:
        base = tmp_path / "base"
        base.mkdir()
        os.mkfifo(base / "pipe")
        factory = SimpleNamespace(_basetemp=base)
        conftest.pytest_sessionfinish(
            SimpleNamespace(config=SimpleNamespace(_tmp_path_factory=factory))
        )
        assert not os.path.lexists(base / "pipe")

    def test_it_runs_before_pytest_removes_the_base_folder(self) -> None:
        assert conftest.pytest_sessionfinish.pytest_impl["tryfirst"] is True

    def test_a_passed_tests_folder_is_not_kept(self) -> None:
        root = Path(__file__).resolve().parents[1]
        options = tomllib.loads((root / "pyproject.toml").read_text())["tool"]["pytest"]
        assert options["ini_options"]["tmp_path_retention_policy"] == "failed"
