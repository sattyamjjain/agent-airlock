"""Path checks read a path the way ``open`` reads it, link by link (1.3.8).

``validate_path`` and ``SafePath`` resolve each path with one walk of their own
(``filesystem._resolve_strictly``), the same on every Python: each component read with
``lstat``, each link read and followed, and a loop, a link past ``PATH_MAX`` or a component
that cannot be read refused rather than read as plain text. A refusal names neither the
path nor the root.
"""

from __future__ import annotations

import errno
import os
import shutil
import stat
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.filesystem import (
    DESCRIPTOR_FILE,
    FilesystemPolicy,
    PathValidationError,
    _resolution_limit,
    _resolve_strictly,
    _Unresolvable,
    validate_path,
)
from agent_airlock.safe_types import SafePathValidationError, SafePathValidator

POSIX = pytest.mark.skipif(os.name == "nt", reason="POSIX symlink semantics")
MACOS = pytest.mark.skipif(sys.platform != "darwin", reason="a macOS behaviour")


def _refusal(call: object) -> Exception:
    """The refusal ``call()`` raises; fails the test when it admits or raises otherwise."""
    try:
        result = call()  # type: ignore[operator]
    except (PathValidationError, SafePathValidationError) as refused:
        return refused
    pytest.fail(f"admitted: {result!r}")


def _quotes(refused: Exception, text: str) -> bool:
    """Whether the refusal's message or details quote ``text``."""
    details = getattr(refused, "details", None) or {}
    return text in str(refused) or any(text in str(value) for value in details.values())


def _links_allowed(root: Path, *, bind: bool = False) -> FilesystemPolicy:
    return FilesystemPolicy(
        allowed_roots=[root],
        allow_symlinks=True,
        deny_patterns=["**/.ssh/**"],
        bind_resolved_paths=bind,
    )


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """``root`` with a loop, an outside directory and a ``.ssh`` directory beside it."""
    base = tmp_path.resolve()
    root = base / "root"
    (root / "d").mkdir(parents=True)
    (root / "d" / "f.txt").write_text("x")
    (root / ".ssh").mkdir()
    (root / ".ssh" / "config").write_text("SSH")
    (base / "outside").mkdir()
    (base / "outside" / "notes.txt").write_text("OUTSIDE")
    (root / "loop").symlink_to("loop")
    (root / "od").symlink_to("../outside")
    (root / "b").symlink_to(".ssh")
    return root


@POSIX
class TestALinkAfterALoop:
    """A link the path reaches past a loop and ``..`` is read, never passed as text."""

    @pytest.fixture
    def through(self, tree: Path) -> Path:
        (tree / "thruout").symlink_to("loop/../od")
        (tree / "thru").symlink_to("loop/../b")
        return tree

    @pytest.mark.parametrize("value", ["thruout/notes.txt", "thru/config"])
    def test_a_rooted_safe_path(self, through: Path, value: str) -> None:
        refused = _refusal(lambda: SafePathValidator(root_dir=through)(Path(value)))
        assert not _quotes(refused, str(through))

    @pytest.mark.parametrize(
        "value", ["missing/../thruout/notes.txt", "missing/../thru/config", "thruout/notes.txt"]
    )
    def test_validate_path_bound_to_its_resolution(
        self, through: Path, value: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(through)
        # refused, never bound: which check refuses first depends on what realpath's text
        # shows the earlier checks, which differs between 3.12 and 3.13
        policy = _links_allowed(through, bind=True)
        _refusal(lambda: validate_path(value, policy))

    def test_a_link_that_closes_its_own_loop(
        self, tree: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tree / "selfdd").symlink_to("selfdd/..")
        monkeypatch.chdir(tree)
        for value in ("selfdd/d/f.txt", "selfdd/b/config"):
            _refusal(lambda value=value: SafePathValidator(root_dir=tree)(Path(value)))
            _refusal(lambda value=value: SafePathValidator()(Path(value)))
            _refusal(lambda value=value: validate_path(value, _links_allowed(tree)))


@POSIX
class TestManyLinks:
    """A chain of links is followed only as far as the kernel follows one."""

    @staticmethod
    def _chain(root: Path, length: int) -> str:
        for index in range(length):
            (root / f"l{index}").symlink_to(f"l{index + 1}" if index + 1 < length else "d")
        return "l0/f.txt"

    def test_a_long_chain_is_refused_in_words(
        self, tree: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 3.12's realpath recursed once per link and raised RecursionError out of the check
        value = self._chain(tree, 1_100)
        monkeypatch.chdir(tree)
        refused = _refusal(lambda: validate_path(value, _links_allowed(tree)))
        assert refused.violation_type == "resolution_failed"  # type: ignore[attr-defined]
        _refusal(lambda: SafePathValidator(root_dir=tree)(Path(value)))
        _refusal(lambda: SafePathValidator()(Path(value)))

    def test_forty_one_links(self, tree: Path) -> None:
        self._chain(tree, 41)
        with pytest.raises(_Unresolvable) as caught:
            _resolve_strictly(str(tree / "l0" / "f.txt"))
        assert caught.value.kind == "loop"

    def test_a_short_chain_resolves(self, tree: Path) -> None:
        self._chain(tree, 5)
        assert _resolve_strictly(str(tree / "l0" / "f.txt")) == str(tree / "d" / "f.txt")


def _deep_link(root: Path, outside: Path, name: str = "L" * 60) -> Path:
    """``root/a``, a link whose target walks to a link ``name`` sitting at an absolute
    position past ``PATH_MAX``, then ``..`` to ``outside/config``: the path as written and
    what ``realpath`` gave stay under the limit, so only the link itself was out of reach."""
    limit = _resolution_limit()
    prefix = len(str(root)) + 1
    parts: list[str] = []
    # the directory's absolute length: under the limit, past it with the name, and short
    # enough below the root for the link target to stay under it
    goal = limit - len(os.fsencode(name)) + 10
    while prefix + len("/".join(parts)) < goal - 210:
        parts.append(f"{len(parts):03d}" + "x" * 197)
    last = goal - prefix - len("/".join(parts)) - (1 if parts else 0)
    parts.append("y" * last)
    directory = root.joinpath(*parts)
    os.makedirs(directory)
    assert len(str(directory)) < limit <= len(str(directory)) + 1 + len(os.fsencode(name))
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.symlink(outside / "sub", name, dir_fd=descriptor)
    except OSError as exc:
        if exc.errno != errno.ENAMETOOLONG:
            raise
        pytest.skip("the file system takes no such name")
    finally:
        os.close(descriptor)
    link = root / "a"
    link.symlink_to("/".join([*parts, name, "..", "config"]))
    return link


@POSIX
class TestALinkPastTheLimit:
    """A link whose own absolute position is past ``PATH_MAX`` is refused, not read as a
    name ``..`` then removes. The link's name is ASCII, or 255 two-byte characters: 510
    bytes, past ``NAME_MAX`` in bytes, yet a name APFS takes, since it counts UTF-16 units
    (review round 2: a name longer than ``NAME_MAX`` in bytes was kept as text)."""

    @pytest.fixture(params=["L" * 60, "\u00e9" * 255], ids=["ascii", "two_byte"])
    def deep(self, tmp_path: Path, request: pytest.FixtureRequest) -> Iterator[Path]:
        base = tmp_path.resolve()
        outside = base / "outside" / ".ssh"
        (outside / "sub").mkdir(parents=True)
        (outside / "config").write_text("OUTSIDE_SSH")
        root = base / "root"
        root.mkdir()
        try:
            link = _deep_link(root, outside, request.param)
            try:
                with open(link) as opened:
                    assert opened.read() == "OUTSIDE_SSH"
            except OSError as exc:  # pragma: no cover - a kernel that does not follow it
                pytest.skip(f"the kernel does not open it: {errno.errorcode.get(exc.errno or 0)}")
            yield link
        finally:
            # A failed test keeps its tmp_path; this tree is past the path limit and its
            # two_byte link is past the Finder's name limit, so it goes either way.
            shutil.rmtree(root, ignore_errors=True)

    def test_validate_path(self, deep: Path) -> None:
        root = deep.parent
        for allow in (True, False):
            policy = FilesystemPolicy(
                allowed_roots=[root],
                allow_symlinks=allow,
                deny_patterns=["**/.ssh/**"],
                max_path_depth=10_000,
            )
            _refusal(lambda policy=policy: validate_path(str(deep), policy))

    def test_safe_path(self, deep: Path) -> None:
        _refusal(lambda: SafePathValidator()(deep))
        _refusal(lambda: SafePathValidator(root_dir=deep.parent)(Path("a")))

    def test_written_relative_to_the_working_directory(
        self, deep: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(deep.parent)
        policy = FilesystemPolicy(
            deny_patterns=["**/.ssh/**"], allow_symlinks=True, max_path_depth=10_000
        )
        _refusal(lambda: validate_path("a", policy))
        _refusal(lambda: SafePathValidator(deny_patterns=["**/.ssh/**"])("a"))

    def test_a_name_too_long_for_any_file_is_kept(self) -> None:
        value = "x" + "y" * 5000
        assert SafePathValidator()(value) == Path(value)


@POSIX
class TestARelativePathReadWithItsDirectory:
    """An unrooted relative path that no link changes meets the deny patterns through the
    directories the working directory adds, as a rooted path meets them through its root
    (review round 2): ``.ssh/config`` written in the directory that holds ``.ssh``."""

    def test_refused(self, tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tree)
        refused = _refusal(lambda: SafePathValidator(deny_patterns=["**/.ssh/**"])(".ssh/config"))
        assert not _quotes(refused, str(tree))

    def test_inside_the_denied_directory(self, tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tree / ".ssh")
        _refusal(lambda: SafePathValidator(deny_patterns=["**/.ssh/**"])("config"))
        _refusal(lambda: SafePathValidator()("config"))

    def test_other_files_are_admitted(self, tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tree)
        validator = SafePathValidator(deny_patterns=["**/.ssh/**"])
        assert validator("d/f.txt") == Path("d/f.txt")
        assert validator("./d/f.txt") == Path("./d/f.txt")


@POSIX
class TestAComponentThatCannotBeRead:
    """A link ``readlink`` cannot read, or a directory without search permission, is
    refused; the refusal quotes nothing the operating system said."""

    @pytest.fixture
    def locked(self, tree: Path) -> Iterator[Path]:
        if os.geteuid() == 0:
            pytest.skip("root reads every directory")
        (tree / "locked").mkdir()
        (tree / "locked" / "l").symlink_to("../../outside")
        os.chmod(tree / "locked", stat.S_IRUSR | stat.S_IWUSR)
        try:
            yield tree
        finally:
            os.chmod(tree / "locked", stat.S_IRWXU)

    def test_a_directory_without_search_permission(self, locked: Path) -> None:
        value = str(locked / "locked" / "l" / "notes.txt")
        refused = _refusal(lambda: validate_path(value, _links_allowed(locked)))
        assert refused.violation_type == "resolution_failed"  # type: ignore[attr-defined]
        assert not _quotes(refused, str(locked))
        refused = _refusal(lambda: SafePathValidator(root_dir=locked)(Path("locked/l/notes.txt")))
        assert not _quotes(refused, str(locked))

    @MACOS
    def test_a_link_with_no_permissions(self, tree: Path) -> None:
        if os.geteuid() == 0 or not hasattr(os, "lchmod"):
            pytest.skip("needs lchmod and a user readlink refuses")
        link = tree / "lnk"
        link.symlink_to(tree.parent / "outside")
        os.lchmod(link, 0)
        with open(link / "notes.txt") as opened:  # macOS follows it
            assert opened.read() == "OUTSIDE"
        value = str(link / "notes.txt")
        refused = _refusal(lambda: validate_path(value, _links_allowed(tree)))
        assert not _quotes(refused, str(tree))
        refused = _refusal(lambda: SafePathValidator(root_dir=tree)(Path("lnk/notes.txt")))
        assert not _quotes(refused, str(tree))


class TestDescriptorPaths:
    """A path that opens a file by a descriptor is refused whenever a deny pattern is set."""

    @pytest.mark.parametrize(
        "value",
        [
            "/dev/fd/0",
            "/dev/fd/3",
            "/dev/stdin",
            "/dev/./fd/1",
            "//DEV/STDERR",
            "/proc/self/fd/3",
            "/proc/1/task/1/fd/0",
            "/proc/self/map_files/0-1",
            "/proc/./1/./task/./1/./fd/0",
            "//proc//SELF//FD",
        ],
    )
    def test_refused_with_a_deny_pattern(self, value: str) -> None:
        policy = FilesystemPolicy(deny_patterns=["x"], allow_symlinks=True)
        refused = _refusal(lambda: validate_path(value, policy))
        assert refused.details["pattern"] == DESCRIPTOR_FILE  # type: ignore[attr-defined]
        _refusal(lambda: SafePathValidator()(value))

    def test_not_without_one(self) -> None:
        # Linux's /dev/fd is a link, so links are allowed for the path to be read at all
        assert validate_path("/dev/fd/0", FilesystemPolicy(allow_symlinks=True)) is not None

    @pytest.mark.parametrize(
        "value", ["/dev/null", "/dev/fdx", "/srv/dev/fd/1", "/proc/self/status"]
    )
    def test_other_paths_are_not_read_so(self, value: str) -> None:
        validate_path(value, FilesystemPolicy(deny_patterns=["x"], allow_symlinks=True))

    @pytest.mark.timing
    def test_read_in_linear_time(self) -> None:
        """Runs of ``./`` between the parts (review round 2: the pattern backtracked, so a
        2 KB value took seconds and a 4 KB one most of a minute)."""
        value = "/\\proc\\" + ".\\" * 500 + "\\task\\" + ".\\" * 500 + "\\x"
        start = time.perf_counter()
        SafePathValidator(deny_patterns=["*.pem"])(value)
        assert time.perf_counter() - start < 1.0


LINUX = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc")


class TestADescriptorMetOnTheWay:
    """A link to ``/proc/self/fd/<n>`` (or Linux's ``/dev/fd``) resolves to the text the
    kernel gives the descriptor (``/home/u/.env (deleted)``), not the file ``open``
    reaches: every link the walk reads is read as a descriptor path too (review round 3)."""

    def test_the_walk_records_each_link_it_reads(self, tmp_path: Path) -> None:
        base = tmp_path.resolve()
        (base / "c").write_text("x")
        (base / "b").symlink_to("c")
        (base / "a").symlink_to("b")
        followed: list[str] = []
        assert _resolve_strictly(str(base / "a"), followed) == str(base / "c")
        assert followed == [str(base / "a"), str(base / "b")]

    @pytest.fixture
    def simulated(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        """Linux's ``/proc`` and ``/dev/fd`` links, for ``lstat`` and ``readlink`` only."""
        link = stat.S_IFLNK | 0o777
        directory = stat.S_IFDIR | 0o755
        modes = {
            "/proc": directory,
            "/proc/self": link,
            "/proc/4242": directory,
            "/proc/4242/fd": directory,
            "/proc/4242/fd/3": link,
            "/dev": directory,
            "/dev/fd": link,
            "/home": directory,
            "/home/u": directory,
        }
        targets = {
            "/proc/self": "4242",
            "/proc/4242/fd/3": "/home/u/.env (deleted)",
            "/dev/fd": "/proc/self/fd",
        }
        real_lstat, real_readlink = os.lstat, os.readlink

        def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            text = os.fsdecode(path)
            if text in modes:
                return os.stat_result((modes[text], 0, 0, 1, 0, 0, 0, 0, 0, 0))
            if text.startswith(("/proc/", "/home/", "/dev/fd/")):
                raise FileNotFoundError(errno.ENOENT, "simulated", text)
            return real_lstat(path, *args, **kwargs)

        def readlink(path: Any, *args: Any, **kwargs: Any) -> str:
            text = os.fsdecode(path)
            return targets[text] if text in targets else real_readlink(path, *args, **kwargs)

        base = tmp_path.resolve()
        (base / "fd3").symlink_to("/proc/self/fd/3")
        (base / "devfd3").symlink_to("/dev/fd/3")
        monkeypatch.setattr(os, "lstat", lstat)
        monkeypatch.setattr(os, "readlink", readlink)
        monkeypatch.chdir(base)
        return base

    @POSIX
    @pytest.mark.parametrize("value", ["fd3", "devfd3", "/dev/../proc/self/fd/3"])
    def test_refused_with_a_deny_pattern(self, simulated: Path, value: str) -> None:
        policy = FilesystemPolicy(deny_patterns=["**/.env"], allow_symlinks=True)
        refused = _refusal(lambda: validate_path(value, policy))
        assert refused.details["pattern"] == DESCRIPTOR_FILE  # type: ignore[attr-defined]
        _refusal(lambda: SafePathValidator(deny_patterns=["**/.env"])(value))

    @LINUX
    def test_a_link_to_a_real_descriptor(self, tmp_path: Path) -> None:
        base = tmp_path.resolve()
        secret = base / "secret.env"
        secret.write_text("SECRET")
        with open(secret) as held:
            (base / "fd").symlink_to(f"/proc/self/fd/{held.fileno()}")
            secret.unlink()  # the kernel still opens it; its link text says "(deleted)"
            policy = FilesystemPolicy(deny_patterns=["*.env"], allow_symlinks=True)
            _refusal(lambda: validate_path(str(base / "fd"), policy))
            _refusal(lambda: SafePathValidator(deny_patterns=["*.env"])(base / "fd"))
            _refusal(lambda: SafePathValidator(root_dir=base)(Path("fd")))


@MACOS
class TestKernelPrefixThenParent:
    """``/.resolve/<N>/..`` starts again at the root; the check refuses it rather than
    reading ``..`` as removing the number."""

    @pytest.mark.parametrize(
        "value", ["/.resolve/0/../etc/passwd", "/.resolve/16/../private/etc/passwd"]
    )
    def test_refused(self, value: str) -> None:
        if not os.path.isdir("/.resolve"):
            pytest.skip("no /.resolve on this macOS")
        policy = FilesystemPolicy(deny_patterns=["/etc/*", "/private/etc/*"], allow_symlinks=True)
        _refusal(lambda: validate_path(value, policy))


@POSIX
class TestTheRootStaysOut:
    def test_an_escape(self, tree: Path) -> None:
        refused = _refusal(lambda: SafePathValidator(root_dir=tree)(Path("od/notes.txt")))
        assert not _quotes(refused, str(tree))
        assert "od/notes.txt" not in str(refused)


@POSIX
class TestOrdinaryTreesResolveAsBefore:
    """On a tree with no loop and nothing unreadable, the walk gives ``realpath``'s answer."""

    @pytest.fixture
    def ordinary(self, tmp_path: Path) -> Path:
        root = tmp_path.resolve()
        (root / "a" / "b" / "c").mkdir(parents=True)
        (root / "a" / "b" / "c" / "f.txt").write_text("x")
        (root / "rel").symlink_to("a/b")
        (root / "abs").symlink_to(root / "a" / "b" / "c")
        (root / "a" / "up").symlink_to("..")
        (root / "a" / "b" / "chain").symlink_to("../../rel/c")
        (root / "dangling").symlink_to("nowhere/x")
        return root

    @pytest.mark.parametrize(
        "value",
        [
            "a/b/c/f.txt",
            "rel/c/f.txt",
            "abs/f.txt",
            "abs/../c/f.txt",
            "a/up/a/b",
            "a/b/chain/f.txt",
            "a/b/chain/../../up",
            "missing/x/../y",
            "missing/../a/./b//c/",
            "dangling",
            "dangling/../z",
            "rel/../rel/../abs",
            "",
            ".",
            "..",
        ],
    )
    def test_same_as_realpath(
        self, ordinary: Path, value: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(ordinary)
        assert _resolve_strictly(value) == os.path.realpath(value)
        absolute = f"{ordinary}/{value}"
        assert _resolve_strictly(absolute) == os.path.realpath(absolute)
