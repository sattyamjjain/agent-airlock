"""``airlock scan-skills``: links, folders and files the scan cannot read as it reads the rest
(1.3.11).

A link that loops (``loop -> loop``) cannot be resolved: on Python 3.12 ``Path.resolve()``
raised ``RuntimeError``, the command printed a traceback and exited 1 (the documented
"warnings only" code) and graded no skill; on 3.13 the link passed. It is now graded as a
link that leaves the skill (SCAN018, fail), and any error that stops the scan exits 2 with
a one-line message naming the skill and the traceback on stderr.
"""

from __future__ import annotations

import os
from pathlib import Path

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


class TestALinkThatCannotBeResolved:
    def test_a_link_to_itself_fails(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path)
        os.symlink("loop", directory / "loop")
        [(grade, message)] = _scan018(directory)
        assert grade is Grade.FAIL
        assert message.startswith("loop is a symlink that cannot be resolved (a link loop)")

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
    """An error the scan did not expect exits 2, never 0 or 1, naming the skill on one line
    and keeping the traceback on stderr."""

    def test_an_error_in_one_skill_exits_two_and_names_it(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        _skill(tmp_path, "a-first")
        _skill(tmp_path, "b-second")
        real = module.scan_skill

        def stops(skill: module.Skill) -> object:
            if skill.root.name == "b-second":
                raise RuntimeError("stopped\nhere")
            return real(skill)

        monkeypatch.setattr(module, "scan_skill", stops)
        assert cli.main([str(tmp_path)]) == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Traceback (most recent call last)" in captured.err
        last = captured.err.rstrip("\n").splitlines()[-1]
        assert last == (
            f"airlock scan-skills: could not scan skill 'b-second' at {tmp_path / 'b-second'}"
            ": RuntimeError: stopped here"
        )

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
