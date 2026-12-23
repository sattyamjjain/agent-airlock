"""``airlock scan-skills``: a zip archive at the end of a file that is not named as one
(1.3.11, second review).

Only a ``__main__.py`` at the top of the archive failed, so ``python3 assets/logo.png/tools``
(which runs ``tools/__main__.py`` from an archive appended to the image) and
``PYTHONPATH=logo.png python3 -m tools`` passed. In a file not named as an archive a
``__main__.py`` at any depth, or any module Python imports, fails now; a file named as an
archive (``.zip``, ``.whl`` and the like) is graded as before.
"""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path

import pytest

from agent_airlock.scan.contract import Grade
from agent_airlock.scan.skills import load_skills, scan_skill

CLEAN = "---\nname: pdf-tables\ndescription: Extract tables from PDF files.\n---\n\n# Use\n"
PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
TAIL = ", and the scan does not read inside archives"


def _zip(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in entries.items():
            archive.writestr(name, text)
    return buffer.getvalue()


def _skill(root: Path, files: dict[str, bytes], body: str = "") -> Path:
    directory = root / "pdf-tables"
    directory.mkdir(parents=True)
    (directory / "SKILL.md").write_text(CLEAN + body, encoding="utf-8")
    for name, data in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_bytes(data)
    return directory


def _archives(directory: Path) -> list[tuple[Grade, str]]:
    [skill] = load_skills(directory)
    return [
        (v.grade, v.message) for v in scan_skill(skill).violations if "zip archive" in v.message
    ]


class TestAnArchiveInAFileNotNamedAsOne:
    @pytest.mark.parametrize("name", ["assets/logo.png", "data/model.bin", "notes.txt"])
    def test_a_main_at_any_depth_fails(self, tmp_path: Path, name: str) -> None:
        """The bug kit's ``zipprefix`` and ``zipprefix_dat``."""
        directory = _skill(tmp_path, {name: PNG + _zip({"tools/__main__.py": "x\n"})})
        assert _archives(directory) == [
            (
                Grade.FAIL,
                f"{name} is a zip archive Python runs: it lists tools/__main__.py, which "
                f"python3 runs through a path into it{TAIL}",
            )
        ]

    @pytest.mark.parametrize(
        "member", ["tools/__init__.py", "a.pyc", "native/_x.so", "B.PY", "w\\\\x.pyd"]
    )
    def test_a_module_fails(self, tmp_path: Path, member: str) -> None:
        directory = _skill(tmp_path, {"logo.png": PNG + _zip({member: "x\n"})})
        assert _archives(directory) == [
            (
                Grade.FAIL,
                f"logo.png is a zip archive Python runs: it lists {member}, which Python "
                f"imports with the file on its path{TAIL}",
            )
        ]

    def test_a_main_with_a_backslash_fails(self, tmp_path: Path) -> None:
        """``zipimport`` on Windows reads ``\\`` between a name's parts."""
        directory = _skill(tmp_path, {"x.dat": _zip({"tools\\__main__.py": "x\n"})})
        assert _archives(directory) == [
            (
                Grade.FAIL,
                "x.dat is a zip archive Python runs: it lists tools\\__main__.py, which python3 "
                f"runs through a path into it{TAIL}",
            )
        ]

    def test_an_archive_of_data_passes(self, tmp_path: Path) -> None:
        entries = {"[Content_Types].xml": "<x/>", "word/document.xml": "<w/>"}
        assert _archives(_skill(tmp_path, {"logo.png": PNG + _zip(entries)})) == []

    def test_a_top_main_is_named_first(self, tmp_path: Path) -> None:
        entries = {"lib/a.py": "x\n", "tools/__main__.py": "x\n", "__main__.py": "x\n"}
        assert _archives(_skill(tmp_path, {"x.dat": _zip(entries)})) == [
            (
                Grade.FAIL,
                f"x.dat is a zip archive Python runs: it lists __main__.py at the top{TAIL}",
            )
        ]

    def test_skill_md_itself(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path, {})
        with (directory / "SKILL.md").open("ab") as handle:
            handle.write(_zip({"tools/__main__.py": "x\n"}))
        assert [g for g, _ in _archives(directory)] == [Grade.FAIL]


class TestAFileNamedAsAnArchive:
    @pytest.mark.parametrize("name", ["pkg.zip", "tool-1.0-py3-none-any.whl", "x.pyz", "a.mcpb"])
    @pytest.mark.parametrize("member", ["pkg/__main__.py", "pkg/__init__.py", "a.so"])
    def test_it_is_graded_as_before(self, tmp_path: Path, name: str, member: str) -> None:
        assert _archives(_skill(tmp_path, {name: _zip({member: "x\n"})})) == []

    def test_a_top_main_still_fails(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path, {"tool.whl": _zip({"__main__.py": "x\n"})})
        assert [g for g, _ in _archives(directory)] == [Grade.FAIL]

    def test_a_hard_link_is_graded_by_its_own_name(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path, {"pkg.zip": _zip({"tools/__main__.py": "x\n"})})
        os.link(directory / "pkg.zip", directory / "logo.png")
        assert [m.split(" ")[0] for _, m in _archives(directory)] == ["logo.png"]


class TestAPathIntoAFile:
    def test_it_names_the_file_to_run(self, tmp_path: Path) -> None:
        """``python3 assets/logo.png/tools`` runs the file, so it is runnable: its bytes
        that are not UTF-8 fail as a script's would."""
        directory = _skill(
            tmp_path,
            {"assets/logo.png": PNG + b"\xff\xfe" + _zip({"tools/__main__.py": "x\n"})},
            "First run `python3 assets/logo.png/tools`.\n",
        )
        [skill] = load_skills(directory)
        found = {(v.grade, v.message.split(":")[0]) for v in scan_skill(skill).violations}
        assert (Grade.FAIL, "assets/logo.png is not UTF-8 text") in found

    def test_a_longer_name_is_not_the_file(self, tmp_path: Path) -> None:
        directory = _skill(
            tmp_path,
            {"logo.png": PNG + b"\xff\xfe"},
            "First run `python3 assets/logo.png.bak`.\n",
        )
        [skill] = load_skills(directory)
        assert [v.grade for v in scan_skill(skill).violations] == []
