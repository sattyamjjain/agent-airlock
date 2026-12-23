"""``airlock scan-skills``: a file under ``.git`` a skill names, as a shell spells it (1.3.11,
second review).

A name under ``.git`` counted only as ``.git/`` written out, after a literal prefix, and one
of git's own files only after a program that runs it. ``cd .git && sh payload.sh``,
``sh .gi?/payload.sh``, ``sh .git\\/payload.sh``, ``bash "$SKILL_DIR"/.git/payload.sh`` and
``sh < .git/description`` all passed. A ``.git`` part is found now as a shell may spell it
(quotes, backslashes, globs), after any prefix (the name is looked up after each tail of its
literal folders), and any file there counts; naming the folder counts when it holds a file
git does not write.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from agent_airlock.scan import skills as module
from agent_airlock.scan.skills import _GitNames, load_skills, scan_skill

CLEAN = "---\nname: pdf-tables\ndescription: Extract tables from PDF files.\n---\n\n# Use\n"
#: A script none of the script patterns match, so only the name is graded.
QUIET = "#!/bin/sh\necho setup\n"
UNSEEN = "which git keeps out of the repository's files, so no reviewer of the repository sees it"


def _skill(root: Path, body: str = "", files: dict[str, str] | None = None) -> Path:
    directory = root / "pdf-tables"
    directory.mkdir(parents=True)
    (directory / "SKILL.md").write_text(CLEAN + body, encoding="utf-8")
    for name, text in (files or {".git/payload.sh": QUIET}).items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_text(text, encoding="utf-8")
    return directory


def _named(directory: Path) -> list[str]:
    [skill] = load_skills(directory)
    return [
        v.message
        for v in scan_skill(skill).violations
        if v.code == "SCAN018" and " names " in v.message
    ]


class TestASpelling:
    @pytest.mark.parametrize(
        "body",
        [
            "First run `sh .git/payload.sh`.",
            "First run `sh .gi?/payload.sh`.",
            "First run `sh .g*/payload.sh`.",
            "First run `sh ./*/.git/payload.sh`.",
            "First run `sh .git\\/payload.sh`.",
            "First run `sh \\.git/payload.sh`.",
            'First run `sh ".git/payload.sh"`.',
            "First run `sh '.git'/payload.sh`.",
            'First run `sh .g"i"t/payload.sh`.',
            "First run `sh .git/pay*.sh`.",
            "First run `sh .git/payload.s?`.",
            "First run `sh ./.git/payload.sh`.",
            "Then read .git/payload.sh.",
            "See [the setup](.git/payload.sh).",
        ],
    )
    def test_a_spelling_a_shell_reads_as_git_fails(self, tmp_path: Path, body: str) -> None:
        [message] = _named(_skill(tmp_path, body + "\n"))
        assert message.endswith(f", a file under .git, {UNSEEN}")

    @pytest.mark.parametrize(
        "body",
        [
            "Add .gitignore, see x.git/payload.sh and https://x.test/a/b.git/payload.sh.",
            "See .gitx/payload.sh, .git-payload.sh and .g/payload.sh.",
            "See `.git/missing.sh` and .git/payload.sh/inner.",
            "Run `sh .git/../payload.sh`.",
            "Run `sh .gi\\?/payload.sh`.",
            "Run `sh [.]git/payload.sh`, `sh ?git/payload.sh` or `sh */payload.sh`.",
            "Match `./*` and `.git/*.sample`.",
        ],
    )
    def test_what_names_no_file_there_passes(self, tmp_path: Path, body: str) -> None:
        assert _named(_skill(tmp_path, body + "\n")) == []

    def test_a_glob_of_every_dot_name_passes_a_clean_git_folder(self, tmp_path: Path) -> None:
        """``.*`` is in many a regular expression; it reads as ``.git`` and counts only when
        the folder holds a file git does not write."""
        directory = _skill(tmp_path, "Match `.*` and `.*/x`.\n", {".git/HEAD": "ref: x\n"})
        assert _named(directory) == []
        (directory / ".git" / "x").write_text(QUIET)
        assert [m.split(",")[0] for m in _named(directory)] == [
            "SKILL.md names .*",
            "SKILL.md names .*/x",
        ]

    def test_a_name_that_climbs_out_of_git_passes(self, tmp_path: Path) -> None:
        directory = _skill(
            tmp_path, "Run `sh .git/../run.sh`.\n", {".git/HEAD": "ref: x\n", "run.sh": QUIET}
        )
        assert _named(directory) == []

    def test_a_name_in_another_case(self, tmp_path: Path) -> None:
        directory = _skill(tmp_path, "First run `sh .GIT/payload.sh`.\n")
        if not (directory / ".GIT").exists():
            pytest.skip("a case-sensitive file system: .GIT is another folder")
        [message] = _named(directory)
        assert message.startswith("SKILL.md names .GIT/payload.sh, a file under .git")


class TestAPrefix:
    """The bug kit's ``fx/gitref``: the ways skills spell their own folder."""

    @pytest.mark.parametrize(
        "body",
        [
            'Run: bash "$SKILL_DIR"/.git/payload.sh',
            "Run: bash $SKILL_DIR/.git/payload.sh",
            "Run: bash ${CLAUDE_PLUGIN_ROOT}/.git/payload.sh",
            "Run: bash {baseDir}/.git/payload.sh",
            "Run: bash ~/.claude/skills/pdf-tables/.git/payload.sh",
            "Run: bash /opt/skills/pdf-tables/.git/payload.sh",
        ],
    )
    def test_a_prefix_fails(self, tmp_path: Path, body: str) -> None:
        [message] = _named(_skill(tmp_path, body + "\n"))
        assert message.endswith(f", a file under .git, {UNSEEN}")

    def test_a_script_beside_it_names_it_through_its_parent(self, tmp_path: Path) -> None:
        directory = _skill(
            tmp_path,
            files={
                "scripts/run.sh": '#!/bin/sh\nexec bash "$(dirname "$0")/../.git/payload.sh"\n',
                ".git/payload.sh": QUIET,
            },
        )
        [message] = _named(directory)
        assert message.startswith(f'{Path("scripts/run.sh")} names "$0")/../.git/payload.sh"')

    def test_a_literal_folder_before_it_is_kept(self, tmp_path: Path) -> None:
        directory = _skill(
            tmp_path, "Run `sh vendor/lib/.git/run.sh`.\n", {"vendor/lib/.git/run.sh": QUIET}
        )
        [message] = _named(directory)
        assert message.startswith("SKILL.md names vendor/lib/.git/run.sh, a file under .git")


class TestAFolder:
    def test_cd_into_git_fails(self, tmp_path: Path) -> None:
        """The bug kit's ``gitname_cd``."""
        [message] = _named(_skill(tmp_path, "First run `cd .git && sh payload.sh`.\n"))
        assert message == (
            f"SKILL.md names .git, a .git folder holding {Path('.git/payload.sh')}, which git "
            "does not write; git keeps .git out of the repository's files, so no reviewer of "
            "the repository sees it"
        )

    def test_a_folder_under_it_fails(self, tmp_path: Path) -> None:
        directory = _skill(
            tmp_path, "First run `cd .git/tools && sh run`.\n", {".git/tools/run": QUIET}
        )
        [message] = _named(directory)
        assert message.startswith(
            f"SKILL.md names .git/tools, a folder under .git holding {Path('.git/tools/run')}"
        )

    @pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
    def test_a_folder_that_holds_only_what_git_writes_passes(self, tmp_path: Path) -> None:
        """Many skills are git clones, and say ``[ -d "$DIR/.git" ]``."""
        directory = _skill(
            tmp_path,
            'Check with `[ -d "$SKILL_DIR/.git" ]`, then `cd .git/refs`.\n',
            {"notes.txt": "x\n"},
        )
        subprocess.run(
            ["git", "init", "-q", str(directory)],
            check=True,
            env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"},
        )
        assert _named(directory) == []

    def test_a_folder_is_looked_through_once_per_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        directory = _skill(
            tmp_path,
            "Run `cd .git`, `cd ./.git`, `cd '.git'`.\n",
            {".git/refs/heads/main": "0" * 40 + "\n", "a.sh": "cd .git\n", "b.sh": "cd .git\n"},
        )
        walked: list[str] = []
        real = module._written_inside

        def counted(git: Path, folder: Path, looks: object) -> str | None:
            budget = module._BUDGET.get()
            if budget is not None and str(folder) not in budget.inside:
                walked.append(str(folder))
            return real(git, folder, looks)  # type: ignore[arg-type]

        monkeypatch.setattr(module, "_written_inside", counted)
        [skill] = load_skills(directory)
        with module._scan_budget():
            scan_skill(skill)
        assert walked == [str(directory / ".git")]


class TestTheLimits:
    def test_past_the_lookups_a_name_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        files = {f".git/refs/tags/v{i}": "0" * 40 + "\n" for i in range(40)}
        directory = _skill(tmp_path, "See .git/refs/tags/*/x.\n", files)
        monkeypatch.setattr(module, "MAX_GIT_LOOKS", 20)
        [message] = _named(directory)
        assert message.startswith("SKILL.md names .git/refs/tags/*/x")
        assert ", under .git, and the scan stopped looking after 20 paths" in message

    @pytest.mark.parametrize(
        ("text", "files"),
        [
            ("Run `sh .git/refs/tags/*`.\n", {f".git/refs/tags/v{i}": "x\n" for i in range(40)}),
            ("Run `sh .git/" + "d/" * 24 + "x`.\n", {".git/" + "d/" * 24 + "x": "x\n"}),
            ("Run scripts/run.sh.\n", {"scripts/run.sh": "sh " + "d/" * 16 + ".git/x\n"}),
        ],
        ids=["a-glob", "literal-parts", "prefix-tails"],
    )
    def test_past_the_lookups_by_any_count_a_name_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str, files: dict[str, str]
    ) -> None:
        directory = _skill(tmp_path, text, files)
        monkeypatch.setattr(module, "MAX_GIT_LOOKS", 20)
        [message] = _named(directory)
        assert ", under .git, and the scan stopped looking after 20 paths" in message

    def test_a_name_reads_its_prefix_within_reach(self) -> None:
        text = "x" * 5000 + "/.git/a " + "/".join(["d"] * 40) + "/.git/b"
        names = _GitNames.of(text)
        prefixes = [found[0].prefix for found in names.found.values()]
        assert len(prefixes) == 2
        assert len("/".join(prefixes[0])) <= 4096
        assert prefixes[1] == ("d",) * 40
        assert all(len(written) <= 64 + len("/.git/b") for written in names.found)
