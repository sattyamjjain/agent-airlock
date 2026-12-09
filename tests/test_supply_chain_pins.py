"""What CI and the release install is pinned, and nothing holds write access by default.

The tools CI runs (ruff, Bandit, pip-audit, the docs toolchain, the release's build and
SBOM tools, the Claude Code that validates the plugin) install from hash-pinned locks, and
every base image is pinned by digest, so a moved tag or a replaced upload fails the job
instead of running. The package's own dependencies stay unpinned in the test jobs on
purpose: they resolve the newest releases a user would get. See docs/security/code-scanning.md.
"""

from __future__ import annotations

import json
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

REPO = Path(__file__).resolve().parents[1]
LOCKS = REPO / "requirements"
WORKFLOWS = sorted((REPO / ".github" / "workflows").glob("*.yml"))


def _dockerfiles() -> list[Path]:
    """Every Dockerfile git tracks, so a new one is checked without editing this test."""
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--", "*Dockerfile*"],
        cwd=REPO,
        capture_output=True,
        check=True,
    ).stdout.decode("utf-8")
    names = [name for name in listed.split("\0") if name]
    return sorted(REPO / n for n in names if not n.endswith(".dockerignore"))


DOCKERFILES = _dockerfiles()
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)")
_ACTION_PIN = re.compile(r"^[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}$")


def _pins(lock: Path) -> dict[str, list[str]]:
    """``{name: [version, ...]}`` for every requirement in ``lock`` (a universal lock pins a
    package once per marker); each must carry a hash."""
    pins: dict[str, list[str]] = {}
    entries = re.split(r"\n(?=\S)", lock.read_text(encoding="utf-8"))
    for entry in entries:
        if not entry.strip() or entry.startswith("#"):
            continue
        match = _PIN.match(entry)
        assert match, f"{lock.name}: not an exact pin: {entry.splitlines()[0]!r}"
        assert "--hash=sha256:" in entry, f"{lock.name}: {match.group(1)} has no hash"
        pins.setdefault(canonicalize_name(match.group(1)), []).append(match.group(2))
    return pins


def _lock_for(source: Path) -> Path:
    """The lock compiled from ``source``: its ``.txt`` sibling, or the lock whose header
    (uv writes the compile command there) names it."""
    sibling = source.with_suffix(".txt")
    if sibling.is_file():
        return sibling
    for lock in sorted(LOCKS.glob("*.txt")):
        if f"requirements/{source.name}" in lock.read_text(encoding="utf-8").split("\n", 3)[1]:
            return lock
    raise AssertionError(f"no lock is compiled from {source.name}")


def _inputs(source: Path) -> list[Requirement]:
    lines = source.read_text(encoding="utf-8").splitlines()
    return [Requirement(line) for line in lines if line.strip() and not line.startswith("#")]


def _workflow_text() -> str:
    return "\n".join(path.read_text(encoding="utf-8") for path in WORKFLOWS)


class TestTheLocks:
    def test_every_input_has_its_lock_and_the_lock_satisfies_it(self) -> None:
        sources = sorted(LOCKS.glob("*.in"))
        assert sources, "requirements/*.in is gone"
        for source in sources:
            pins = _pins(_lock_for(source))
            for requirement in _inputs(source):
                name = canonicalize_name(requirement.name)
                assert name in pins, f"{source.name}: {name} is not in the lock"
                for version in pins[name]:
                    assert requirement.specifier.contains(version, prereleases=True), (
                        f"{source.name}: {name}=={version} breaks {requirement.specifier}"
                    )

    def test_the_docs_lock_covers_the_docs_extra_and_the_core(self) -> None:
        project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
        wanted = [
            *project["project"]["dependencies"],
            *project["project"]["optional-dependencies"]["docs"],
            *project["build-system"]["requires"],
            "editables",
        ]
        pins = _pins(LOCKS / "docs.txt")
        for line in wanted:
            requirement = Requirement(line)
            name = canonicalize_name(requirement.name)
            assert name in pins, f"docs.txt lacks {name}: regenerate it (requirements/README)"
            for version in pins[name]:
                assert requirement.specifier.contains(version, prereleases=True), (
                    f"docs.txt pins {name}=={version}, outside {requirement.specifier}"
                )

    def test_every_lock_a_workflow_names_exists_and_every_lock_is_used(self) -> None:
        text = _workflow_text()
        named = set(re.findall(r"--require-hashes -r (requirements/[\w.-]+\.txt)", text))
        assert named, "no workflow installs from a hash-pinned lock any more"
        for path in named:
            assert (REPO / path).is_file(), f"a workflow installs from missing {path}"
        on_disk = {f"requirements/{lock.name}" for lock in LOCKS.glob("*.txt")}
        assert on_disk == named, f"locks no workflow uses: {sorted(on_disk - named)}"

    def test_the_ci_claude_code_lock_carries_an_integrity_hash_for_every_package(self) -> None:
        lock = json.loads(
            (REPO / "tools" / "ci" / "claude-code" / "package-lock.json").read_text("utf-8")
        )
        packages = {key: value for key, value in lock["packages"].items() if key}
        assert packages
        for key, value in packages.items():
            assert value.get("integrity", "").startswith("sha512-"), key


class TestTheWorkflows:
    @pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda path: path.name)
    def test_the_default_token_cannot_write(self, workflow: Path) -> None:
        document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        permissions = document.get("permissions")
        assert permissions is not None, f"{workflow.name} sets no top-level permissions"
        if isinstance(permissions, str):
            assert permissions == "read-all", f"{workflow.name}: permissions: {permissions}"
            return
        writes = sorted(key for key, value in permissions.items() if value == "write")
        assert not writes, f"{workflow.name} grants {writes} to every job; grant them per job"

    @pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda path: path.name)
    def test_a_job_reads_a_lock_only_after_checking_the_repository_out(
        self, workflow: Path
    ) -> None:
        document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        for name, job in (document.get("jobs") or {}).items():
            checked_out = False
            for step in job.get("steps") or []:
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    checked_out = True
                run = str(step.get("run", ""))
                if "requirements/" in run or "tools/ci/" in run:
                    assert checked_out, f"{workflow.name}: job {name} reads a lock before checkout"

    @pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda path: path.name)
    def test_every_action_is_pinned_to_a_commit_sha(self, workflow: Path) -> None:
        """A tag can be moved to other code; a full commit SHA cannot. A step's ``uses`` and a
        job's reusable-workflow ``uses`` both count; a local ``./`` action is the checkout's."""
        document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        refs: list[str] = []
        for job in (document.get("jobs") or {}).values():
            if "uses" in job:
                refs.append(str(job["uses"]))
            refs.extend(str(step["uses"]) for step in job.get("steps") or [] if "uses" in step)
        for ref in refs:
            if ref.startswith("./"):
                continue
            if ref.startswith("docker://"):
                assert re.search(r"@sha256:[0-9a-f]{64}$", ref), f"{workflow.name}: {ref}"
                continue
            assert _ACTION_PIN.match(ref), f"{workflow.name}: {ref} is not pinned to a commit SHA"

    def test_npm_installs_only_from_a_lockfile(self) -> None:
        installs = re.findall(r"\bnpm (?:install|i)\b[^\n]*", _workflow_text())
        assert not installs, f"npm install without a lockfile: {installs}"

    def test_no_workflow_upgrades_pip_from_the_index(self) -> None:
        assert "pip install --upgrade pip" not in _workflow_text()

    def test_the_release_and_docs_builds_use_the_locked_backend(self) -> None:
        text = _workflow_text()
        assert "python -m build --no-isolation" in text
        assert "python -m build\n" not in text
        editable = re.findall(r"pip install [^\n]*--no-deps -e \.", text)
        assert editable and all("--no-build-isolation" in line for line in editable)


class TestTheImages:
    @pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=lambda p: str(p.relative_to(REPO)))
    def test_every_base_image_is_pinned_by_digest(self, dockerfile: Path) -> None:
        bases = re.findall(r"^FROM\s+(\S+)", dockerfile.read_text(encoding="utf-8"), re.M)
        assert bases, f"{dockerfile} has no FROM line"
        for base in bases:
            assert re.search(r"@sha256:[0-9a-f]{64}$", base), f"{dockerfile}: {base} unpinned"
