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
import tomllib
from pathlib import Path

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

REPO = Path(__file__).resolve().parents[1]
LOCKS = REPO / "requirements"
WORKFLOWS = sorted((REPO / ".github" / "workflows").glob("*.yml"))
DOCKERFILES = [
    REPO / "Dockerfile",
    REPO / "deploy" / "serve" / "Dockerfile",
    REPO / "benchmarks" / "vs_gateway" / "gateway_harness" / "Dockerfile",
    REPO / ".clusterfuzzlite" / "Dockerfile",
]
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)")


def _pins(lock: Path) -> dict[str, str]:
    """``{name: version}`` for every requirement in ``lock``; each must carry a hash."""
    pins: dict[str, str] = {}
    entries = re.split(r"\n(?=\S)", lock.read_text(encoding="utf-8"))
    for entry in entries:
        if not entry.strip() or entry.startswith("#"):
            continue
        match = _PIN.match(entry)
        assert match, f"{lock.name}: not an exact pin: {entry.splitlines()[0]!r}"
        assert "--hash=sha256:" in entry, f"{lock.name}: {match.group(1)} has no hash"
        pins[canonicalize_name(match.group(1))] = match.group(2)
    return pins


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
            pins = _pins(source.with_suffix(".txt"))
            for requirement in _inputs(source):
                name = canonicalize_name(requirement.name)
                assert name in pins, f"{source.name}: {name} is not in the lock"
                assert requirement.specifier.contains(pins[name], prereleases=True), (
                    f"{source.name}: {name}=={pins[name]} breaks {requirement.specifier}"
                )

    def test_the_docs_lock_covers_the_docs_extra_and_the_core(self) -> None:
        project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
        wanted = [
            *project["project"]["dependencies"],
            *project["project"]["optional-dependencies"]["docs"],
        ]
        pins = _pins(LOCKS / "docs.txt")
        for line in wanted:
            requirement = Requirement(line)
            name = canonicalize_name(requirement.name)
            assert name in pins, f"docs.txt lacks {name}: regenerate it (requirements/README)"
            assert requirement.specifier.contains(pins[name], prereleases=True), (
                f"docs.txt pins {name}=={pins[name]}, outside {requirement.specifier}"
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

    def test_npm_installs_only_from_a_lockfile(self) -> None:
        installs = re.findall(r"\bnpm (?:install|i)\b[^\n]*", _workflow_text())
        assert not installs, f"npm install without a lockfile: {installs}"

    def test_no_workflow_upgrades_pip_from_the_index(self) -> None:
        assert "pip install --upgrade pip" not in _workflow_text()


class TestTheImages:
    @pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=lambda p: str(p.relative_to(REPO)))
    def test_every_base_image_is_pinned_by_digest(self, dockerfile: Path) -> None:
        bases = re.findall(r"^FROM\s+(\S+)", dockerfile.read_text(encoding="utf-8"), re.M)
        assert bases, f"{dockerfile} has no FROM line"
        for base in bases:
            assert re.search(r"@sha256:[0-9a-f]{64}$", base), f"{dockerfile}: {base} unpinned"
