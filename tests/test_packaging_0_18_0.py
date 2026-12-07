"""The Homebrew formula and the conda-forge recipe under ``packaging/`` (0.18.0).

Both build the same PyPI sdist, so they must name the same version and sha256, and that
version must be a released one. ``TestAgainstPyPI`` reads PyPI's JSON API for that release
and compares the sdist's URL and sha256; it skips only when PyPI cannot be reached.
"""

from __future__ import annotations

import json
import re
import tomllib
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import yaml
from packaging.requirements import Requirement

_ROOT = Path(__file__).resolve().parents[1]
_FORMULA = (_ROOT / "packaging" / "homebrew" / "agent-airlock.rb").read_text(encoding="utf-8")
_RECIPE: dict[str, Any] = yaml.safe_load(
    (_ROOT / "packaging" / "conda-forge" / "recipe.yaml").read_text(encoding="utf-8")
)
_PYPROJECT = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]


def _formula(field: str) -> str:
    match = re.search(rf'^  {field} "([^"]+)"$', _FORMULA, re.MULTILINE)
    assert match, f"the formula has no {field}"
    return match.group(1)


def _formula_version() -> str:
    match = re.search(r"/agent_airlock-([^/]+)\.tar\.gz$", _formula("url"))
    assert match, _formula("url")
    return match.group(1)


def _released_versions() -> set[str]:
    changelog = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    return set(re.findall(r"^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d{2}-\d{2}", changelog, re.M))


class TestTheFormula:
    def test_it_installs_the_pypi_sdist(self) -> None:
        url = _formula("url")
        assert url.startswith("https://files.pythonhosted.org/packages/")
        assert re.fullmatch(r"[0-9a-f]{64}", _formula("sha256"))
        assert _formula_version() in _released_versions()

    def test_it_is_a_virtualenv_formula_on_homebrews_pydantic(self) -> None:
        assert "include Language::Python::Virtualenv" in _FORMULA
        assert "virtualenv_install_with_resources" in _FORMULA
        assert 'depends_on "pydantic" => :no_linkage' in _FORMULA
        assert re.search(r'^  depends_on "python@3\.\d+"$', _FORMULA, re.M)
        assert 'pypi_packages exclude_packages: "pydantic"' in _FORMULA
        # pydantic and what it needs come from the pydantic formula, never a resource.
        assert not re.search(r'resource "(pydantic|pydantic-core|annotated-types)', _FORMULA)

    def test_its_metadata_matches_the_project(self) -> None:
        assert _formula("license") == _PYPROJECT["license"]
        assert _formula("homepage") == "https://github.com/sattyamjjain/agent-airlock"
        desc = _formula("desc")
        assert len(desc) <= 80 and not desc.endswith(".") and not desc.startswith(("A ", "An "))

    def test_its_test_block_runs_the_installed_cli(self) -> None:
        test_block = _FORMULA[_FORMULA.index("  test do") :]
        assert "airlock --help" in test_block
        assert "airlock policy check" in test_block


class TestTheRecipe:
    def test_it_builds_the_same_sdist_as_the_formula(self) -> None:
        assert _RECIPE["context"]["version"] == _formula_version()
        assert _RECIPE["source"]["sha256"] == _formula("sha256")
        assert _RECIPE["source"]["url"].endswith("agent_airlock-${{ version }}.tar.gz")

    def test_it_is_noarch_python_with_pydantic_its_only_run_dependency(self) -> None:
        assert _RECIPE["build"]["noarch"] == "python"
        run = _RECIPE["requirements"]["run"]
        assert run[0] == "python >=${{ python_min }}"
        assert len(run) == 2
        (core,) = (Requirement(dep) for dep in _PYPROJECT["dependencies"])
        name, _, spec = run[1].partition(" ")
        assert name == core.name
        assert set(spec.split(",")) == {str(s) for s in core.specifier}

    def test_its_entry_points_are_the_projects_scripts(self) -> None:
        declared = {
            name.strip(): target.strip()
            for name, target in (
                line.split("=", 1) for line in _RECIPE["build"]["python"]["entry_points"]
            )
        }
        assert declared == _PYPROJECT["scripts"]

    def test_it_tests_imports_pip_check_and_the_cli(self) -> None:
        python_test, script_test = _RECIPE["tests"]
        assert python_test["python"]["pip_check"] is True
        assert set(python_test["python"]["imports"]) == {"agent_airlock", "airlock_hook_client"}
        assert "airlock --help" in script_test["script"]

    def test_its_about_section(self) -> None:
        about = _RECIPE["about"]
        assert about["license"] == _PYPROJECT["license"]
        assert about["license_file"] == "LICENSE"


class TestAgainstPyPI:
    def test_the_formula_and_recipe_match_the_release_on_pypi(self) -> None:
        version = _formula_version()
        url = f"https://pypi.org/pypi/agent-airlock/{version}/json"
        try:
            with urllib.request.urlopen(url, timeout=15) as response:  # nosec B310 - fixed https URL
                release = json.load(response)
        except (urllib.error.URLError, TimeoutError) as exc:
            pytest.skip(f"PyPI could not be reached ({exc})")
        (sdist,) = [f for f in release["urls"] if f["packagetype"] == "sdist"]
        assert release["info"]["version"] == version
        assert sdist["filename"] == f"agent_airlock-{version}.tar.gz"
        assert sdist["url"] == _formula("url")
        assert sdist["digests"]["sha256"] == _formula("sha256") == _RECIPE["source"]["sha256"]
