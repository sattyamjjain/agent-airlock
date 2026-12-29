"""scripts/complete_sbom.py: what the release SBOM gains, and when the job must stop."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def _module() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "complete_sbom", ROOT / "scripts" / "complete_sbom.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SBOM = _module()


def _component(name: str, version: str, **extra: Any) -> dict[str, Any]:
    ref = f"{name}=={version}"
    return {"type": "library", "bom-ref": ref, "name": name, "version": version, **extra}


def _entry(name: str, version: str, url: str, digest: str) -> dict[str, Any]:
    return {
        "metadata": {"name": name, "version": version},
        "download_info": {"url": url, "archive_info": {"hashes": {"sha256": digest}}},
    }


BOM: dict[str, Any] = {
    "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "metadata": {"timestamp": "2026-12-29T00:00:00+00:00"},
    "components": [
        _component("agent-airlock", "1.2.3"),
        _component("pip", "25.0"),
        _component("pydantic_core", "2.0", purl="pkg:pypi/pydantic-core@2.0"),
    ],
    "dependencies": [
        {"ref": "agent-airlock==1.2.3", "dependsOn": ["pydantic_core==2.0"]},
        {"ref": "pip==25.0"},
        {"ref": "pydantic_core==2.0"},
    ],
}
REPORT: dict[str, Any] = {
    "install": [
        _entry("agent-airlock", "1.2.3", "file:///dist/a.whl", "a" * 64),
        _entry("pydantic-core", "2.0", "https://files.pythonhosted.org/p.whl", "b" * 64),
    ]
}


class TestWhatItAdds:
    def test_each_component_has_its_hash_and_supplier(self) -> None:
        own, core = SBOM.complete(BOM, REPORT)["components"]
        assert own["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]
        assert own["supplier"]["name"] == "Sattyam Jain"
        assert own["purl"] == "pkg:pypi/agent-airlock@1.2.3"
        assert core["hashes"] == [{"alg": "SHA-256", "content": "b" * 64}]
        assert core["supplier"]["name"] == "Python Package Index (PyPI)"

    def test_it_names_the_author_and_the_scope(self) -> None:
        metadata = SBOM.complete(BOM, REPORT)["metadata"]
        assert metadata["authors"] == [{"name": "Sattyam Jain"}]
        (scope,) = metadata["properties"]
        assert "optional extra" in scope["value"]

    def test_the_installer_leaves_components_and_dependencies(self) -> None:
        assert "pip==25.0" not in json.dumps(SBOM.complete(BOM, REPORT))

    def test_the_result_validates_as_cyclonedx_1_6(self) -> None:
        # cyclonedx-python-lib and its JSON schemas arrive with [dev]'s cyclonedx-bom.
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator

        done = json.dumps(SBOM.complete(BOM, REPORT))
        assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(done) is None


class TestWhenItStops:
    def test_a_component_pip_did_not_install(self) -> None:
        bom = copy.deepcopy(BOM)
        bom["components"].append(_component("extra", "1"))
        with pytest.raises(SBOM.SbomError, match="extra 1"):
            SBOM.complete(bom, REPORT)

    def test_an_install_the_sbom_does_not_list(self) -> None:
        bom = copy.deepcopy(BOM)
        bom["components"].pop()
        with pytest.raises(SBOM.SbomError, match="pydantic-core"):
            SBOM.complete(bom, REPORT)

    def test_a_missing_hash(self) -> None:
        report = copy.deepcopy(REPORT)
        report["install"][1]["download_info"]["archive_info"] = {}
        with pytest.raises(SBOM.SbomError, match="no SHA-256"):
            SBOM.complete(BOM, report)

    def test_a_package_from_another_index(self) -> None:
        report = copy.deepcopy(REPORT)
        report["install"][1]["download_info"]["url"] = "https://pypi.org.example.com/p.whl"
        with pytest.raises(SBOM.SbomError, match="did not come from PyPI"):
            SBOM.complete(BOM, report)

    def test_the_command_fails_and_leaves_the_file(self, tmp_path: Path) -> None:
        bom, report = tmp_path / "bom.json", tmp_path / "report.json"
        bom.write_text(json.dumps(BOM), encoding="utf-8")
        report.write_text(json.dumps({"install": []}), encoding="utf-8")
        assert SBOM.main([str(bom), str(report)]) == 1
        assert json.loads(bom.read_text(encoding="utf-8")) == BOM


def test_the_release_job_runs_it_on_pips_report() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["release-assets"]["steps"]
    script = "\n".join(str(step.get("run", "")) for step in steps)
    assert "--report /tmp/pip-report.json dist/*.whl" in script
    assert script.index("cyclonedx-py environment") < script.index("scripts/complete_sbom.py")
    assert script.index("scripts/complete_sbom.py") < script.index("gh release upload")
