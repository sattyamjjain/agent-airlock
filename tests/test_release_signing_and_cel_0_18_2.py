"""0.18.2: Sigstore-signed release files, and the [cel] extra on Python 3.15.

publish.yml signs the wheel and the sdist keyless in a job of its own that can mint an OIDC
token but cannot write to the repository; release-assets, which can write, attaches the
bundles and mints nothing. The [cel] extra installs on 3.15 now that google-re2 publishes
3.15 wheels (1.1.20261208), and asks for that release there so a resolver never falls back
to a source build that cannot succeed.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import yaml
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[1]
PUBLISH = ROOT / ".github" / "workflows" / "publish.yml"
SIGSTORE_ACTION = "sigstore/gh-action-sigstore-python"


def _jobs() -> dict[str, Any]:
    document = yaml.safe_load(PUBLISH.read_text(encoding="utf-8"))
    jobs: dict[str, Any] = document["jobs"]
    return jobs


def _needs(job: dict[str, Any]) -> set[str]:
    needs = job.get("needs") or []
    return {needs} if isinstance(needs, str) else set(needs)


def _sign_step() -> dict[str, Any]:
    (step,) = [
        step
        for step in _jobs()["sign"]["steps"]
        if str(step.get("uses", "")).startswith(f"{SIGSTORE_ACTION}@")
    ]
    return step


class TestTheSignJob:
    def test_it_runs_after_the_upload_and_holds_only_an_oidc_token(self) -> None:
        sign = _jobs()["sign"]
        assert _needs(sign) == {"publish"}
        assert sign["permissions"] == {"contents": "read", "id-token": "write"}

    def test_the_action_is_pinned_by_commit(self) -> None:
        ref = _sign_step()["uses"].split("@", 1)[1]
        assert re.fullmatch(r"[0-9a-f]{40}", ref), ref

    def test_it_signs_the_wheel_and_the_sdist_and_checks_the_signature(self) -> None:
        inputs = _sign_step()["with"]
        assert inputs["inputs"].split() == ["./dist/*.whl", "./dist/*.tar.gz"]
        assert inputs["verify"] == "true"
        assert inputs["verify-cert-identity"] == "https://github.com/${{ github.workflow_ref }}"
        assert inputs["verify-oidc-issuer"] == "https://token.actions.githubusercontent.com"

    def test_it_never_writes_to_the_release_itself(self) -> None:
        # The action's default uploads to the release, which needs contents: write.
        assert _sign_step()["with"]["release-signing-artifacts"] == "false"

    def test_it_hands_every_bundle_over_or_fails(self) -> None:
        (upload,) = [
            step
            for step in _jobs()["sign"]["steps"]
            if str(step.get("uses", "")).startswith("actions/upload-artifact@")
        ]
        assert upload["with"]["path"] == "dist/*.sigstore.json"
        assert upload["with"]["if-no-files-found"] == "error"


class TestTheReleaseAssets:
    def test_release_assets_waits_for_the_bundles_and_mints_no_token(self) -> None:
        assets = _jobs()["release-assets"]
        assert _needs(assets) == {"publish", "sign"}
        assert assets["permissions"] == {"contents": "write"}

    def test_the_bundles_are_attached_beside_the_sbom_and_checksums(self) -> None:
        steps = _jobs()["release-assets"]["steps"]
        downloads = [
            step["with"]["name"]
            for step in steps
            if str(step.get("uses", "")).startswith("actions/download-artifact@")
        ]
        assert downloads == ["dist", "sigstore-bundles"]
        script = "\n".join(str(step.get("run", "")) for step in steps)
        assert "cp sigstore-bundles/*.sigstore.json release-assets/" in script
        assert 'gh release upload "$GITHUB_REF_NAME" release-assets/*' in script

    def test_only_the_upload_the_signing_and_the_image_can_mint_a_token(self) -> None:
        minting = {
            name
            for name, job in _jobs().items()
            if (job.get("permissions") or {}).get("id-token") == "write"
        }
        assert minting == {"publish", "sign", "serve-image"}

    def test_releases_md_shows_the_identity_the_signing_job_has(self) -> None:
        releases = (ROOT / "RELEASES.md").read_text(encoding="utf-8")
        assert "## Verifying a release" in releases
        assert (
            '--cert-identity "https://github.com/sattyamjjain/agent-airlock/'
            '.github/workflows/publish.yml@refs/tags/v$V"'
        ) in releases
        assert '--trigger release --ref "refs/tags/v$V"' in releases


class TestCelOnPython315:
    def _extra(self, name: str) -> list[Requirement]:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        return [Requirement(line) for line in project["project"]["optional-dependencies"][name]]

    def test_cel_python_installs_on_every_supported_python(self) -> None:
        for extra in ("cel", "dev"):
            (cel,) = [r for r in self._extra(extra) if r.name == "cel-python"]
            assert cel.marker is None, f"[{extra}] still limits cel-python: {cel.marker}"

    def test_315_asks_for_the_first_google_re2_with_its_wheels(self) -> None:
        for extra in ("cel", "dev"):
            (re2,) = [r for r in self._extra(extra) if r.name == "google-re2"]
            assert str(re2.specifier) == ">=1.1.20261208"
            assert re2.marker is not None
            assert re2.marker.evaluate({"python_version": "3.15"})
            assert not re2.marker.evaluate({"python_version": "3.14"})
