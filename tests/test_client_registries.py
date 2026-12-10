"""The Rust, .NET and Java clients' publish workflows: tag-gated, tested first, least privilege.

``publish-crates.yml``, ``publish-nuget.yml`` and ``publish-maven.yml`` publish
``clients/rust``, ``clients/dotnet`` and ``clients/java`` from a ``clients/<lang>/vX.Y.Z`` tag.
All three are on their registries since 0.18.2; ``docs/distribution/client-registries.md``
holds the maintainer's one-time setup. These pin what a quiet edit would break: the trigger, the main and
version checks, the test job running ``ci.yml``'s own commands, which job may request an OIDC
token, and which secrets each workflow reads against the page that says to create them. A
renamed workflow file would also break a trusted publisher set up under the old name, so the
page's file names are checked against the files.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
SETUP = ROOT / "docs" / "distribution" / "client-registries.md"
POM = ROOT / "clients" / "java" / "pom.xml"

CLIENTS: dict[str, dict[str, Any]] = {
    "rust": {
        "workflow": "publish-crates.yml",
        "manifest": "Cargo.toml",
        "tool": "cargo ",
        "secrets": {"CRATES_IO_FIRST_PUBLISH_TOKEN"},
        "oidc": True,
        "page": "rust.md",
    },
    "dotnet": {
        "workflow": "publish-nuget.yml",
        "manifest": "AgentAirlock.Client.csproj",
        "tool": "dotnet ",
        "secrets": {"NUGET_USER"},
        "oidc": True,
        "page": "dotnet.md",
    },
    "java": {
        "workflow": "publish-maven.yml",
        "manifest": "pom.xml",
        "tool": "mvn ",
        "secrets": {
            "MAVEN_CENTRAL_USERNAME",
            "MAVEN_CENTRAL_PASSWORD",
            "MAVEN_GPG_KEY",
            "MAVEN_GPG_PASSPHRASE",
        },
        "oidc": False,
        "page": "java.md",
    },
}


def _load(name: str) -> dict[Any, Any]:
    document = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def _trigger(document: dict[Any, Any]) -> Any:
    """``on:``, which YAML 1.1 reads as the boolean ``True``."""
    return document.get("on", document.get(True))


def _commands(job: dict[str, Any], tool: str) -> list[str]:
    """Every line of the job's ``run`` scripts that invokes ``tool``, whitespace-normalised."""
    lines: list[str] = []
    for step in job.get("steps") or []:
        for line in str(step.get("run", "")).splitlines():
            line = " ".join(line.split())
            if line.startswith(tool):
                lines.append(line)
    return lines


def _step_index(job: dict[str, Any], predicate: Any) -> int:
    for index, step in enumerate(job.get("steps") or []):
        if predicate(step):
            return index
    raise AssertionError("no such step")


@pytest.mark.parametrize("lang", sorted(CLIENTS))
class TestEachPublishWorkflow:
    def test_it_runs_only_on_its_client_tag(self, lang: str) -> None:
        document = _load(CLIENTS[lang]["workflow"])
        assert _trigger(document) == {"push": {"tags": [f"clients/{lang}/v*"]}}

    def test_the_workflow_token_only_reads(self, lang: str) -> None:
        assert _load(CLIENTS[lang]["workflow"])["permissions"] == {"contents": "read"}

    def test_it_has_a_test_job_and_a_publish_job_that_needs_it(self, lang: str) -> None:
        jobs = _load(CLIENTS[lang]["workflow"])["jobs"]
        assert set(jobs) == {"test", "publish"}
        assert jobs["publish"]["needs"] == "test"

    def test_it_refuses_a_tag_off_main_or_off_the_manifest_version(self, lang: str) -> None:
        spec = CLIENTS[lang]
        test = _load(spec["workflow"])["jobs"]["test"]
        on_main = _step_index(test, lambda s: s.get("name") == "The tagged commit is on main")
        run = test["steps"][on_main]["run"]
        assert "git fetch --no-tags origin main" in run
        assert 'git merge-base --is-ancestor "${GITHUB_SHA}" origin/main' in run
        version = _step_index(test, lambda s: spec["manifest"] in str(s.get("run", "")))
        check = test["steps"][version]["run"]
        assert f'test "clients/{lang}/v${{version}}" = "${{GITHUB_REF_NAME}}"' in check
        install = _step_index(test, lambda s: "pip install -e ." in str(s.get("run", "")))
        assert on_main < install and version < install

    def test_the_test_job_runs_exactly_what_ci_runs_for_this_client(self, lang: str) -> None:
        spec = CLIENTS[lang]
        ci = _load("ci.yml")["jobs"][lang]
        test = _load(spec["workflow"])["jobs"]["test"]
        ci_commands = _commands(ci, spec["tool"])
        assert ci_commands, f"ci.yml's {lang} job runs no {spec['tool'].strip()}"
        assert _commands(test, spec["tool"]) == ci_commands
        for job in (ci, test):
            runs = [str(step.get("run", "")) for step in job["steps"]]
            assert "pip install -e ." in runs
            assert any(
                (step.get("env") or {}).get("AIRLOCK_PYTHON") == "python" for step in job["steps"]
            )

    def test_only_the_publish_job_may_request_an_oidc_token(self, lang: str) -> None:
        spec = CLIENTS[lang]
        jobs = _load(spec["workflow"])["jobs"]
        assert "permissions" not in jobs["test"]
        wanted = {"contents": "read"}
        if spec["oidc"]:
            wanted["id-token"] = "write"
        assert jobs["publish"]["permissions"] == wanted

    def test_only_the_publish_job_reads_secrets_and_the_setup_page_names_each(
        self, lang: str
    ) -> None:
        spec = CLIENTS[lang]
        jobs = _load(spec["workflow"])["jobs"]
        assert "secrets." not in yaml.safe_dump(jobs["test"])
        read = set(re.findall(r"secrets\.([A-Z0-9_]+)", yaml.safe_dump(jobs["publish"])))
        assert read == spec["secrets"]
        setup = SETUP.read_text(encoding="utf-8")
        for secret in spec["secrets"]:
            assert f"gh secret set {secret} -R sattyamjjain/agent-airlock" in setup

    def test_the_setup_page_and_the_client_page_name_this_workflow(self, lang: str) -> None:
        spec = CLIENTS[lang]
        assert (WORKFLOWS / spec["workflow"]).is_file()
        setup = SETUP.read_text(encoding="utf-8")
        assert f"`{spec['workflow']}`" in setup
        assert f"`clients/{lang}/vX.Y.Z`" in setup
        page = (ROOT / "docs" / "clients" / spec["page"]).read_text(encoding="utf-8")
        assert f".github/workflows/{spec['workflow']}" in page
        assert "../distribution/client-registries.md" in page

    def test_each_page_gives_the_registry_install(self, lang: str) -> None:
        """0.18.2 put each client on its registry, so its page installs from there."""
        install = {
            "rust": "$ cargo add agent-airlock-client",
            "dotnet": "$ dotnet add package AgentAirlock.Client",
            "java": "<artifactId>agent-airlock-client</artifactId>",
        }[lang]
        page = (ROOT / "docs" / "clients" / CLIENTS[lang]["page"]).read_text(encoding="utf-8")
        assert install in page
        assert "not published yet" not in page
        assert "since 0.18.2" in page
        assert "on their registries since 0.18.2" in SETUP.read_text(encoding="utf-8")


class TestTheTrustedPublisherFields:
    """crates.io and nuget.org bind a trusted publisher to the workflow's file name."""

    def test_crates_io(self) -> None:
        setup = SETUP.read_text(encoding="utf-8")
        assert "Workflow filename: `publish-crates.yml`" in setup
        assert "Repository owner: `sattyamjjain`" in setup
        assert "Repository name: `agent-airlock`" in setup

    def test_nuget_org(self) -> None:
        setup = SETUP.read_text(encoding="utf-8")
        assert "Workflow File: `publish-nuget.yml`" in setup
        assert "Repository Owner: `sattyamjjain`" in setup
        assert "Repository: `agent-airlock`" in setup


class TestTheRustPublish:
    def test_it_uses_the_first_publish_token_or_else_oidc(self) -> None:
        steps = _load("publish-crates.yml")["jobs"]["publish"]["steps"]
        auth = next(s for s in steps if s.get("id") == "auth")
        assert auth["uses"].startswith("rust-lang/crates-io-auth-action@")
        assert auth["if"] == "steps.mode.outputs.auth == 'trusted'"
        publish = next(s for s in steps if s.get("name") == "Publish")
        assert publish["env"] == {
            "CARGO_REGISTRY_TOKEN": (
                "${{ steps.auth.outputs.token || secrets.CRATES_IO_FIRST_PUBLISH_TOKEN }}"
            )
        }
        assert publish["run"].strip() == "cargo publish --locked"


class TestTheDotnetPublish:
    def test_the_one_hour_key_is_requested_after_the_pack_and_used_for_the_push(self) -> None:
        job = _load("publish-nuget.yml")["jobs"]["publish"]
        pack = _step_index(job, lambda s: "dotnet pack" in str(s.get("run", "")))
        login = _step_index(job, lambda s: str(s.get("uses", "")).startswith("NuGet/login@"))
        push = _step_index(job, lambda s: "dotnet nuget push" in str(s.get("run", "")))
        assert pack < login < push
        steps = job["steps"]
        assert steps[login]["with"] == {"user": "${{ secrets.NUGET_USER }}"}
        assert steps[push]["env"] == {"NUGET_API_KEY": "${{ steps.login.outputs.NUGET_API_KEY }}"}
        assert "--source https://api.nuget.org/v3/index.json" in steps[push]["run"]


class TestTheJavaPublish:
    def test_the_release_profile_carries_what_central_requires(self) -> None:
        pom = POM.read_text(encoding="utf-8")
        assert "<developers>" in pom and "<developerConnection>" in pom
        profile = pom.split("<id>release</id>", 1)[1]
        for artifact in (
            "maven-source-plugin",
            "maven-javadoc-plugin",
            "maven-gpg-plugin",
            "central-publishing-maven-plugin",
        ):
            assert f"<artifactId>{artifact}</artifactId>" in profile
        assert "<signer>bc</signer>" in profile
        assert "<publishingServerId>central</publishingServerId>" in profile

    def test_the_settings_server_matches_the_plugin_and_reads_the_token_secrets(self) -> None:
        steps = _load("publish-maven.yml")["jobs"]["publish"]["steps"]
        java = next(s for s in steps if str(s.get("uses", "")).startswith("actions/setup-java@"))
        assert java["with"]["server-id"] == "central"
        assert java["with"]["server-username"] == "MAVEN_CENTRAL_USERNAME"
        assert java["with"]["server-password"] == "MAVEN_CENTRAL_PASSWORD"
        deploy = next(s for s in steps if "deploy" in str(s.get("run", "")))
        assert deploy["run"].strip() == "mvn -B -ntp -P release -DskipTests deploy"
        assert set(deploy["env"]) == CLIENTS["java"]["secrets"]
