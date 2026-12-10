"""The project's trust files say only what the repository backs (0.18.0).

Five files describe the project to people and tools that never read its code:
``docs/.well-known/security.txt`` (RFC 9116), ``security-insights.yml`` (OpenSSF Security
Insights 2.2.0), the OpenVEX documents under ``vex/``, the export-control statement
(``docs/legal/export-control.md``) and the NIST SSDF map (``docs/compliance/ssdf.md``).
Each is held here to its published format, through a vendored schema where one exists, and
to the repository facts it states, so a fact that changes in one place fails CI instead of
leaving a stale statement behind.

Two checks fail on the calendar by design. security.txt's ``Expires`` must stay under a year
ahead (RFC 9116 section 2.5.5 recommends it) and these tests fail 30 days before it passes;
the renewal steps are in the file's own comments. The SSDF map fails 180 days after its
``last_verified``.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
import tomllib
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SECURITY_MD = ROOT / "SECURITY.md"
SECURITY_TXT = DOCS / ".well-known" / "security.txt"
INSIGHTS = ROOT / "security-insights.yml"
VEX_DIR = ROOT / "vex"
EXPORT_PAGE = DOCS / "legal" / "export-control.md"
SSDF_PAGE = DOCS / "compliance" / "ssdf.md"
SI_FIXTURES = ROOT / "tests" / "fixtures" / "security_insights"
VEX_FIXTURES = ROOT / "tests" / "fixtures" / "openvex"

REPO = "https://github.com/sattyamjjain/agent-airlock"
ADVISORY_FORM = f"{REPO}/security/advisories/new"
SECURITY_MD_URL = f"{REPO}/blob/main/SECURITY.md"
SITE = "https://sattyamjjain.github.io/agent-airlock/"

#: security.txt must be renewed this many days before Expires passes.
RENEWAL_WINDOW_DAYS = 30

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _load_script(name: str) -> ModuleType:
    """Import ``scripts/<name>.py``; registered so its dataclasses can find their module."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _validator(schema_path: Path) -> Draft202012Validator:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)


def _errors(validator: Draft202012Validator, instance: object) -> list[str]:
    return sorted(
        f"{'/'.join(map(str, e.absolute_path))}: {e.message}"
        for e in validator.iter_errors(instance)
    )


def _site_url() -> str:
    match = re.search(r"^site_url:\s*(\S+)\s*$", (ROOT / "mkdocs.yml").read_text(), re.M)
    assert match, "mkdocs.yml has no site_url"
    return match.group(1)


# ---------------------------------------------------------------------------------------
# security.txt (RFC 9116, https://www.rfc-editor.org/rfc/rfc9116)
# ---------------------------------------------------------------------------------------


def _security_txt_fields() -> list[tuple[str, str]]:
    fields: list[tuple[str, str]] = []
    for line in SECURITY_TXT.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, sep, value = line.partition(": ")
        assert sep and re.fullmatch(r"[A-Za-z-]+", name), f"not a field line: {line!r}"
        fields.append((name, value.strip()))
    return fields


def _values(name: str) -> list[str]:
    return [value for field, value in _security_txt_fields() if field.lower() == name.lower()]


def publishes_well_known(mkdocs_text: str) -> bool:
    """True when ``exclude_docs`` re-includes ``.well-known/``.

    MkDocs excludes every path that starts with a dot by default (its ``_default_exclude``
    is ``.*``), so without a negated pattern the file is never published.
    """
    block = re.search(r"^exclude_docs:\s*\|\n((?:[ \t]+.*\n?)+)", mkdocs_text, re.M)
    if block is None:
        return False
    patterns = {line.split("#", 1)[0].strip() for line in block.group(1).splitlines()}
    accepted = {"!/.well-known/", "!.well-known/", "!.well-known", "!/.well-known/security.txt"}
    return bool(patterns & accepted)


class TestSecurityTxt:
    def test_the_file_is_plain_utf8_with_line_feeds_and_small(self) -> None:
        raw = SECURITY_TXT.read_bytes()
        raw.decode("utf-8")
        assert b"\r" not in raw
        assert raw.endswith(b"\n")
        assert len(raw) < 32 * 1024  # RFC 9116 section 5.4

    def test_contact_is_the_advisory_form_and_security_md(self) -> None:
        assert _values("Contact") == [ADVISORY_FORM, SECURITY_MD_URL]

    def test_policy_and_preferred_languages(self) -> None:
        assert _values("Policy") == [SECURITY_MD_URL]
        assert _values("Preferred-Languages") == ["en"]

    def test_canonical_is_where_mkdocs_publishes_it(self) -> None:
        site = _site_url()
        assert site == SITE
        assert _values("Canonical") == [f"{site}.well-known/security.txt"]

    def test_every_web_uri_uses_https(self) -> None:
        for name, value in _security_txt_fields():
            if name in {"Contact", "Policy", "Canonical", "Encryption", "Acknowledgments"}:
                assert value.startswith("https://"), (name, value)

    def test_it_holds_no_email_address(self) -> None:
        text = SECURITY_TXT.read_text(encoding="utf-8")
        assert "mailto:" not in text
        assert not _EMAIL.search(text)

    def test_contact_and_policy_still_match_security_md(self) -> None:
        assert ADVISORY_FORM in SECURITY_MD.read_text(encoding="utf-8")

    def test_expires_appears_once_and_is_rfc3339(self) -> None:
        (expires,) = _values("Expires")
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", expires), expires

    def test_expires_is_ahead_by_more_than_the_renewal_window(self) -> None:
        (expires,) = _values("Expires")
        when = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        now = datetime.now(tz=UTC)
        assert when - now > timedelta(days=RENEWAL_WINDOW_DAYS), (
            f"security.txt expires {expires}: renew it now. Re-check every line against "
            "SECURITY.md, move Expires to a date less than a year from today, and merge so "
            "docs.yml redeploys the site."
        )

    def test_expires_is_less_than_a_year_out(self) -> None:
        (expires,) = _values("Expires")
        when = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        assert when - datetime.now(tz=UTC) < timedelta(days=365), expires

    def test_the_renewal_note_is_in_the_file(self) -> None:
        text = SECURITY_TXT.read_text(encoding="utf-8")
        assert "# Renewal:" in text and "tests/test_trust_files_0_18_0.py" in text

    def test_the_well_known_check_reads_mkdocs_exclusions(self) -> None:
        assert not publishes_well_known("site_name: x\n")
        assert publishes_well_known("site_name: x\nexclude_docs: |\n  !/.well-known/\nnav: []\n")
        assert not publishes_well_known("exclude_docs: |\n  drafts/\n")

    def test_mkdocs_publishes_the_well_known_directory(self) -> None:
        assert publishes_well_known((ROOT / "mkdocs.yml").read_text(encoding="utf-8")), (
            "mkdocs.yml must re-include docs/.well-known/ (exclude_docs: '!/.well-known/'), "
            "or the site never serves security.txt"
        )


# ---------------------------------------------------------------------------------------
# security-insights.yml (OpenSSF Security Insights 2.2.0, https://github.com/ossf/security-insights)
# ---------------------------------------------------------------------------------------


def _insights() -> dict[str, Any]:
    loaded = yaml.safe_load(INSIGHTS.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _si_validator() -> Draft202012Validator:
    return _validator(SI_FIXTURES / "security-insights-2.2.0.schema.json")


def _strings(node: object) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for value in node.values() for s in _strings(value)]
    if isinstance(node, list):
        return [s for value in node for s in _strings(value)]
    return []


def _lock_version(lock: str, package: str) -> str:
    text = (ROOT / "requirements" / lock).read_text(encoding="utf-8")
    match = re.search(rf"^{re.escape(package)}==(\S+)", text, re.M)
    assert match, f"{package} is not pinned in requirements/{lock}"
    return match.group(1)


def _tool(name: str) -> dict[str, Any]:
    tools = _insights()["repository"]["security"]["tools"]
    (tool,) = [t for t in tools if t["name"] == name]
    return tool


class TestSecurityInsightsSchema:
    def test_the_vendored_files_are_the_ones_recorded(self) -> None:
        provenance = json.loads((SI_FIXTURES / "PROVENANCE.json").read_text(encoding="utf-8"))
        assert provenance["spec_version"] == "2.2.0"
        for name, entry in provenance["files"].items():
            assert _sha256(SI_FIXTURES / name) == entry["sha256"], name

    def test_the_file_validates_against_the_schema(self) -> None:
        assert _errors(_si_validator(), _insights()) == []

    def test_upstream_examples_validate_too(self) -> None:
        # Upstream's CI checks these with cue vet; the derived JSON Schema must agree.
        for name in ("upstream-example-minimum.yml", "upstream-example-full.yml"):
            example = yaml.safe_load((SI_FIXTURES / name).read_text(encoding="utf-8"))
            assert _errors(_si_validator(), example) == [], name

    @pytest.mark.parametrize(
        "mutate",
        [
            lambda d: d.pop("header"),
            lambda d: d.update(unknown=True),
            lambda d: d["repository"].update(status="shiny"),
            lambda d: d["header"].update({"last-reviewed": "2026-13-45"}),
            lambda d: d["repository"]["security"]["tools"][0].update(type="magic"),
            lambda d: d["project"]["vulnerability-reporting"].pop("reports-accepted"),
        ],
        ids=["no-header", "unknown-key", "bad-status", "bad-date", "bad-tool-type", "no-flag"],
    )
    def test_the_schema_refuses_a_broken_file(self, mutate: Any) -> None:
        document = _insights()
        mutate(document)
        assert _errors(_si_validator(), document)

    def test_it_declares_the_vendored_schema_version(self) -> None:
        assert _insights()["header"]["schema-version"] == "2.2.0"

    def test_review_dates_are_not_in_the_future(self) -> None:
        header = _insights()["header"]
        # A day of slack: the date is written in the reviewer's time zone, CI runs in UTC.
        latest = datetime.now(tz=UTC).date() + timedelta(days=1)
        for key in ("last-updated", "last-reviewed"):
            assert date.fromisoformat(header[key]) <= latest, key


class TestSecurityInsightsFacts:
    def test_every_repository_link_resolves(self) -> None:
        for value in _strings(_insights()):
            for path in re.findall(rf"{re.escape(REPO)}/blob/main/(\S+)", value):
                assert (ROOT / path).is_file(), path

    def test_every_docs_site_link_resolves(self) -> None:
        for value in _strings(_insights()):
            for page in re.findall(rf"{re.escape(SITE)}(\S*)", value):
                stem = page.strip("/")
                candidates = [DOCS / "index.md"] if not stem else [DOCS / f"{stem}.md"]
                candidates.append(DOCS / stem / "index.md")
                assert any(c.is_file() for c in candidates), page

    def test_people_are_named_by_handle_only(self) -> None:
        data = _insights()
        maintainers = (ROOT / "MAINTAINERS.md").read_text(encoding="utf-8")
        people = data["project"]["administrators"] + data["repository"]["core-team"]
        for person in people:
            assert set(person) <= {"name", "social", "primary"}, person
            assert f"@{person['name']}" in maintainers
            assert person["social"] == f"https://github.com/{person['name']}"
        assert not _EMAIL.search(INSIGHTS.read_text(encoding="utf-8"))

    def test_vulnerability_reporting_matches_security_md(self) -> None:
        reporting = _insights()["project"]["vulnerability-reporting"]
        assert reporting["policy"] == SECURITY_MD_URL
        assert ADVISORY_FORM in reporting["comment"]
        assert reporting["reports-accepted"] is True
        security = SECURITY_MD.read_text(encoding="utf-8")
        for target in ("within 3 business days", "within 7 days", "within 30 days"):
            assert target in security and target in reporting["comment"], target

    def test_the_licence_matches_pyproject(self) -> None:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        assert _insights()["repository"]["license"]["expression"] == project["project"]["license"]

    def test_tool_versions_match_the_locks(self) -> None:
        assert _tool("Bandit")["version"] == _lock_version("security-tools.txt", "bandit")
        assert _tool("pip-audit")["version"] == _lock_version("pip-audit.txt", "pip-audit")

    def test_the_codeql_ruleset_is_the_query_suite_ci_runs(self) -> None:
        codeql = (ROOT / ".github" / "workflows" / "codeql.yml").read_text(encoding="utf-8")
        (suite,) = re.findall(r"queries:\s*(\S+)", codeql)
        assert _tool("CodeQL")["rulesets"] == [suite]

    def test_every_workflow_named_in_a_tool_comment_exists(self) -> None:
        for tool in _insights()["repository"]["security"]["tools"]:
            for name in re.findall(r"\b([a-z-]+\.yml)\b", tool.get("comment", "")):
                found = ROOT / ".github" / "workflows" / name
                assert found.is_file() or (ROOT / ".github" / name).is_file(), name

    def test_the_release_section_matches_publish_yml(self) -> None:
        publish = (ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
        for needle in (
            "pypa/gh-action-pypi-publish",
            "id-token: write",
            "release-assets:",
            "release-assets/agent-airlock-${GITHUB_REF_NAME}.cdx.json",
            "SHA256SUMS",
            "serve-image:",
            "cosign sign",
            "actions/attest-build-provenance",
            "provenance: mode=max",
            "sigstore/gh-action-sigstore-python@",
            "cp sigstore-bundles/*.sigstore.json release-assets/",
        ):
            assert needle in publish, needle
        release = _insights()["repository"]["release"]
        locations = [a["location"] for a in release["attestations"]]
        assert (
            f"{REPO}/releases/download/v{{version}}/agent-airlock-v{{version}}.cdx.json"
            in locations
        )
        assert f"{REPO}/releases/download/v{{version}}/{{filename}}.sigstore.json" in locations
        uris = {p["uri"] for p in release["distribution-points"]}
        assert "ghcr.io/sattyamjjain/agent-airlock-serve" in uris
        assert "https://pypi.org/project/agent-airlock/" in uris


# ---------------------------------------------------------------------------------------
# OpenVEX documents (https://github.com/openvex/spec/blob/v0.2.0/OPENVEX-SPEC.md)
# ---------------------------------------------------------------------------------------


def _gen_vex() -> ModuleType:
    return _load_script("gen_vex")


def _vex_documents() -> list[Path]:
    return sorted(VEX_DIR.glob("*.openvex.json"))


_SAMPLE = """# Security Policy

### Fixed security issues

| Fixed in | Issue |
| --- | --- |
| v1.2.3 | [GHSA-2222-3333-4444](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-2222-3333-4444): `thing` was wrong. High |
| v0.1.0 | [An old fix](docs/x.md) (no advisory) |

### Published measurements
"""


class TestVexDocuments:
    def test_the_vendored_schema_is_the_one_recorded(self) -> None:
        provenance = json.loads((VEX_FIXTURES / "PROVENANCE.json").read_text(encoding="utf-8"))
        for name, entry in provenance["files"].items():
            assert _sha256(VEX_FIXTURES / name) == entry["sha256"], name

    def test_vex_is_in_step_with_security_md(self) -> None:
        gen = _gen_vex()
        assert gen.problems(SECURITY_MD.read_text(encoding="utf-8"), VEX_DIR) == []

    def test_there_is_one_document_per_listed_advisory(self) -> None:
        gen = _gen_vex()
        listed = {a.ghsa for a in gen.parse_advisories(SECURITY_MD.read_text(encoding="utf-8"))}
        assert listed, "SECURITY.md lists no GHSA advisory"
        assert {p.name.removesuffix(".openvex.json") for p in _vex_documents()} == listed

    def test_every_document_validates_against_the_openvex_schema(self) -> None:
        validator = _validator(VEX_FIXTURES / "openvex_json_schema_0.2.0.json")
        for path in _vex_documents():
            document = json.loads(path.read_text(encoding="utf-8"))
            assert _errors(validator, document) == [], path.name

    def test_each_statement_is_fixed_in_the_version_security_md_names(self) -> None:
        gen = _gen_vex()
        fixed = {
            a.ghsa: a.fixed_in
            for a in gen.parse_advisories(SECURITY_MD.read_text(encoding="utf-8"))
        }
        for path in _vex_documents():
            document = json.loads(path.read_text(encoding="utf-8"))
            ghsa = path.name.removesuffix(".openvex.json")
            assert document["@context"] == "https://openvex.dev/ns/v0.2.0"
            assert isinstance(document["version"], int) and document["version"] >= 1
            datetime.fromisoformat(document["timestamp"].replace("Z", "+00:00"))
            (statement,) = document["statements"]
            assert statement["status"] == "fixed"
            assert statement["vulnerability"]["name"] == ghsa
            assert statement["vulnerability"]["@id"] == f"{REPO}/security/advisories/{ghsa}"
            (product,) = statement["products"]
            assert product["@id"] == f"pkg:pypi/agent-airlock@{fixed[ghsa]}"
            assert product["identifiers"] == {"purl": product["@id"]}

    def test_no_document_invents_a_cve_id(self) -> None:
        for path in _vex_documents():
            assert "CVE-" not in path.read_text(encoding="utf-8"), path.name


class TestVexGenerator:
    NOW = datetime(2027, 1, 2, 3, 4, 5, tzinfo=UTC)

    def test_it_reads_only_the_ghsa_rows_and_strips_the_severity(self) -> None:
        (advisory,) = _gen_vex().parse_advisories(_SAMPLE)
        assert advisory.ghsa == "GHSA-2222-3333-4444"
        assert advisory.fixed_in == "1.2.3"
        assert advisory.description == "thing was wrong."
        assert advisory.severity == "high"

    def test_a_row_linking_elsewhere_is_refused(self) -> None:
        bad = _SAMPLE.replace(
            "security/advisories/GHSA-2222-3333-4444)", "security/advisories/GHSA-2222-3333-5555)"
        )
        with pytest.raises(ValueError, match="links to"):
            _gen_vex().parse_advisories(bad)

    def test_a_row_listed_twice_is_refused(self) -> None:
        row = next(line for line in _SAMPLE.splitlines() if "GHSA-" in line)
        doubled = _SAMPLE.replace(row, f"{row}\n{row}")
        with pytest.raises(ValueError, match="twice"):
            _gen_vex().parse_advisories(doubled)

    def test_a_new_document_is_version_one_stamped_now(self, tmp_path: Path) -> None:
        gen = _gen_vex()
        assert gen.write(_SAMPLE, tmp_path, self.NOW) == ["GHSA-2222-3333-4444.openvex.json"]
        document = json.loads((tmp_path / "GHSA-2222-3333-4444.openvex.json").read_text())
        assert document["version"] == 1
        assert document["timestamp"] == "2027-01-02T03:04:05Z"
        assert "last_updated" not in document
        assert gen.problems(_SAMPLE, tmp_path) == []

    def test_an_unchanged_document_keeps_its_bytes(self, tmp_path: Path) -> None:
        gen = _gen_vex()
        gen.write(_SAMPLE, tmp_path, self.NOW)
        before = (tmp_path / "GHSA-2222-3333-4444.openvex.json").read_bytes()
        assert gen.write(_SAMPLE, tmp_path, self.NOW + timedelta(days=9)) == []
        assert (tmp_path / "GHSA-2222-3333-4444.openvex.json").read_bytes() == before

    def test_a_changed_fix_bumps_the_version_and_keeps_the_issue_time(self, tmp_path: Path) -> None:
        gen = _gen_vex()
        gen.write(_SAMPLE, tmp_path, self.NOW)
        moved = _SAMPLE.replace("| v1.2.3 |", "| v1.2.4 |")
        assert gen.problems(moved, tmp_path) == [
            "stale: GHSA-2222-3333-4444.openvex.json does not match SECURITY.md"
        ]
        later = self.NOW + timedelta(days=1)
        gen.write(moved, tmp_path, later)
        document = json.loads((tmp_path / "GHSA-2222-3333-4444.openvex.json").read_text())
        assert document["version"] == 2
        assert document["timestamp"] == "2027-01-02T03:04:05Z"
        assert document["last_updated"] == "2027-01-03T03:04:05Z"
        assert "@1.2.4" in document["statements"][0]["products"][0]["@id"]

    def test_missing_orphan_and_reformatted_documents_are_reported(self, tmp_path: Path) -> None:
        gen = _gen_vex()
        assert gen.problems(_SAMPLE, tmp_path) == ["missing: GHSA-2222-3333-4444.openvex.json"]
        gen.write(_SAMPLE, tmp_path, self.NOW)
        path = tmp_path / "GHSA-2222-3333-4444.openvex.json"
        path.write_text(json.dumps(json.loads(path.read_text())), encoding="utf-8")
        (tmp_path / "GHSA-cccc-cccc-cccc.openvex.json").write_text("{}", encoding="utf-8")
        assert gen.problems(_SAMPLE, tmp_path) == [
            "formatting: GHSA-2222-3333-4444.openvex.json is not in the generator's format",
            "orphan: GHSA-cccc-cccc-cccc.openvex.json names no advisory in SECURITY.md",
        ]

    def test_check_passes_on_the_repository(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert _gen_vex().main(["--check"]) == 0
        assert "OK" in capsys.readouterr().out


# ---------------------------------------------------------------------------------------
# Export-control statement
# ---------------------------------------------------------------------------------------


class TestExportControlStatement:
    def _page(self) -> str:
        """The page with each run of whitespace folded to one space, so a wrap cannot hide text."""
        return re.sub(r"\s+", " ", EXPORT_PAGE.read_text(encoding="utf-8"))

    def test_it_says_it_is_not_legal_advice(self) -> None:
        page = self._page()
        assert "maintainers' understanding" in page
        assert "It is not legal advice" in page

    def test_it_cites_the_provisions_by_their_exact_numbers(self) -> None:
        page = self._page()
        for citation in (
            "15 CFR 734.3(b)(3)",
            "15 CFR 734.7",
            "§ 734.7(a)(4)",
            "15 CFR 742.15(b)",
            "§ 742.15(b)(1)",
            "§ 742.15(b)(2)",
            "15 CFR 772.1",
        ):
            assert citation in page, citation

    def test_it_makes_no_eccn_claim(self) -> None:
        page = self._page()
        assert set(re.findall(r"\b\d[A-E]\d{3}\b", page)) <= {"5D002"}
        assert "make no claim about its Export" in page
        assert "is classified under" not in page

    def test_the_algorithms_it_names_are_in_the_inventory(self) -> None:
        inventory = (DOCS / "security" / "cryptography.md").read_text(encoding="utf-8")
        for algorithm in ("SHA-256", "HMAC-SHA-256", "Ed25519", "ML-DSA", "RSA-PSS"):
            assert algorithm in self._page() and algorithm in inventory, algorithm
        assert "It encrypts nothing" in inventory
        assert "It does not terminate TLS" in inventory

    def test_cryptography_is_optional_and_not_in_the_serve_image(self) -> None:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        core = " ".join(project["project"]["dependencies"])
        assert "cryptography" not in core
        extras = project["project"]["optional-dependencies"]
        for extra in ("crypto", "attested"):
            assert any(r.startswith("cryptography") for r in extras[extra]), extra
        serve = (ROOT / "deploy" / "serve" / "requirements.txt").read_text(encoding="utf-8")
        assert not re.search(r"^cryptography==", serve, re.M)
        dockerfile = (ROOT / "deploy" / "serve" / "Dockerfile").read_text(encoding="utf-8")
        assert "pip install --no-deps /tmp/dist/agent_airlock-" in dockerfile

    def test_its_relative_links_resolve(self) -> None:
        page = EXPORT_PAGE.read_text(encoding="utf-8")
        for target in re.findall(r"\]\((?!https?://)([^)#\s]+)", page):
            assert (EXPORT_PAGE.parent / target).resolve().is_file(), target


# ---------------------------------------------------------------------------------------
# NIST SSDF map (SP 800-218 v1.1, https://doi.org/10.6028/NIST.SP.800-218)
# ---------------------------------------------------------------------------------------


def _ssdf() -> ModuleType:
    return _load_script("gen_ssdf_map")


def _ssdf_yaml_with(tmp_path: Path, old: str, new: str) -> Path:
    text = (ROOT / "scripts" / "ssdf_coverage.yaml").read_text(encoding="utf-8")
    assert old in text, old
    target = tmp_path / "ssdf.yaml"
    target.write_text(text.replace(old, new, 1), encoding="utf-8")
    return target


class TestSsdfMap:
    def test_the_page_is_the_render_of_the_yaml(self) -> None:
        gen = _ssdf()
        assert SSDF_PAGE.read_text(encoding="utf-8") == gen.render_page(gen.load()), (
            "docs/compliance/ssdf.md is stale: run python3 scripts/gen_ssdf_map.py --write"
        )

    def test_every_evidence_path_exists(self) -> None:
        gen = _ssdf()
        assert gen.missing_evidence(gen.load()) == []

    def test_evidence_paths_stay_inside_the_repository(self) -> None:
        for task in _ssdf().load().tasks:
            for path in task.evidence:
                assert not path.startswith("/") and ".." not in Path(path).parts, path

    def test_it_maps_every_ssdf_1_1_task(self) -> None:
        gen = _ssdf()
        ssdf = gen.load()
        assert len(gen.TASK_IDS) == 42
        assert tuple(t.id for t in ssdf.tasks) == gen.TASK_IDS
        assert ssdf.spec_version == "1.1"
        assert {p.id for p in ssdf.practices} == {t.practice for t in ssdf.tasks}

    def test_it_is_not_stale(self) -> None:
        gen = _ssdf()
        assert gen.stale_reasons(gen.load()) == []

    def test_it_goes_stale_after_the_window(self) -> None:
        gen = _ssdf()
        ssdf = gen.load()
        verified = date.fromisoformat(ssdf.last_verified)
        assert gen.stale_reasons(ssdf, verified + timedelta(days=gen.FRESHNESS_DAYS)) == []
        late = verified + timedelta(days=gen.FRESHNESS_DAYS + 1)
        assert gen.stale_reasons(ssdf, late)

    def test_the_page_maps_and_never_claims_conformance(self) -> None:
        page = SSDF_PAGE.read_text(encoding="utf-8").lower()
        assert "maps each task" in page
        for word in ("compliant", "certified", "certification"):
            assert not re.search(rf"\b{word}\b", page), word

    @pytest.mark.parametrize(
        ("old", "new", "message"),
        [
            ('- id: "PO.2.2"', '- id: "PW.3.1"', "Moved"),
            ('status: "Not covered"', 'status: "Maybe"', "not one of"),
            ('evidence: ""', 'evidence: "x.md | y.md"', "splits a table cell"),
            ('- id: "RV.3.4"', '- id: "RV.3.9"', "exactly SSDF 1.1"),
            ('status: "Not covered"\n    how: "The project acquires', 'status: "Covered"\n    how: "The project acquires', "names no evidence"),
            ('last_verified: "2026-', 'last_verified: "2026/', "Invalid isoformat"),
        ],
        ids=["moved-task", "unknown-status", "pipe", "unknown-task", "covered-no-evidence", "bad-date"],
    )  # fmt: skip
    def test_the_loader_refuses_a_broken_map(
        self, tmp_path: Path, old: str, new: str, message: str
    ) -> None:
        with pytest.raises(ValueError, match=message):
            _ssdf().load(_ssdf_yaml_with(tmp_path, old, new))

    def test_check_passes_on_the_repository(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert _ssdf().main(["--check"]) == 0
        assert "OK" in capsys.readouterr().out
