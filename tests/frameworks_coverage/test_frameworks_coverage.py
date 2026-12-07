"""The MITRE ATLAS, Five Eyes and CSA AICM maps: sources, labels, evidence, pages, freshness.

``frameworks_coverage.yaml`` maps agent-airlock's controls to three frameworks and pre-fills
the AI-CAIQ. This file holds it to the sources as fetched (the item universes below were
transcribed from ATLAS data release v2026.11, the 1 May 2026 guidance and AICM 1.1.1 with
AI-CAIQ 1.1.0), to the code (every module imports, every test file exists, every ``# Step``
is in ``core.py``, every backticked name resolves), to its own rules (the Covered sets are
pinned, each Covered row runs on the call path), to the generated pages (byte-diff,
disclaimer, no compliance claim) and to the review interval of each source (freshness).
"""

from __future__ import annotations

import dataclasses
import importlib
import importlib.util
import re
from datetime import date, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import agent_airlock
from agent_airlock import policy_presets
from agent_airlock.config import AirlockConfig
from agent_airlock.frameworks_coverage import render as fc
from agent_airlock.frameworks_coverage.render import (
    AI_CAIQ,
    AICM,
    ATLAS,
    DISCLAIMERS,
    FIVE_EYES,
    FRAMEWORK_IDS,
    FRAMEWORKS_COVERAGE_PATH,
    PAGES,
    REVIEW_DAYS,
    STATUSES,
    FrameworksCoverage,
    load_frameworks_coverage,
    render_markdown,
    render_page,
    stale,
    stale_reasons,
)
from agent_airlock.policy import SecurityPolicy

REPO_ROOT = Path(__file__).resolve().parents[2]
CORE = REPO_ROOT / "src" / "agent_airlock" / "core.py"
SCRIPT = REPO_ROOT / "scripts" / "gen_frameworks_coverage.py"

#: Each source as fetched on 2026-12-07 (UTC). A new release is an explicit PR.
PINNED = {
    ATLAS: (
        "v2026.11",
        "2026-11-27",
        "e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce",
    ),
    FIVE_EYES: (
        "May 2026",
        "2026-05-01",
        "d41bc59cde8ddcc00bf69d09a3bef9f3c577225ba99f9d8aa61c2b76bc27b74d",
    ),
    AICM: (
        "1.1.1",
        "2026-08-04",
        "9fcc04ffdd0e88077331c3c650d1b7d5441370690d6b1a3f3f39c516a50741d2",
    ),
    AI_CAIQ: (
        "1.1.0",
        "2026-06-23",
        "3476859d1a3495f246b19905a89e5f29b6f777e3fd4d2a941d79260170861645",
    ),
}

#: ATLAS v2026.11 lists 44 mitigations, AML.M0000 to AML.M0043.
ATLAS_IDS = [f"AML.M{n:04d}" for n in range(44)]

#: The guidance's subsections in order, as (id, section, heading, bullet count). The counts
#: were read from both the PDF and the HTML publication; they agree.
FIVE_EYES_SUBSECTIONS = [
    ("DES-CTX", "Designing secure agents", "Controlled context", 2),
    ("DES-OVS", "Designing secure agents", "Oversight mechanisms", 3),
    ("DES-IDM", "Designing secure agents", "Identity management", 6),
    ("DES-DID", "Designing secure agents", "Defence in depth", 3),
    ("DEV-TST", "Developing secure agents", "Comprehensive testing", 4),
    ("DEV-EVL", "Developing secure agents", "Appropriate evaluation", 5),
    ("DEV-INP", "Developing secure agents", "Input management", 3),
    ("DEV-RED", "Developing secure agents", "Red teaming", 4),
    ("DEV-RES", "Developing secure agents", "Resilience", 3),
    ("DEV-ACC", "Developing secure agents", "Accountability", 4),
    ("DEV-TPC", "Developing secure agents", "Manage third-party components", 11),
    ("DEP-THM", "Deploying agents securely", "Threat modelling", 5),
    ("DEP-GOV", "Deploying agents securely", "Governance", 3),
    ("DEP-PRG", "Deploying agents securely", "Progressive deployment", 3),
    ("DEP-SBD", "Deploying agents securely", "Secure by default", 3),
    ("DEP-GRD", "Deploying agents securely", "Guardrails and constraints", 6),
    ("DEP-ISO", "Deploying agents securely", "Isolation", 3),
    ("OPS-MON", "Operating agents securely", "Monitoring and auditing", 14),
    ("OPS-VAL", "Operating agents securely", "Validate outputs", 3),
    ("OPS-HIL", "Operating agents securely", "Human in the loop", 6),
    ("OPS-PRF", "Operating agents securely", "Performance monitoring", 4),
    ("OPS-PRV", "Operating agents securely", "Privileges and authentication", 10),
    (
        "FUT-THI",
        "Defend against future risks",
        "Expand threat intelligence through collaboration",
        6,
    ),
    ("FUT-EVL", "Defend against future risks", "Develop robust, agent-specific evaluations", 4),
    (
        "FUT-STA",
        "Defend against future risks",
        "Leverage system-theoretic approaches to analyse security",
        4,
    ),
    ("PRE-DES", "Appendix A: cyber security prerequisites", "Design", 10),
    ("PRE-DEV", "Appendix A: cyber security prerequisites", "Development", 8),
]

#: AICM 1.1.1's domains in order with their control counts: 247 controls.
AICM_DOMAINS = {
    "A&A": 6,
    "AIS": 15,
    "BCR": 11,
    "CCC": 9,
    "CEK": 21,
    "DCS": 18,
    "DSP": 24,
    "GRC": 15,
    "HRS": 15,
    "IAM": 18,
    "IPY": 4,
    "I&S": 9,
    "LOG": 16,
    "MDS": 13,
    "SEF": 10,
    "STA": 16,
    "TVM": 13,
    "UEM": 14,
}

#: AI-CAIQ 1.1.0's question count under each AICM control the map answers for.
CAIQ_QUESTIONS = {
    "AIS-08": 2,
    "AIS-09": 1,
    "AIS-10": 1,
    "AIS-11": 1,
    "AIS-13": 1,
    "AIS-15": 1,
    "CCC-04": 1,
    "CCC-07": 1,
    "DSP-07": 1,
    "DSP-08": 2,
    "DSP-10": 1,
    "DSP-17": 1,
    "GRC-15": 1,
    "IAM-04": 1,
    "IAM-05": 1,
    "IAM-07": 1,
    "IAM-10": 2,
    "IAM-12": 1,
    "IAM-13": 2,
    "IAM-14": 1,
    "IAM-15": 1,
    "IAM-18": 1,
    "I&S-03": 2,
    "I&S-06": 1,
    "LOG-02": 1,
    "LOG-03": 2,
    "LOG-05": 2,
    "LOG-07": 2,
    "LOG-08": 1,
    "LOG-09": 1,
    "LOG-10": 1,
    "LOG-14": 2,
    "LOG-15": 1,
    "LOG-16": 1,
    "SEF-07": 2,
    "TVM-13": 2,
}

#: The only items with code on the call path and a test behind them, per framework.
COVERED = {
    ATLAS: {"AML.M0029"},
    FIVE_EYES: {
        *("DES-IDM-6", "DEP-GRD-2", "DEP-GRD-3", "OPS-HIL-1", "OPS-HIL-2", "OPS-HIL-3"),
        *("OPS-PRF-4", "OPS-PRV-2", "PRE-DES-6"),
    },
    AICM: {"IAM-18"},
}
#: The gaps the map admits: items that fit a tool-call layer and have no code.
NOT_COVERED = {ATLAS: {"AML.M0043"}, FIVE_EYES: {"OPS-PRV-3"}, AICM: set()}

#: A claim of compliance or certification, which a page may make only in its disclaimer.
_COMPLIANCE_CLAIM = re.compile(r"\b(?:compliant|certified|certification)\b", re.IGNORECASE)
#: Backticked ``name()`` / ``Class.method()`` (no arguments) and backticked CamelCase names.
_NAMED = re.compile(r"`@?([A-Za-z_][\w.]*)\(\)`|`([A-Z][\w]*(?:\.[A-Za-z_]\w*)*)`")
#: ``\`a\`, \`b\` and \`c\` are on by default``: every switch the sentence says is on.
_ON_BY_DEFAULT = re.compile(r"((?:`\w+`(?:,| and| or)? ?)+)(?:is |are )?on by default")


@pytest.fixture(scope="module")
def cov() -> FrameworksCoverage:
    return load_frameworks_coverage()


def _texts(cov: FrameworksCoverage) -> list[str]:
    """Every free text the map renders."""
    out = [m.how for m in cov.mechanisms] + [i.why for i in cov.items]
    out += [a.answer for a in cov.caiq] + [a.customer for a in cov.caiq]
    return out + [f.note for f in cov.frameworks]


class TestSources:
    def test_each_source_is_pinned(self, cov: FrameworksCoverage) -> None:
        for framework, (version, released, digest) in PINNED.items():
            source = cov.framework(framework)
            assert (source.version, source.released, source.source_sha256) == (
                version,
                released,
                digest,
            ), framework
            assert source.url.startswith("https://") and source.source.startswith("https://")

    def test_atlas_is_the_v2026_11_mitigation_list(self, cov: FrameworksCoverage) -> None:
        assert list(cov.decisions(ATLAS)) == ATLAS_IDS

    def test_the_guidance_subsections_are_its_own(self, cov: FrameworksCoverage) -> None:
        groups = [(g.group, g.section, g.title, g.count) for g in cov.groups_of(FIVE_EYES)]
        assert groups == FIVE_EYES_SUBSECTIONS
        assert sum(g[3] for g in groups) == 140

    def test_the_aicm_domains_are_its_own(self, cov: FrameworksCoverage) -> None:
        assert {g.group: g.count for g in cov.groups_of(AICM)} == AICM_DOMAINS
        assert [g.group for g in cov.groups_of(AICM)] == list(AICM_DOMAINS)
        assert sum(AICM_DOMAINS.values()) == len(cov.decisions(AICM)) == 247

    def test_every_item_is_decided_once(self, cov: FrameworksCoverage) -> None:
        for framework in (ATLAS, FIVE_EYES, AICM):
            universe = [x for g in cov.groups_of(framework) for x in g.item_ids]
            assert len(universe) == len(set(universe))
            assert sorted(cov.decisions(framework)) == sorted(universe)

    def test_caiq_question_counts_are_the_questionnaire_s(self, cov: FrameworksCoverage) -> None:
        rows = {
            i.id: i.caiq_questions for i in cov.items if i.framework == AICM and not i.group_row
        }
        answered = {k: v for k, v in rows.items() if v}
        assert answered == CAIQ_QUESTIONS

    def test_every_question_of_an_answered_control_is_answered(
        self, cov: FrameworksCoverage
    ) -> None:
        wanted = [f"{c}.{n}" for c, count in CAIQ_QUESTIONS.items() for n in range(1, count + 1)]
        assert sorted(a.question for a in cov.caiq) == sorted(wanted)
        assert len(cov.caiq) == 47


class TestStatuses:
    def test_labels_are_the_four(self, cov: FrameworksCoverage) -> None:
        assert {i.status for i in cov.items} <= set(STATUSES)

    @pytest.mark.parametrize("framework", [ATLAS, FIVE_EYES, AICM])
    def test_only_the_pinned_items_are_covered(
        self, cov: FrameworksCoverage, framework: str
    ) -> None:
        decided = cov.decisions(framework)
        assert {k for k, v in decided.items() if v.status == "Covered"} == COVERED[framework]
        assert {k for k, v in decided.items() if v.status == "Not covered"} == NOT_COVERED[
            framework
        ]

    def test_a_covered_row_runs_on_the_call_path_with_tests(self, cov: FrameworksCoverage) -> None:
        for item in cov.items:
            if item.status != "Covered":
                continue
            mechanisms = [cov.mechanism(k) for k in item.mechanisms]
            assert any(m.on_call_path and m.tests for m in mechanisms), item.id

    def test_rows_with_code_name_mechanisms_and_only_they_do(self, cov: FrameworksCoverage) -> None:
        for item in cov.items:
            assert bool(item.mechanisms) == (item.status in {"Covered", "Partly"}), item.id

    def test_group_rows_claim_no_code(self, cov: FrameworksCoverage) -> None:
        groups = [i for i in cov.items if i.group_row]
        assert groups and all(i.status in {"Out of scope", "Not covered"} for i in groups)

    def test_reasons_name_the_owner_or_the_gap(self, cov: FrameworksCoverage) -> None:
        for item in cov.items:
            assert len(item.why.split()) >= 10, f"a why of fewer than 10 words: {item.id}"
            if item.status == "Out of scope":
                assert item.why.startswith(fc.OWNING_LAYERS), item.id
            if item.status == "Not covered":
                assert item.why.startswith(fc.GAP_PREFIX), item.id

    def test_every_mechanism_is_used_and_tested(self, cov: FrameworksCoverage) -> None:
        used = {k for i in cov.items for k in i.mechanisms}
        assert used == {m.key for m in cov.mechanisms}
        assert all(m.tests and m.modules for m in cov.mechanisms)

    def test_answers_cite_their_control_s_mechanisms(self, cov: FrameworksCoverage) -> None:
        rows = {i.id: i for i in cov.items if i.framework == AICM}
        for answer in cov.caiq:
            assert set(answer.mechanisms) <= set(rows[answer.control].mechanisms)
            assert any(p in answer.answer.lower() for p in fc.EVIDENCE_PHRASES), answer.question


def _namespaces(modules: tuple[str, ...]) -> list[ModuleType]:
    return [*(importlib.import_module(m) for m in modules), agent_airlock, policy_presets]


def _resolve(dotted: str, namespaces: list[ModuleType]) -> bool:
    """Whether ``a.b.c`` names something in one of ``namespaces``."""
    first, *rest = dotted.split(".")
    for ns in namespaces:
        obj: Any = ns if ns.__name__.rsplit(".", 1)[-1] == first else getattr(ns, first, None)
        for part in rest:
            obj = getattr(obj, part, None)
        if obj is not None:
            return True
    return False


class TestEvidenceExists:
    """Each module, test, step, name, switch and command the map names is real."""

    def test_modules_import(self, cov: FrameworksCoverage) -> None:
        for mechanism in cov.mechanisms:
            for module in mechanism.modules:
                importlib.import_module(module)  # raises if the module is gone

    def test_test_paths_exist(self, cov: FrameworksCoverage) -> None:
        missing = [
            (m.key, t) for m in cov.mechanisms for t in m.tests if not (REPO_ROOT / t).is_file()
        ]
        assert not missing, f"test files that do not exist: {missing}"

    def test_named_steps_are_core_step_comments(self, cov: FrameworksCoverage) -> None:
        core = CORE.read_text(encoding="utf-8")
        for mechanism in cov.mechanisms:
            if mechanism.runs.startswith("step "):
                number = mechanism.runs.removeprefix("step ")
                assert re.search(rf"# Step {re.escape(number)}(?![\d.])", core), mechanism.key

    def test_names_in_a_mechanism_resolve_in_its_modules(self, cov: FrameworksCoverage) -> None:
        missing = [
            f"{m.key}: {name}"
            for m in cov.mechanisms
            for name in (x.group(1) or x.group(2) for x in _NAMED.finditer(m.how))
            if not _resolve(name, _namespaces(m.modules))
        ]
        assert not missing, f"names that resolve to nothing: {missing}"

    def test_names_in_reasons_and_answers_resolve(self, cov: FrameworksCoverage) -> None:
        namespaces = _namespaces(tuple(sorted({x for m in cov.mechanisms for x in m.modules})))
        texts = [i.why for i in cov.items] + [a.answer for a in cov.caiq]
        texts += [a.customer for a in cov.caiq]
        missing = [
            name
            for text in texts
            for name in (x.group(1) or x.group(2) for x in _NAMED.finditer(text))
            if not _resolve(name, namespaces)
        ]
        assert not missing, f"names that resolve to nothing: {missing}"

    def test_named_settings_are_real_fields(self, cov: FrameworksCoverage) -> None:
        policy_fields = {f.name for f in dataclasses.fields(SecurityPolicy)}
        config_fields = {f.name for f in dataclasses.fields(AirlockConfig)}
        checked = 0
        for text in _texts(cov):
            for name in re.findall(r"the policy sets `(\w+)`", text):
                assert name in policy_fields, f"SecurityPolicy has no {name}"
                checked += 1
            for name in re.findall(r"`SecurityPolicy\((\w+)=", text):
                assert name in policy_fields, f"SecurityPolicy has no {name}"
                checked += 1
            for name in re.findall(r"`AirlockConfig\((\w+)=", text):
                assert name in config_fields, f"AirlockConfig has no {name}"
                checked += 1
        assert checked >= 20  # the patterns read the sentences they are meant to

    def test_switches_said_to_be_on_by_default_are(self, cov: FrameworksCoverage) -> None:
        default = AirlockConfig()
        checked = 0
        for text in _texts(cov):
            for group in _ON_BY_DEFAULT.findall(text):
                for name in re.findall(r"`(\w+)`", group):
                    assert getattr(default, name) is True, f"{name} is not on by default"
                    checked += 1
        assert checked >= 4

    def test_named_commands_exist(self, cov: FrameworksCoverage) -> None:
        from agent_airlock.cli.__main__ import _COMMANDS

        named = set()
        for text in _texts(cov):
            named |= set(re.findall(r"`airlock ([\w-]+)", text))
            named |= set(re.findall(r"\bthe airlock ([\w-]+) command", text))
        assert named and named <= set(_COMMANDS), sorted(named - set(_COMMANDS))


class TestGeneratedPages:
    @pytest.mark.parametrize("framework", FRAMEWORK_IDS)
    def test_the_page_byte_matches_the_render(
        self, cov: FrameworksCoverage, framework: str
    ) -> None:
        page = REPO_ROOT / PAGES[framework]
        assert page.read_text(encoding="utf-8") == render_page(cov, framework), (
            f"{PAGES[framework]} is stale: python3 scripts/gen_frameworks_coverage.py --write"
        )

    def test_render_is_byte_stable(self, cov: FrameworksCoverage) -> None:
        again = load_frameworks_coverage()
        for framework in FRAMEWORK_IDS:
            assert render_markdown(cov, framework) == render_markdown(again, framework)

    @pytest.mark.parametrize("framework", FRAMEWORK_IDS)
    def test_the_header_names_its_source_and_this_test(self, framework: str) -> None:
        header = (REPO_ROOT / PAGES[framework]).read_text(encoding="utf-8").splitlines()[0]
        assert header.startswith("<!-- @generated")
        assert FRAMEWORKS_COVERAGE_PATH.relative_to(REPO_ROOT).as_posix() in header
        assert Path(__file__).relative_to(REPO_ROOT).as_posix() in header
        assert "scripts/gen_frameworks_coverage.py --write" in header

    @pytest.mark.parametrize("framework", FRAMEWORK_IDS)
    def test_the_page_disclaims_once_and_claims_nothing(self, framework: str) -> None:
        page = (REPO_ROOT / PAGES[framework]).read_text(encoding="utf-8")
        disclaimer = DISCLAIMERS[framework]
        assert page.count(disclaimer) == 1
        assert _COMPLIANCE_CLAIM.search(disclaimer)  # the check can fire
        found = _COMPLIANCE_CLAIM.findall(page.replace(disclaimer, ""))
        assert not found, f"a compliance or certification claim: {found}"
        assert "maps to" in page.lower() or "produces evidence for" in page.lower()

    @pytest.mark.parametrize("framework", FRAMEWORK_IDS)
    def test_no_em_dash_or_spaced_en_dash(self, framework: str) -> None:
        page = (REPO_ROOT / PAGES[framework]).read_text(encoding="utf-8")
        assert "\u2014" not in page and " \u2013 " not in page

    @pytest.mark.parametrize("framework", [ATLAS, FIVE_EYES, AICM])
    def test_every_item_is_on_its_page(self, cov: FrameworksCoverage, framework: str) -> None:
        page = (REPO_ROOT / PAGES[framework]).read_text(encoding="utf-8")
        cells = {
            cell
            for line in page.splitlines()
            if line.startswith("| ")
            for cell in line.split(" | ")[0].removeprefix("| ").split(", ")
        }
        assert set(cov.decisions(framework)) <= cells

    def test_every_answer_is_on_the_caiq_page_and_no_question_is(
        self, cov: FrameworksCoverage
    ) -> None:
        page = (REPO_ROOT / PAGES[AI_CAIQ]).read_text(encoding="utf-8")
        rows = [
            line for line in page.splitlines() if re.match(r"^\| [A-Z&]{3}-\d{2}\.\d+ \|", line)
        ]
        assert [r.split(" | ")[0].removeprefix("| ") for r in rows] == [
            a.question for a in cov.caiq
        ]
        # The questionnaire's text is CSA's: a row carrying a question mark has copied one.
        assert not [r for r in rows if "?" in r]


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gen_frameworks_coverage", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestTheScript:
    def test_check_passes_on_the_committed_pages(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert _load_script().main(["--check"]) == 0
        assert "4 pages up to date" in capsys.readouterr().out

    def test_check_fails_on_a_stale_page(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        script = _load_script()
        pages = script.render()
        for relative, text in pages.items():
            (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / relative).write_text(text, encoding="utf-8")
        (tmp_path / PAGES[AICM]).write_text("edited by hand\n", encoding="utf-8")
        monkeypatch.setattr(script, "ROOT", tmp_path)
        monkeypatch.setattr(script, "render", lambda: pages)
        assert script.stale_pages(pages) == [PAGES[AICM]]
        assert script.main(["--check"]) == 1
        assert script.main(["--write"]) == 0
        assert script.stale_pages(pages) == []


def _with_source(cov: FrameworksCoverage, framework: str, **changes: str) -> FrameworksCoverage:
    sources = tuple(
        dataclasses.replace(f, **changes) if f.framework == framework else f for f in cov.frameworks
    )
    return dataclasses.replace(cov, frameworks=sources)


class TestFreshness:
    def test_not_stale_today(self, cov: FrameworksCoverage) -> None:
        assert stale_reasons(cov) == []
        assert not stale(cov)

    def test_the_review_intervals(self) -> None:
        assert REVIEW_DAYS == {ATLAS: 92, FIVE_EYES: 183, AICM: 183, AI_CAIQ: 183}

    @pytest.mark.parametrize("framework", FRAMEWORK_IDS)
    def test_each_source_goes_stale_after_its_interval(
        self, cov: FrameworksCoverage, framework: str
    ) -> None:
        source = cov.framework(framework)
        deadline = date.fromisoformat(source.last_verified) + timedelta(days=REVIEW_DAYS[framework])

        def overdue(today: date) -> list[str]:
            return [r for r in stale_reasons(cov, today=today) if r.startswith(source.title)]

        assert overdue(deadline) == []
        (reason,) = overdue(deadline + timedelta(days=1))
        assert source.version in reason and "re-verify" in reason

    def test_a_moved_pin_with_rows_left_behind_is_stale(self, cov: FrameworksCoverage) -> None:
        moved = _with_source(
            cov, ATLAS, version="v2027.01", released="2027-01-30", last_verified="2027-02-01"
        )
        reasons = stale_reasons(moved, today=date(2027, 2, 2))
        assert len(reasons) == len(cov.decisions(ATLAS))
        assert all("before the pinned 2027-01-30" in r for r in reasons)

    def test_a_moved_caiq_pin_flags_every_answer(self, cov: FrameworksCoverage) -> None:
        moved = _with_source(cov, AI_CAIQ, released="2027-01-30", last_verified="2027-02-01")
        reasons = stale_reasons(moved, today=date(2027, 2, 2))
        assert len(reasons) == len(cov.caiq)

    def test_a_moved_and_reverified_pin_is_fresh(self, cov: FrameworksCoverage) -> None:
        moved = _with_source(cov, ATLAS, released="2027-01-30", last_verified="2027-02-01")
        items = tuple(
            dataclasses.replace(i, last_verified="2027-02-01") if i.framework == ATLAS else i
            for i in moved.items
        )
        fresh = dataclasses.replace(moved, items=items)
        assert not [r for r in stale_reasons(fresh, today=date(2027, 2, 2)) if "AML." in r]


_SOURCE = """  - framework: "{framework}"
    title: "t"
    publisher: "p"
    version: "1"
    released: "2026-11-27"
    url: "{url}"
    source: "https://example.org/source"
    source_sha256: "{sha}"
    last_verified: "{verified}"
    note: "n"
"""
_MAP = """last_verified_global: "2026-12-07"
frameworks:
{frameworks}groups:
  - framework: "atlas"
    group: "AML.M"
    title: "Mitigations"
    count: {atlas_count}
  - framework: "five-eyes"
    group: "{fe_group}"
    section: "S"
    title: "T"
    count: 1
  - framework: "aicm"
    group: "IAM"
    title: "Identity"
    count: 1
mechanisms:
  - key: "m1"
    runs: "{runs}"
    how: "h"
    modules: "agent_airlock.policy"
    tests: "tests/test_policy.py"
{extra_mechanisms}items:
  - framework: "atlas"
    id: "{atlas_id}"
    title: "t"
    status: "{atlas_status}"
    why: "{atlas_why}"
    mechanisms: "{atlas_mechanisms}"
    last_verified: "2026-12-07"
  - framework: "five-eyes"
    id: "DES-CTX-1"
    title: "t"
    status: "Out of scope"
    why: "Org policy: w"
    last_verified: "2026-12-07"
  - framework: "aicm"
    id: "IAM-01"
    title: "t"
    status: "{aicm_status}"
    why: "{aicm_why}"
    mechanisms: "{aicm_mechanisms}"
    caiq_questions: {caiq_questions}
    last_verified: "2026-12-07"
{extra_items}caiq:
  - question: "{question}"
    answer: "{answer}"
    customer: "c"
    mechanisms: "{answer_mechanisms}"
    last_verified: "2026-12-07"
"""
_DEFAULTS = {
    "atlas_count": "1",
    "fe_group": "DES-CTX",
    "runs": "step 2",
    "extra_mechanisms": "",
    "atlas_id": "AML.M0000",
    "atlas_status": "Partly",
    "atlas_why": "w",
    "atlas_mechanisms": "m1",
    "aicm_status": "Partly",
    "aicm_why": "w",
    "aicm_mechanisms": "m1",
    "caiq_questions": "1",
    "extra_items": "",
    "question": "IAM-01.1",
    "answer": "Maps to x",
    "answer_mechanisms": "m1",
}
_SHA = "0" * 64
_M2 = """  - key: "m2"
    runs: "step 2"
    how: "h"
    modules: "agent_airlock.policy"
    tests: "tests/test_policy.py"
"""
_DUPLICATE_ROW = """  - framework: "five-eyes"
    id: "DES-CTX-1"
    title: "t"
    status: "Out of scope"
    why: "Org policy: w"
    last_verified: "2026-12-07"
"""
_EMPTY_GROUP_ROW = """  - framework: "atlas"
    id: "AML.M"
    title: "t"
    status: "Out of scope"
    why: "Org policy: w"
    last_verified: "2026-12-07"
"""


def _frameworks(drop: str = "", **source: str) -> str:
    """The four sources; ``source`` overrides the ATLAS entry's url, sha or verified date."""
    base = {"url": "https://example.org", "sha": _SHA, "verified": "2026-12-07"}
    return "".join(
        _SOURCE.format(framework=f, **({**base, **source} if f == ATLAS else base))
        for f in FRAMEWORK_IDS
        if f != drop
    )


def _write(tmp_path: Path, frameworks: str | None = None, **overrides: str) -> Path:
    path = tmp_path / "frameworks.yaml"
    text = _MAP.format(frameworks=frameworks or _frameworks(), **{**_DEFAULTS, **overrides})
    path.write_text(text, encoding="utf-8")
    return path


class TestLoaderRejects:
    def test_a_minimal_map_loads(self, tmp_path: Path) -> None:
        cov = load_frameworks_coverage(_write(tmp_path))
        assert list(cov.decisions(ATLAS)) == ["AML.M0000"]
        assert [a.question for a in cov.caiq] == ["IAM-01.1"]

    def test_a_group_row_decides_the_rest_of_its_group(self, tmp_path: Path) -> None:
        cov = load_frameworks_coverage(
            _write(
                tmp_path,
                atlas_id="AML.M",
                atlas_status="Out of scope",
                atlas_why="Org policy: w",
                atlas_mechanisms="",
            )
        )
        assert cov.decisions(ATLAS)["AML.M0000"].group_row

    def test_a_covered_row_on_the_call_path_loads(self, tmp_path: Path) -> None:
        cov = load_frameworks_coverage(_write(tmp_path, atlas_status="Covered"))
        assert cov.decisions(ATLAS)["AML.M0000"].status == "Covered"

    @pytest.mark.parametrize(
        ("overrides", "message"),
        [
            ({"atlas_status": "Full"}, "status"),
            ({"runs": "sometimes"}, "runs"),
            ({"atlas_mechanisms": "m1, nope"}, "unknown mechanisms"),
            (
                {"atlas_status": "Out of scope", "atlas_why": "Org policy: w"},
                "only they, name mechanisms",
            ),
            ({"atlas_mechanisms": ""}, "only they, name mechanisms"),
            ({"atlas_status": "Out of scope", "atlas_mechanisms": ""}, "names no owning layer"),
            ({"atlas_status": "Not covered", "atlas_mechanisms": ""}, "Gap:"),
            ({"atlas_status": "Covered", "runs": "host-called"}, "no mechanism on the call path"),
            ({"atlas_id": "AML.M0001"}, "is not an item of"),
            ({"atlas_id": "AML.M"}, "claims no code"),
            ({"atlas_count": "2"}, "items with no row"),
            ({"caiq_questions": "2"}, "unanswered"),
            ({"answer": "It does x"}, "says neither"),
            ({"question": "IAM-01.2"}, "is not a question of"),
            ({"question": "IAM-1.1"}, "not an AI-CAIQ question id"),
            (
                {"extra_mechanisms": _M2, "atlas_mechanisms": "m1, m2", "answer_mechanisms": "m2"},
                "cites mechanisms",
            ),
            ({"atlas_why": "a | b"}, "splits a table cell"),
            ({"extra_items": _DUPLICATE_ROW}, "duplicated rows"),
            ({"extra_mechanisms": _M2}, "no row names"),
            ({"extra_items": _EMPTY_GROUP_ROW}, "stands for no item"),
            (
                {"aicm_status": "Out of scope", "aicm_why": "Org policy: w", "aicm_mechanisms": ""},
                "caiq_questions",
            ),
            ({"fe_group": "XYZ-ABC"}, "group id"),
        ],
    )
    def test_a_bad_map_is_refused(
        self, tmp_path: Path, overrides: dict[str, str], message: str
    ) -> None:
        with pytest.raises(ValueError, match=re.escape(message)):
            load_frameworks_coverage(_write(tmp_path, **overrides))

    @pytest.mark.parametrize(
        ("source", "message"),
        [
            ({"sha": "xyz"}, "SHA-256"),
            ({"verified": "2026-01-01"}, "before its own release"),
            ({"url": "http://example.org"}, "https URL"),
            ({"verified": "last week"}, "not an ISO date"),
        ],
    )
    def test_a_bad_source_is_refused(
        self, tmp_path: Path, source: dict[str, str], message: str
    ) -> None:
        with pytest.raises(ValueError, match=re.escape(message)):
            load_frameworks_coverage(_write(tmp_path, frameworks=_frameworks(**source)))

    def test_a_missing_framework_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="frameworks must be exactly"):
            load_frameworks_coverage(_write(tmp_path, frameworks=_frameworks(drop=AI_CAIQ)))
