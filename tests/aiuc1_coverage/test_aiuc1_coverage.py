"""The AIUC-1 evidence map: generated page, code evidence, labels and freshness.

AIUC-1 certifies an organisation's deployed agent, so a library can only supply evidence
for part of it. ``aiuc1_coverage.yaml`` records which of the 50 active requirements Airlock
speaks to (``Partly``) and which another layer owns (``Out of scope``), and for each
``Partly`` one, the control activities it backs with code: where each runs, its module,
preset, test and evidence type. This file holds the matrix to the pinned standard (the
exact active IDs, no retired ones), to the code (modules import, test files exist, presets
are registered, a named ``# Step`` is in ``core.py``, named callables, classes and config
fields are real), to its own rules (only D003.1, D003.2 and D003.4 are ``Covered``, each on
the call path; no requirement is covered as a whole), to the generated page (byte-diff,
disclaimer, no compliance claim), and to AIUC's release calendar (freshness).
"""

from __future__ import annotations

import dataclasses
import importlib
import re
from datetime import date, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import agent_airlock
from agent_airlock import policy_presets
from agent_airlock.aiuc1_coverage.render import (
    AIUC1_COVERAGE_PATH,
    DISCLAIMER,
    EVIDENCE_RECIPE,
    FRESHNESS_GRACE_DAYS,
    Aiuc1Control,
    Aiuc1Coverage,
    load_aiuc1_coverage,
    render_markdown,
    render_page,
    stale,
    stale_reasons,
)
from agent_airlock.config import AirlockConfig
from agent_airlock.policy import SecurityPolicy

REPO_ROOT = Path(__file__).resolve().parents[2]
DOC = REPO_ROOT / "docs" / "compliance" / "aiuc-1.md"
CORE = REPO_ROOT / "src" / "agent_airlock" / "core.py"

#: The 50 active requirement IDs of AIUC-1 Q4-2026 (released 2026-10-15), from the
#: standard's index (https://standard.aiuc-1.com/llms.txt). A new release is an explicit PR.
ACTIVE_IDS = [
    *("A001", "A002", "A003", "A004", "A005", "A006", "A007", "A008", "A009"),
    *("B001", "B002", "B003", "B004", "B005", "B006", "B007", "B008", "B009", "B010"),
    *("C001", "C002", "C003", "C004", "C005", "C006", "C007", "C008", "C009", "C010"),
    *("D001", "D003", "D004"),
    *("E001", "E002", "E003", "E004", "E005", "E006", "E008", "E009", "E010", "E011"),
    *("E012", "E013", "E015", "E016", "E017", "E018"),
    *("F001", "F002"),
]
RETIRED_IDS = ["C011", "C012", "D002", "E007", "E014"]
OPTIONAL_IDS = {"B002", "B003", "B005", "C007", "C008", "C009", "E013", "E017"}
PARTLY_IDS = {
    *("A003", "A004", "A005", "A006", "A008", "B002", "B006", "B008", "B009", "B010"),
    *("C005", "C006", "C007", "C008", "C009", "D003", "E004", "E009", "E015", "F001"),
}
THIRD_PARTY_TESTING_IDS = {"A009", "B001", "C010", "D004", "E018"}
#: The only control activities with code on the call path and a test behind every row.
COVERED_CONTROLS = {"D003.1", "D003.2", "D003.4"}
#: The layer an Out of scope row names first, so a reader sees who owns it.
OWNING_LAYERS = (
    "Org policy:",
    "Model output:",
    "Identity provider:",
    "Endpoint:",
    "UI:",
    "Third-party testing:",
)
NON_AFFILIATION = "agent-airlock is not affiliated with, endorsed by, or certified under AIUC-1"
#: A claim of compliance or certification, which the page may make only inside DISCLAIMER.
_COMPLIANCE_CLAIM = re.compile(r"AIUC-1[\s-]+(?:compliant|certified)", re.IGNORECASE)


@pytest.fixture(scope="module")
def cov() -> Aiuc1Coverage:
    return load_aiuc1_coverage()


class TestMatrixShape:
    def test_exactly_the_active_ids_in_order(self, cov: Aiuc1Coverage) -> None:
        assert len(ACTIVE_IDS) == len(set(ACTIVE_IDS)) == 50
        assert [r.req_id for r in cov.requirements] == ACTIVE_IDS

    def test_no_retired_id_anywhere(self, cov: Aiuc1Coverage) -> None:
        named = {r.req_id for r in cov.requirements} | {c.req_id for c in cov.controls}
        assert named.isdisjoint(RETIRED_IDS)

    def test_spec_pinned(self, cov: Aiuc1Coverage) -> None:
        # A spec bump is an explicit PR, with every row re-verified.
        assert cov.spec_version == "Q4-2026"
        assert (cov.spec_released, cov.next_release) == ("2026-10-15", "2027-01-15")
        assert cov.spec_url == "https://standard.aiuc-1.com/"

    def test_application_split(self, cov: Aiuc1Coverage) -> None:
        optional = {r.req_id for r in cov.requirements if r.application == "optional"}
        assert optional == OPTIONAL_IDS
        assert len(cov.requirements) - len(optional) == 42

    def test_the_partly_set_is_pinned(self, cov: Aiuc1Coverage) -> None:
        partly = {r.req_id for r in cov.requirements if r.coverage == "Partly"}
        assert partly == PARTLY_IDS
        assert len(cov.requirements) - len(partly) == 30

    def test_labels_are_partly_or_out_of_scope(self, cov: Aiuc1Coverage) -> None:
        """No requirement is ever covered as a whole."""
        assert {r.coverage for r in cov.requirements} <= {"Partly", "Out of scope"}
        assert {c.status for c in cov.controls} <= {"Covered", "Partly"}

    def test_every_why_is_a_reason(self, cov: Aiuc1Coverage) -> None:
        short = [r.req_id for r in cov.requirements if len(r.why.split()) < 10]
        assert not short, f"a why of fewer than 10 words: {short}"

    def test_out_of_scope_rows_name_the_owning_layer(self, cov: Aiuc1Coverage) -> None:
        unnamed = [
            r.req_id
            for r in cov.requirements
            if r.coverage == "Out of scope" and not r.why.startswith(OWNING_LAYERS)
        ]
        assert not unnamed, f"Out of scope with no owning layer: {unnamed}"

    def test_third_party_testing_stays_with_third_parties(self, cov: Aiuc1Coverage) -> None:
        third = {r.req_id for r in cov.requirements if r.why.startswith("Third-party testing:")}
        assert third == THIRD_PARTY_TESTING_IDS
        for r in cov.requirements:
            if r.req_id in THIRD_PARTY_TESTING_IDS:
                assert r.coverage == "Out of scope"
                assert "not AIUC-1 third-party evals" in r.why, r.req_id

    def test_partly_and_controls_match_both_ways(self, cov: Aiuc1Coverage) -> None:
        partly = {r.req_id for r in cov.requirements if r.coverage == "Partly"}
        assert {c.req_id for c in cov.controls} == partly
        assert all(cov.controls_for(req_id) for req_id in partly)


class TestControlStatus:
    def test_only_the_pinned_activities_are_covered(self, cov: Aiuc1Coverage) -> None:
        assert {c.control for c in cov.controls if c.status == "Covered"} == COVERED_CONTROLS

    def test_a_covered_row_runs_on_the_call_path_with_a_test(self, cov: Aiuc1Coverage) -> None:
        offenders = [
            (c.control, c.runs)
            for c in cov.controls
            if c.status == "Covered" and not (c.on_call_path and c.tests)
        ]
        assert not offenders, f"Covered off the call path or untested: {offenders}"

    def test_one_activity_has_one_status(self, cov: Aiuc1Coverage) -> None:
        statuses: dict[str, set[str]] = {}
        for c in cov.controls:
            statuses.setdefault(c.control, set()).add(c.status)
        assert all(len(s) == 1 for s in statuses.values()), statuses

    def test_every_control_belongs_to_its_requirement(self, cov: Aiuc1Coverage) -> None:
        for c in cov.controls:
            assert c.control == c.req_id or c.control.startswith(c.req_id + "."), c.control

    def test_a_call_path_check_tells_helpers_apart(self) -> None:
        def control(runs: str) -> Aiuc1Control:
            return Aiuc1Control("D003", "D003.1", "Partly", runs, "h", ("m",), ("t",), (), "Config")

        assert control("step 2.76").on_call_path and control("wrapper").on_call_path
        assert not control("host-called").on_call_path
        assert not control("own decorator").on_call_path


class TestGeneratedPage:
    def test_doc_byte_matches_render(self, cov: Aiuc1Coverage) -> None:
        """Regenerate with ``render_page(load_aiuc1_coverage())`` into the page."""
        assert DOC.read_text(encoding="utf-8") == render_page(cov), (
            "docs/compliance/aiuc-1.md is stale. Regenerate it: python -c "
            '"from agent_airlock.aiuc1_coverage import load_aiuc1_coverage, render_page; '
            "import pathlib; pathlib.Path('docs/compliance/aiuc-1.md')"
            ".write_text(render_page(load_aiuc1_coverage()), encoding='utf-8')\""
        )

    def test_render_is_byte_stable(self, cov: Aiuc1Coverage) -> None:
        assert render_markdown(cov) == render_markdown(load_aiuc1_coverage())

    def test_header_names_its_source_and_this_test(self) -> None:
        header = DOC.read_text(encoding="utf-8").splitlines()[0]
        assert header.startswith("<!-- @generated")
        assert AIUC1_COVERAGE_PATH.relative_to(REPO_ROOT).as_posix() in header
        assert Path(__file__).relative_to(REPO_ROOT).as_posix() in header

    def test_the_page_disclaims_affiliation_once(self) -> None:
        page = DOC.read_text(encoding="utf-8")
        assert NON_AFFILIATION in DISCLAIMER
        assert page.count(DISCLAIMER) == 1

    def test_no_compliance_claim_outside_the_disclaimer(self) -> None:
        page = DOC.read_text(encoding="utf-8")
        assert _COMPLIANCE_CLAIM.search(DISCLAIMER)  # the check can fire
        found = _COMPLIANCE_CLAIM.findall(page.replace(DISCLAIMER, ""))
        assert not found, f"a compliance or certification claim: {found}"

    def test_the_preamble_says_what_the_page_is_not(self) -> None:
        page = DOC.read_text(encoding="utf-8")
        assert "certifies an organisation's deployed agent, not a library" in page
        assert "the standard's own text is at https://standard.aiuc-1.com/" in page
        assert "stays with third parties" in page

    def test_every_requirement_and_control_row_is_rendered(self, cov: Aiuc1Coverage) -> None:
        page = DOC.read_text(encoding="utf-8")
        requirement_rows = re.findall(
            r"^\| ([A-F]\d{3}) \| [^|]+ \| [^|]+ \| (?:mandatory|optional) \|", page, re.M
        )
        assert requirement_rows == ACTIVE_IDS
        control_rows = re.findall(
            r"^\| [A-F]\d{3} \| [A-F]\d{3}(?:\.\d+)? \| (?:Covered|Partly) \|", page, re.M
        )
        assert len(control_rows) == len(cov.controls)

    def test_no_em_dash(self) -> None:
        assert "\u2014" not in DOC.read_text(encoding="utf-8")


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


#: Backticked ``name()`` / ``Class.method()`` (no arguments) and backticked CamelCase names.
_NAMED = re.compile(r"`@?([A-Za-z_][\w.]*)\(\)`|`([A-Z][\w]*(?:\.[A-Za-z_]\w*)*)`")
#: ``\`a\`, \`b\` and \`c\` are on by default``: every switch the sentence says is on.
_ON_BY_DEFAULT = re.compile(r"((?:`\w+`(?:,| and| or)? ?)+)(?:is |are )?on by default")


class TestEvidenceExists:
    """Each module, test, preset, step, name and switch the matrix names is real."""

    def test_modules_import(self, cov: Aiuc1Coverage) -> None:
        for c in cov.controls:
            for module in c.modules:
                importlib.import_module(module)  # raises if the module is gone

    def test_test_paths_exist(self, cov: Aiuc1Coverage) -> None:
        missing = [
            (c.control, t) for c in cov.controls for t in c.tests if not (REPO_ROOT / t).is_file()
        ]
        assert not missing, f"test files that do not exist: {missing}"

    def test_presets_are_live_registry_factories(self, cov: Aiuc1Coverage) -> None:
        factories = {m.factory_name for m in policy_presets.list_active()}
        missing = [(c.control, p) for c in cov.controls for p in c.presets if p not in factories]
        assert not missing, f"presets not in policy_presets.list_active(): {missing}"

    def test_named_steps_are_core_step_comments(self, cov: Aiuc1Coverage) -> None:
        core = CORE.read_text(encoding="utf-8")
        for c in cov.controls:
            if c.runs.startswith("step "):
                number = c.runs.removeprefix("step ")
                assert re.search(rf"# Step {re.escape(number)}(?![\d.])", core), (
                    f"{c.control} {c.how!r}: core.py has no '# Step {number}' comment"
                )

    def test_named_callables_and_classes_exist(self, cov: Aiuc1Coverage) -> None:
        missing = [
            f"{c.control}: {name}"
            for c in cov.controls
            for name in (m.group(1) or m.group(2) for m in _NAMED.finditer(c.how))
            if not _resolve(name, _namespaces(c.modules))
        ]
        assert not missing, f"names that resolve to nothing: {missing}"

    def test_named_config_switches_are_real_fields(self, cov: Aiuc1Coverage) -> None:
        policy_fields = {f.name for f in dataclasses.fields(SecurityPolicy)}
        config_fields = {f.name for f in dataclasses.fields(AirlockConfig)}
        for c in cov.controls:
            for name in re.findall(r"the policy sets `(\w+)`", c.how):
                assert name in policy_fields, f"{c.control}: SecurityPolicy has no {name}"
            for name in re.findall(r"`AirlockConfig\((\w+)=", c.how):
                assert name in config_fields, f"{c.control}: AirlockConfig has no {name}"

    def test_switches_said_to_be_on_by_default_are(self, cov: Aiuc1Coverage) -> None:
        default = AirlockConfig()
        texts = [c.how for c in cov.controls] + [s for s, _, _ in EVIDENCE_RECIPE]
        checked = 0
        for text in texts:
            for group in _ON_BY_DEFAULT.findall(text):
                for name in re.findall(r"`(\w+)`", group):
                    assert getattr(default, name) is True, f"{name} is not on by default"
                    checked += 1
        assert checked >= 5  # the regex reads the sentences it is meant to

    def test_the_recipe_names_real_settings(self) -> None:
        from agent_airlock import AirlockContext
        from agent_airlock.cli.__main__ import _COMMANDS

        owners: dict[str, Any] = {
            "AirlockConfig": AirlockConfig,
            "SecurityPolicy": SecurityPolicy,
            "AirlockContext": AirlockContext,
        }
        default = AirlockConfig()
        for setting, _artifact, controls in EVIDENCE_RECIPE:
            commands = re.findall(r"`airlock ([\w-]+)[^`]*`", setting)
            for command in commands:
                assert command in _COMMANDS, f"no `airlock {command}` command"
            match = re.search(r"`(AirlockConfig|SecurityPolicy|AirlockContext)\((.*)\)`", setting)
            assert match or commands, setting
            if match is None:
                continue
            fields = {f.name for f in dataclasses.fields(owners[match.group(1)])}
            for name in re.findall(r"(\w+)=", match.group(2)):
                assert name in fields, f"{match.group(1)} has no {name}"
            if "on by default" in setting:
                for name in re.findall(r"(\w+)=True", match.group(2)):
                    assert getattr(default, name) is True, name
            for control in controls.split(", "):
                assert re.fullmatch(r"[A-F]\d{3}\.\d+", control), control

    def test_recipe_controls_are_rows_of_the_matrix(self, cov: Aiuc1Coverage) -> None:
        rows = {c.control for c in cov.controls}
        named = {x for _, _, controls in EVIDENCE_RECIPE for x in controls.split(", ")}
        assert named <= rows, f"recipe names activities with no row: {sorted(named - rows)}"


class TestFreshness:
    def test_not_stale_today(self, cov: Aiuc1Coverage) -> None:
        assert stale_reasons(cov) == []
        assert not stale(cov)

    def test_the_grace_ends_45_days_after_the_next_release(self, cov: Aiuc1Coverage) -> None:
        pinned = dataclasses.replace(cov, next_release="2027-01-15")
        assert FRESHNESS_GRACE_DAYS == 45
        assert not stale(pinned, today=date(2027, 3, 1))
        assert stale(pinned, today=date(2027, 3, 2))

    def test_the_current_pin_goes_stale_on_its_own_date(self, cov: Aiuc1Coverage) -> None:
        deadline = date.fromisoformat(cov.next_release) + timedelta(days=FRESHNESS_GRACE_DAYS)
        assert not stale(cov, today=deadline)
        (reason,) = stale_reasons(cov, today=deadline + timedelta(days=1))
        assert cov.spec_version in reason and "re-verify" in reason

    def test_an_old_next_release_is_stale(self, cov: Aiuc1Coverage) -> None:
        old = dataclasses.replace(cov, next_release="2026-06-01")
        assert stale(old, today=date(2026, 12, 6))

    def test_a_moved_and_reverified_pin_is_fresh(self, cov: Aiuc1Coverage) -> None:
        moved = dataclasses.replace(
            cov,
            spec_version="Q1-2027",
            spec_released="2027-01-15",
            next_release="2027-04-15",
            last_verified_global="2027-01-20",
            requirements=tuple(
                dataclasses.replace(r, last_verified="2027-01-20") for r in cov.requirements
            ),
        )
        assert not stale(moved, today=date(2027, 3, 2))

    def test_a_moved_pin_with_rows_left_behind_is_stale(self, cov: Aiuc1Coverage) -> None:
        moved = dataclasses.replace(
            cov,
            spec_version="Q1-2027",
            spec_released="2027-01-15",
            next_release="2027-04-15",
            last_verified_global="2027-01-20",
        )
        reasons = stale_reasons(moved, today=date(2027, 3, 2))
        assert len(reasons) == len(cov.requirements)
        assert all("before the pinned 2027-01-15" in r for r in reasons)


_MATRIX = """spec_version: "Q4-2026"
spec_released: "{released}"
next_release: "2027-01-15"
spec_url: "https://standard.aiuc-1.com/"
last_verified_global: "2026-12-05"
requirements:
  - req_id: "A001"
    title: "t"
    principle: "Data & Privacy"
    application: "mandatory"
    coverage: "Out of scope"
    why: "w"
    last_verified: "2026-12-05"
  - req_id: "{req_id}"
    title: "t"
    principle: "{principle}"
    application: "{application}"
    coverage: "{coverage}"
    why: "{why}"
    last_verified: "{verified}"
controls:
  - req_id: "{control_req}"
    control: "{control}"
    status: "{status}"
    runs: "{runs}"
    how: "h"
    modules: "agent_airlock.policy"
    tests: "tests/test_policy.py"
    presets: ""
    evidence: "{evidence}"
"""
_DEFAULTS = {
    "released": "2026-10-15",
    "req_id": "A003",
    "principle": "Data & Privacy",
    "application": "mandatory",
    "coverage": "Partly",
    "why": "w",
    "verified": "2026-12-05",
    "control_req": "A003",
    "control": "A003.1",
    "status": "Partly",
    "runs": "step 2",
    "evidence": "Config",
}
_SECOND_CONTROL = """  - req_id: "A003"
    control: "A003.1"
    status: "Covered"
    runs: "step 2"
    how: "h"
    modules: "agent_airlock.policy"
    tests: "tests/test_policy.py"
    presets: ""
    evidence: "Config"
"""


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "aiuc1.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _matrix(tmp_path: Path, **overrides: str) -> Path:
    return _write(tmp_path, _MATRIX.format(**{**_DEFAULTS, **overrides}))


class TestLoaderRejects:
    def test_a_minimal_matrix_loads(self, tmp_path: Path) -> None:
        cov = load_aiuc1_coverage(_matrix(tmp_path))
        assert [r.req_id for r in cov.requirements] == ["A001", "A003"]
        assert [(c.control, c.modules, c.presets) for c in cov.controls] == [
            ("A003.1", ("agent_airlock.policy",), ())
        ]

    def test_a_requirement_id_stands_for_its_own_activity(self, tmp_path: Path) -> None:
        cov = load_aiuc1_coverage(_matrix(tmp_path, control="A003"))
        assert cov.controls[0].control == "A003"

    @pytest.mark.parametrize(
        ("overrides", "message"),
        [
            ({"coverage": "Full"}, "coverage"),
            ({"coverage": "Covered"}, "coverage"),
            ({"status": "Full"}, "status"),
            ({"runs": "sometimes"}, "runs"),
            ({"evidence": "Evals"}, "evidence"),
            ({"application": "sometimes"}, "application"),
            ({"principle": "Privacy"}, "principle"),
            ({"req_id": "B006"}, "belongs to"),
            ({"req_id": "A0003"}, "not an AIUC-1 requirement id"),
            (
                {
                    "req_id": "C011",
                    "principle": "Safety",
                    "control_req": "C011",
                    "control": "C011.1",
                },
                "retired",
            ),
            ({"control_req": "A010", "control": "A010.1"}, "unknown requirement A010"),
            ({"control": "B006.1"}, "not a control activity of A003"),
            ({"why": ""}, "missing required key 'why'"),
            ({"why": "a | b"}, "splits a table cell"),
            ({"status": "Covered", "runs": "host-called"}, "off the call path"),
            ({"coverage": "Out of scope"}, "but has controls"),
            ({"verified": "last week"}, "not an ISO date"),
            ({"released": "2027-02-01"}, "must come before"),
            (
                {
                    "req_id": "A001",
                    "coverage": "Out of scope",
                    "control_req": "A001",
                    "control": "A001.1",
                },
                "duplicated",
            ),
        ],
    )
    def test_a_bad_matrix_is_refused(
        self, tmp_path: Path, overrides: dict[str, str], message: str
    ) -> None:
        with pytest.raises(ValueError, match=message):
            load_aiuc1_coverage(_matrix(tmp_path, **overrides))

    def test_a_missing_top_level_key_is_refused(self, tmp_path: Path) -> None:
        text = _MATRIX.format(**_DEFAULTS).replace('spec_url: "https://standard.aiuc-1.com/"\n', "")
        with pytest.raises(ValueError, match="missing required key 'spec_url'"):
            load_aiuc1_coverage(_write(tmp_path, text))

    def test_a_partly_requirement_without_controls_is_refused(self, tmp_path: Path) -> None:
        text = _MATRIX.format(**_DEFAULTS).split("controls:\n")[0]
        with pytest.raises(ValueError, match="Partly and has no controls"):
            load_aiuc1_coverage(_write(tmp_path, text))

    def test_one_activity_with_two_statuses_is_refused(self, tmp_path: Path) -> None:
        text = _MATRIX.format(**_DEFAULTS) + _SECOND_CONTROL
        with pytest.raises(ValueError, match="both statuses"):
            load_aiuc1_coverage(_write(tmp_path, text))
