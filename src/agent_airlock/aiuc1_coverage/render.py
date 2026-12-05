"""AIUC-1 coverage matrix: loader, Markdown renderer and freshness rule.

``aiuc1_coverage.yaml`` lists every active requirement of the pinned AIUC-1 release with a
``Partly`` or ``Out of scope`` label and the reason for it, and, for each ``Partly``
requirement, the control activities Airlock produces evidence for: where each one runs, the
module that implements it, the preset that configures it, the test that exercises it and
the evidence type an auditor would file it as.

The YAML is read with the OWASP matrices' restricted parser
(:func:`agent_airlock.owasp_agentic_coverage.render._parse_yaml`), so the core stays
Pydantic-only, and ``runs`` uses the OWASP MCP Top-10 matrix's vocabulary. The page
``docs/compliance/aiuc-1.md`` is exactly :func:`render_page` of the loaded matrix;
``tests/aiuc1_coverage/test_aiuc1_coverage.py`` byte-diffs it and checks the evidence
against the code.

Freshness follows AIUC's own calendar rather than a monthly clock: AIUC publishes a
release each quarter and an organisation's certification locks one release for a year, so
the matrix goes stale once today is more than :data:`FRESHNESS_GRACE_DAYS` past
``next_release`` (the pinned release has then been replaced and not re-verified), or when
any ``last_verified`` predates ``spec_released`` (the pin moved without the rows).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..owasp_agentic_coverage.mcp_top10 import CALL_PATH_PATTERN, RUNS_PATTERN
from ..owasp_agentic_coverage.render import _parse_yaml

AIUC1_COVERAGE_PATH: Path = Path(__file__).resolve().parent / "aiuc1_coverage.yaml"

#: Prepended to the rendered matrix; the docs page is exactly this plus :func:`render_markdown`.
GENERATED_HEADER = (
    "<!-- @generated from src/agent_airlock/aiuc1_coverage/aiuc1_coverage.yaml: do not edit "
    "by hand; regenerated and byte-diffed in tests/aiuc1_coverage/test_aiuc1_coverage.py -->"
    "\n\n"
)

#: The one sentence allowed to name compliance or certification; the test refuses either
#: word next to "AIUC-1" anywhere else on the page.
DISCLAIMER = (
    "agent-airlock is not affiliated with, endorsed by, or certified under AIUC-1, and "
    "nothing on this page makes a system AIUC-1 compliant or AIUC-1 certified."
)

#: Days past ``next_release`` before the matrix counts as unverified against the newer
#: release. AIUC announces each release ahead of its date; six weeks covers a re-read.
FRESHNESS_GRACE_DAYS = 45

PRINCIPLES: tuple[str, ...] = (
    "Data & Privacy",
    "Security",
    "Safety",
    "Reliability",
    "Accountability",
    "Society",
)
APPLICATIONS: frozenset[str] = frozenset({"mandatory", "optional"})
COVERAGE_LABELS: frozenset[str] = frozenset({"Partly", "Out of scope"})
CONTROL_STATUSES: frozenset[str] = frozenset({"Covered", "Partly"})
EVIDENCE_TYPES: frozenset[str] = frozenset({"Config", "Logs", "Documentation"})

#: Requirement IDs the standard has retired; a row naming one is refused.
RETIRED_IDS: frozenset[str] = frozenset({"C011", "C012", "D002", "E007", "E014"})

#: The principle each requirement-id letter belongs to.
_PRINCIPLE_OF = dict(zip("ABCDEF", PRINCIPLES, strict=True))
_REQ_ID = re.compile(r"^[A-F]\d{3}$")
_CONTROL_ID = re.compile(r"^([A-F]\d{3})(?:\.(\d+))?$")
_TOP_KEYS = ("spec_version", "spec_released", "next_release", "spec_url", "last_verified_global")
_REQUIREMENT_KEYS = (
    "req_id",
    "title",
    "principle",
    "application",
    "coverage",
    "why",
    "last_verified",
)
_CONTROL_KEYS = ("req_id", "control", "status", "runs", "how", "modules", "tests", "evidence")


@dataclass(frozen=True)
class Aiuc1Requirement:
    """One active AIUC-1 requirement: a paraphrased title, its label and the reason."""

    req_id: str
    title: str
    """A short paraphrase in this project's words, never the standard's own text."""
    principle: str
    application: str
    coverage: str
    why: str
    last_verified: str


@dataclass(frozen=True)
class Aiuc1Control:
    """One control activity Airlock produces evidence for, and the code that backs it."""

    req_id: str
    control: str
    """The AIUC-1 control activity id (``D003.1``), or the requirement id."""
    status: str
    runs: str
    how: str
    modules: tuple[str, ...]
    tests: tuple[str, ...]
    presets: tuple[str, ...]
    evidence: str

    @property
    def on_call_path(self) -> bool:
        """True when the ``@Airlock`` wrapper runs this control itself."""
        return bool(CALL_PATH_PATTERN.match(self.runs))


@dataclass(frozen=True)
class Aiuc1Coverage:
    """The whole AIUC-1 matrix for one pinned release."""

    spec_version: str
    spec_released: str
    next_release: str
    spec_url: str
    last_verified_global: str
    requirements: tuple[Aiuc1Requirement, ...] = field(default_factory=tuple)
    controls: tuple[Aiuc1Control, ...] = field(default_factory=tuple)

    def controls_for(self, req_id: str) -> tuple[Aiuc1Control, ...]:
        """The control rows recorded for ``req_id``, in control-activity order."""
        return tuple(c for c in self.controls if c.req_id == req_id)


def _split(value: Any) -> tuple[str, ...]:
    """A comma-separated scalar as a tuple of its non-empty, stripped items."""
    return tuple(item.strip() for item in str(value or "").split(",") if item.strip())


def _mappings(raw: dict[str, Any], key: str, target: Path) -> list[dict[str, Any]]:
    """The list block ``key``, every item a mapping."""
    items = raw.get(key) or []
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise ValueError(f"{target}: {key!r} must be a list of mappings")
    return items


def _require(item: dict[str, Any], keys: tuple[str, ...], where: str) -> None:
    for key in keys:
        if not item.get(key):
            raise ValueError(f"{where} missing required key {key!r}")


def _iso_date(value: str, where: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{where} is not an ISO date: {value!r}") from exc


def _one_of(value: str, allowed: frozenset[str] | tuple[str, ...], where: str) -> str:
    if value not in allowed:
        raise ValueError(f"{where} {value!r} is not one of {sorted(allowed)}")
    return value


def _requirement(item: dict[str, Any], where: str) -> Aiuc1Requirement:
    _require(item, _REQUIREMENT_KEYS, where)
    req_id = str(item["req_id"])
    if not _REQ_ID.match(req_id):
        raise ValueError(f"{where} req_id {req_id!r} is not an AIUC-1 requirement id")
    if req_id in RETIRED_IDS:
        raise ValueError(f"{where} req_id {req_id} is retired in AIUC-1")
    principle = _one_of(str(item["principle"]), PRINCIPLES, f"{where} principle")
    if principle != _PRINCIPLE_OF[req_id[0]]:
        raise ValueError(f"{where} {req_id} belongs to {_PRINCIPLE_OF[req_id[0]]!r}")
    _iso_date(str(item["last_verified"]), f"{where} last_verified")
    return Aiuc1Requirement(
        req_id=req_id,
        title=str(item["title"]),
        principle=principle,
        application=_one_of(str(item["application"]), APPLICATIONS, f"{where} application"),
        coverage=_one_of(str(item["coverage"]), COVERAGE_LABELS, f"{where} coverage"),
        why=str(item["why"]),
        last_verified=str(item["last_verified"]),
    )


def _control(item: dict[str, Any], where: str) -> Aiuc1Control:
    _require(item, _CONTROL_KEYS, where)
    req_id, control = str(item["req_id"]), str(item["control"])
    match = _CONTROL_ID.match(control)
    if not match or match.group(1) != req_id:
        raise ValueError(f"{where} control {control!r} is not a control activity of {req_id}")
    runs = str(item["runs"])
    if not RUNS_PATTERN.match(runs):
        raise ValueError(f"{where} runs {runs!r} is not a known place a control runs")
    return Aiuc1Control(
        req_id=req_id,
        control=control,
        status=_one_of(str(item["status"]), CONTROL_STATUSES, f"{where} status"),
        runs=runs,
        how=str(item["how"]),
        modules=_split(item["modules"]),
        tests=_split(item["tests"]),
        presets=_split(item.get("presets")),
        evidence=_one_of(str(item["evidence"]), EVIDENCE_TYPES, f"{where} evidence"),
    )


def _control_order(control: Aiuc1Control) -> tuple[str, int]:
    """Requirement id, then the activity number (``D003.10`` after ``D003.2``)."""
    _, _, number = control.control.partition(".")
    return control.req_id, int(number or 0)


def _check_controls(
    target: Path, requirements: list[Aiuc1Requirement], controls: list[Aiuc1Control]
) -> None:
    """Controls name a ``Partly`` requirement, which has one; a status holds per activity."""
    labels = {r.req_id: r.coverage for r in requirements}
    for c in controls:
        if c.req_id not in labels:
            raise ValueError(f"{target}: control {c.control} names unknown requirement {c.req_id}")
        if labels[c.req_id] != "Partly":
            raise ValueError(f"{target}: {c.req_id} is {labels[c.req_id]!r} but has controls")
        if c.status == "Covered" and not c.on_call_path:
            raise ValueError(
                f"{target}: {c.control} is Covered but runs {c.runs!r}, off the call path"
            )
    for req_id, label in labels.items():
        if label == "Partly" and not any(c.req_id == req_id for c in controls):
            raise ValueError(f"{target}: {req_id} is Partly and has no controls")
    statuses: dict[str, set[str]] = {}
    for c in controls:
        statuses.setdefault(c.control, set()).add(c.status)
    mixed = sorted(k for k, v in statuses.items() if len(v) > 1)
    if mixed:
        raise ValueError(f"{target}: control activities with both statuses: {mixed}")


def load_aiuc1_coverage(path: Path | None = None) -> Aiuc1Coverage:
    """Load and validate the AIUC-1 matrix.

    Requirements are sorted by id; controls by requirement and activity number, rows of one
    activity keeping their YAML order.

    Raises:
        ValueError: a required key is missing or empty; a date is not ISO or
            ``spec_released`` is not before ``next_release``; a label, status, ``runs`` or
            evidence value is not one this module knows; a requirement id is malformed,
            retired, duplicated or filed under the wrong principle; a control names an
            unknown or ``Out of scope`` requirement, or is ``Covered`` off the call path,
            or one activity carries both statuses; a ``Partly`` requirement has no control;
            or a value holds ``|`` (it would split a Markdown table cell).
    """
    target = path or AIUC1_COVERAGE_PATH
    raw = _parse_yaml(target.read_text(encoding="utf-8"))
    for key in _TOP_KEYS:
        if not raw.get(key):
            raise ValueError(f"{target}: missing required key {key!r}")
    released = _iso_date(str(raw["spec_released"]), f"{target}: spec_released")
    if released >= _iso_date(str(raw["next_release"]), f"{target}: next_release"):
        raise ValueError(f"{target}: spec_released must come before next_release")
    _iso_date(str(raw["last_verified_global"]), f"{target}: last_verified_global")

    requirements = sorted(
        (
            _requirement(r, f"{target}: requirements[{i}]")
            for i, r in enumerate(_mappings(raw, "requirements", target))
        ),
        key=lambda r: r.req_id,
    )
    ids = [r.req_id for r in requirements]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise ValueError(f"{target}: duplicated requirement ids {duplicates}")
    controls = [
        _control(c, f"{target}: controls[{i}]")
        for i, c in enumerate(_mappings(raw, "controls", target))
    ]
    _check_controls(target, requirements, controls)
    for value in _cells(raw, requirements, controls):
        if "|" in value:
            raise ValueError(f"{target}: a value holds '|', which splits a table cell: {value!r}")

    return Aiuc1Coverage(
        spec_version=str(raw["spec_version"]),
        spec_released=str(raw["spec_released"]),
        next_release=str(raw["next_release"]),
        spec_url=str(raw["spec_url"]),
        last_verified_global=str(raw["last_verified_global"]),
        requirements=tuple(requirements),
        controls=tuple(sorted(controls, key=_control_order)),
    )


def _cells(
    raw: dict[str, Any], requirements: list[Aiuc1Requirement], controls: list[Aiuc1Control]
) -> list[str]:
    """Every string the renderer writes into the page."""
    out = [str(v) for v in raw.values() if not isinstance(v, list)]
    for r in requirements:
        out += [r.req_id, r.title, r.principle, r.application, r.coverage, r.why]
    for c in controls:
        out += [c.control, c.status, c.runs, c.how, c.evidence, *c.modules, *c.presets, *c.tests]
    return out


def stale_reasons(coverage: Aiuc1Coverage, today: date | None = None) -> list[str]:
    """Why the matrix no longer stands for a current AIUC-1 release; empty when it does.

    Args:
        coverage: The loaded matrix.
        today: The date to judge by; UTC today when omitted.

    Returns:
        One line per reason: the pinned release was due to be replaced more than
        :data:`FRESHNESS_GRACE_DAYS` ago, or a ``last_verified`` predates the pinned
        release (the pin moved without the rows being re-verified).
    """
    today = today or datetime.now(tz=timezone.utc).date()
    reasons: list[str] = []
    next_release = date.fromisoformat(coverage.next_release)
    deadline = next_release + timedelta(days=FRESHNESS_GRACE_DAYS)
    if today > deadline:
        reasons.append(
            f"AIUC-1 {coverage.spec_version} was due to be replaced on {next_release}; "
            f"re-verify every row against the newer release and move spec_version, "
            f"spec_released and next_release (overdue since {deadline})"
        )
    released = date.fromisoformat(coverage.spec_released)
    verified = [("last_verified_global", coverage.last_verified_global)]
    verified += [(r.req_id, r.last_verified) for r in coverage.requirements]
    for name, value in verified:
        if date.fromisoformat(value) < released:
            reasons.append(f"{name} was verified on {value}, before the pinned {released}")
    return reasons


def stale(coverage: Aiuc1Coverage, today: date | None = None) -> bool:
    """True once the matrix no longer stands for a current AIUC-1 release.

    That is the case more than :data:`FRESHNESS_GRACE_DAYS` days after ``next_release``
    (2027-03-01 for the Q4-2026 pin), unless the pin has moved to the newer release, or
    whenever a ``last_verified`` predates ``spec_released``. :func:`stale_reasons` says why.
    """
    return bool(stale_reasons(coverage, today))


#: Each entry: the setting, what it produces, and the control activities it serves. The
#: test checks every field named here is a real ``AirlockConfig`` or ``SecurityPolicy``
#: field and that the ones said to be on by default are.
EVIDENCE_RECIPE: tuple[tuple[str, str, str], ...] = (
    (
        "`AirlockConfig(enable_audit_log=True)`, on by default",
        "a JSON Lines audit log (`audit_log_path`, or the `AIRLOCK_AUDIT_LOG_PATH` "
        "environment variable) with one record per guarded call, refused calls included, "
        "masked argument and result previews, and the rule and layer of each refusal",
        "D003.3, E015.1, E015.2, B006.2, B002.2, E009.1, C008.1",
    ),
    (
        "`AirlockConfig(decision_log=DecisionLog(path))`",
        "a hash-chained decision log, with a decision entry before the tool runs and an "
        "outcome entry after, each carrying policy, argument and context digests; "
        "`DecisionLog.verify()` reports a broken chain, and a `checkpoint_key` signs "
        "checkpoints",
        "E015.4, D003.3, E004.2",
    ),
    (
        "`SecurityPolicy(escalate_tools=..., approver=...)`",
        "approval holds, where a matching call waits for the approver, bound to its "
        "argument digest, and is refused on a denial or a timeout; since 0.12.0 the "
        "record keeps each approver's verdict and the name the approver gave",
        "D003.4, C005.2, C007.2",
    ),
    (
        "`AirlockContext(metadata={'tool_origin': ...})`, or the FastMCP integration",
        "the server a call went to and, with a `pin_guard`, the pinned tool definition "
        "digest, written to the audit record (0.12.0)",
        "D003.3, E015.2",
    ),
    (
        "`airlock audit summarize` and `airlock conformance export --profile aiuc-1`",
        "counts over a review window, and one bundle of the logs keyed by AIUC-1 control (0.12.0)",
        "D003.5, E015.1",
    ),
    (
        "`SecurityPolicy(default_deny=True, allowed_tools=[...])`",
        "an allowlist that refuses every tool it does not name, an empty one included",
        "D003.1, B006.1",
    ),
    (
        "`SecurityPolicy(rate_limits={...})`",
        "token-bucket quotas per tool pattern, per policy or per agent (`rate_limit_scope`)",
        "D003.2",
    ),
    (
        "`AirlockConfig(mask_pii=True, mask_secrets=True)`, on by default",
        "personal data and secrets masked in tool output before the model reads it",
        "A006.1, A008.5, C006.1",
    ),
)


def _code(items: tuple[str, ...]) -> str:
    return ", ".join(f"`{item}`" for item in items) or "none"


def _runs(control: Aiuc1Control) -> str:
    where = f"`@Airlock` {control.runs}" if control.on_call_path else control.runs
    return f"{where}: {control.how}"


_PREAMBLE = (
    "AIUC-1 certifies an organisation's deployed agent, not a library. This page maps "
    "where agent-airlock produces evidence an adopter's auditor can use: Config and Logs "
    "from the tool-call boundary, keyed by AIUC-1 requirement and control activity IDs. "
    + DISCLAIMER,
    "Requirement IDs and short paraphrases only; the standard's own text is at "
    "https://standard.aiuc-1.com/. Third-party testing (A009, B001, C010, D004, E018) "
    "stays with third parties: this repository's benchmarks are its own evals, not "
    "AIUC-1 third-party evals.",
    "**Partly**: Airlock supplies evidence for part of the requirement; no requirement is "
    "covered as a whole, since every one also asks for policy, review or third-party "
    "evidence a library cannot supply. **Out of scope**: the requirement is owned by "
    "another layer (org policy, model output, identity provider, endpoint, UI or "
    "third-party testing), named in its row. The map is re-verified against each AIUC-1 "
    f"release: its test fails {FRESHNESS_GRACE_DAYS} days after the next release date until "
    "every row has "
    "been checked against the newer one.",
    "The audit log and output masking are on by default; the rest of this evidence exists "
    "only when the adopter turns it on. These settings produce it:",
    "One row per control activity and mechanism. **Covered**: code on the `@Airlock` call "
    "path and a test back the control activity; the adopter still has to configure it "
    "and keep the records. **Partly**: part of the activity, or a helper the host has to "
    "call. Runs: an `@Airlock` step (the `# Step N` comments in `core.py`), `@Airlock` "
    "execute, post-execution or wrapper, a decorator of its own, or host-called: a "
    "helper the host calls itself, which the `@Airlock` wrapper never calls.",
)


def render_markdown(coverage: Aiuc1Coverage) -> str:
    """Render the matrix as deterministic Markdown: preamble, recipe, then two tables."""
    lines = [
        "# AIUC-1 evidence map",
        "",
        f"Standard: AIUC-1 {coverage.spec_version}, released {coverage.spec_released}, "
        f"next release due {coverage.next_release} ({coverage.spec_url})",
        f"Last verified (global): {coverage.last_verified_global}",
        "",
        _PREAMBLE[0],
        "",
        _PREAMBLE[1],
        "",
        _PREAMBLE[2],
        "",
        "## Evidence recipe",
        "",
        _PREAMBLE[3],
        "",
    ]
    lines += [
        f"- {setting}: {artifact} ({controls})." for setting, artifact, controls in EVIDENCE_RECIPE
    ]
    lines += [
        "",
        "## Requirements",
        "",
        "| ID | Requirement (paraphrase) | Principle | Application | Coverage | Why | "
        "Last verified |",
        "|----|--------------------------|-----------|-------------|----------|-----|"
        "---------------|",
    ]
    for r in coverage.requirements:
        lines.append(
            f"| {r.req_id} | {r.title} | {r.principle} | {r.application} | {r.coverage} | "
            f"{r.why} | {r.last_verified} |"
        )
    lines += [
        "",
        "## Controls",
        "",
        _PREAMBLE[4],
        "",
        "| Requirement | Control | Status | Runs | Evidence | Module | Preset | Test |",
        "|-------------|---------|--------|------|----------|--------|--------|------|",
    ]
    for c in coverage.controls:
        lines.append(
            f"| {c.req_id} | {c.control} | {c.status} | {_runs(c)} | {c.evidence} | "
            f"{_code(c.modules)} | {_code(c.presets)} | {_code(c.tests)} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_page(coverage: Aiuc1Coverage) -> str:
    """The full docs page: :data:`GENERATED_HEADER` plus :func:`render_markdown`."""
    return GENERATED_HEADER + render_markdown(coverage)


__all__ = [
    "AIUC1_COVERAGE_PATH",
    "APPLICATIONS",
    "CONTROL_STATUSES",
    "COVERAGE_LABELS",
    "DISCLAIMER",
    "EVIDENCE_RECIPE",
    "EVIDENCE_TYPES",
    "FRESHNESS_GRACE_DAYS",
    "GENERATED_HEADER",
    "PRINCIPLES",
    "RETIRED_IDS",
    "Aiuc1Control",
    "Aiuc1Coverage",
    "Aiuc1Requirement",
    "load_aiuc1_coverage",
    "render_markdown",
    "render_page",
    "stale",
    "stale_reasons",
]
