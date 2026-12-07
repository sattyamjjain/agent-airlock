#!/usr/bin/env python3
"""Render docs/compliance/ssdf.md from scripts/ssdf_coverage.yaml (0.18.0).

Why this exists
---------------
NIST SP 800-218, the Secure Software Development Framework (SSDF) Version 1.1
(https://doi.org/10.6028/NIST.SP.800-218), is NIST's set of recommended practices for
producing secure software. This map says, task by task, which
workflow, gate, test or document in this repository carries the task out for
agent-airlock, and labels each one Covered, Partly or Not covered. It is a map and claims no
conformance: nobody has assessed the project against the SSDF.

The data is ``scripts/ssdf_coverage.yaml``; it does not ship, because its evidence is
repository files (``.github/workflows/``, ``scripts/``, ``tests/``, documents) that an
installed package does not carry. The page is exactly :func:`render_page` of the loaded map,
and ``tests/test_trust_files_0_18_0.py`` byte-diffs it, checks that every evidence path
exists, that the task list is exactly SSDF 1.1's, and that the map was re-verified within
:data:`FRESHNESS_DAYS` days.

The YAML is read with the restricted parser the OWASP and AIUC-1 matrices use
(``agent_airlock.owasp_agentic_coverage.render._parse_yaml``): top-level scalars and lists
of flat mappings, one value per line. So the script needs the package importable (the
editable install the test job has); it is not one of the stdlib-only scripts.

Usage::

    python3 scripts/gen_ssdf_map.py           # print the rendered page
    python3 scripts/gen_ssdf_map.py --check   # exit 1 when docs/compliance/ssdf.md is stale
    python3 scripts/gen_ssdf_map.py --write   # rewrite docs/compliance/ssdf.md
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from agent_airlock.owasp_agentic_coverage.render import _parse_yaml

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "scripts" / "ssdf_coverage.yaml"
PAGE = ROOT / "docs" / "compliance" / "ssdf.md"

STATUSES: tuple[str, ...] = ("Covered", "Partly", "Not covered")

#: The four practice groups of SSDF 1.1, in the publication's order and words.
GROUPS: tuple[tuple[str, str], ...] = (
    ("PO", "Prepare the Organization"),
    ("PS", "Protect the Software"),
    ("PW", "Produce Well-Secured Software"),
    ("RV", "Respond to Vulnerabilities"),
)

#: Every SSDF 1.1 task, in the publication's order, without the tasks it marks "Moved"
#: (PW.3.1, PW.3.2, PW.4.3, PW.4.5, PW.5.2). Read from SP 800-218, Table 1.
TASK_IDS: tuple[str, ...] = (
    "PO.1.1", "PO.1.2", "PO.1.3", "PO.2.1", "PO.2.2", "PO.2.3", "PO.3.1", "PO.3.2",
    "PO.3.3", "PO.4.1", "PO.4.2", "PO.5.1", "PO.5.2",
    "PS.1.1", "PS.2.1", "PS.3.1", "PS.3.2",
    "PW.1.1", "PW.1.2", "PW.1.3", "PW.2.1", "PW.4.1", "PW.4.2", "PW.4.4", "PW.5.1",
    "PW.6.1", "PW.6.2", "PW.7.1", "PW.7.2", "PW.8.1", "PW.8.2", "PW.9.1", "PW.9.2",
    "RV.1.1", "RV.1.2", "RV.1.3", "RV.2.1", "RV.2.2", "RV.3.1", "RV.3.2", "RV.3.3",
    "RV.3.4",
)  # fmt: skip
MOVED: frozenset[str] = frozenset({"PW.3.1", "PW.3.2", "PW.4.3", "PW.4.5", "PW.5.2"})

#: Days after ``last_verified`` before the map counts as unverified.
FRESHNESS_DAYS = 180

GENERATED_HEADER = (
    "<!-- @generated from scripts/ssdf_coverage.yaml by scripts/gen_ssdf_map.py: do not edit "
    "by hand; byte-diffed in tests/test_trust_files_0_18_0.py -->\n\n"
)

_TOP_KEYS = (
    "spec_version",
    "spec_title",
    "spec_released",
    "spec_url",
    "draft_status",
    "last_verified",
)
_PRACTICE = re.compile(r"^(PO|PS|PW|RV)\.\d+$")
_TASK = re.compile(r"^((PO|PS|PW|RV)\.\d+)\.\d+$")


@dataclass(frozen=True)
class Practice:
    """One SSDF practice: its id and the publication's title."""

    id: str
    title: str


@dataclass(frozen=True)
class Task:
    """One SSDF task, its status here, and the repository evidence behind it."""

    id: str
    summary: str
    """A short paraphrase in this project's words, never the publication's text."""
    status: str
    how: str
    evidence: tuple[str, ...]

    @property
    def practice(self) -> str:
        """The practice id this task belongs to (``PO.1`` for ``PO.1.1``)."""
        return self.id.rsplit(".", 1)[0]


@dataclass(frozen=True)
class SsdfMap:
    """The whole map for one SSDF version."""

    spec_version: str
    spec_title: str
    spec_released: str
    spec_url: str
    draft_status: str
    last_verified: str
    practices: tuple[Practice, ...]
    tasks: tuple[Task, ...]


def _mappings(raw: dict[str, Any], key: str) -> list[dict[str, Any]]:
    items = raw.get(key) or []
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise ValueError(f"{key!r} must be a list of mappings")
    return items


def _task(item: dict[str, Any], practices: set[str]) -> Task:
    task_id = str(item.get("id", ""))
    match = _TASK.match(task_id)
    if not match:
        raise ValueError(f"{task_id!r} is not an SSDF task id")
    if task_id in MOVED:
        raise ValueError(f"{task_id} is marked Moved in SSDF 1.1; map the task it moved to")
    if match.group(1) not in practices:
        raise ValueError(f"{task_id} belongs to no listed practice")
    for key in ("summary", "status", "how"):
        if not item.get(key):
            raise ValueError(f"{task_id} is missing {key!r}")
    status = str(item["status"])
    if status not in STATUSES:
        raise ValueError(f"{task_id} status {status!r} is not one of {list(STATUSES)}")
    evidence = tuple(p.strip() for p in str(item.get("evidence") or "").split(",") if p.strip())
    if status != "Not covered" and not evidence:
        raise ValueError(f"{task_id} is {status} but names no evidence")
    return Task(task_id, str(item["summary"]), status, str(item["how"]), evidence)


def load(path: Path = DATA) -> SsdfMap:
    """Load and validate the map.

    Raises:
        ValueError: a top-level key is missing or a date is not ISO; the practices are not
            the ones the tasks need; a task id is malformed, Moved, duplicated or missing
            from SSDF 1.1's list; a status is unknown; a Covered or Partly task names no
            evidence; or a value holds ``|``, which would split a table cell.
    """
    raw = _parse_yaml(path.read_text(encoding="utf-8"))
    for key in _TOP_KEYS:
        if not raw.get(key):
            raise ValueError(f"{path}: missing required key {key!r}")
    for key in ("spec_released", "last_verified"):
        date.fromisoformat(str(raw[key]))
    practices = []
    for item in _mappings(raw, "practices"):
        practice_id, title = str(item.get("id", "")), str(item.get("title", ""))
        if not _PRACTICE.match(practice_id) or not title:
            raise ValueError(f"{path}: practice {item!r} needs an SSDF practice id and a title")
        practices.append(Practice(practice_id, title))
    tasks = [_task(item, {p.id for p in practices}) for item in _mappings(raw, "tasks")]
    ids = [t.id for t in tasks]
    duplicated = sorted({i for i in ids if ids.count(i) > 1})
    if duplicated:
        raise ValueError(f"{path}: tasks listed twice: {duplicated}")
    if set(ids) != set(TASK_IDS):
        raise ValueError(
            f"{path}: tasks must be exactly SSDF 1.1's; missing "
            f"{sorted(set(TASK_IDS) - set(ids))}, unknown {sorted(set(ids) - set(TASK_IDS))}"
        )
    unused = sorted({p.id for p in practices} - {t.practice for t in tasks})
    if unused:
        raise ValueError(f"{path}: practices with no task: {unused}")
    order = {task_id: n for n, task_id in enumerate(TASK_IDS)}
    ssdf = SsdfMap(
        spec_version=str(raw["spec_version"]),
        spec_title=str(raw["spec_title"]),
        spec_released=str(raw["spec_released"]),
        spec_url=str(raw["spec_url"]),
        draft_status=str(raw["draft_status"]),
        last_verified=str(raw["last_verified"]),
        practices=tuple(practices),
        tasks=tuple(sorted(tasks, key=lambda t: order[t.id])),
    )
    for value in _cells(ssdf):
        if "|" in value:
            raise ValueError(f"{path}: a value holds '|', which splits a table cell: {value!r}")
    return ssdf


def _cells(ssdf: SsdfMap) -> list[str]:
    out = [p.title for p in ssdf.practices]
    for t in ssdf.tasks:
        out += [t.id, t.summary, t.status, t.how, *t.evidence]
    return out


def missing_evidence(ssdf: SsdfMap, root: Path = ROOT) -> list[str]:
    """``task: path`` for every evidence path that does not exist under ``root``."""
    return [f"{t.id}: {p}" for t in ssdf.tasks for p in t.evidence if not (root / p).exists()]


def stale_reasons(ssdf: SsdfMap, today: date | None = None) -> list[str]:
    """Why the map counts as unverified; empty while it is current.

    Args:
        ssdf: The loaded map.
        today: The date to judge by; UTC today when omitted.
    """
    today = today or datetime.now(tz=UTC).date()
    verified = date.fromisoformat(ssdf.last_verified)
    deadline = verified + timedelta(days=FRESHNESS_DAYS)
    if today > deadline:
        return [
            f"last verified {verified}, more than {FRESHNESS_DAYS} days ago: check whether NIST "
            "has published SSDF Version 1.2 as final, re-check every row's evidence, then "
            "move last_verified and regenerate docs/compliance/ssdf.md"
        ]
    return []


def _counts(tasks: tuple[Task, ...]) -> list[int]:
    return [sum(1 for t in tasks if t.status == s) for s in STATUSES]


def render_markdown(ssdf: SsdfMap) -> str:
    """The page body as deterministic Markdown."""
    moved = ", ".join(sorted(MOVED))
    lines = [
        "# NIST SSDF (SP 800-218) map",
        "",
        f"Framework: {ssdf.spec_title}, released {ssdf.spec_released} ({ssdf.spec_url})",
        f"Last verified: {ssdf.last_verified}",
        "",
        "This page maps each task of the Secure Software Development Framework to the "
        "evidence in this repository that carries it out for agent-airlock: a workflow, a "
        "gate, a test or a document. The SSDF is written for organisations that produce "
        "software. agent-airlock is an open-source project with one maintainer, so some "
        "tasks that assume an organisation have no counterpart here, and the rows say so.",
        "",
        "It is a map, not an attestation. Nobody has assessed the project against the SSDF, "
        "and the page claims no conformance with it.",
        "",
        "**Covered**: the repository holds a workflow, gate, test or document that carries "
        "out the task as it applies to this project. **Partly**: it carries out part of the "
        "task, or the rest rests on settings or people outside the repository. **Not "
        "covered**: nothing in the repository carries it out, and the row says why.",
        "",
        f"Task summaries are paraphrases in this project's words; the publication's own text "
        f"is at {ssdf.spec_url}. The tasks the publication marks as moved ({moved}) are left "
        "out.",
        "",
        f"{ssdf.draft_status} The map is re-checked at least every {FRESHNESS_DAYS} days (its "
        "test fails after that) and moves to Version 1.2 once NIST publishes it as final.",
        "",
        "## Summary",
        "",
        "| Group | Tasks | Covered | Partly | Not covered |",
        "|-------|-------|---------|--------|-------------|",
    ]
    for prefix, name in GROUPS:
        tasks = tuple(t for t in ssdf.tasks if t.id.startswith(prefix + "."))
        covered, partly, none = _counts(tasks)
        lines.append(f"| {name} ({prefix}) | {len(tasks)} | {covered} | {partly} | {none} |")
    covered, partly, none = _counts(ssdf.tasks)
    lines.append(f"| All | {len(ssdf.tasks)} | {covered} | {partly} | {none} |")
    for prefix, name in GROUPS:
        lines += ["", f"## {name} ({prefix})"]
        for practice in (p for p in ssdf.practices if p.id.startswith(prefix + ".")):
            lines += [
                "",
                f"### {practice.id}: {practice.title}",
                "",
                "| Task | What it asks (paraphrase) | Status | What this repository does | "
                "Evidence |",
                "|------|---------------------------|--------|---------------------------|"
                "----------|",
            ]
            for t in (t for t in ssdf.tasks if t.practice == practice.id):
                evidence = ", ".join(f"`{p}`" for p in t.evidence) or "none"
                lines.append(f"| {t.id} | {t.summary} | {t.status} | {t.how} | {evidence} |")
    lines.append("")
    return "\n".join(lines)


def render_page(ssdf: SsdfMap) -> str:
    """The full docs page: :data:`GENERATED_HEADER` plus :func:`render_markdown`."""
    return GENERATED_HEADER + render_markdown(ssdf)


def main(argv: list[str] | None = None) -> int:
    """Print, check or write the page. Exit 1 when ``--check`` finds it stale."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="fail when the page is stale")
    mode.add_argument("--write", action="store_true", help="rewrite the page")
    args = parser.parse_args(argv)
    ssdf = load()
    page = render_page(ssdf)
    problems = missing_evidence(ssdf)
    for line in problems:
        print(f"missing evidence: {line}")
    if args.check:
        # 0.18.0 review: the freshness rule ran only in the test, so --check passed a map
        # past its review date.
        stale = stale_reasons(ssdf)
        for line in stale:
            print(f"stale: {line}")
        problems = [*problems, *stale]
    if args.write:
        PAGE.parent.mkdir(parents=True, exist_ok=True)
        PAGE.write_text(page, encoding="utf-8")
        print(f"wrote {PAGE.relative_to(ROOT)}")
        return 1 if problems else 0
    if args.check:
        current = PAGE.read_text(encoding="utf-8") if PAGE.is_file() else ""
        if current != page:
            print(f"{PAGE.relative_to(ROOT)} is stale: run python3 scripts/gen_ssdf_map.py --write")
            return 1
        print(f"OK: {PAGE.relative_to(ROOT)} matches scripts/ssdf_coverage.yaml")
        return 1 if problems else 0
    sys.stdout.write(page)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
