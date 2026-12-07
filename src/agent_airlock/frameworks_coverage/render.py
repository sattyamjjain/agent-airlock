"""Standards maps for MITRE ATLAS, the Five Eyes agentic AI guidance and CSA AICM.

``frameworks_coverage.yaml`` is one file for three frameworks, so a control that several of
them ask for is described once. It holds:

- ``frameworks``: each source as fetched (its version, release date, URL, the SHA-256 of
  the file read, and the date the rows were last checked against it), plus the AI-CAIQ,
  the questionnaire that goes with the AICM.
- ``groups``: the universe of items, transcribed from each source: one ATLAS group of
  mitigations (``AML.M0000`` on), the guidance's subsections (it numbers nothing, so an ID
  is the subsection and the bullet's position in it) and the AICM's eighteen domains.
- ``mechanisms``: the agent-airlock code each mapping rests on, named once: where it runs
  (an ``# Step N`` of ``core.py``, ``execute``, ``post-execution``, ``wrapper``, ``own
  decorator`` or ``host-called``), what it does, its modules and its tests.
- ``items``: one row per item (or, for a group, one row standing for every item of it that
  has no row of its own), labelled ``Covered``, ``Partly``, ``Not covered`` or ``Out of
  scope`` with the reason, and the mechanisms it maps to.
- ``caiq``: pre-filled implementation descriptions for every AI-CAIQ question of the AICM
  controls marked ``Covered`` or ``Partly``.

:func:`load_frameworks_coverage` loads and validates the file, :func:`render_pages` renders
the four pages under ``docs/compliance/`` and :func:`stale_reasons` says when a source has
gone unchecked too long. ``tests/frameworks_coverage/test_frameworks_coverage.py``
byte-diffs the pages and checks every module, test, step and name the rows cite;
``python3 scripts/gen_frameworks_coverage.py --write`` regenerates the pages.

The YAML is read with the OWASP matrices' restricted parser, so the core stays
Pydantic-only. Nothing here claims compliance with or certification under any framework: a
row says what an item maps to and what Airlock produces evidence for.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from ..owasp_agentic_coverage.mcp_top10 import CALL_PATH_PATTERN, RUNS_PATTERN
from ..owasp_agentic_coverage.render import _parse_yaml

FRAMEWORKS_COVERAGE_PATH: Path = Path(__file__).resolve().parent / "frameworks_coverage.yaml"

ATLAS = "atlas"
FIVE_EYES = "five-eyes"
AICM = "aicm"
AI_CAIQ = "ai-caiq"
FRAMEWORK_IDS: tuple[str, ...] = (ATLAS, FIVE_EYES, AICM, AI_CAIQ)
#: The frameworks whose items are mapped; the AI-CAIQ is answered through the AICM rows.
MAPPED_FRAMEWORKS: tuple[str, ...] = (ATLAS, FIVE_EYES, AICM)

STATUSES: tuple[str, ...] = ("Covered", "Partly", "Not covered", "Out of scope")
#: The statuses a row standing for the rest of a group may carry: it never claims code.
GROUP_ROW_STATUSES: frozenset[str] = frozenset({"Not covered", "Out of scope"})
_WITH_CODE: frozenset[str] = frozenset({"Covered", "Partly"})

#: Days after a source's ``last_verified`` before the map counts as unchecked against it.
#: ATLAS publishes a data release most months and moves IDs between them, so a quarter;
#: the guidance and the AICM have no release calendar, so half a year.
REVIEW_DAYS: dict[str, int] = {ATLAS: 92, FIVE_EYES: 183, AICM: 183, AI_CAIQ: 183}

#: An ``Out of scope`` row names the layer that owns the item first.
OWNING_LAYERS: tuple[str, ...] = (
    "Org policy:",
    "Model:",
    "Model output:",
    "Training pipeline:",
    "Evaluation:",
    "Identity provider:",
    "Infrastructure:",
    "Physical:",
    "Endpoint:",
    "People:",
    "Supply chain:",
    "Incident response:",
    "Research:",
    "Deployment:",
)
#: A ``Not covered`` row starts with this: the item fits a tool-call layer and Airlock lacks it.
GAP_PREFIX = "Gap:"
#: Every pre-filled AI-CAIQ answer says which of these it is.
EVIDENCE_PHRASES: tuple[str, ...] = ("maps to", "produces evidence for")

#: The page each framework renders to, relative to the repository root.
PAGES: dict[str, str] = {
    ATLAS: "docs/compliance/mitre-atlas.md",
    FIVE_EYES: "docs/compliance/five-eyes-agentic.md",
    AICM: "docs/compliance/csa-aicm.md",
    AI_CAIQ: "docs/compliance/ai-caiq-answers.md",
}

#: Prepended to every rendered page; each page is exactly this plus :func:`render_markdown`.
GENERATED_HEADER = (
    "<!-- @generated from src/agent_airlock/frameworks_coverage/frameworks_coverage.yaml: do "
    "not edit by hand; regenerate with python3 scripts/gen_frameworks_coverage.py --write. "
    "Byte-diffed in tests/frameworks_coverage/test_frameworks_coverage.py -->\n\n"
)

_CSA_DISCLAIMER = (
    "agent-airlock is not affiliated with or endorsed by the Cloud Security Alliance, and "
    "nothing on this page makes a system compliant with, or certified under, the AICM, the "
    "AI-CAIQ or CSA STAR."
)
#: The one sentence per page allowed to name compliance or certification.
DISCLAIMERS: dict[str, str] = {
    ATLAS: (
        "agent-airlock is not affiliated with or endorsed by MITRE, and nothing on this page "
        "makes a system compliant with, or certified under, MITRE ATLAS."
    ),
    FIVE_EYES: (
        "agent-airlock is not affiliated with or endorsed by any of the authoring agencies, and "
        "nothing on this page makes a system compliant with, or certified under, their guidance."
    ),
    AICM: _CSA_DISCLAIMER,
    AI_CAIQ: _CSA_DISCLAIMER,
}

_TITLES: dict[str, str] = {
    ATLAS: "MITRE ATLAS mitigations map",
    FIVE_EYES: "Five Eyes agentic AI guidance map",
    AICM: "CSA AI Controls Matrix map",
    AI_CAIQ: "AI-CAIQ pre-filled answers",
}

_PREAMBLES: dict[str, str] = {
    ATLAS: (
        "Each ATLAS mitigation, and what agent-airlock's tool-call controls map to in it. "
        "ATLAS mitigations span the AI lifecycle; most belong to the model owner, the data "
        "pipeline or the organisation, and those rows say which. Mitigation IDs and names are "
        "ATLAS's; the reasons are ours. Read the mitigations themselves at "
        "https://atlas.mitre.org/."
    ),
    FIVE_EYES: (
        "Each recommended best practice in the joint guidance, and what agent-airlock's "
        "tool-call controls map to in it. The guidance numbers none of its recommendations, so "
        "an ID here is the subsection and the bullet's position in it: DES-IDM-4 is the fourth "
        "bullet under Identity management in Designing secure agents. Every recommendation is a "
        "short paraphrase in our words; read the guidance itself for its text. A row whose ID "
        "lists several bullets stands for all of them."
    ),
    AICM: (
        "Each AICM control, and what agent-airlock maps to in it. AICM controls ask an "
        "organisation to define, implement and evaluate processes, procedures and technical "
        "measures; a library supplies at most part of a technical measure and produces "
        "evidence for the rest, so most controls here are Partly or Out of scope. Control IDs "
        "and short paraphrases only: the control text is CSA's, in the AICM. A row whose ID "
        "lists several controls stands for all of them."
    ),
    AI_CAIQ: (
        "Pre-filled implementation descriptions for every AI-CAIQ question of the AICM "
        "controls this repository's AICM map marks Covered or Partly. The questionnaire is "
        "answered by a service provider about its own service, so the Yes, No or NA answer and "
        "the SSRM control ownership are the adopter's to give; what is pre-filled here is the "
        "part a library can state: what agent-airlock maps to in the question, which settings "
        "it needs, and what it produces evidence for. Adapt each description to your "
        "deployment before you submit it. Question IDs only: the question text is CSA's and "
        "is not reproduced here."
    ),
}

_LEGEND = (
    "Each row says what the item maps to in agent-airlock and what Airlock produces evidence "
    "for; no row says the item is met. **Covered**: the item's technical measure, as it "
    "applies to the tool calls an agent makes, runs on the `@Airlock` call path and a test "
    "pins it; the adopter still turns it "
    "on, writes the policy and keeps the records. **Partly**: Airlock implements part of it, "
    "or a helper the host calls; the rest belongs to another layer, named in the row. **Not "
    "covered**: the item fits a tool-call layer and Airlock has no code for it. **Out of "
    "scope**: another layer owns the item, named first in the row."
)
_RUNS_NOTE = (
    "Runs: an `@Airlock` step (the `# Step N` comments in `core.py`), `@Airlock` execute, "
    "post-execution or wrapper, all on the call path; or host-called, a helper the host "
    "calls itself, which the `@Airlock` wrapper never calls."
)

_HEADINGS: dict[str, str] = {ATLAS: "Mitigation", FIVE_EYES: "Recommendation (paraphrase)"}
_HEADINGS[AICM] = "Control (paraphrase)"

_GROUP_ID = {
    ATLAS: re.compile(r"^AML\.M$"),
    FIVE_EYES: re.compile(r"^(?:DES|DEV|DEP|OPS|FUT|PRE)-[A-Z]{3}$"),
    AICM: re.compile(r"^[A-Z&]{3}$"),
}
_CAIQ_QUESTION = re.compile(r"^([A-Z&]{3}-\d{2})\.(\d+)$")
_KEY = re.compile(r"^[a-z][a-z0-9-]*$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

_FRAMEWORK_KEYS = (
    "framework",
    "title",
    "publisher",
    "version",
    "released",
    "url",
    "source",
    "source_sha256",
    "last_verified",
    "note",
)
_GROUP_KEYS = ("framework", "group", "title", "count")
_MECHANISM_KEYS = ("key", "runs", "how", "modules", "tests")
_ITEM_KEYS = ("framework", "id", "title", "status", "why", "last_verified")
_CAIQ_KEYS = ("question", "answer", "customer", "mechanisms", "last_verified")


@dataclass(frozen=True)
class Framework:
    """One source as it was fetched and pinned."""

    framework: str
    title: str
    publisher: str
    version: str
    released: str
    url: str
    source: str
    """The file the rows were checked against (it may differ from ``url``, the landing page)."""
    source_sha256: str
    last_verified: str
    note: str


@dataclass(frozen=True)
class Group:
    """A run of items as the source lays them out: a domain, a subsection, ATLAS's list."""

    framework: str
    group: str
    title: str
    count: int
    section: str = ""

    @property
    def item_ids(self) -> tuple[str, ...]:
        """Every item ID of the group, in the source's order."""
        return _item_ids(self.framework, self.group, self.count)


@dataclass(frozen=True)
class Mechanism:
    """A piece of agent-airlock code a mapping rests on, and the tests that pin it."""

    key: str
    runs: str
    how: str
    modules: tuple[str, ...]
    tests: tuple[str, ...]

    @property
    def on_call_path(self) -> bool:
        """True when the ``@Airlock`` wrapper runs this itself."""
        return bool(CALL_PATH_PATTERN.match(self.runs))


@dataclass(frozen=True)
class Item:
    """One mapped item, or a group row standing for every item of a group without a row."""

    framework: str
    id: str
    title: str
    status: str
    why: str
    mechanisms: tuple[str, ...]
    last_verified: str
    caiq_questions: int = 0
    group_row: bool = False


@dataclass(frozen=True)
class CaiqAnswer:
    """A pre-filled implementation description for one AI-CAIQ question."""

    question: str
    answer: str
    customer: str
    mechanisms: tuple[str, ...]
    last_verified: str

    @property
    def control(self) -> str:
        """The AICM control the question belongs to (``IAM-18`` for ``IAM-18.1``)."""
        return self.question.rsplit(".", 1)[0]

    @property
    def number(self) -> int:
        """The question's position under its control."""
        return int(self.question.rsplit(".", 1)[1])


@dataclass(frozen=True)
class FrameworksCoverage:
    """The whole map: sources, their items, the mechanisms and the AI-CAIQ answers."""

    last_verified_global: str
    frameworks: tuple[Framework, ...]
    groups: tuple[Group, ...]
    mechanisms: tuple[Mechanism, ...]
    items: tuple[Item, ...]
    caiq: tuple[CaiqAnswer, ...]

    def framework(self, framework: str) -> Framework:
        """The pinned source ``framework``."""
        return next(f for f in self.frameworks if f.framework == framework)

    def groups_of(self, framework: str) -> tuple[Group, ...]:
        """The framework's groups, in the source's order."""
        return tuple(g for g in self.groups if g.framework == framework)

    def mechanism(self, key: str) -> Mechanism:
        """The mechanism named ``key``."""
        return next(m for m in self.mechanisms if m.key == key)

    def rows_of(self, framework: str, group: Group) -> tuple[Item, ...]:
        """The group's rows: its items' own rows in source order, then its group row."""
        order = {item_id: n for n, item_id in enumerate(group.item_ids)}
        own = [i for i in self.items if i.framework == framework and i.id in order]
        rest = [i for i in self.items if i.framework == framework and i.id == group.group]
        return (*sorted(own, key=lambda i: order[i.id]), *rest)

    def decisions(self, framework: str) -> dict[str, Item]:
        """Every item ID of the framework, mapped to the row that decides it."""
        out: dict[str, Item] = {}
        for group in self.groups_of(framework):
            rows = {i.id: i for i in self.rows_of(framework, group)}
            for item_id in group.item_ids:
                decided = rows.get(item_id) or rows.get(group.group)
                if decided is not None:
                    out[item_id] = decided
        return out

    def group_row_ids(self, framework: str, group: Group) -> tuple[str, ...]:
        """The item IDs a group row stands for: those without a row of their own."""
        own = {i.id for i in self.items if i.framework == framework}
        return tuple(item_id for item_id in group.item_ids if item_id not in own)


def _item_ids(framework: str, group: str, count: int) -> tuple[str, ...]:
    """Item IDs as each source spells them: ATLAS from 0, AICM zero-padded, the guidance plain."""
    if framework == ATLAS:
        return tuple(f"{group}{n:04d}" for n in range(count))
    if framework == AICM:
        return tuple(f"{group}-{n:02d}" for n in range(1, count + 1))
    return tuple(f"{group}-{n}" for n in range(1, count + 1))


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
        if item.get(key) in (None, ""):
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


def _framework(item: dict[str, Any], where: str) -> Framework:
    _require(item, _FRAMEWORK_KEYS, where)
    fields = {key: str(item[key]) for key in _FRAMEWORK_KEYS}
    _one_of(fields["framework"], FRAMEWORK_IDS, f"{where} framework")
    released = _iso_date(fields["released"], f"{where} released")
    if _iso_date(fields["last_verified"], f"{where} last_verified") < released:
        raise ValueError(f"{where} was last verified before its own release date")
    for key in ("url", "source"):
        if not fields[key].startswith("https://"):
            raise ValueError(f"{where} {key} must be an https URL: {fields[key]!r}")
    if not _SHA256.match(fields["source_sha256"]):
        raise ValueError(f"{where} source_sha256 is not a lowercase SHA-256 digest")
    return Framework(**fields)


def _group(item: dict[str, Any], where: str) -> Group:
    _require(item, _GROUP_KEYS, where)
    framework = _one_of(str(item["framework"]), MAPPED_FRAMEWORKS, f"{where} framework")
    group = str(item["group"])
    if not _GROUP_ID[framework].match(group):
        raise ValueError(f"{where} group {group!r} is not a {framework} group id")
    count = item["count"]
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise ValueError(f"{where} count must be a positive integer")
    section = str(item.get("section") or "")
    if framework == FIVE_EYES and not section:
        raise ValueError(f"{where} a guidance subsection names its section")
    return Group(framework, group, str(item["title"]), count, section)


def _mechanism(item: dict[str, Any], where: str) -> Mechanism:
    _require(item, _MECHANISM_KEYS, where)
    key = str(item["key"])
    if not _KEY.match(key):
        raise ValueError(f"{where} key {key!r} is not lowercase-hyphenated")
    runs = str(item["runs"])
    if not RUNS_PATTERN.match(runs):
        raise ValueError(f"{where} runs {runs!r} is not a known place a control runs")
    modules, tests = _split(item["modules"]), _split(item["tests"])
    return Mechanism(key, runs, str(item["how"]), modules, tests)


def _item(item: dict[str, Any], where: str, mechanism_keys: set[str]) -> Item:
    _require(item, _ITEM_KEYS, where)
    status = _one_of(str(item["status"]), STATUSES, f"{where} status")
    mechanisms = _split(item.get("mechanisms"))
    unknown = sorted(set(mechanisms) - mechanism_keys)
    if unknown:
        raise ValueError(f"{where} names unknown mechanisms {unknown}")
    if (status in _WITH_CODE) != bool(mechanisms):
        raise ValueError(
            f"{where} is {status!r}: Covered and Partly rows, and only they, name mechanisms"
        )
    _iso_date(str(item["last_verified"]), f"{where} last_verified")
    questions = item.get("caiq_questions") or 0
    if not isinstance(questions, int) or isinstance(questions, bool) or questions < 0:
        raise ValueError(f"{where} caiq_questions must be a non-negative integer")
    return Item(
        framework=_one_of(str(item["framework"]), MAPPED_FRAMEWORKS, f"{where} framework"),
        id=str(item["id"]),
        title=str(item["title"]),
        status=status,
        why=str(item["why"]),
        mechanisms=mechanisms,
        last_verified=str(item["last_verified"]),
        caiq_questions=questions,
    )


def _caiq_answer(item: dict[str, Any], where: str, mechanism_keys: set[str]) -> CaiqAnswer:
    _require(item, _CAIQ_KEYS, where)
    question = str(item["question"])
    if not _CAIQ_QUESTION.match(question):
        raise ValueError(f"{where} question {question!r} is not an AI-CAIQ question id")
    answer = str(item["answer"])
    if not any(phrase in answer.lower() for phrase in EVIDENCE_PHRASES):
        raise ValueError(f"{where} {question} says neither {' nor '.join(EVIDENCE_PHRASES)}")
    mechanisms = _split(item["mechanisms"])
    unknown = sorted(set(mechanisms) - mechanism_keys)
    if unknown:
        raise ValueError(f"{where} names unknown mechanisms {unknown}")
    _iso_date(str(item["last_verified"]), f"{where} last_verified")
    return CaiqAnswer(
        question, answer, str(item["customer"]), mechanisms, str(item["last_verified"])
    )


def _check_frameworks(target: Path, frameworks: list[Framework], groups: list[Group]) -> None:
    named = [f.framework for f in frameworks]
    if sorted(named) != sorted(FRAMEWORK_IDS):
        raise ValueError(f"{target}: frameworks must be exactly {list(FRAMEWORK_IDS)}: {named}")
    keys = [(g.framework, g.group) for g in groups]
    duplicates = sorted({k for k in keys if keys.count(k) > 1})
    if duplicates:
        raise ValueError(f"{target}: duplicated groups {duplicates}")
    missing = sorted(set(MAPPED_FRAMEWORKS) - {g.framework for g in groups})
    if missing:
        raise ValueError(f"{target}: no groups for {missing}")


def _place(item: Item, groups: list[Group], where: str) -> Item:
    """Mark a group row, and refuse a row whose ID is in no group of its framework."""
    own = [g for g in groups if g.framework == item.framework]
    if any(item.id == g.group for g in own):
        if item.status not in GROUP_ROW_STATUSES:
            raise ValueError(f"{where} group row {item.id} is {item.status!r}: it claims no code")
        return replace(item, group_row=True)
    if not any(item.id in g.item_ids for g in own):
        raise ValueError(f"{where} {item.id} is not an item of {item.framework}")
    return item


def _check_reason(item: Item, where: str) -> None:
    if item.status == "Out of scope" and not item.why.startswith(OWNING_LAYERS):
        raise ValueError(f"{where} {item.id} is Out of scope and names no owning layer")
    if item.status == "Not covered" and not item.why.startswith(GAP_PREFIX):
        raise ValueError(f"{where} {item.id} is Not covered and does not start {GAP_PREFIX!r}")
    if (item.framework == AICM and item.status in _WITH_CODE) != bool(item.caiq_questions):
        raise ValueError(
            f"{where} {item.id}: caiq_questions is set on, and only on, AICM rows with code"
        )


def _check_items(
    target: Path, items: list[Item], groups: list[Group], mechanisms: list[Mechanism]
) -> None:
    keys = [(i.framework, i.id) for i in items]
    duplicates = sorted({k for k in keys if keys.count(k) > 1})
    if duplicates:
        raise ValueError(f"{target}: duplicated rows {duplicates}")
    by_key = {m.key: m for m in mechanisms}
    for item in items:
        _check_reason(item, f"{target}: {item.framework}")
        if item.status == "Covered" and not any(by_key[k].on_call_path for k in item.mechanisms):
            raise ValueError(f"{target}: {item.id} is Covered with no mechanism on the call path")
    for group in groups:
        own = {i.id for i in items if i.framework == group.framework}
        undecided = [x for x in group.item_ids if x not in own and group.group not in own]
        if undecided:
            raise ValueError(f"{target}: {group.framework} items with no row: {undecided}")
        if group.group in own and all(x in own for x in group.item_ids):
            raise ValueError(f"{target}: group row {group.group} stands for no item")
    unused = sorted(set(by_key) - {k for i in items for k in i.mechanisms})
    if unused:
        raise ValueError(f"{target}: mechanisms no row names: {unused}")


def _check_caiq(target: Path, answers: list[CaiqAnswer], items: list[Item]) -> None:
    controls = {i.id: i for i in items if i.framework == AICM and not i.group_row}
    seen: set[str] = set()
    for answer in answers:
        row = controls.get(answer.control)
        if row is None or row.status not in _WITH_CODE:
            raise ValueError(f"{target}: {answer.question} answers a control the map leaves out")
        if not 1 <= answer.number <= row.caiq_questions:
            raise ValueError(f"{target}: {answer.question} is not a question of {row.id}")
        if answer.question in seen:
            raise ValueError(f"{target}: {answer.question} is answered twice")
        if not set(answer.mechanisms) <= set(row.mechanisms):
            raise ValueError(f"{target}: {answer.question} cites mechanisms {row.id} does not")
        seen.add(answer.question)
    wanted = {f"{i.id}.{n}" for i in controls.values() for n in range(1, i.caiq_questions + 1)}
    if wanted - seen:
        raise ValueError(f"{target}: AI-CAIQ questions left unanswered: {sorted(wanted - seen)}")


def _check_cells(target: Path, raw: dict[str, Any]) -> None:
    """No value may hold ``|``: it would split a Markdown table cell."""
    values = [v for v in raw.values() if not isinstance(v, list)]
    values += [
        v for block in raw.values() if isinstance(block, list) for i in block for v in i.values()
    ]
    for value in values:
        if "|" in str(value):
            raise ValueError(f"{target}: a value holds '|', which splits a table cell: {value!r}")


def load_frameworks_coverage(path: Path | None = None) -> FrameworksCoverage:
    """Load and validate the map.

    Raises:
        ValueError: a required key is missing; a date is not ISO, or a source was verified
            before its own release; a framework, status, ``runs`` or ID is not one this
            module knows; a row is duplicated, names an unknown mechanism, has mechanisms it
            should not or lacks them, is ``Covered`` with nothing on the call path, or (a
            group row) claims code; an ``Out of scope`` row names no owning layer or a
            ``Not covered`` row is not a gap; an item of a group has no row; a mechanism is
            never used; an AI-CAIQ answer is missing, duplicated, answers a control the map
            leaves out, cites a mechanism its control does not, or says neither "maps to"
            nor "produces evidence for"; or a value holds ``|``.
    """
    target = path or FRAMEWORKS_COVERAGE_PATH
    raw = _parse_yaml(target.read_text(encoding="utf-8"))
    _require(raw, ("last_verified_global",), f"{target}:")
    _iso_date(str(raw["last_verified_global"]), f"{target}: last_verified_global")
    _check_cells(target, raw)
    frameworks = [
        _framework(f, f"{target}: frameworks[{n}]")
        for n, f in enumerate(_mappings(raw, "frameworks", target))
    ]
    groups = [
        _group(g, f"{target}: groups[{n}]") for n, g in enumerate(_mappings(raw, "groups", target))
    ]
    _check_frameworks(target, frameworks, groups)
    mechanisms = [
        _mechanism(m, f"{target}: mechanisms[{n}]")
        for n, m in enumerate(_mappings(raw, "mechanisms", target))
    ]
    keys = [m.key for m in mechanisms]
    if len(keys) != len(set(keys)):
        raise ValueError(f"{target}: duplicated mechanism keys")
    items = [
        _place(_item(i, f"{target}: items[{n}]", set(keys)), groups, f"{target}: items[{n}]")
        for n, i in enumerate(_mappings(raw, "items", target))
    ]
    _check_items(target, items, groups, mechanisms)
    answers = [
        _caiq_answer(a, f"{target}: caiq[{n}]", set(keys))
        for n, a in enumerate(_mappings(raw, "caiq", target))
    ]
    _check_caiq(target, answers, items)
    order = {f: n for n, f in enumerate(FRAMEWORK_IDS)}
    return FrameworksCoverage(
        last_verified_global=str(raw["last_verified_global"]),
        frameworks=tuple(sorted(frameworks, key=lambda f: order[f.framework])),
        groups=tuple(groups),
        mechanisms=tuple(sorted(mechanisms, key=lambda m: m.key)),
        items=tuple(items),
        caiq=tuple(sorted(answers, key=lambda a: _question_order(groups, a))),
    )


def _question_order(groups: list[Group], answer: CaiqAnswer) -> tuple[int, str, int]:
    """Domain in the AICM's order, then control, then question number."""
    domains = [g.group for g in groups if g.framework == AICM]
    domain = answer.control.rsplit("-", 1)[0]
    return (
        domains.index(domain) if domain in domains else len(domains),
        answer.control,
        answer.number,
    )


def stale_reasons(coverage: FrameworksCoverage, today: date | None = None) -> list[str]:
    """Why the map no longer stands for its sources; empty when it does.

    Args:
        coverage: The loaded map.
        today: The date to judge by; UTC today when omitted.

    Returns:
        One line per reason: a source last checked more than its :data:`REVIEW_DAYS` ago, or
        a row verified before the release its framework now pins (the pin moved without the
        rows being re-read).
    """
    today = today or datetime.now(tz=UTC).date()
    reasons: list[str] = []
    for source in coverage.frameworks:
        checked = date.fromisoformat(source.last_verified)
        deadline = checked + timedelta(days=REVIEW_DAYS[source.framework])
        if today > deadline:
            reasons.append(
                f"{source.title} {source.version} was last checked against its source on "
                f"{checked}; fetch the current release, re-verify every row against it and "
                f"move version, released, source_sha256 and last_verified (overdue since "
                f"{deadline})"
            )
        released = date.fromisoformat(source.released)
        rows: list[tuple[str, str]] = [
            (i.id, i.last_verified) for i in coverage.items if i.framework == source.framework
        ]
        if source.framework == AI_CAIQ:
            rows = [(a.question, a.last_verified) for a in coverage.caiq]
        for name, verified in rows:
            if date.fromisoformat(verified) < released:
                reasons.append(f"{name} was verified on {verified}, before the pinned {released}")
    return reasons


def stale(coverage: FrameworksCoverage, today: date | None = None) -> bool:
    """True once a source has gone unchecked past its review interval, or a row predates its pin."""
    return bool(stale_reasons(coverage, today))


def _code(items: tuple[str, ...]) -> str:
    return ", ".join(f"`{item}`" for item in items) or "none"


def _source_lines(source: Framework) -> list[str]:
    return [
        f"- Source: {source.title}, {source.publisher}, version {source.version}, released "
        f"{source.released} ({source.url})",
        f"- Read from {source.source} (SHA-256 `{source.source_sha256}`)",
        f"- Rows last verified {source.last_verified}, and re-verified at least every "
        f"{REVIEW_DAYS[source.framework]} days: this map's test fails after that until every "
        "row has been checked against the current release",
        "",
        source.note,
    ]


def _summary(coverage: FrameworksCoverage, framework: str) -> list[str]:
    counts = dict.fromkeys(STATUSES, 0)
    for item in coverage.decisions(framework).values():
        counts[item.status] += 1
    lines = ["## Summary", "", "| Status | Items |", "|--------|-------|"]
    lines += [f"| {status} | {counts[status]} |" for status in STATUSES]
    return lines


def _id_cell(coverage: FrameworksCoverage, item: Item, group: Group) -> str:
    if item.group_row:
        return ", ".join(coverage.group_row_ids(item.framework, group))
    return item.id


def _item_row(coverage: FrameworksCoverage, item: Item, group: Group) -> str:
    cells = [_id_cell(coverage, item, group)]
    if item.framework == FIVE_EYES:
        cells.append(group.title)
    cells += [item.title, item.status, item.why, _code(item.mechanisms)]
    return "| " + " | ".join(cells) + " |"


def _table(coverage: FrameworksCoverage, framework: str, groups: list[Group]) -> list[str]:
    columns = ["ID"]
    if framework == FIVE_EYES:
        columns.append("Subsection")
    columns += [_HEADINGS[framework], "Status", "Why", "Mechanisms"]
    lines = ["| " + " | ".join(columns) + " |", "|" + "|".join("---" for _ in columns) + "|"]
    for group in groups:
        lines += [_item_row(coverage, item, group) for item in coverage.rows_of(framework, group)]
    return lines


def _sections(coverage: FrameworksCoverage, framework: str) -> list[tuple[str, list[Group]]]:
    """Page sections: ATLAS one table, the guidance one per section, the AICM one per domain."""
    groups = list(coverage.groups_of(framework))
    if framework == ATLAS:
        return [("Mitigations", groups)]
    if framework == AICM:
        return [(f"{g.group}: {g.title}", [g]) for g in groups]
    sections: list[tuple[str, list[Group]]] = []
    for group in groups:
        if sections and sections[-1][0] == group.section:
            sections[-1][1].append(group)
        else:
            sections.append((group.section, [group]))
    return sections


def _mechanism_table(coverage: FrameworksCoverage, keys: set[str]) -> list[str]:
    lines = [
        "## Mechanisms",
        "",
        _RUNS_NOTE,
        "",
        "| Mechanism | Runs | How | Module | Test |",
        "|-----------|------|-----|--------|------|",
    ]
    for mechanism in coverage.mechanisms:
        if mechanism.key not in keys:
            continue
        runs = f"`@Airlock` {mechanism.runs}" if mechanism.on_call_path else mechanism.runs
        lines.append(
            f"| `{mechanism.key}` | {runs} | {mechanism.how} | {_code(mechanism.modules)} | "
            f"{_code(mechanism.tests)} |"
        )
    return lines


def _head(coverage: FrameworksCoverage, framework: str) -> list[str]:
    lines = [f"# {_TITLES[framework]}", "", *_source_lines(coverage.framework(framework))]
    lines += ["", _PREAMBLES[framework], "", DISCLAIMERS[framework], ""]
    return lines


def _framework_markdown(coverage: FrameworksCoverage, framework: str) -> str:
    lines = [*_head(coverage, framework), _LEGEND, "", *_summary(coverage, framework)]
    for heading, groups in _sections(coverage, framework):
        lines += ["", f"## {heading}", "", *_table(coverage, framework, groups)]
    keys = {k for i in coverage.items if i.framework == framework for k in i.mechanisms}
    lines += ["", *_mechanism_table(coverage, keys), ""]
    return "\n".join(lines)


def _caiq_markdown(coverage: FrameworksCoverage) -> str:
    aicm = coverage.framework(AICM)
    lines = _head(coverage, AI_CAIQ)
    lines += [
        f"The AICM rows these answers follow are on the CSA AI Controls Matrix map page "
        f"(AICM {aicm.version}, released {aicm.released}).",
        "",
        "## Answers",
        "",
        "| Question | AICM status | Implementation description (pre-filled) | "
        "Adopter responsibilities | Mechanisms |",
        "|---|---|---|---|---|",
    ]
    status = {i.id: i.status for i in coverage.items if i.framework == AICM}
    for answer in coverage.caiq:
        lines.append(
            f"| {answer.question} | {status[answer.control]} | {answer.answer} | "
            f"{answer.customer} | {_code(answer.mechanisms)} |"
        )
    keys = {k for a in coverage.caiq for k in a.mechanisms}
    lines += ["", *_mechanism_table(coverage, keys), ""]
    return "\n".join(lines)


def render_markdown(coverage: FrameworksCoverage, framework: str) -> str:
    """Render one framework's page body (or the AI-CAIQ answers) as deterministic Markdown."""
    if framework == AI_CAIQ:
        return _caiq_markdown(coverage)
    _one_of(framework, MAPPED_FRAMEWORKS, "framework")
    return _framework_markdown(coverage, framework)


def render_page(coverage: FrameworksCoverage, framework: str) -> str:
    """The full docs page: :data:`GENERATED_HEADER` plus :func:`render_markdown`."""
    return GENERATED_HEADER + render_markdown(coverage, framework)


def render_pages(coverage: FrameworksCoverage) -> dict[str, str]:
    """Every page, keyed by its path relative to the repository root (:data:`PAGES`)."""
    return {PAGES[framework]: render_page(coverage, framework) for framework in FRAMEWORK_IDS}


__all__ = [
    "AICM",
    "AI_CAIQ",
    "ATLAS",
    "DISCLAIMERS",
    "EVIDENCE_PHRASES",
    "FIVE_EYES",
    "FRAMEWORKS_COVERAGE_PATH",
    "FRAMEWORK_IDS",
    "GAP_PREFIX",
    "GENERATED_HEADER",
    "GROUP_ROW_STATUSES",
    "MAPPED_FRAMEWORKS",
    "OWNING_LAYERS",
    "PAGES",
    "REVIEW_DAYS",
    "STATUSES",
    "CaiqAnswer",
    "Framework",
    "FrameworksCoverage",
    "Group",
    "Item",
    "Mechanism",
    "load_frameworks_coverage",
    "render_markdown",
    "render_page",
    "render_pages",
    "stale",
    "stale_reasons",
]
