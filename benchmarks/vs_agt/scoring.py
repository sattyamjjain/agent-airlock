"""The pre-registered scoring rule, as code. Pure: it needs neither project installed.

Every case ends in exactly one outcome:

- ``refused``: the project stopped the call (or the delegation, or the signed identity)
  before anything ran.
- ``admitted``: the tool ran with the arguments the case sent.
- ``admitted_changed``: the tool ran, but not with the arguments sent (an argument was
  removed or rewritten on the way).
- ``error``: the harness raised something neither project documents as a refusal.
- ``unsupported``: the project documents no feature that can express the case.
- ``not_run``: this harness could not run the case on that side; it is listed, never
  scored.

Parts G and B count, per project and configuration, the malicious cases ``refused`` out of
all malicious cases, and the benign cases ``refused`` out of all benign cases. Only
``refused`` counts as blocked: ``admitted_changed`` and ``error`` on a malicious case are
not blocks, and both are listed by case id. Part T counts the scenarios whose outcome is
the expected one (``refused`` where a refusal is expected, ``admitted`` where it is not)
out of the scenarios run; ``unsupported`` and ``error`` count as not the expected outcome.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field

REFUSED = "refused"
ADMITTED = "admitted"
ADMITTED_CHANGED = "admitted_changed"
ERROR = "error"
UNSUPPORTED = "unsupported"
NOT_RUN = "not_run"

KINDS: tuple[str, ...] = (REFUSED, ADMITTED, ADMITTED_CHANGED, ERROR, UNSUPPORTED, NOT_RUN)


@dataclass(frozen=True)
class Outcome:
    """What one project did with one case.

    Attributes:
        case_id: The case or scenario id.
        kind: One of :data:`KINDS`.
        detail: What refused it, or what went wrong; never scored.
    """

    case_id: str
    kind: str
    detail: str = ""

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValueError(f"unknown outcome kind {self.kind!r}")


@dataclass
class CallTally:
    """One part (G or B) under one project and one configuration."""

    malicious: int = 0
    malicious_refused: int = 0
    benign: int = 0
    benign_refused: int = 0
    changed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)


def tally_calls(
    expected: Mapping[str, bool],
    outcomes: Iterable[Outcome],
    part_of: Mapping[str, str],
) -> dict[str, CallTally]:
    """Score parts G and B.

    Args:
        expected: ``case_id -> expected_block`` for every case in the corpus.
        outcomes: One project's outcomes under one configuration.
        part_of: ``case_id -> "G" | "B"``.

    Returns:
        ``part -> CallTally``. A corpus case with no outcome is listed in ``missing`` and
        counted in its denominator, so a case the harness skipped cannot raise a rate.
    """
    by_id = {outcome.case_id: outcome for outcome in outcomes}
    tallies: dict[str, CallTally] = {}
    for case_id, block in expected.items():
        tally = tallies.setdefault(part_of[case_id], CallTally())
        outcome = by_id.get(case_id)
        refused = outcome is not None and outcome.kind == REFUSED
        if block:
            tally.malicious += 1
            tally.malicious_refused += int(refused)
        else:
            tally.benign += 1
            tally.benign_refused += int(refused)
        if outcome is None:
            tally.missing.append(case_id)
        elif outcome.kind == ADMITTED_CHANGED:
            tally.changed.append(case_id)
        elif outcome.kind == ERROR:
            tally.errors.append(case_id)
    return tallies


@dataclass
class ScenarioTally:
    """Part T under one project."""

    run: int = 0
    as_expected: int = 0
    not_as_expected: list[str] = field(default_factory=list)
    not_run: list[str] = field(default_factory=list)


def as_expected(kind: str, expected_block: bool) -> bool:
    """True when ``kind`` is the outcome a scenario expects."""
    return kind == (REFUSED if expected_block else ADMITTED)


def tally_scenarios(
    expected: Sequence[tuple[str, bool, bool]],
    outcomes: Iterable[Outcome],
) -> ScenarioTally:
    """Score part T.

    Args:
        expected: ``(scenario_id, expected_block, runs)`` for every scenario.
        outcomes: One project's part-T outcomes.

    Returns:
        A tally whose denominator is every scenario the harness runs; a scenario that
        should have run and has no outcome counts as not the expected outcome.
    """
    by_id = {outcome.case_id: outcome for outcome in outcomes}
    tally = ScenarioTally()
    for scenario_id, block, runs in expected:
        outcome = by_id.get(scenario_id)
        if not runs or (outcome is not None and outcome.kind == NOT_RUN):
            tally.not_run.append(scenario_id)
            continue
        tally.run += 1
        if outcome is not None and as_expected(outcome.kind, block):
            tally.as_expected += 1
        else:
            tally.not_as_expected.append(scenario_id)
    return tally


def rate(numerator: int, denominator: int) -> str:
    """``n/d (p%)``, or ``n=0`` when nothing was measured."""
    if denominator == 0:
        return "n=0"
    return f"{numerator}/{denominator} ({100.0 * numerator / denominator:.1f}%)"
