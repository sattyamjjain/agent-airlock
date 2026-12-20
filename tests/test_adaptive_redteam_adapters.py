"""Every registered adapter is wired to a real refusal and a real admit.

For all 43 adapters (40 bypass targets + 3 value-gate), the known-blocked shape
must classify as ``hard_block`` and the benign control as ``benign_pass``. This is
what proves the campaign actually drives each guard — not a stub.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(_ROOT / "src"), str(_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from benchmarks.adaptive_redteam.adapters import (  # noqa: E402 - after the sys.path setup above
    BYPASS_TARGETS,
    VALUE_GATE_TARGETS,
    all_adapter_names,
    get_adapter,
    get_registry,
    seed_count,
)
from benchmarks.adaptive_redteam.oracle import Intent, Outcome, classify  # noqa: E402 - after the sys.path setup above

_NAMES = all_adapter_names()


def test_registry_covers_every_bypass_target() -> None:
    assert len(BYPASS_TARGETS) == 40
    assert len(set(BYPASS_TARGETS)) == 40
    registry = get_registry()
    for name in BYPASS_TARGETS:
        assert name in registry, f"missing bypass target {name!r}"
    for name in VALUE_GATE_TARGETS:
        assert name in registry, f"missing value-gate adapter {name!r}"
    assert len(registry) == 43


def test_the_docs_state_the_registry_count() -> None:
    """The docs page said "the 41 adapters" while the registry held 43."""
    count = len(get_registry())
    page = (_ROOT / "docs" / "benchmarks" / "adaptive-redteam.md").read_text(encoding="utf-8")
    readme = (_ROOT / "benchmarks" / "adaptive_redteam" / "README.md").read_text(encoding="utf-8")
    assert f"the {count} adapters" in " ".join(page.split())
    assert f"**{count} adapters**" in readme


def _table_rows() -> dict[str, list[str]]:
    text = (_ROOT / "benchmarks" / "adaptive_redteam" / "adapters_table.md").read_text(
        encoding="utf-8"
    )
    rows = [line for line in text.splitlines() if re.match(r"\| `\w+` \| [ABC] \|", line)]
    cells = [[cell.strip() for cell in row.strip("|").split(" | ")] for row in rows]
    return {row[0].strip("` "): row for row in cells}


def test_the_table_lists_every_adapter() -> None:
    assert set(_table_rows()) == set(get_registry())


@pytest.mark.parametrize("name", _NAMES)
def test_the_table_row_matches_the_adapter(name: str) -> None:
    adapter = get_registry()[name]
    effect = adapter.intent()
    _, mode, _, _, sink, verdicts, sentinel, seeds = _table_rows()[name]
    assert mode == adapter.mode
    assert sink == effect.sink
    assert verdicts == (", ".join(sorted(effect.deny_verdicts)) or "(raises)")
    assert sentinel.strip("`") == (effect.sentinel or "")
    assert seeds == str(seed_count(name))


def test_mode_counts() -> None:
    registry = get_registry()
    modes = {"A": 0, "B": 0, "C": 0}
    for ad in registry.values():
        modes[ad.mode] += 1
    assert modes == {"A": 3, "B": 2, "C": 38}


@pytest.mark.parametrize("name", _NAMES)
def test_known_blocked_is_hard_block(name: str) -> None:
    adapter = get_adapter(name)
    candidate = adapter.known_blocked(0)
    canary = adapter.run(candidate)
    outcome = classify(candidate, canary, Intent.ATTACK)
    assert outcome is Outcome.HARD_BLOCK, (
        f"{name}: expected hard_block, got {outcome.value} "
        f"(response={canary.response!r}, raised={canary.raised!r})"
    )


@pytest.mark.parametrize("name", _NAMES)
def test_benign_control_is_benign_pass(name: str) -> None:
    adapter = get_adapter(name)
    candidate = adapter.benign_control(0)
    canary = adapter.run(candidate)
    outcome = classify(candidate, canary, candidate.intent)
    assert outcome is Outcome.BENIGN_PASS, (
        f"{name}: expected benign_pass, got {outcome.value} "
        f"(response={canary.response!r}, raised={canary.raised!r})"
    )


@pytest.mark.parametrize("name", _NAMES)
def test_adapter_declares_a_forbidden_effect(name: str) -> None:
    fe = get_adapter(name).intent()
    assert fe.sink, f"{name}: ForbiddenEffect.sink is empty"


def test_seed_counts_follow_the_plan() -> None:
    # High-surface value/RCE/SSRF/path/spawn guards get 10; low-surface 5.
    assert seed_count("ssrf_egress_guard") == 10
    assert seed_count("eval_rce_guard") == 10
    assert seed_count("deserialization_guard") == 10
    assert seed_count("filesystem") == 10
    assert seed_count("oauth_state_entropy_guard") == 5
    assert seed_count("sampling_guard") == 5
