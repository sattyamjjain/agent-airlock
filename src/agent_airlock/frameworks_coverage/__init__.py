"""Maps of agent-airlock's controls to MITRE ATLAS, the Five Eyes agentic AI guidance and CSA AICM.

One file, ``frameworks_coverage.yaml``, maps three frameworks: the MITRE ATLAS mitigations
(data release v2026.11), the joint guidance *Careful adoption of agentic AI services* by
ASD's ACSC, CISA, NSA, the Canadian Centre for Cyber Security, NCSC-NZ and NCSC-UK (1 May
2026 edition), and the CSA AI Controls Matrix (AICM 1.1.1), with pre-filled implementation
descriptions for the AI-CAIQ 1.1.0 questions of the AICM controls Airlock speaks to. Each
item is labelled ``Covered``, ``Partly``, ``Not covered`` or ``Out of scope`` with the
reason, and each label with code behind it names the mechanisms, modules and tests.

These maps say what an item maps to and what Airlock produces evidence for. They make no
system compliant with, or certified under, any of the frameworks.

:func:`load_frameworks_coverage` loads and validates the map, :func:`render_pages` renders
``docs/compliance/mitre-atlas.md``, ``five-eyes-agentic.md``, ``csa-aicm.md`` and
``ai-caiq-answers.md``, and :func:`stale` says when a source has gone unchecked longer than
its review interval. Regenerate the pages with::

    python3 scripts/gen_frameworks_coverage.py --write

``tests/frameworks_coverage/test_frameworks_coverage.py`` byte-diffs them and checks every
module, test file, ``# Step`` and name the rows cite.

Sources (each fetched when the map was written; the YAML records the file's SHA-256):
https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.11,
https://www.cyber.gov.au/publication/careful-adoption-of-agentic-ai-services,
https://cloudsecurityalliance.org/artifacts/ai-controls-matrix-v1-1.
"""

from __future__ import annotations

from .render import (
    AI_CAIQ,
    AICM,
    ATLAS,
    DISCLAIMERS,
    FIVE_EYES,
    FRAMEWORK_IDS,
    FRAMEWORKS_COVERAGE_PATH,
    GENERATED_HEADER,
    PAGES,
    STATUSES,
    CaiqAnswer,
    Framework,
    FrameworksCoverage,
    Group,
    Item,
    Mechanism,
    load_frameworks_coverage,
    render_markdown,
    render_page,
    render_pages,
    stale,
    stale_reasons,
)

__all__ = [
    "AICM",
    "AI_CAIQ",
    "ATLAS",
    "DISCLAIMERS",
    "FIVE_EYES",
    "FRAMEWORKS_COVERAGE_PATH",
    "FRAMEWORK_IDS",
    "GENERATED_HEADER",
    "PAGES",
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
