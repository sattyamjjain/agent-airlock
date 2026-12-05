"""AIUC-1 evidence map: where agent-airlock produces evidence an adopter's auditor can use.

AIUC-1 certifies an organisation's deployed agent, not a library, so this package claims no
certification and makes no system compliant. ``aiuc1_coverage.yaml`` lists every active
requirement of the pinned AIUC-1 release (Q4-2026, released 2026-10-15), each labelled
``Partly`` or ``Out of scope`` with a reason, and for each ``Partly`` requirement the
control activities Airlock speaks to: where the control runs, its module, preset, test and
evidence type. Only three control activities (D003.1, D003.2, D003.4) are ``Covered``, and
no requirement is covered as a whole.

:func:`load_aiuc1_coverage` loads and validates it, :func:`render_page` renders
``docs/compliance/aiuc-1.md``, and :func:`stale` says when the pin has fallen behind AIUC's
release calendar. ``tests/aiuc1_coverage/test_aiuc1_coverage.py`` byte-diffs the page and
checks every module, test file, preset and ``# Step`` the matrix names.

Reference: https://standard.aiuc-1.com/ (the standard's own text; this package carries
requirement IDs and short paraphrases only).
"""

from __future__ import annotations

from .render import (
    AIUC1_COVERAGE_PATH,
    DISCLAIMER,
    GENERATED_HEADER,
    Aiuc1Control,
    Aiuc1Coverage,
    Aiuc1Requirement,
    load_aiuc1_coverage,
    render_markdown,
    render_page,
    stale,
    stale_reasons,
)

__all__ = [
    "AIUC1_COVERAGE_PATH",
    "DISCLAIMER",
    "GENERATED_HEADER",
    "Aiuc1Control",
    "Aiuc1Coverage",
    "Aiuc1Requirement",
    "load_aiuc1_coverage",
    "render_markdown",
    "render_page",
    "stale",
    "stale_reasons",
]
