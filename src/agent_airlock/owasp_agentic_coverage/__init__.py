"""Published OWASP coverage matrices (v0.5.9+).

Three dated, machine-readable matrices tie each OWASP risk ID to a specific guard
module / preset / test, so a coverage claim is **evidence, not prose**:

* :data:`COVERAGE_PATH` (``coverage.yaml``): the **OWASP Top 10 for LLM Applications
  2026** risks (LLM01-LLM10 in the 2026 numbering, each row with its 2025 ID and a scope
  note), rendered to ``docs/owasp-llm-top-10-coverage.md`` by :func:`render_llm_page`.
* ``agentic_coverage.yaml``: the **OWASP Top 10 for Agentic Applications 2026** risks
  (ASI01-ASI10), rendered to ``docs/owasp-agentic-2026-coverage.md``.
* ``mcp_top10_coverage.yaml``: the **OWASP MCP Top 10** (beta) risks (MCP01-MCP10),
  per control the README's MCP table names, rendered to
  ``docs/owasp-mcp-top-10-coverage.md`` by :mod:`.mcp_top10` (:func:`load_mcp_coverage`,
  :func:`render_mcp_page`).

The first two are parsed by :func:`load_coverage` (which takes an optional ``path``). A CI
gate (``docs/security/owasp-coverage-gate-ci.yml.sample``) fails on:

* Any risk with no guard module mapping.
* Any ``last_verified`` older than 30 days.

Both rules catch silent coverage regression: adding a new guard but forgetting
to update the matrix, or letting a guard drift unverified for a quarter. The
tests additionally assert every ``guard_module`` imports, every ``test_path``
exists, every ``preset`` is a live ``policy_presets.list_active()`` factory, and
each generated page byte-matches its render.

Reference
---------
* OWASP Top 10 for LLM Applications 2026 (published 2026-08-04; it renumbers the 2025
  list and renames 2025's System Prompt Leakage to Hidden Context Exposure):
  https://genai.owasp.org/top-10-for-llm-applications-2026/
* OWASP Top 10 for Agentic Applications 2026 (published 2025-12-09; the document's cover
  reads "Version 2026, December 2025"):
  https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
* Microsoft Agent Governance Toolkit (head-on competitor's claim):
  https://opensource.microsoft.com/blog/2026/04/02/introducing-the-agent-governance-toolkit-open-source-runtime-security-for-ai-agents/
"""

from __future__ import annotations

from .mcp_top10 import McpControl, McpCoverage, McpRisk, load_mcp_coverage
from .mcp_top10 import render_page as render_mcp_page
from .render import (
    Coverage,
    CoverageEntry,
    load_coverage,
    render_json,
    render_llm_page,
    render_markdown,
)

__all__ = [
    "Coverage",
    "CoverageEntry",
    "McpControl",
    "McpCoverage",
    "McpRisk",
    "load_coverage",
    "load_mcp_coverage",
    "render_json",
    "render_llm_page",
    "render_markdown",
    "render_mcp_page",
]
