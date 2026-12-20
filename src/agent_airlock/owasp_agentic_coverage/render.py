"""Coverage matrix loader + Markdown / JSON renderers.

The renderer is byte-stable: identical input produces identical
output across runs (deterministic ordering by ``risk_id``). That
makes the docs page diff-friendly when CI regenerates it.

A restricted-grammar YAML parser is used to keep the installed core
Pydantic-only (no PyYAML). The
grammar accepts:

* Top-level scalars (``key: value``).
* Top-level lists (``key:`` followed by ``- item:`` blocks).
* String, integer, ISO date scalar values.

Anything richer (anchors, nested mappings beyond two levels, flow
syntax) is rejected explicitly — the corpus loader uses the same
discipline.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import astuple, dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

COVERAGE_PATH: Path = Path(__file__).resolve().parent / "coverage.yaml"

#: Prepended to the LLM matrix's rendered table; ``docs/owasp-llm-top-10-coverage.md`` is
#: exactly :func:`render_llm_page` of ``coverage.yaml``.
LLM_GENERATED_HEADER = (
    "<!-- @generated from src/agent_airlock/owasp_agentic_coverage/coverage.yaml; do not "
    "edit by hand. Regenerated and byte-diffed in "
    "tests/owasp_agentic_coverage/test_coverage_completeness.py -->\n\n"
)

_LLM_PREAMBLE = (
    "The closest control agent-airlock has for each risk in the OWASP Top 10 for LLM "
    "Applications, with a preset to start from and the test that exercises it. "
    "agent-airlock works at the tool-call boundary, so the Scope cell says what part of the "
    "risk that control reaches and what is out of scope: a row is not a claim of full "
    "coverage. No benchmark in this repository maps its corpus to LLM01-LLM10, so no row "
    "has a measured block-rate. The 2025 ID is the same risk's ID in the 2025 list."
)


@dataclass(frozen=True)
class CoverageEntry:
    """One OWASP risk coverage row (the LLM and Agentic matrices share this shape)."""

    risk_id: str
    risk_name: str
    guard_module: str
    preset: str
    test_path: str
    last_verified: str
    advisory_url: str
    measured_block_rate: str = ""
    """Measured block-rate for this risk, or an explicit unmeasured marker.

    Two shapes only, both self-describing with the sample size attached:

    * ``"100.0% (n=22)"`` — measured by ``benchmarks/blockrate`` over items
      mapped to this slot.
    * ``"not measured (n=0)"`` — the corpus contains no item for this slot.

    Empty string means the matrix predates the field. It is optional in the
    loader because the OWASP **LLM** matrix (``coverage.yaml``) shares this
    parser and carries no measurement; the Agentic matrix is asserted complete
    by its own test instead.

    A coverage label of ``(Full)`` with neither shape is the claim this field
    exists to prevent: an unbacked assertion of full coverage.
    """
    risk_id_2025: str = ""
    """The same risk's ID in the 2025 OWASP LLM list (``LLM07`` for 2026's ``LLM08``).

    Optional; only the LLM matrix carries it. Crosswalks that key on the 2025 IDs (AIUC-1's
    does) read it, and the LLM page renders it as its own column.
    """
    scope: str = ""
    """What part of the risk the mapped control reaches, and what is out of scope.

    Optional; only the LLM matrix carries it, because most of those risks sit partly
    outside the tool-call boundary. Rendered as a column when any row has one.
    """
    not_covered: str = ""
    """What a Partial row leaves out, as ``;``-separated items (1.4.0).

    Optional. Rendered below the table, one list per row that has it, so a reader sees
    why the row says Partial rather than guessing.
    """


@dataclass(frozen=True)
class Coverage:
    """The full coverage matrix."""

    spec_version: str
    spec_url: str
    last_verified_global: str
    entries: tuple[CoverageEntry, ...] = field(default_factory=tuple)


# ---------------------------------------------------------------------------
# Restricted YAML parser
# ---------------------------------------------------------------------------


def _parse_yaml(text: str) -> dict[str, Any]:  # noqa: C901 — straightforward state machine
    """Parse the restricted grammar described in the module docstring."""
    out: dict[str, Any] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        if line.startswith(" "):
            raise ValueError(f"line {i + 1}: unexpected indentation outside a list block: {raw!r}")
        if ":" not in line:
            raise ValueError(f"line {i + 1}: missing ':' separator: {raw!r}")
        key, _, rest = line.partition(":")
        key = key.strip()
        rest = rest.strip()
        if rest:
            out[key] = _coerce_scalar(rest)
            i += 1
            continue

        # Block — either a list of mappings or empty.
        items: list[dict[str, Any]] = []
        i += 1
        while i < len(lines):
            sub = lines[i]
            stripped = sub.strip()
            if not stripped or stripped.startswith("#"):
                i += 1
                continue
            if not sub.startswith("  "):
                break
            if not stripped.startswith("- "):
                raise ValueError(f"line {i + 1}: list item must start with '- ': {sub!r}")
            item, i = _parse_mapping(lines, i)
            items.append(item)
        out[key] = items
    return out


def _parse_mapping(lines: list[str], i: int) -> tuple[dict[str, Any], int]:
    """Parse one ``- key: value`` block starting at ``lines[i]``."""
    item: dict[str, Any] = {}
    first = lines[i]
    inner = first.split("- ", 1)[1]
    indent = " " * (len(first) - len(first.lstrip()) + 2)
    if ":" in inner:
        key, _, rest = inner.partition(":")
        item[key.strip()] = _coerce_scalar(rest.strip())
    else:
        raise ValueError(f"line {i + 1}: list item missing ':' — {first!r}")
    i += 1
    while i < len(lines):
        sub = lines[i]
        stripped = sub.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if not sub.startswith(indent) or sub.startswith(indent + "-"):
            break
        if ":" not in sub:
            raise ValueError(f"line {i + 1}: missing ':' in mapping body: {sub!r}")
        key, _, rest = sub.partition(":")
        item[key.strip()] = _coerce_scalar(rest.strip())
        i += 1
    return item, i


def _coerce_scalar(value: str) -> str | int | bool:
    """Coerce a scalar token. Strings are unquoted from "..." or '...'."""
    if not value:
        return ""
    if (
        value.startswith('"')
        and value.endswith('"')
        and len(value) >= 2
        or value.startswith("'")
        and value.endswith("'")
        and len(value) >= 2
    ):
        return value[1:-1]
    if value.lstrip("-").isdigit():
        return int(value)
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    return value


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def load_coverage(path: Path | None = None) -> Coverage:
    """Load and validate the coverage matrix.

    Returns a :class:`Coverage` whose ``entries`` are sorted by
    ``risk_id`` for deterministic downstream consumption. ``measured_block_rate``,
    ``risk_id_2025`` and ``scope`` are optional per row.

    Raises:
        ValueError: ``spec_version`` is missing, ``entries`` is not a list of mappings, a
            row lacks a required key, or a value holds ``|`` (it would split a Markdown
            table cell).
    """
    target = path or COVERAGE_PATH
    raw = _parse_yaml(target.read_text(encoding="utf-8"))

    spec_version = str(raw.get("spec_version") or "")
    if not spec_version:
        raise ValueError(f"{target}: missing required key 'spec_version'")

    entries_raw = raw.get("entries") or []
    if not isinstance(entries_raw, list):
        raise ValueError(f"{target}: 'entries' must be a list")

    entries: list[CoverageEntry] = []
    for idx, entry_raw in enumerate(entries_raw):
        if not isinstance(entry_raw, dict):
            raise ValueError(f"{target}: entries[{idx}] must be a mapping")
        for required in (
            "risk_id",
            "risk_name",
            "guard_module",
            "preset",
            "test_path",
            "last_verified",
            "advisory_url",
        ):
            if not entry_raw.get(required):
                raise ValueError(f"{target}: entries[{idx}] missing required key {required!r}")
        entries.append(
            CoverageEntry(
                risk_id=str(entry_raw["risk_id"]),
                risk_name=str(entry_raw["risk_name"]),
                guard_module=str(entry_raw["guard_module"]),
                preset=str(entry_raw["preset"]),
                test_path=str(entry_raw["test_path"]),
                last_verified=str(entry_raw["last_verified"]),
                advisory_url=str(entry_raw["advisory_url"]),
                measured_block_rate=str(entry_raw.get("measured_block_rate") or ""),
                risk_id_2025=str(entry_raw.get("risk_id_2025") or ""),
                scope=str(entry_raw.get("scope") or ""),
                not_covered=str(entry_raw.get("not_covered") or ""),
            )
        )
        for value in astuple(entries[-1]):
            if "|" in value:
                raise ValueError(f"{target}: entries[{idx}] value holds '|': {value!r}")

    entries.sort(key=lambda e: e.risk_id)
    return Coverage(
        spec_version=spec_version,
        spec_url=str(raw.get("spec_url") or ""),
        last_verified_global=str(raw.get("last_verified_global") or ""),
        entries=tuple(entries),
    )


def _columns(coverage: Coverage) -> list[tuple[str, Callable[[CoverageEntry], str]]]:
    """The table's columns: the optional ones appear only when some row carries them.

    The Agentic matrix has measured rates and no ``risk_id_2025`` / ``scope``; the LLM
    matrix the reverse. So each page shows only columns with something in them, and the
    Agentic page renders as it did before the optional fields existed.
    """
    rows = coverage.entries
    columns: list[tuple[str, Callable[[CoverageEntry], str]]] = [("Risk ID", lambda e: e.risk_id)]
    if any(e.risk_id_2025 for e in rows):
        columns.append(("2025 ID", lambda e: e.risk_id_2025 or "—"))
    columns.append(("Risk", lambda e: e.risk_name))
    if any(e.scope for e in rows):
        columns.append(("Scope", lambda e: e.scope or "—"))
    columns += [
        ("Guard module", lambda e: f"`{e.guard_module}`"),
        ("Preset", lambda e: f"`{e.preset}`"),
        ("Test", lambda e: f"`{e.test_path}`"),
        ("Last verified", lambda e: e.last_verified),
    ]
    if not rows or any(e.measured_block_rate for e in rows):
        columns.append(("Measured block-rate", lambda e: e.measured_block_rate or "—"))
    columns.append(("Advisory", lambda e: f"[link]({e.advisory_url})"))
    return columns


def render_markdown(coverage: Coverage, *, title: str | None = None, preamble: str = "") -> str:
    """Render the matrix as a deterministic Markdown table.

    Args:
        coverage: The loaded matrix.
        title: The page heading. Defaults to ``OWASP Agentic <spec_version> coverage``, the
            Agentic page's; :func:`render_llm_page` passes the LLM list's own name.
        preamble: A paragraph between the spec lines and the table; none by default.

    Returns:
        The Markdown page body, ending in a newline.
    """
    columns = _columns(coverage)
    lines = [
        f"# {title or f'OWASP Agentic {coverage.spec_version} coverage'}",
        "",
        f"Spec: {coverage.spec_url}",
        f"Last verified (global): {coverage.last_verified_global}",
        "",
    ]
    if preamble:
        lines += [preamble, ""]
    lines += [
        "| " + " | ".join(name for name, _ in columns) + " |",
        "|" + "|".join("-" * (len(name) + 2) for name, _ in columns) + "|",
    ]
    for e in coverage.entries:
        lines.append("| " + " | ".join(cell(e) for _, cell in columns) + " |")
    lines.append("")
    lines += _not_covered_section(coverage)
    return "\n".join(lines)


def _not_covered_items(entry: CoverageEntry) -> list[str]:
    return [item.strip() for item in entry.not_covered.split(";") if item.strip()]


def _not_covered_section(coverage: Coverage) -> list[str]:
    """The "what Partial leaves out" lists (1.4.0); nothing when no row carries one."""
    rows = [e for e in coverage.entries if _not_covered_items(e)]
    if not rows:
        return []
    lines = ["## What a Partial row leaves out", ""]
    for e in rows:
        name = e.risk_name.removesuffix(" (Partial)").removesuffix(" (Full)")
        lines += [f"{e.risk_id} {name}:", ""]
        lines += [f"- {item}" for item in _not_covered_items(e)]
        lines.append("")
    return lines


def render_llm_page(coverage: Coverage) -> str:
    """The full LLM docs page: :data:`LLM_GENERATED_HEADER` plus the rendered matrix."""
    title = f"OWASP Top 10 for LLM Applications {coverage.spec_version} coverage"
    return LLM_GENERATED_HEADER + render_markdown(coverage, title=title, preamble=_LLM_PREAMBLE)


def render_json(coverage: Coverage) -> str:
    """Render the matrix as a deterministic JSON document."""
    payload: dict[str, Any] = {
        "spec_version": coverage.spec_version,
        "spec_url": coverage.spec_url,
        "last_verified_global": coverage.last_verified_global,
        "entries": [
            {
                "risk_id": e.risk_id,
                "risk_name": e.risk_name,
                "guard_module": e.guard_module,
                "preset": e.preset,
                "test_path": e.test_path,
                "last_verified": e.last_verified,
                "advisory_url": e.advisory_url,
                "measured_block_rate": e.measured_block_rate,
                "risk_id_2025": e.risk_id_2025,
                "scope": e.scope,
                "not_covered": _not_covered_items(e),
            }
            for e in coverage.entries
        ],
    }
    return json.dumps(payload, sort_keys=True, indent=2)


def stale_entries(coverage: Coverage, max_age_days: int = 30) -> list[CoverageEntry]:
    """Return entries whose ``last_verified`` is older than ``max_age_days``."""
    today = datetime.now(tz=UTC).date()
    out: list[CoverageEntry] = []
    for e in coverage.entries:
        try:
            d = date.fromisoformat(e.last_verified)
        except ValueError as exc:
            raise ValueError(f"{e.risk_id}: invalid last_verified={e.last_verified!r}") from exc
        age = (today - d).days
        if age > max_age_days:
            out.append(e)
    return out


__all__ = [
    "COVERAGE_PATH",
    "LLM_GENERATED_HEADER",
    "Coverage",
    "CoverageEntry",
    "load_coverage",
    "render_json",
    "render_llm_page",
    "render_markdown",
    "stale_entries",
]
