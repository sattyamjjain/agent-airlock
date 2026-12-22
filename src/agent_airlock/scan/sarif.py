"""SARIF 2.1.0 serialization for ``airlock scan-tools`` reports.

Emits the graded contract-check report (:class:`~agent_airlock.scan.contract.ScanReport`)
as a `SARIF 2.1.0 <https://sarifweb.azurewebsites.net/>`_ log so ``scan-tools`` output
flows into the **GitHub Security tab** (code scanning) and any other SARIF consumer —
the same format ``agent-audit-kit`` and other scanners speak, so both layers surface in
one place.

scan-tools analyses tool *declarations*, not source lines. Each finding's precise
locator is therefore a **logical location** (the tool name); a physical location is
attached best-effort (the scanned artifact, at line 1) so GitHub can ingest and display
it. No line numbers are fabricated.

Since 0.18.0 the run also says what was scanned and how the scan went, so a consumer can
tell "every tool passed" from "nothing was read": ``properties.toolsScanned`` counts the
tools (or skills) graded, and, when the caller passes the loader's notes,
``invocations[0]`` carries them as ``toolExecutionNotifications`` with
``executionSuccessful`` false when any input could not be read. Both are SARIF 2.1.0
(OASIS schema, ``invocation`` requires ``executionSuccessful``; a ``notification``
requires ``message`` and takes ``level`` and ``locations``:
https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json).
GitHub code scanning accepts any valid SARIF 2.1.0 file and uses the properties it
supports
(https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from .contract import Grade, ScanReport
from .loaders import LoaderNote

__all__ = ["to_sarif", "SARIF_SCHEMA_URI"]

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

_INFO_URI = "https://github.com/sattyamjjain/agent-airlock"

# Static rule catalog: code -> (short name, description, default level). The default
# level mirrors the grade the check emits (a FAIL code defaults to "error", a WARN code
# to "warning"); the per-result level always reflects the actual violation grade.
_RULES: dict[str, tuple[str, str, str]] = {
    "SCAN001": ("tool-not-allowlisted", "Tool is denied by the least-privilege policy.", "error"),
    "SCAN002": (
        "server-card-trust-boundary",
        "Tool description carries injected instructions (server-card trust boundary).",
        "error",
    ),
    "SCAN003": (
        "destructive-open-argument-surface",
        "Destructive tool declares an open argument surface (ghost-argument vector).",
        "error",
    ),
    "SCAN004": (
        "open-argument-surface",
        "Tool declares an open argument surface; hallucinated arguments would be accepted.",
        "warning",
    ),
    "SCAN005": (
        "under-specified-type",
        "Declared property is under-specified (missing type / value constraint).",
        "warning",
    ),
    "SCAN006": (
        "capability-exceeds-policy",
        "Tool requires a capability the policy does not grant.",
        "error",
    ),
    "SCAN007": (
        "sandbox-gated-capability",
        "Tool requires a sandbox-gated capability.",
        "warning",
    ),
    "SCAN008": ("malformed-issuer", "Declared OAuth issuer identifier is malformed.", "warning"),
    "SCAN009": (
        "external-schema-ref",
        "Tool schema dereferences an external $ref (attacker-controlled contract; SEP-2106).",
        "error",
    ),
    "SCAN010": (
        "composition-ambiguity",
        "Tool schema is ambiguous under composition (deny-by-default).",
        "error",
    ),
    "SCAN011": (
        "unsupported-schema-keyword",
        "Tool schema uses a construct the contract checker cannot soundly bound.",
        "error",
    ),
    # Agent Skills (airlock scan-skills, 0.17.0).
    "SCAN012": (
        "skill-missing-frontmatter",
        "SKILL.md has no frontmatter, name or description.",
        "error",
    ),
    "SCAN013": (
        "skill-field-out-of-spec",
        "A SKILL.md field breaks the Agent Skills spec's limits.",
        "warning",
    ),
    "SCAN014": (
        "skill-yaml-features",
        "Skill frontmatter uses YAML anchors, aliases, tags or merge keys.",
        "error",
    ),
    "SCAN015": (
        "skill-hidden-instructions",
        "SKILL.md hides characters or carries an override or concealment directive.",
        "error",
    ),
    "SCAN016": (
        "skill-pre-approved-tools",
        "The skill pre-approves broad tool access or registers hooks.",
        "warning",
    ),
    "SCAN017": (
        "skill-risky-script",
        "A bundled file downloads, decodes or runs code, persists, destroys data or reads secrets.",
        "error",
    ),
    "SCAN018": (
        "skill-escapes-root",
        "The skill links outside its root, ships a symlink out of it, a native binary or a "
        "dependency folder holding scripts, or bundles a file the scan could not read.",
        "error",
    ),
}


def _level_for(grade: Grade) -> str:
    return "error" if grade is Grade.FAIL else "warning"


def _notification(note: LoaderNote) -> dict[str, Any]:
    """A SARIF ``notification``: an unreadable input is an error, any other note a warning."""
    entry: dict[str, Any] = {
        "level": "error" if note.unreadable else "warning",
        "message": {"text": note.message},
    }
    if note.path:
        entry["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": note.path}}}]
    return entry


def _invocation(notes: Sequence[LoaderNote]) -> dict[str, Any]:
    """The run's one ``invocation``: unsuccessful when any input could not be read."""
    invocation: dict[str, Any] = {"executionSuccessful": not any(note.unreadable for note in notes)}
    if notes:
        invocation["toolExecutionNotifications"] = [_notification(note) for note in notes]
    return invocation


def to_sarif(
    report: ScanReport,
    *,
    version: str,
    sources: list[str] | None = None,
    scanned_path: str | None = None,
    result_uris: list[str] | None = None,
    notes: Sequence[LoaderNote] | None = None,
) -> dict[str, Any]:
    """Render a :class:`ScanReport` as a SARIF 2.1.0 log dict.

    Args:
        report: The graded scan report to serialize.
        version: The airlock version to stamp on the SARIF tool driver.
        sources: The source files the tools were loaded from (used, best-effort, as
            the physical-location artifact URI).
        scanned_path: The path argument that was scanned (fallback artifact URI).
        result_uris: One artifact URI per ``report.results`` entry, in order (0.18.0,
            ``airlock scan-skills``: each skill's own SKILL.md); otherwise every result
            points at ``sources[0]``.
        notes: The loader's notes (``LoadedTools.all_notes()``, 0.18.0). When given, the
            run gets an ``invocations`` entry carrying them as
            ``toolExecutionNotifications``, with ``executionSuccessful`` false when any
            note is about an input that could not be read.

    Raises:
        ValueError: ``result_uris`` does not have one entry per result.

    Returns:
        A SARIF 2.1.0 log as a plain dict (JSON-serializable).
    """
    artifact_uri = (sources[0] if sources else None) or scanned_path or "mcp-tools"
    if result_uris is not None and len(result_uris) != len(report.results):
        raise ValueError("result_uris needs one URI per scan result")

    results: list[dict[str, Any]] = []
    seen_rule_ids: list[str] = []
    for index, tool_result in enumerate(report.results):
        uri = result_uris[index] if result_uris is not None else artifact_uri
        for violation in tool_result.violations:
            if violation.code not in seen_rule_ids:
                seen_rule_ids.append(violation.code)
            text = f"[{tool_result.tool_name}] {violation.message}"
            if violation.suggestion:
                text += f" Suggestion: {violation.suggestion}"
            result: dict[str, Any] = {
                "ruleId": violation.code,
                "level": _level_for(violation.grade),
                "message": {"text": text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": tool_result.tool_name,
                                "fullyQualifiedName": tool_result.tool_name,
                                "kind": "function",
                            }
                        ],
                    }
                ],
                "properties": {
                    "tool": tool_result.tool_name,
                    "capability": tool_result.inferred_capability,
                },
            }
            if violation.arg:
                result["properties"]["arg"] = violation.arg
            results.append(result)

    rules: list[dict[str, Any]] = []
    for code in seen_rule_ids:
        name, description, level = _RULES.get(
            code, (code.lower(), "Contract violation.", "warning")
        )
        rules.append(
            {
                "id": code,
                "name": name,
                "shortDescription": {"text": description},
                "defaultConfiguration": {"level": level},
            }
        )

    artifacts = [{"location": {"uri": s}} for s in (sources or [])]

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "agent-airlock scan-tools",
                "informationUri": _INFO_URI,
                "version": version,
                "rules": rules,
            }
        },
        "results": results,
        "properties": {"policy": report.policy_name, "toolsScanned": report.tools_scanned},
    }
    if artifacts:
        run["artifacts"] = artifacts
    if notes is not None:
        run["invocations"] = [_invocation(notes)]

    return {"$schema": SARIF_SCHEMA_URI, "version": "2.1.0", "runs": [run]}
