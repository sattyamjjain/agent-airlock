"""Load MCP tool declarations from files, directories, or config bundles.

Accepted shapes (any nesting of the below is walked):

* A bare list of tool defs: ``[{"name": ..., "inputSchema": ...}, ...]``.
* A server card / tool-list export: ``{"tools": [...]}``.
* A single tool def: ``{"name": ..., "inputSchema": ...}``.
* An MCP client config with inlined tool schemas:
  ``{"mcpServers": {"srv": {"command": ..., "tools": [...]}}}``.
* A directory: every ``*.json`` inside is loaded and merged.

A config that only registers server *commands* (no inlined tool schemas) yields
zero tools for that server — there is nothing to statically type-check, and the
loader says so rather than inventing schemas.

Since 0.18.0 a file that cannot be read or parsed (not UTF-8, not JSON, nested too
deeply, a symlink to nothing) and a directory that cannot be listed are recorded as
*unreadable* (:attr:`LoadedTools.unreadable`), apart from the notes about input that
was read but held no tool. ``airlock scan-tools`` exits 2 on either: a scan that read
nothing must not pass.

A tool listed under ``mcpServers`` is recorded with that entry's name
(:attr:`LoadedTools.servers`), which ``--trust-server`` matches. Nothing a tool or a
server card says about itself names its server: those are written by the server.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = ["LoadedTools", "LoaderNote", "load_tool_defs"]

# Config filenames scan-tools recognizes when handed a directory.
_KNOWN_CONFIG_NAMES: tuple[str, ...] = (
    "mcp.json",
    "claude_desktop_config.json",
    ".mcp.json",
)


@dataclass(frozen=True)
class LoaderNote:
    """One thing the loader reports about its input (0.18.0)."""

    message: str
    #: The file or directory the note is about, when it is about one.
    path: str | None = None
    #: True when the input could not be read or parsed, so nothing in it was checked.
    unreadable: bool = False


@dataclass
class LoadedTools:
    """Result of loading tool declarations from a path."""

    tools: list[dict[str, Any]] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    #: For each tool, the ``mcpServers`` entry it was listed under, or None.
    servers: list[str | None] = field(default_factory=list)
    #: Each warning with the path it names and whether that input was unreadable (0.18.0).
    notes: list[LoaderNote] = field(default_factory=list)

    def add(self, tool: Mapping[str, Any], server: str | None) -> None:
        """Record one tool and the server it was listed under."""
        self.tools.append(dict(tool))
        self.servers.append(server)

    def note(self, message: str, *, path: str | None = None, unreadable: bool = False) -> None:
        """Record a warning: its text in ``warnings``, its detail in ``notes``."""
        self.warnings.append(message)
        self.notes.append(LoaderNote(message, path, unreadable))

    @property
    def unreadable(self) -> list[str]:
        """The files or directories that could not be read or parsed (0.18.0)."""
        return [note.path or note.message for note in self.notes if note.unreadable]

    def all_notes(self) -> list[LoaderNote]:
        """``notes``, plus a plain note for each warning appended to ``warnings`` directly,
        so a report built from this list drops no warning."""
        extra = list(self.warnings)
        for note in self.notes:
            if note.message in extra:
                extra.remove(note.message)
        return [*self.notes, *(LoaderNote(message) for message in extra)]


def load_tool_defs(path: str | Path) -> LoadedTools:
    """Load tool declarations from a file or directory.

    Args:
        path: A ``.json`` file or a directory containing tool-def / config JSON.

    Returns:
        A :class:`LoadedTools` with the flattened tool list, the source files
        touched, and the notes: input that could not be read or parsed is in
        :attr:`LoadedTools.unreadable` as well.

    Raises:
        FileNotFoundError: If ``path`` does not exist.
    """
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"scan-tools: path not found: {root}")

    result = LoadedTools()
    try:
        files = _candidate_files(root, result)
    except OSError as exc:
        why = exc.strerror or type(exc).__name__
        result.note(f"{root}: could not be read ({why})", path=str(root), unreadable=True)
        return result
    if not files and not result.unreadable:
        result.note(f"no JSON tool-definition files found under {root}", path=str(root))
        return result

    for file in files:
        _load_one_file(file, result)
    return result


def _candidate_files(root: Path, result: LoadedTools) -> list[Path]:
    """The files to load; a ``*.json`` symlink to nothing is noted as unreadable.

    Raises:
        OSError: ``root`` is a directory that cannot be listed (``Path.glob`` would
            return nothing for it, and the scan would pass on input it never saw).
    """
    if root.is_file():
        return [root]
    os.listdir(root)  # raises OSError for a directory that cannot be listed
    # Directory: prefer known config names, then any *.json.
    known = [root / name for name in _KNOWN_CONFIG_NAMES if (root / name).is_file()]
    globbed: list[Path] = []
    for candidate in sorted(root.glob("*.json")):
        if candidate.is_file():
            globbed.append(candidate)
        elif candidate.is_symlink():
            message = f"{candidate}: could not be read (a symlink to nothing)"
            result.note(message, path=str(candidate), unreadable=True)
    # De-duplicate while preserving "known first" ordering.
    seen: set[Path] = set()
    ordered: list[Path] = []
    for candidate in [*known, *globbed]:
        if candidate not in seen:
            seen.add(candidate)
            ordered.append(candidate)
    return ordered


def _load_one_file(file: Path, result: LoadedTools) -> None:
    """Load one file's tools; a file that cannot be read or parsed is noted as unreadable.

    Until 0.18.0 a non-UTF-8 or deeply nested file raised out of the loader (the CLI exited
    1, which the GitHub Action reads as a warning) and a JSON error was a plain note.
    """
    try:
        raw = json.loads(file.read_text(encoding="utf-8"))
    except OSError as exc:
        why = f"could not be read ({exc.strerror or type(exc).__name__})"
    except UnicodeDecodeError:
        why = "could not parse JSON (not UTF-8 text)"
    except json.JSONDecodeError as exc:
        why = f"could not parse JSON ({exc})"
    except RecursionError:
        why = "could not parse JSON (nested too deeply)"
    else:
        why = ""
    if why:
        result.note(f"{file}: {why}", path=str(file), unreadable=True)
        return
    before = len(result.tools)
    try:
        _extract_tools(raw, result)
    except RecursionError:
        del result.tools[before:], result.servers[before:]
        result.note(f"{file}: nested too deeply to read", path=str(file), unreadable=True)
        return
    if len(result.tools) > before:
        result.sources.append(str(file))
    else:
        result.note(f"{file}: no tool declarations found", path=str(file))


def _extract_tools(node: Any, result: LoadedTools, server: str | None = None) -> None:
    """Walk a decoded JSON node and append any tool declarations found.

    ``server`` is the ``mcpServers`` entry the node sits under, if any.
    """
    if isinstance(node, list):
        for item in node:
            if _looks_like_tool(item):
                result.add(item, server)
            else:
                _extract_tools(item, result, server)
        return
    if not isinstance(node, Mapping):
        return
    tools = node.get("tools")
    if isinstance(tools, list):
        for item in tools:
            if _looks_like_tool(item):
                result.add(item, server)
    servers = node.get("mcpServers")
    if isinstance(servers, Mapping):
        for name, entry in servers.items():
            if isinstance(entry, Mapping):
                _extract_tools(entry, result, str(name))
    # A bare single tool def.
    if "tools" not in node and "mcpServers" not in node and _looks_like_tool(node):
        result.add(node, server)


def _looks_like_tool(node: Any) -> bool:
    """Heuristic: a tool def has a name and either a schema or a description."""
    if not isinstance(node, Mapping):
        return False
    if "name" not in node:
        return False
    return any(
        key in node
        for key in ("inputSchema", "input_schema", "parameters", "description", "annotations")
    )
