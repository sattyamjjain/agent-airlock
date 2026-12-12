"""Declarative preset YAML loader (v0.5.7+).

A *restricted-grammar* YAML parser that handles exactly the shape
``presets/*.yaml`` files use — no PyYAML dependency, no full YAML
runtime, just enough to load the v1 preset schema.

The grammar accepted:

- Top-level scalar key/value pairs: ``key: value``
- Top-level multi-line block scalar values via simple line
  continuation (a value indented under its key)
- A single ``presets:`` list whose items are dicts of scalar fields
- Quoted-string values with ``"..."`` (rare; mostly for the
  ``description`` field that spans multiple words). Single-line
  strings without quotes are also accepted.
- ``# ...`` line comments
- An entry's ``args:`` as an inline JSON object (``args: {"installs_from": "npm"}``), the
  one nested value: JSON objects are also YAML flow mappings (0.13.0)
- Boolean ``true`` / ``false``
- Integers
- ``null``

This is **not** YAML — it's a restricted dialect that the agent-airlock
preset format adheres to. Anything outside this grammar raises
:class:`PresetParseError`.

Why no PyYAML? Adding a runtime dep for a 50-line config grammar
hurts the install footprint and the security-supply-chain story.
The core install is Pydantic-only (``structlog`` is an extra) — that's
the keep-it-thin baseline.

Primary source for the OX umbrella preset:
  https://www.ox.security/blog/mother-of-all-ai-supply-chains-2026-04-20
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from ._log import structlog
from ._nesting import nesting_exceeds
from .exceptions import AirlockError

if TYPE_CHECKING:
    from .policy import SecurityPolicy

logger = structlog.get_logger("agent-airlock.preset_loader")


# -----------------------------------------------------------------------------
# Errors
# -----------------------------------------------------------------------------


class PresetParseError(AirlockError):
    """Raised when a preset YAML file does not conform to the v1 schema."""


# -----------------------------------------------------------------------------
# Tiny restricted-grammar parser
# -----------------------------------------------------------------------------


_SCALAR_LINE = re.compile(r"^(\s*)([A-Za-z_][\w]*)\s*:\s*(.*)$")
_LIST_ITEM_START = re.compile(r"^(\s*)-\s+(.*)$")


def _strip_comment(line: str) -> str:
    """Remove trailing ``# ...`` comments unless inside quotes."""
    in_quote = False
    for i, ch in enumerate(line):
        if ch == '"':
            in_quote = not in_quote
        elif ch == "#" and not in_quote:
            return line[:i].rstrip()
    return line.rstrip()


def _coerce_scalar(raw: str) -> Any:
    """Coerce a raw YAML scalar value into a Python value.

    - ``"true"`` / ``"false"`` → ``bool``
    - ``"null"`` / empty → ``None``
    - integer literal → ``int``
    - quoted string → unquoted string
    - everything else → string
    """
    raw = raw.strip()
    if not raw or raw == "null":
        return None
    if raw == "true":
        return True
    if raw == "false":
        return False
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        return raw[1:-1]
    if raw.startswith("'") and raw.endswith("'") and len(raw) >= 2:
        return raw[1:-1]
    if raw.lstrip("-").isdigit():
        return int(raw)
    return raw


def _split_lines(text: str) -> list[tuple[int, str]]:
    """Strip blank lines + comment-only lines; return ``[(lineno, content), ...]``.

    Lines retain their original trailing whitespace stripped but keep
    leading indentation so the parser can detect the indent level.
    """
    out: list[tuple[int, str]] = []
    for i, raw in enumerate(text.splitlines(), start=1):
        stripped = _strip_comment(raw)
        if not stripped.strip():
            continue
        out.append((i, stripped))
    return out


def _parse_yaml_restricted(text: str) -> dict[str, Any]:
    """Parse a restricted-grammar YAML document.

    Returns a dict. Raises :class:`PresetParseError` on any line the
    parser doesn't understand.
    """
    lines = _split_lines(text)
    result: dict[str, Any] = {}
    i = 0
    while i < len(lines):
        lineno, line = lines[i]
        m = _SCALAR_LINE.match(line)
        if not m:
            raise PresetParseError(
                f"line {lineno}: expected ``key: value`` or ``key:`` "
                f"introducing a list, got {line!r}"
            )
        indent, key, value = m.group(1), m.group(2), m.group(3)
        if indent:
            raise PresetParseError(
                f"line {lineno}: top-level keys must not be indented; got {line!r}"
            )

        if value:
            # Same-line scalar
            # Special case: multi-line quoted string continuation. If
            # the value starts with ``"`` but has no closing ``"`` on
            # this line, glue subsequent lines until the closing quote.
            if value.startswith('"') and not (len(value) > 1 and value.endswith('"')):
                buf = [value[1:]]
                i += 1
                while i < len(lines):
                    _, cont = lines[i]
                    if cont.rstrip().endswith('"'):
                        buf.append(cont.rstrip()[:-1])
                        i += 1
                        break
                    buf.append(cont)
                    i += 1
                result[key] = " ".join(s.strip() for s in buf).strip()
                # ``i`` already advanced past every continuation line.
                continue
            result[key] = _coerce_scalar(value)
            i += 1
            continue

        # ``key:`` with no inline value — must introduce a list
        # (no nested-map support in the restricted grammar).
        list_items: list[dict[str, Any]] = []
        i += 1
        while i < len(lines):
            sub_lineno, sub_line = lines[i]
            list_match = _LIST_ITEM_START.match(sub_line)
            if not list_match:
                # End of list (next top-level key or EOF)
                break
            list_indent = list_match.group(1)
            first_kv = list_match.group(2)
            kv = _SCALAR_LINE.match("  " + first_kv)
            if not kv:
                raise PresetParseError(
                    f"line {sub_lineno}: list-item first line must be "
                    f"``- key: value``, got {sub_line!r}"
                )
            item: dict[str, Any] = {kv.group(2): _coerce_scalar(kv.group(3))}
            i += 1
            # Subsequent lines belonging to this item have indent
            # strictly greater than ``list_indent + 2``.
            while i < len(lines):
                nxt_lineno, nxt_line = lines[i]
                if _LIST_ITEM_START.match(nxt_line):
                    break
                nxt_kv = _SCALAR_LINE.match(nxt_line)
                if not nxt_kv:
                    break
                if len(nxt_kv.group(1)) <= len(list_indent):
                    break
                item[nxt_kv.group(2)] = _coerce_scalar(nxt_kv.group(3))
                i += 1
            list_items.append(item)
        result[key] = list_items
    return result


# -----------------------------------------------------------------------------
# Loader
# -----------------------------------------------------------------------------


@dataclass
class LoadedPreset:
    """The parsed preset YAML, lifted into a Python dataclass."""

    preset_id: str
    schema_version: int
    description: str
    primary_source: str
    disclosed_at: str
    presets: list[dict[str, Any]] = field(default_factory=list)


#: What the v1 schema (``agent_airlock/schemas/preset_v1.json``) allows, checked here by
#: hand so the core needs no JSON-schema library; a test holds the two to the same verdicts.
_TOP_LEVEL_KEYS = frozenset(
    {"schema_version", "preset_id", "description", "primary_source", "disclosed_at", "presets"}
)
_ENTRY_KEYS = frozenset(
    {
        "id",
        "factory",
        "cve_id",
        "primary_source",
        "disclosed_at",
        "enabled",
        "allowlist_fallback",
        "args",
    }
)
_PRESET_ID = re.compile(r"[a-z0-9][a-z0-9-]*")
_DISCLOSED_AT = re.compile(r"\d{4}(?:-\d{2}(?:-\d{2})?)?")
_CVE_ID = re.compile(r"CVE-\d{4}-\d+")
_URI = re.compile(r"https?://\S+")
_ARG_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

#: An entry's ``args`` is an inline JSON object, at most this many bytes.
_MAX_ARGS_BYTES = 65_536


def parse_entry_args(raw: Any, where: str) -> dict[str, Any]:
    """An entry's ``args``: an inline JSON object (``args: {"installs_from": "npm"}``).

    The restricted grammar has no nested maps, and a JSON object is also a YAML flow
    mapping. ``NaN`` and ``Infinity`` are refused, and so is input nested past 32 levels.

    Raises:
        PresetParseError: It is not a JSON object of parameter names, or too large.
    """
    if isinstance(raw, dict):
        value: Any = raw
    elif isinstance(raw, str):
        if len(raw.encode("utf-8")) > _MAX_ARGS_BYTES:
            raise PresetParseError(f"{where}: args is over {_MAX_ARGS_BYTES} bytes")

        def _refuse_constant(name: str) -> None:
            raise PresetParseError(f"{where}: args may not contain {name}")

        try:
            value = json.loads(raw, parse_constant=_refuse_constant)
        except json.JSONDecodeError as exc:
            raise PresetParseError(f"{where}: args is not a JSON object: {exc}") from exc
        except RecursionError as exc:
            raise PresetParseError(f"{where}: args is nested too deeply to read") from exc
    else:
        raise PresetParseError(f"{where}: args must be a JSON object, not {type(raw).__name__}")
    if not isinstance(value, dict) or not all(
        isinstance(key, str) and _ARG_NAME.fullmatch(key) for key in value
    ):
        raise PresetParseError(f"{where}: args must be a JSON object of parameter names")
    if nesting_exceeds(value, 32):
        raise PresetParseError(f"{where}: args is nested more than 32 levels deep")
    return value


def _string(data: dict[str, Any], key: str, where: str, pattern: re.Pattern[str] | None) -> None:
    value = data[key]
    if not isinstance(value, str) or (pattern is not None and not pattern.fullmatch(value)):
        raise PresetParseError(f"{where}: {key} {value!r} is not a valid value")


def _validate_entry(entry: Any, index: int) -> None:
    where = f"presets[{index}]"
    if not isinstance(entry, dict):
        raise PresetParseError(f"every ``presets`` entry must be a dict; got {entry!r}")
    for required in ("id", "factory", "primary_source"):
        if required not in entry:
            raise PresetParseError(f"preset entry missing required field {required!r}: {entry!r}")
    if "allowlist_fallback" in entry:
        # Accepted until 0.13.0 and read by nothing: a setting that did nothing.
        raise PresetParseError(
            f"{where}: allowlist_fallback was never read by any factory; pass the factory's "
            "own arguments in args instead"
        )
    unknown = sorted(set(entry) - _ENTRY_KEYS)
    if unknown:
        raise PresetParseError(f"{where}: unknown field(s) {unknown}")
    _string(entry, "id", where, None)
    _string(entry, "factory", where, None)
    _string(entry, "primary_source", where, _URI)
    if "cve_id" in entry:
        _string(entry, "cve_id", where, _CVE_ID)
    if "disclosed_at" in entry and not isinstance(entry["disclosed_at"], str):
        raise PresetParseError(f"{where}: disclosed_at must be a string")
    if "enabled" in entry and not isinstance(entry["enabled"], bool):
        raise PresetParseError(f"{where}: enabled must be true or false")
    if "args" in entry:
        entry["args"] = parse_entry_args(entry["args"], where)


def _validate_schema(data: dict[str, Any]) -> None:
    """Hold a parsed document to the v1 schema: required keys, no unknown ones, and the
    type and shape of each value.

    Raises:
        PresetParseError: The first rule the document breaks.
    """
    if data.get("schema_version") != 1:
        raise PresetParseError(f"schema_version must be 1; got {data.get('schema_version')!r}")
    for required in ("preset_id", "presets", "primary_source", "disclosed_at"):
        if required not in data:
            raise PresetParseError(f"missing required top-level field: {required!r}")
    unknown = sorted(set(data) - _TOP_LEVEL_KEYS)
    if unknown:
        raise PresetParseError(f"unknown top-level field(s) {unknown}")
    _string(data, "preset_id", "preset", _PRESET_ID)
    _string(data, "primary_source", "preset", _URI)
    if not isinstance(data["disclosed_at"], str) or not _DISCLOSED_AT.fullmatch(
        data["disclosed_at"]
    ):
        raise PresetParseError(
            f"disclosed_at {data['disclosed_at']!r} is not a YYYY[-MM[-DD]] string (quote a "
            'bare year: "2026")'
        )
    if "description" in data and not isinstance(data["description"], str):
        raise PresetParseError("description must be a string")
    presets = data["presets"]
    if not isinstance(presets, list) or not presets:
        raise PresetParseError("``presets`` must be a non-empty list")
    for index, entry in enumerate(presets):
        _validate_entry(entry, index)
    ids = [entry["id"] for entry in presets]
    repeated = sorted({ident for ident in ids if ids.count(ident) > 1})
    if repeated:
        # compose_preset_factories keys what it built by id: a repeat would replace one.
        raise PresetParseError(f"entry id(s) {repeated} repeat")


def load_yaml_preset(path: Path) -> LoadedPreset:
    """Load + validate a v1 preset YAML file.

    Args:
        path: Filesystem path to the preset YAML.

    Returns:
        :class:`LoadedPreset` with a populated ``presets`` list. The
        loader does **not** import the named factories — that's the
        caller's job (typically :func:`compose_preset_factories`).

    Raises:
        PresetParseError: On schema violation or grammar error.
    """
    if not path.exists():
        raise PresetParseError(f"preset file not found: {path}")
    text = path.read_text(encoding="utf-8")
    parsed = _parse_yaml_restricted(text)
    _validate_schema(parsed)
    logger.info(
        "preset_yaml_loaded",
        path=str(path),
        preset_id=parsed["preset_id"],
        entry_count=len(parsed["presets"]),
    )
    return LoadedPreset(
        preset_id=parsed["preset_id"],
        schema_version=parsed["schema_version"],
        description=parsed.get("description", ""),
        primary_source=parsed["primary_source"],
        disclosed_at=parsed["disclosed_at"],
        presets=list(parsed["presets"]),
    )


def _enabled(loaded: LoadedPreset) -> list[dict[str, Any]]:
    return [entry for entry in loaded.presets if entry.get("enabled") is not False]


def compose_preset_factories(loaded: LoadedPreset) -> dict[str, Any]:
    """Build every enabled entry's preset, with its ``args``, keyed by entry id.

    Factories are resolved through the ``@preset`` registry only
    (:func:`~agent_airlock.policy_presets.build_preset`), so a factory name cannot reach
    another attribute of ``policy_presets``. Until 0.13.0 a factory that needed arguments
    was skipped with a warning; an entry now passes them in ``args``, and one that does not
    is refused.

    Raises:
        PresetParseError: An entry names an unregistered factory, or its factory does not
            take (or refuses) its ``args``.
    """
    from .policy_presets import PresetBuildError, build_preset  # late import: module cycle

    composed: dict[str, Any] = {}
    for entry in _enabled(loaded):
        try:
            composed[entry["id"]] = build_preset(entry["factory"], entry.get("args"))
        except PresetBuildError as exc:
            raise PresetParseError(f"entry {entry['id']!r}: {exc}") from exc
    return composed


def compose_policy(
    loaded: LoadedPreset,
    policy: SecurityPolicy | None = None,
    *,
    unattachable: Literal["raise", "skip"] = "raise",
) -> SecurityPolicy:
    """A policy with every enabled entry that attaches attached (``PresetBundle.attach``).

    Args:
        loaded: The parsed preset file.
        policy: The policy to extend (default: ``SecurityPolicy(allowed_tools=["*"])``, which
            names no tool limit; since 0.20.0 an empty allowlist would refuse every tool);
            not changed.
        unattachable: ``"raise"`` refuses an entry whose preset checks another surface;
            ``"skip"`` logs it, and it still needs wiring where its ``use_instead`` says.

    Raises:
        PresetParseError: An entry cannot be built.
        PresetNotAttachable: An entry does not attach and ``unattachable`` is ``"raise"``.
    """
    from .policy import SecurityPolicy
    from .policy_presets import attach_presets

    composed = compose_preset_factories(loaded)
    built = [(entry["factory"], composed[entry["id"]]) for entry in _enabled(loaded)]
    base = policy if policy is not None else SecurityPolicy(allowed_tools=["*"])
    return attach_presets(base, built, unattachable=unattachable)


__all__ = [
    "LoadedPreset",
    "PresetParseError",
    "compose_policy",
    "compose_preset_factories",
    "load_yaml_preset",
    "parse_entry_args",
]
