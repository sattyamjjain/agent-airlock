"""Pack-manifest dataclass + restricted-grammar YAML loader (v0.5.8+)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..exceptions import AirlockError
from ..preset_loader import PresetParseError, parse_entry_args


class PackManifestError(AirlockError):
    """Raised on malformed / missing / drift-detected pack manifest."""


@dataclass(frozen=True)
class PresetEntry:
    """One preset reference inside a pack manifest.

    ``args`` (0.13.0) are the factory's keyword arguments, written in the manifest as an
    inline JSON object (``args: {"installs_from": "npm"}``). They are signed with the rest
    of the entry when present.
    """

    factory: str
    cve_id: str = ""
    primary_source: str = ""
    enabled: bool = True
    args: Mapping[str, Any] = field(default_factory=dict, hash=False)


@dataclass
class PackManifest:
    """Signed, hash-pinned policy bundle."""

    pack_id: str
    version: str
    description: str
    primary_source: str
    presets: tuple[PresetEntry, ...] = field(default_factory=tuple)


def _coerce(raw: str) -> object:
    raw = raw.strip()
    if not raw or raw == "null":
        return None
    if raw == "true":
        return True
    if raw == "false":
        return False
    if (raw.startswith('"') and raw.endswith('"')) or (raw.startswith("'") and raw.endswith("'")):
        return raw[1:-1]
    if raw.lstrip("-").isdigit():
        return int(raw)
    return raw


def _parse_yaml(text: str) -> dict[str, object]:
    """Subset YAML parser sufficient for pack manifest shape."""
    out: dict[str, object] = {}
    lines = [
        line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")
    ]
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith(" "):
            raise PackManifestError(f"unexpected indent on line {i + 1}: {line!r}")
        if ":" not in line:
            raise PackManifestError(f"missing ':' on line {i + 1}: {line!r}")
        key, _, rest = line.partition(":")
        key = key.strip()
        rest = rest.lstrip()
        if rest:
            out[key] = _coerce(rest)
            i += 1
            continue
        # Block: subsequent lines either ``  - key: val`` (list item) or
        # ``    key: val`` (continuation of current list item).
        items: list[dict[str, object]] = []
        i += 1
        while i < len(lines):
            sub = lines[i]
            if not sub.startswith("  "):
                break
            if sub.lstrip().startswith("- "):
                first = sub.lstrip()[2:]
                k, _, v = first.partition(":")
                items.append({k.strip(): _coerce(v.lstrip())})
                i += 1
                while i < len(lines):
                    nxt = lines[i]
                    if not nxt.startswith("    "):
                        break
                    if nxt.lstrip().startswith("- "):
                        break
                    k2, _, v2 = nxt.lstrip().partition(":")
                    items[-1][k2.strip()] = _coerce(v2.lstrip())
                    i += 1
            else:
                break
        out[key] = items
    return out


#: The fields a pack manifest and each of its preset entries may have (0.13.0: others are
#: refused, so a typo is not dropped unsigned).
_MANIFEST_KEYS = frozenset({"pack_id", "version", "description", "primary_source", "presets"})
_ENTRY_KEYS = frozenset({"factory", "cve_id", "primary_source", "enabled", "args"})


def load_manifest(path: Path) -> PackManifest:
    """Load + validate a pack manifest file."""
    if not path.exists():
        raise PackManifestError(f"pack manifest not found: {path}")
    raw = _parse_yaml(path.read_text(encoding="utf-8"))
    for required in ("pack_id", "version", "primary_source", "presets"):
        if required not in raw:
            raise PackManifestError(f"manifest missing required field {required!r}: {path}")
    unknown = sorted(set(raw) - _MANIFEST_KEYS)
    if unknown:
        # 0.13.0: a misspelt key (`agrs:`) was dropped unsigned and the pack built with
        # defaults.
        raise PackManifestError(f"manifest has unknown field(s) {unknown}: {path}")
    presets_raw = raw["presets"]
    if not isinstance(presets_raw, list) or not presets_raw:
        raise PackManifestError(f"manifest 'presets' must be a non-empty list: {path}")
    entries: list[PresetEntry] = []
    seen: set[str] = set()
    for p in presets_raw:
        if not isinstance(p, dict):
            raise PackManifestError(f"manifest preset entry must be a dict: {p!r}")
        if "factory" not in p:
            raise PackManifestError(f"manifest preset entry missing 'factory': {p!r}")
        unknown_entry = sorted(set(p) - _ENTRY_KEYS)
        if unknown_entry:
            raise PackManifestError(
                f"manifest preset entry has unknown field(s) {unknown_entry}: {p!r}"
            )
        if str(p["factory"]) in seen:
            # 0.13.0: an installed pack keys what it built by factory, so a second entry
            # would replace the first without a word.
            raise PackManifestError(f"manifest names factory {p['factory']!r} twice: {path}")
        seen.add(str(p["factory"]))
        enabled = p.get("enabled", True)
        if not isinstance(enabled, bool):
            raise PackManifestError(f"manifest preset entry 'enabled' must be true or false: {p!r}")
        args: dict[str, Any] = {}
        if "args" in p:
            try:
                args = parse_entry_args(p["args"], f"preset {p['factory']!r}")
            except PresetParseError as exc:
                raise PackManifestError(str(exc)) from exc
        entries.append(
            PresetEntry(
                factory=str(p["factory"]),
                cve_id=str(p.get("cve_id", "")),
                primary_source=str(p.get("primary_source", "")),
                enabled=enabled,
                args=args,
            )
        )
    return PackManifest(
        pack_id=str(raw["pack_id"]),
        version=str(raw["version"]),
        description=str(raw.get("description", "")),
        primary_source=str(raw["primary_source"]),
        presets=tuple(entries),
    )


def _entry_payload(entry: PresetEntry) -> dict[str, object]:
    """One entry as it is signed: ``args`` only when it has some, so a manifest without them
    keeps the bytes (and signature) it had before 0.13.0."""
    payload: dict[str, object] = {
        "factory": entry.factory,
        "cve_id": entry.cve_id,
        "primary_source": entry.primary_source,
        "enabled": entry.enabled,
    }
    if entry.args:
        payload["args"] = dict(entry.args)
    return payload


def manifest_canonical_bytes(manifest: PackManifest) -> bytes:
    """Stable serialisation for HMAC signing."""
    return json.dumps(
        {
            "pack_id": manifest.pack_id,
            "version": manifest.version,
            "description": manifest.description,
            "primary_source": manifest.primary_source,
            "presets": [_entry_payload(p) for p in manifest.presets],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def manifest_sha256(manifest: PackManifest) -> str:
    return hashlib.sha256(manifest_canonical_bytes(manifest)).hexdigest()


__all__ = [
    "PackManifest",
    "PackManifestError",
    "PresetEntry",
    "load_manifest",
    "manifest_canonical_bytes",
    "manifest_sha256",
]
