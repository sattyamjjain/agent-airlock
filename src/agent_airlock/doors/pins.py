"""Trust-on-first-use argument shapes for tools a hook sees without a schema (0.14.0).

A coding agent's hook payload names the tool and its arguments but not its input schema.
Built-in tools take theirs from the dated host snapshot (``data/host_tool_schemas_*.json``);
any other tool, an MCP server's above all, is pinned the first time it is called: each
argument's name and JSON type. A later call whose shape the pin does not cover (a new
argument, a changed type) is refused and its shape kept as ``pending`` until the operator
runs ``airlock hook pins approve``, which widens the pin, or ``revoke``, which forgets it.

The store is one owner-only JSON file in the state directory, rewritten whole (write to a
temporary file, then ``os.replace``) under an exclusive lock where the platform has one.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
import threading
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .._log import structlog
from ..exceptions import AirlockError

__all__ = ["PinError", "PinStore", "infer_schema", "shape_of"]

logger = structlog.get_logger("agent-airlock.doors.pins")

_VERSION = 1
_LOCK = threading.Lock()
#: Argument names a pending shape keeps: refused calls cannot grow the store without bound.
MAX_PENDING_NAMES = 128


class PinError(AirlockError):
    """The pin store cannot be read or written; the message says why."""


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def shape_of(arguments: Mapping[str, Any]) -> dict[str, list[str]]:
    """Each argument's JSON type (integers and floats are both ``number``)."""
    return {str(key): [_json_type(value)] for key, value in arguments.items()}


def _schema_of_type(kind: str) -> dict[str, Any]:
    if kind == "null":
        return {"type": "null"}
    if kind == "object":
        return {"type": "object", "additionalProperties": True}
    return {"type": kind}


def infer_schema(shape: Mapping[str, list[str]]) -> dict[str, Any]:
    """A closed object schema admitting exactly ``shape`` (every argument optional)."""
    properties: dict[str, Any] = {}
    for key, kinds in shape.items():
        members = [_schema_of_type(kind) for kind in sorted(set(kinds))]
        properties[key] = members[0] if len(members) == 1 else {"anyOf": members}
    return {"type": "object", "properties": properties, "additionalProperties": False}


def _covers(pinned: Mapping[str, list[str]], seen: Mapping[str, list[str]]) -> bool:
    return all(key in pinned and set(kinds) <= set(pinned[key]) for key, kinds in seen.items())


def _merge(pinned: Mapping[str, list[str]], seen: Mapping[str, list[str]]) -> dict[str, list[str]]:
    merged = {key: list(kinds) for key, kinds in pinned.items()}
    for key, kinds in seen.items():
        merged[key] = sorted(set(merged.get(key, [])) | set(kinds))
    return merged


def _digest(shape: Mapping[str, list[str]]) -> str:
    text = json.dumps(shape, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class PinStore:
    """The pins of one state directory (``pins.json``)."""

    def __init__(self, directory: Path) -> None:
        self.path = Path(directory) / "pins.json"

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        with _LOCK:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            lock_path = self.path.with_suffix(".lock")
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                try:
                    import fcntl
                except ImportError:  # pragma: no cover - Windows: the thread lock only
                    yield
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    try:
                        yield
                    finally:
                        fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _read(self) -> dict[str, Any]:
        try:
            fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return {"version": _VERSION, "pins": {}}
        except OSError as exc:
            raise PinError(f"{self.path}: cannot open the pin store ({exc.strerror})") from exc
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise PinError(f"{self.path}: the pin store must be yours and mode 0600")
            try:
                data = json.load(handle)
            except json.JSONDecodeError as exc:
                raise PinError(f"{self.path}: the pin store is not JSON") from exc
        if not isinstance(data, dict) or data.get("version") != _VERSION:
            raise PinError(f"{self.path}: not a version {_VERSION} pin store")
        if not isinstance(data.get("pins"), dict):
            raise PinError(f"{self.path}: the pin store has no pins table")
        return data

    def _write(self, data: Mapping[str, Any]) -> None:
        fd, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".pins-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2, sort_keys=True)
                handle.write("\n")
            os.replace(temporary, self.path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise

    def admit(self, key: str, arguments: Mapping[str, Any]) -> tuple[dict[str, Any] | None, str]:
        """The schema to check a call against, or None when its shape is not pinned.

        A tool seen for the first time is pinned to this call's shape. Returns the schema
        (or None) and a word for the log: ``pinned``, ``matched`` or ``pending``.
        """
        seen = shape_of(arguments)
        with self._locked():
            data = self._read()
            entry = data["pins"].get(key)
            now = datetime.now(UTC).isoformat(timespec="seconds")
            if entry is None:
                data["pins"][key] = {"shape": seen, "first_seen": now, "approved": False}
                self._write(data)
                logger.info("door_tool_pinned", tool=key, digest=_digest(seen))
                return infer_schema(seen), "pinned"
            shape = entry.get("shape")
            if not isinstance(shape, dict):
                raise PinError(f"{self.path}: the pin of {key!r} has no shape")
            if _covers(shape, seen):
                return infer_schema(shape), "matched"
            merged = _merge(entry.get("pending") or {}, seen)
            if len(merged) <= MAX_PENDING_NAMES:
                entry["pending"] = merged
            entry["pending_since"] = entry.get("pending_since") or now
            self._write(data)
            logger.warning("door_tool_shape_changed", tool=key, pinned=_digest(shape))
            return None, "pending"

    def peek(
        self, key: str, arguments: Mapping[str, Any], *, note: bool = False
    ) -> tuple[dict[str, Any] | None, str]:
        """What :meth:`admit` would check a call against, pinning nothing (1.3.11): the
        pin's schema (``matched``), None when the pin does not cover the call
        (``uncovered``, or ``pending`` when ``note`` recorded its shape for review, as
        :meth:`admit` does), or with no pin the schema of this call's own shape
        (``unpinned``), which :meth:`pin` keeps once the call is admitted. Without ``note``
        nothing is written, and the store is read without the lock, which would create the
        state directory and its lock file: it is replaced whole, so a read sees one version
        or the other."""
        seen = shape_of(arguments)
        with self._locked() if note else contextlib.nullcontext():
            data = self._read()
            entry = data["pins"].get(key)
            if entry is None:
                return infer_schema(seen), "unpinned"
            shape = entry.get("shape")
            if not isinstance(shape, dict):
                raise PinError(f"{self.path}: the pin of {key!r} has no shape")
            if _covers(shape, seen):
                return infer_schema(shape), "matched"
            if not note:
                return None, "uncovered"
            now = datetime.now(UTC).isoformat(timespec="seconds")
            merged = _merge(entry.get("pending") or {}, seen)
            if len(merged) <= MAX_PENDING_NAMES:
                entry["pending"] = merged
            entry["pending_since"] = entry.get("pending_since") or now
            self._write(data)
            logger.warning("door_tool_shape_changed", tool=key, pinned=_digest(shape))
            return None, "pending"

    def pin(self, key: str, arguments: Mapping[str, Any]) -> bool:
        """Pin ``key`` to this call's shape when nothing pinned it yet (1.3.11), for a call
        :meth:`peek` found unpinned and the checks admitted. True when the tool's pin covers
        the call: this one, or one another call wrote in the meantime that covers it."""
        seen = shape_of(arguments)
        with self._locked():
            data = self._read()
            entry = data["pins"].get(key)
            if entry is None:
                now = datetime.now(UTC).isoformat(timespec="seconds")
                data["pins"][key] = {"shape": seen, "first_seen": now, "approved": False}
                self._write(data)
                logger.info("door_tool_pinned", tool=key, digest=_digest(seen))
                return True
            shape = entry.get("shape")
            if not isinstance(shape, dict):
                raise PinError(f"{self.path}: the pin of {key!r} has no shape")
            return _covers(shape, seen)

    def entries(self) -> dict[str, Any]:
        """Every pin, by key."""
        with self._locked():
            return dict(self._read()["pins"])

    def approve(self, key: str, schema: Mapping[str, Any] | None = None) -> dict[str, list[str]]:
        """Widen the pin of ``key`` by its pending shape, or set it from a JSON Schema's
        top-level properties. Returns the new shape.

        Raises:
            PinError: No such pin, nothing pending, or a schema with no properties.
        """
        with self._locked():
            data = self._read()
            entry = data["pins"].get(key)
            if schema is not None:
                shape = _shape_of_schema(schema)
                entry = data["pins"][key] = entry or {}
                entry["shape"] = shape
            elif entry is None or not entry.get("pending"):
                raise PinError(f"{key!r} has no pending shape to approve")
            else:
                entry["shape"] = _merge(entry["shape"], entry["pending"])
            entry.pop("pending", None)
            entry.pop("pending_since", None)
            entry["approved"] = True
            entry.setdefault("first_seen", datetime.now(UTC).isoformat(timespec="seconds"))
            self._write(data)
            logger.info("door_tool_pin_approved", tool=key, digest=_digest(entry["shape"]))
            return dict(entry["shape"])

    def revoke(self, key: str) -> bool:
        """Forget the pin of ``key``; the next call pins afresh. Returns whether it existed."""
        with self._locked():
            data = self._read()
            existed = data["pins"].pop(key, None) is not None
            if existed:
                self._write(data)
                logger.info("door_tool_pin_revoked", tool=key)
            return existed


def _shape_of_schema(schema: Mapping[str, Any]) -> dict[str, list[str]]:
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        # An empty mapping is a tool that takes no arguments, pinned as such; a missing one
        # says nothing about which arguments the tool takes.
        raise PinError("the schema has no top-level properties to pin")
    shape: dict[str, list[str]] = {}
    for key, sub in properties.items():
        declared = sub.get("type") if isinstance(sub, Mapping) else None
        kinds = declared if isinstance(declared, list) else [declared] if declared else []
        kinds = ["number" if kind == "integer" else str(kind) for kind in kinds]
        shape[str(key)] = sorted(set(kinds)) or [
            "array",
            "boolean",
            "null",
            "number",
            "object",
            "string",
        ]
    return shape
