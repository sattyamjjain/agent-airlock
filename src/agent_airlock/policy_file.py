"""A SecurityPolicy (and AirlockConfig) from one declarative TOML or JSON file (0.13.0).

Until 0.13.0 a policy existed only as Python. A policy file names the same fields::

    schema_version = 1
    allowed_tools = ["read_*", "search"]
    default_deny = true
    rate_limits = { search = "100/hour" }

    [tool_arg_sink_guard]
    shell_args = ["repo"]

    [[guards]]
    preset = "ssrf_egress_guard_defaults"

    [[guards]]
    ref = "no_drop"          # a CallGuard object the loading code passes in refs=
    tools = ["run_sql"]

    [airlock]                # optional: an AirlockConfig, as AirlockConfig.from_toml reads it
    mask_secrets = true

Every scalar ``SecurityPolicy`` field is a top-level key; each guard field is a table of
its constructor's parameters; a value the file cannot spell (a callable, a store) is
``{ ref = "name" }``, looked up in the ``refs`` mapping the loading code passes, and a
secret can be ``{ env = "NAME" }``. Nothing in the file imports code. An unknown key, a
wrong type, a non-finite number or a key that repeats is refused, naming where.

:class:`PolicyFile` is a policy resolver (``@Airlock(policy=PolicyFile(path, refs=...))``)
that reloads the file when it changes, carrying rate-limit buckets, revoked grants and
the state of every guard whose settings did not change; a file that stops loading keeps
the last good policy (or refuses every call, ``on_reload_error="deny"``).
"""

from __future__ import annotations

import collections.abc
import dataclasses
import hashlib
import json
import math
import os
import re
import stat
import threading
import time
import tomllib
import types
import typing
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, is_dataclass
from enum import Enum, Flag
from pathlib import Path, PurePath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from ._log import structlog
from .exceptions import AirlockError

if typing.TYPE_CHECKING:
    from .config import AirlockConfig
    from .context import AirlockContext
    from .guards import GuardBinding
    from .policy import SecurityPolicy

logger = structlog.get_logger("agent-airlock.policy_file")

__all__ = [
    "SCHEMA_VERSION",
    "LoadedPolicy",
    "PolicyCheck",
    "PolicyFile",
    "PolicyFileError",
    "PolicyFileInternalError",
    "check_policy_file",
    "load_policy_file",
    "policy_file_schema",
    "policy_file_schema_text",
]

SCHEMA_VERSION = 1

#: A policy file larger than this is refused unread.
MAX_FILE_BYTES = 1_048_576


class PolicyFileError(AirlockError):
    """A policy file could not be read, parsed or built. The message says where."""


class PolicyFileInternalError(PolicyFileError):
    """Building the policy raised an error that is not about the file's content (a bug).

    Still a :class:`PolicyFileError`, so every caller refuses the file as before; it is its
    own class so the fuzz targets can tell a crash in the builder from a refusal.
    """


class _ChangedWhileRead(PolicyFileError):
    """The file changed while it was read (1.3.10): what was read may be part of each
    version, so it is not loaded, and a :class:`PolicyFile` reads it again at its next
    check, whatever the file's stamp says then (a coarse mtime can hide the change)."""


class _Unresolved(Exception):
    """``{ ref = ... }`` values met while checking a file with no refs to look them up in."""

    def __init__(self, *names: str) -> None:
        super().__init__(*names)
        self.names = names


# -----------------------------------------------------------------------------
# The document
# -----------------------------------------------------------------------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class RefValue(_Strict):
    """``{ ref = "name" }``: an object the loading code passes in ``refs``."""

    ref: str


class GuardEntry(_Strict):
    """One ``[[guards]]`` entry: a registered preset (with ``args``) or a ref'd guard."""

    preset: str | None = None
    ref: str | None = None
    args: dict[str, Any] | None = None
    id: str | None = None
    tools: list[str] | None = None
    mode: Literal["enforce", "shadow"] | None = None

    @model_validator(mode="after")
    def _one_source(self) -> GuardEntry:
        if (self.preset is None) == (self.ref is None):
            raise ValueError("a [[guards]] entry names exactly one of preset or ref")
        if self.args is not None and self.preset is None:
            raise ValueError("args go with a preset entry")
        if self.id is not None and self.preset is not None:
            raise ValueError("a preset entry takes its ids from the preset; id goes with ref")
        return self


#: Scalar SecurityPolicy fields, written as top-level keys.
SCALAR_FIELDS: tuple[str, ...] = (
    "allowed_tools",
    "denied_tools",
    "time_restrictions",
    "rate_limits",
    "rate_limit_mode",
    "rate_limit_scope",
    "require_agent_id",
    "allowed_roles",
    "reauth_on_untrusted_reinvocation",
    "untrusted_reinvocation_threshold",
    "default_deny",
    "stdio_mode",
    "escalate_tools",
    "escalation_channel",
    "escalation_timeout_seconds",
    "require_pq_key_exchange",
    "identity_keys",
    "enforcement",
)

#: Guard fields, each a table of the guard's constructor parameters (or ``{ ref = ... }``).
SECTION_FIELDS: tuple[str, ...] = (
    "capability_policy",
    "model_tier_budget",
    "sequence_guard",
    "action_contradiction_gate",
    "deserialization_guard",
    "tool_arg_sink_guard",
    "argument_secret_guard",
    "trace_redaction",
    "amplification_budget",
    "data_flow_policy",
    "run_guard",
    "shell_command_policy",
    "effect_guard",
)

#: Fields only an object can fill: ``{ ref = "name" }``.
REF_FIELDS: tuple[str, ...] = ("approver", "approval_ledger")

#: Fields with a shape of their own: ``[[standing_grants]]`` tables and ``[[guards]]``.
LIST_FIELDS: tuple[str, ...] = ("standing_grants", "guards")

#: Public SecurityPolicy fields a file cannot set, each with why. Empty: every field has a
#: spelling (a test holds this list, the four above and the dataclass to one another).
_NOT_IN_FILE: dict[str, str] = {}


class PolicyDocument(_Strict):
    """A policy file, as parsed. Fields left out keep ``SecurityPolicy``'s defaults."""

    schema_version: Literal[1]
    freeze: bool = True
    allowed_tools: list[str] | None = None
    denied_tools: list[str] | None = None
    time_restrictions: dict[str, str] | None = None
    rate_limits: dict[str, str] | None = None
    rate_limit_mode: Literal["most_specific", "all"] | None = None
    rate_limit_scope: Literal["policy", "agent"] | None = None
    require_agent_id: bool | None = None
    allowed_roles: list[str] | None = None
    reauth_on_untrusted_reinvocation: bool | None = None
    untrusted_reinvocation_threshold: int | None = None
    default_deny: bool | None = None
    stdio_mode: Literal["allowlist", "manifest_only", "disabled"] | None = None
    escalate_tools: dict[str, str] | None = None
    escalation_channel: str | None = None
    escalation_timeout_seconds: float | None = None
    require_pq_key_exchange: bool | None = None
    identity_keys: list[str] | None = None
    enforcement: Literal["enforce", "shadow"] | None = None
    capability_policy: dict[str, Any] | None = None
    model_tier_budget: dict[str, Any] | None = None
    sequence_guard: dict[str, Any] | None = None
    action_contradiction_gate: dict[str, Any] | None = None
    deserialization_guard: dict[str, Any] | None = None
    tool_arg_sink_guard: dict[str, Any] | None = None
    argument_secret_guard: dict[str, Any] | None = None
    trace_redaction: dict[str, Any] | None = None
    amplification_budget: dict[str, Any] | None = None
    data_flow_policy: dict[str, Any] | None = None
    run_guard: dict[str, Any] | None = None
    shell_command_policy: dict[str, Any] | None = None
    effect_guard: dict[str, Any] | None = None
    approver: RefValue | None = None
    approval_ledger: RefValue | None = None
    standing_grants: list[dict[str, Any]] | None = None
    guards: list[GuardEntry] | None = None
    airlock: dict[str, Any] | None = None


# -----------------------------------------------------------------------------
# Reading a file
# -----------------------------------------------------------------------------


def _refuse_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    repeated = sorted({key for key in keys if keys.count(key) > 1})
    if repeated:
        raise PolicyFileError(f"key(s) {repeated} repeat in one JSON object")
    return dict(pairs)


def _refuse_constant(name: str) -> None:
    raise PolicyFileError(f"{name} is not a number a policy may hold")


def _finite(value: Any, where: str) -> None:
    """Refuse a NaN or infinity anywhere in ``value`` (TOML can spell both)."""
    if isinstance(value, float) and not math.isfinite(value):
        raise PolicyFileError(f"{where}: {value} is not a number a policy may hold")
    if isinstance(value, dict):
        for key, item in value.items():
            _finite(item, f"{where}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _finite(item, f"{where}[{index}]")


#: The SHA-256 a reload expects the file to hold (1.3.10): the bytes the check that found the
#: change settled saw. Set by ``PolicyFile`` around its reload; a load that reads other bytes
#: (a save that started after that check) refuses them before ``_adopt_state`` links the old
#: policy to anything.
_EXPECTED_SHA256: ContextVar[str | None] = ContextVar(
    "airlock_policy_expected_sha256", default=None
)

#: What a reload expects when its check found no readable file: a digest no bytes have, so a
#: file that appears before the read (a writer that removes and writes it again) is refused
#: and loads only once a later check sees it settle.
_NO_FILE = "no file"


def _stamp(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
    """What a change to a file changes: its inode, device, size, mode, mtime and ctime (the
    time of its last change, which a write or a ``utime`` sets and nothing sets back)."""
    return (
        info.st_ino,
        info.st_dev,
        info.st_size,
        info.st_mode,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _read_bytes(path: Path) -> bytes:
    """The bytes of the regular file at ``path``, read through a descriptor opened without
    blocking (1.3.10): a FIFO or a device put in its place is refused, not waited on with
    ``PolicyFile``'s lock held. At most ``MAX_FILE_BYTES + 1`` bytes are read.

    Raises:
        OSError: It cannot be opened or read.
        PolicyFileError: It is not a regular file.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    handle = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise PolicyFileError(f"{path}: not a regular file")
        chunks, left = [], MAX_FILE_BYTES + 1
        while left > 0 and (chunk := os.read(handle, min(left, 1 << 20))):
            chunks.append(chunk)
            left -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(handle)


def _read(path: Path) -> tuple[dict[str, Any], str]:
    """The file's document and the SHA-256 of its bytes.

    Raises:
        PolicyFileError: It is missing, writable by group or others, too large, not
            ``.toml`` or ``.json``, does not parse, or changed while it was read.
    """
    try:
        info = path.stat()
    except OSError as exc:
        raise PolicyFileError(f"{path}: cannot read: {exc.strerror or exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise PolicyFileError(f"{path}: not a regular file")
    if os.name == "posix" and info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise PolicyFileError(
            f"{path}: writable by group or others, so anyone who can write it sets the "
            f"policy; run chmod go-w {path}"
        )
    if info.st_size > MAX_FILE_BYTES:
        raise PolicyFileError(f"{path}: over {MAX_FILE_BYTES} bytes")
    try:
        raw = _read_bytes(path)
        # 1.3.10: read twice and stat again. A file rewritten in place while it was read
        # gave a mix of two versions, a policy neither of them spells; a file swapped
        # after the check above was read unchecked.
        again = _read_bytes(path)
        after = path.stat()
    except OSError as exc:
        raise PolicyFileError(f"{path}: cannot read: {exc.strerror or exc}") from exc
    if raw != again or _stamp(after) != _stamp(info) or len(raw) != info.st_size:
        raise _ChangedWhileRead(
            f"{path}: changed while it was read; write the new policy to another file and "
            "rename it over this one"
        )
    suffix = path.suffix.lower()
    try:
        if suffix == ".toml":
            document = tomllib.loads(raw.decode("utf-8"))
        elif suffix == ".json":
            document = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_refuse_duplicates,
                parse_constant=_refuse_constant,
            )
        else:
            raise PolicyFileError(f"{path}: a policy file is .toml or .json")
    except (tomllib.TOMLDecodeError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise PolicyFileError(f"{path}: does not parse: {exc}") from exc
    except RecursionError as exc:
        raise PolicyFileError(f"{path}: nested too deeply to read") from exc
    if not isinstance(document, dict):
        raise PolicyFileError(f"{path}: the document is not a table")
    try:
        _finite(document, str(path))
    except RecursionError as exc:
        raise PolicyFileError(f"{path}: nested too deeply to read") from exc
    return document, hashlib.sha256(raw).hexdigest()


# -----------------------------------------------------------------------------
# Values: refs, env and conversion by type hint
# -----------------------------------------------------------------------------


def _resolve(value: Any, refs: Mapping[str, Any] | None, where: str) -> Any:
    """``value`` with every ``{ ref = ... }`` and ``{ env = ... }`` replaced.

    Raises:
        _Unresolved: A ref, when ``refs`` is None (a check, not a load).
        PolicyFileError: An unknown ref, or an unset environment variable.
    """
    if isinstance(value, dict) and set(value) == {"ref"} and isinstance(value["ref"], str):
        if refs is None:
            raise _Unresolved(value["ref"])
        if value["ref"] not in refs:
            raise PolicyFileError(f"{where}: no ref named {value['ref']!r} was passed in refs=")
        return _Ref(refs[value["ref"]])
    if isinstance(value, dict) and set(value) == {"env"} and isinstance(value["env"], str):
        if value["env"] not in os.environ:
            raise PolicyFileError(f"{where}: environment variable {value['env']} is not set")
        return os.environ[value["env"]]
    if isinstance(value, dict):
        return {key: _resolve(item, refs, f"{where}.{key}") for key, item in value.items()}
    if isinstance(value, list):
        return [_resolve(item, refs, f"{where}[{i}]") for i, item in enumerate(value)]
    return value


def _unwrap(value: Any) -> Any:
    """``value`` with every resolved ref replaced by its object (a preset's ``args``)."""
    if isinstance(value, _Ref):
        return value.target
    if isinstance(value, dict):
        return {key: _unwrap(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_unwrap(item) for item in value]
    return value


@dataclass(frozen=True)
class _Ref:
    """An object from ``refs``: passed to a constructor as it is, never converted."""

    target: Any


_SEQUENCES = (
    tuple,
    list,
    collections.abc.Iterable,
    collections.abc.Collection,
    collections.abc.Sequence,
)
_SETS = (frozenset, set, collections.abc.Set)
_MAPPINGS = (dict, collections.abc.Mapping)


def _convert(value: Any, hint: Any, where: str) -> Any:
    """``value`` (TOML or JSON data) as the type ``hint`` names, refused if it is not one.

    Scalars must already be the type (a string is never read as a bool or a number);
    arrays become the annotated tuple, list or frozenset; tables become dicts or the
    annotated dataclass; strings become the annotated enum, ``Path`` or ``re.Pattern``.
    Anything else (a callable, a store) can only be a ref.

    Raises:
        PolicyFileError: The value is not what the hint allows.
    """
    if isinstance(value, _Ref):
        return value.target
    origin = typing.get_origin(hint)
    if hint is Any:
        return value
    if origin in (typing.Union, types.UnionType):
        return _convert_union(value, typing.get_args(hint), where)
    if origin is Literal:
        if any(type(value) is type(arg) and value == arg for arg in typing.get_args(hint)):
            return value
        raise PolicyFileError(f"{where}: {value!r} is not one of {list(typing.get_args(hint))}")
    if hint is type(None):
        if value is None:
            return None
        raise PolicyFileError(f"{where}: expected nothing here")
    return _convert_plain(value, hint, origin, where)


def _convert_union(value: Any, members: tuple[Any, ...], where: str) -> Any:
    if value is None and type(None) in members:
        return None
    problems = []
    for member in members:
        if member is type(None):
            continue
        try:
            return _convert(value, member, where)
        except PolicyFileError as exc:
            problems.append(str(exc))
    raise PolicyFileError(problems[0] if len(problems) == 1 else f"{where}: {'; '.join(problems)}")


def _convert_plain(value: Any, hint: Any, origin: Any, where: str) -> Any:  # noqa: PLR0911 - one return per annotation shape
    if origin is re.Pattern:  # re.Pattern[str] is an alias, not a class
        return _convert_type(value, re.Pattern, where)
    args = typing.get_args(hint)
    if origin is not None and origin in _MAPPINGS:
        if not isinstance(value, dict):
            raise PolicyFileError(f"{where}: expected a table")
        key_hint, item_hint = args if args else (Any, Any)
        return {
            _convert(key, key_hint, where): _convert(item, item_hint, f"{where}.{key}")
            for key, item in value.items()
        }
    if origin is not None and (origin in _SEQUENCES or origin in _SETS):
        if not isinstance(value, list):
            raise PolicyFileError(f"{where}: expected an array")
        return _convert_items(value, origin, args, where)
    if isinstance(hint, type):
        return _convert_type(value, hint, where)
    raise PolicyFileError(f'{where}: give it as {{ ref = "name" }}')


def _convert_items(value: list[Any], origin: Any, args: tuple[Any, ...], where: str) -> Any:
    if origin is tuple and args and args[-1] is not Ellipsis:
        if len(value) != len(args):
            raise PolicyFileError(f"{where}: expected {len(args)} items")
        return tuple(
            _convert(item, arg, f"{where}[{i}]")
            for i, (item, arg) in enumerate(zip(value, args, strict=True))
        )
    item_hint = args[0] if args else Any
    items = [_convert(item, item_hint, f"{where}[{i}]") for i, item in enumerate(value)]
    if origin in _SETS:
        return frozenset(items)
    return items if origin is list else tuple(items)


def _convert_type(value: Any, hint: type, where: str) -> Any:  # noqa: PLR0911 - one return per annotation shape
    if hint is bool:
        if isinstance(value, bool):
            return value
        raise PolicyFileError(f"{where}: expected true or false")
    if hint is int:
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        raise PolicyFileError(f"{where}: expected an integer")
    if hint is float:
        if isinstance(value, int | float) and not isinstance(value, bool):
            return float(value)
        raise PolicyFileError(f"{where}: expected a number")
    if hint is str:
        if isinstance(value, str):
            return value
        raise PolicyFileError(f"{where}: expected a string")
    if issubclass(hint, Flag):
        return _flag(value, hint, where)
    if issubclass(hint, Enum):
        try:
            return hint(value)
        except ValueError as exc:
            choices = [member.value for member in hint]
            raise PolicyFileError(f"{where}: {value!r} is not one of {choices}") from exc
    if issubclass(hint, PurePath) and isinstance(value, str):
        return Path(value)
    if hint is re.Pattern and isinstance(value, str):
        try:
            return re.compile(value)
        except re.error as exc:
            raise PolicyFileError(f"{where}: not a regular expression: {exc}") from exc
    if is_dataclass(hint) and isinstance(value, dict):
        return _construct(hint, value, where, refs=None, resolved=True)
    raise PolicyFileError(f'{where}: give it as {{ ref = "name" }}')


def _flag(value: Any, flag: type[Flag], where: str) -> Flag:
    """A ``Flag`` (``Capability``) from a list of member names, OR'd together."""
    names = value if isinstance(value, list) else None
    if names is None or not all(isinstance(name, str) for name in names):
        raise PolicyFileError(f"{where}: expected an array of {flag.__name__} names")
    combined = flag(0)
    for name in names:
        try:
            combined |= flag[name]
        except KeyError as exc:
            raise PolicyFileError(f"{where}: {name!r} is not a {flag.__name__}") from exc
    return combined


_HINTS: dict[type, dict[str, Any]] = {}


def _parameters(cls: type) -> dict[str, Any]:
    """``cls``'s public constructor parameters and their resolved type hints."""
    if cls not in _HINTS:
        import inspect

        try:
            hints = typing.get_type_hints(cls.__init__)  # type: ignore[misc]  # the class's own
        except Exception as exc:  # noqa: BLE001 - an unreadable hint is a build failure
            raise PolicyFileError(
                f"{cls.__name__}: its parameters' types cannot be read ({type(exc).__name__}); "
                'give it as { ref = "name" }'
            ) from exc
        _HINTS[cls] = {
            name: hints.get(name, Any)
            for name, param in inspect.signature(cls).parameters.items()
            if not name.startswith("_")
            and param.kind not in (param.VAR_POSITIONAL, param.VAR_KEYWORD)
        }
    return _HINTS[cls]


def _construct(
    cls: type,
    table: Mapping[str, Any],
    where: str,
    *,
    refs: Mapping[str, Any] | None,
    resolved: bool = False,
) -> Any:
    """Build ``cls`` from a table of its constructor's parameters.

    Raises:
        PolicyFileError: A key it does not take, a value of the wrong type, or the
            constructor's own refusal.
    """
    params = _parameters(cls)
    unknown = sorted(set(table) - set(params))
    if unknown:
        raise PolicyFileError(f"{where}: unknown key(s) {unknown}; it takes {sorted(params)}")
    kwargs = {}
    unresolved: list[str] = []
    for name, raw in table.items():
        try:
            value = raw if resolved else _resolve(raw, refs, f"{where}.{name}")
        except _Unresolved as missing:
            unresolved.extend(missing.names)  # a check: keep reading the other keys
            continue
        kwargs[name] = _convert(value, params[name], f"{where}.{name}")
    if unresolved:
        raise _Unresolved(*unresolved)
    try:
        return cls(**kwargs)
    except (TypeError, ValueError) as exc:
        raise PolicyFileError(f"{where}: {exc}") from exc


# -----------------------------------------------------------------------------
# Building the policy
# -----------------------------------------------------------------------------


def _section_classes() -> dict[str, type]:
    """The class each section builds (imported here: the guard modules are many)."""
    from .action_contradiction_gate import ActionContradictionGate
    from .amplification import AmplificationBudget
    from .argument_secret_guard import ArgumentSecretGuard
    from .capabilities import CapabilityPolicy
    from .cost_tracking import ModelTierBudget
    from .data_flow import DataFlowPolicy
    from .effect_guard import EffectGuard
    from .run_guard import RunGuard
    from .safe_types import UnsafeDeserializationGuard
    from .sequence_guard import SequenceGuard
    from .shell_command_policy import ShellCommandPolicy
    from .tool_arg_sink_guard import ToolArgSinkGuard
    from .trace_redaction import TraceRedactionPolicy

    return {
        "capability_policy": CapabilityPolicy,
        "model_tier_budget": ModelTierBudget,
        "sequence_guard": SequenceGuard,
        "action_contradiction_gate": ActionContradictionGate,
        "deserialization_guard": UnsafeDeserializationGuard,
        "tool_arg_sink_guard": ToolArgSinkGuard,
        "argument_secret_guard": ArgumentSecretGuard,
        "trace_redaction": TraceRedactionPolicy,
        "amplification_budget": AmplificationBudget,
        "data_flow_policy": DataFlowPolicy,
        "run_guard": RunGuard,
        "shell_command_policy": ShellCommandPolicy,
        "effect_guard": EffectGuard,
    }


@dataclass
class _Build:
    """What a document builds, and the refs it needed but could not look up (a check)."""

    kwargs: dict[str, Any]
    unresolved: list[str]


def _section(
    name: str, table: Mapping[str, Any], refs: Mapping[str, Any] | None, build: _Build
) -> None:
    try:
        if set(table) == {"ref"}:
            if not isinstance(table["ref"], str):
                raise PolicyFileError(f"{name}: ref names a ref with a string")
            build.kwargs[name] = _resolve(dict(table), refs, name).target
        else:
            build.kwargs[name] = _construct(_section_classes()[name], table, name, refs=refs)
    except _Unresolved as missing:
        build.unresolved.extend(missing.names)


def _guard_bindings(
    entries: list[GuardEntry], refs: Mapping[str, Any] | None, build: _Build
) -> list[GuardBinding]:
    """The ``[[guards]]`` entries as bindings, in file order; a preset's fields go to
    ``build.kwargs``."""
    from .guards import GuardBinding
    from .policy_presets import PresetBuildError, PresetBundle, build_preset

    bindings: list[GuardBinding] = []
    for index, entry in enumerate(entries):
        where = f"guards[{index}]"
        overrides: dict[str, Any] = {}
        if entry.tools is not None:
            overrides["tools"] = tuple(entry.tools)
        if entry.mode is not None:
            overrides["mode"] = entry.mode
        if entry.ref is not None:
            if refs is None:
                build.unresolved.append(entry.ref)
                continue
            target = _resolve({"ref": entry.ref}, refs, where).target
            bindings.append(_bind(GuardBinding, target, entry.id or "", overrides, where))
            continue
        try:
            args = _unwrap(_resolve(entry.args, refs, f"{where}.args")) if entry.args else None
        except _Unresolved as missing:
            build.unresolved.extend(missing.names)
            continue
        try:
            bundle = build_preset(str(entry.preset), args)
        except PresetBuildError as exc:
            raise PolicyFileError(f"{where}: {exc}") from exc
        if not isinstance(bundle, PresetBundle) or not (bundle.fields or _has_guards(bundle)):
            raise PolicyFileError(f"{where}: preset {entry.preset!r} does not attach to a policy")
        for field_name, value in bundle.fields.items():
            if field_name in build.kwargs:
                raise PolicyFileError(f"{where}: {field_name} is set twice")
            build.kwargs[field_name] = value
        if _has_guards(bundle):
            for binding in bundle.to_guards():
                bindings.append(_bind(GuardBinding, binding.guard, binding.id, overrides, where))
    return bindings


def _has_guards(bundle: Any) -> bool:
    from .policy_presets import PresetNotAttachable

    try:
        return bool(bundle.to_guards())
    except PresetNotAttachable:
        return False


def _bind(
    binding_cls: type[GuardBinding], guard: Any, ident: str, overrides: dict[str, Any], where: str
) -> GuardBinding:
    try:
        return binding_cls(guard=guard, id=ident, **overrides)
    except (TypeError, ValueError) as exc:
        raise PolicyFileError(f"{where}: {exc}") from exc


def _default_of(name: str) -> Any:
    """``SecurityPolicy``'s default for field ``name`` (a factory's product counts as set)."""
    from .policy import SecurityPolicy

    for spec in dataclasses.fields(SecurityPolicy):
        if spec.name == name:
            if spec.default is not dataclasses.MISSING:
                return spec.default
            return object() if spec.default_factory is not dataclasses.MISSING else None
    return None


def _build(document: PolicyDocument, refs: Mapping[str, Any] | None) -> _Build:
    """The ``SecurityPolicy`` keyword arguments a document spells."""
    from .approvals import StandingGrant

    build = _Build(kwargs={}, unresolved=[])
    spelled = document.model_dump(exclude_unset=True)
    for name in SCALAR_FIELDS:
        if name in spelled:
            if spelled[name] is None and _default_of(name) is not None:
                raise PolicyFileError(f"{name} is null; leave the key out to use the default")
            build.kwargs[name] = spelled[name]
    for name in SECTION_FIELDS:
        if spelled.get(name) is not None:
            _section(name, spelled[name], refs, build)
    for name in REF_FIELDS:
        value = getattr(document, name)
        if value is not None:
            if refs is None:
                build.unresolved.append(value.ref)
            else:
                build.kwargs[name] = _resolve({"ref": value.ref}, refs, name).target
    if document.standing_grants is not None:
        grants = []
        for index, table in enumerate(document.standing_grants):
            try:
                grants.append(
                    _construct(StandingGrant, table, f"standing_grants[{index}]", refs=refs)
                )
            except _Unresolved as missing:
                build.unresolved.extend(missing.names)
        build.kwargs["standing_grants"] = grants
    if document.guards:
        build.kwargs["guards"] = tuple(_guard_bindings(document.guards, refs, build))
    return build


def _parse(document: dict[str, Any], where: str) -> PolicyDocument:
    try:
        return PolicyDocument.model_validate(document)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in error['loc']) or '(top)'}: {error['msg']}"
            for error in exc.errors()
        )
        raise PolicyFileError(f"{where}: {problems}") from exc


def _config(table: dict[str, Any] | None, where: str) -> AirlockConfig | None:
    if table is None:
        return None
    from .config import AirlockConfig

    try:
        return AirlockConfig(**AirlockConfig._parse_config(table))
    except (TypeError, ValueError) as exc:
        raise PolicyFileError(f"{where}: [airlock]: {exc}") from exc


@dataclass(frozen=True)
class LoadedPolicy:
    """What a policy file built.

    Attributes:
        policy: The ``SecurityPolicy`` (frozen unless the file says ``freeze = false``).
        config: The ``AirlockConfig`` its ``[airlock]`` table built, or None.
        path: The file.
        sha256: The SHA-256 of the file's bytes.
    """

    policy: SecurityPolicy
    config: AirlockConfig | None
    path: Path
    sha256: str


def load_policy_file(
    path: str | Path,
    *,
    refs: Mapping[str, Any] | None = None,
    previous: SecurityPolicy | None = None,
) -> LoadedPolicy:
    """Build the policy (and config) a TOML or JSON policy file spells.

    Args:
        path: The file; ``.toml`` or ``.json``. Refused when group or others can write it.
        refs: Objects the file names as ``{ ref = "name" }`` (approvers, stores, guards).
        previous: A policy this one replaces: its rate-limit buckets, revoked grants and
            the state of every guard whose settings did not change carry over
            (``SecurityPolicy._adopt_state``).

    Raises:
        PolicyFileError: The file cannot be read, parsed or built; the message says where.
    """
    from .policy import SecurityPolicy

    file_path = Path(path)
    raw, digest = _read(file_path)
    expected = _EXPECTED_SHA256.get()
    if expected == _NO_FILE:
        raise _ChangedWhileRead(
            f"{file_path}: appeared after a check found no readable file; it loads once a "
            "later check sees it settled"
        )
    if expected is not None and digest != expected:
        raise _ChangedWhileRead(
            f"{file_path}: changed after the check that found it settled, before it was read; "
            "write the new policy to another file and rename it over this one"
        )
    document = _parse(raw, str(file_path))
    try:
        build = _build(document, refs or {})
        policy = SecurityPolicy(**build.kwargs)
        if previous is not None:
            policy = policy._with_guards_of(previous)
        if document.freeze:
            policy = policy.freeze()
        config = _config(document.airlock, str(file_path))
        if previous is not None:
            # Last: from here ``previous`` forwards new state to this policy (1.3.10), so
            # nothing after it may fail and leave ``previous`` in use.
            policy._adopt_state(previous)
    except PolicyFileError:
        raise
    except (AirlockError, ValueError, TypeError, OverflowError) as exc:
        raise PolicyFileError(f"{file_path}: {type(exc).__name__}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - still refused, but marked as Airlock's own fault
        raise PolicyFileInternalError(f"{file_path}: {type(exc).__name__}: {exc}") from exc
    logger.info("policy_file_loaded", path=str(file_path), sha256=digest)
    return LoadedPolicy(policy=policy, config=config, path=file_path, sha256=digest)


@dataclass(frozen=True)
class PolicyCheck:
    """What :func:`check_policy_file` found.

    Attributes:
        ok: The file parses and every part that needs no ref builds.
        errors: What is wrong, one entry per problem (empty when ``ok``).
        refs_needed: The ref names the file uses; a load must pass each in ``refs``.
        policy_digest: The built policy's digest, when nothing needed a ref.
        sha256: The SHA-256 of the file's bytes, when it could be read.
    """

    ok: bool
    errors: tuple[str, ...]
    refs_needed: tuple[str, ...]
    policy_digest: str | None
    sha256: str | None


def check_policy_file(path: str | Path) -> PolicyCheck:
    """Check a policy file without the objects its refs name (``airlock policy check``)."""
    from .policy import SecurityPolicy

    file_path = Path(path)
    try:
        raw, digest = _read(file_path)
    except PolicyFileError as exc:
        return PolicyCheck(False, (str(exc),), (), None, None)
    try:
        document = _parse(raw, str(file_path))
        build = _build(document, None)
        _config(document.airlock, str(file_path))
        refs = tuple(sorted(set(build.unresolved)))
        # Built even when refs are missing, without them, so the scalar fields and every
        # section that resolved are checked as a load would check them.
        built = SecurityPolicy(**build.kwargs)
        policy_digest = None if refs else built._compute_policy_digest()
    except PolicyFileError as exc:
        return PolicyCheck(False, (str(exc),), (), None, digest)
    except Exception as exc:  # noqa: BLE001 - whatever stops a build makes the file invalid
        return PolicyCheck(False, (f"{file_path}: {type(exc).__name__}: {exc}",), (), None, digest)
    return PolicyCheck(True, (), refs, policy_digest, digest)


# -----------------------------------------------------------------------------
# A resolver that reloads
# -----------------------------------------------------------------------------


#: A changed file whose mtime is at least this old has settled: no write is still running.
_SETTLE_SECONDS = 2.0

#: A change still pending after this long (on the resolver's clock) is loaded as its bytes
#: then are: a file rewritten before every check, or whose bytes never stay the same from one
#: check to the next, would otherwise never load.
_PENDING_LIMIT_SECONDS = 10.0

#: A stamp no file has: the state after a failed reload, or no change seen yet.
_NONE_SEEN: Any = object()

#: A file's inode, device, size, mode, mtime, ctime and SHA-256, or None (it cannot be read).
_FileStamp = tuple[int, int, int, int, int, int, str] | None

#: A hash taken at least this long after the file's last change (its ctime) is reused while
#: its stat stays the same: any write after the hash lands in a later timestamp tick, which
#: the stat shows. A hash taken sooner may have read a write that a later one in the same
#: tick (1 s on HFS+, ext3 and many network mounts) replaced unseen, so it is taken again.
_TICK_SECONDS = 3.0

#: Whether ``st_ctime`` is the time of a file's last change. On Windows Python 3.11 to 3.13
#: give its creation time, which a rewrite does not move, so every check hashes the file.
_CTIME_IS_CHANGE = os.name != "nt"


def _hashed_stamp(path: Path) -> tuple[tuple[int, int, int, int, int, int], str] | None:
    """The stat of the regular file at ``path`` and the SHA-256 of its bytes, read through
    one descriptor opened without blocking; None when it cannot be opened, is not a regular
    file, or is over :data:`MAX_FILE_BYTES` (a load refuses each of those)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        handle = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
            return None
        digest, left = hashlib.sha256(), MAX_FILE_BYTES + 1
        while left > 0 and (chunk := os.read(handle, min(left, 65_536))):
            digest.update(chunk)
            left -= len(chunk)
    except OSError:
        return None
    finally:
        os.close(handle)
    return _stamp(info), digest.hexdigest()


def _wall_ns() -> int:
    """The wall clock a file's mtime is set from, in nanoseconds."""
    return time.time_ns()


def _content(stamp: tuple[Any, ...]) -> tuple[Any, ...]:
    """What a stamp says of a file's content: its size, its mode and the SHA-256 of its
    bytes (not where it lives or when it was written)."""
    return (stamp[2], stamp[3], stamp[-1])


class PolicyFile:
    """A policy resolver backed by a file it reloads when the file changes.

    ``@Airlock(policy=PolicyFile("policy.toml", refs={...}))``. Each call checks the file
    at most once per ``check_interval`` seconds: its inode, size and mtime, and since
    1.3.10 its device, mode and the SHA-256 of its bytes, so a rewrite in place that keeps
    the size and lands in the same timestamp tick is seen too. Since 1.3.10 a changed file
    is loaded once it has settled: its bytes and mode the same at two consecutive checks,
    or its mtime at least two seconds old (``_SETTLE_SECONDS``), so a save still being
    written is less likely to load cut short; a fresh change is picked up one
    ``check_interval`` later than before. A change that has not settled after
    ``_PENDING_LIMIT_SECONDS`` (a file rewritten before every check) is loaded as it then
    is, and a check that waits logs ``policy_file_change_pending`` once per change. A file
    that holds the bytes and mode it was loaded from (touched, or copied over with the same
    bytes) is not loaded again. The load builds the new policy, carries state over from the old one and swaps
    it in under a lock. A file that no longer loads keeps the last good policy and logs an error, or,
    with ``on_reload_error="deny"``, refuses every call until it loads again (the
    resolver raises ``PolicyFileError``, which ``@Airlock`` refuses as
    ``policy_resolver_error``); a failed load is tried again at each check (1.3.10), so a
    passing read error does not keep the old policy until the file next changes. The first
    load must succeed, and is not delayed.

    Attributes:
        path: The file.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        refs: Mapping[str, Any] | None = None,
        check_interval: float = 2.0,
        on_reload_error: Literal["keep", "deny"] = "keep",
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if on_reload_error not in ("keep", "deny"):
            raise ValueError("on_reload_error must be 'keep' or 'deny'")
        if not math.isfinite(check_interval) or check_interval < 0:
            raise ValueError("check_interval must be a finite number of seconds, >= 0")
        self.path = Path(path)
        self._refs = dict(refs or {})
        self._interval = check_interval
        self._on_error = on_reload_error
        self._clock = clock
        self._lock = threading.Lock()
        #: The stat of the file the last time it was hashed, and the hash (1.3.10).
        self._hashed: tuple[tuple[int, int, int, int, int, int], str] | None = None
        #: The wall clock (``_wall_ns``) when that hash was taken.
        self._hashed_at = 0
        #: The error text and SHA-256 of the last failed reload logged (1.3.10), or None.
        self._failure: tuple[str, str | None] | None = None
        # 1.3.10: stamped before the load, so an edit landing during it is seen as a change
        # at the next check (stamped after, it was taken as loaded and never loaded).
        self._stamp: _FileStamp = self._file_stamp()
        self._loaded = load_policy_file(self.path, refs=self._refs)
        if self._stamp is None or self._stamp[-1] != self._loaded.sha256:
            # Changed between the stamp and the read: the stamp is not what loaded.
            self._stamp = _NONE_SEEN
        #: The content (``_content``) of a change a check deferred, or ``_NONE_SEEN``.
        self._seen: Any = _NONE_SEEN
        #: When (on ``clock``) the change being waited for was first deferred, or None.
        self._pending_since: float | None = None
        self._checked = clock()
        self._broken = False

    def _file_stamp(self) -> _FileStamp:
        """What a change to the file changes: its inode, device, size, mode, mtime and
        ctime, and the SHA-256 of its bytes. None when it cannot be opened, is not a regular
        file, or is over :data:`MAX_FILE_BYTES` (a load refuses each of those).

        The bytes are hashed again unless the stat is the one the last hash saw and that hash
        was taken ``_TICK_SECONDS`` or more after the file's ctime (1.3.10: hashing at every
        check took 0.4 ms a call for a 1 MB file at ``check_interval=0``). The ctime alone
        dates the change: ``utime`` can set an mtime in the future (``cp -p`` from a host
        whose clock runs ahead) but not a ctime."""
        try:
            info = os.stat(self.path)
        except OSError:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
            return None
        known = self._hashed
        if (
            _CTIME_IS_CHANGE
            and known is not None
            and known[0] == _stamp(info)
            and self._hashed_at - info.st_ctime_ns >= _TICK_SECONDS * 1_000_000_000
        ):
            return (*known[0], known[1])
        hashed_at = _wall_ns()  # before the read: a write after it is in a later tick
        hashed = _hashed_stamp(self.path)
        self._hashed, self._hashed_at = hashed, hashed_at
        return None if hashed is None else (*hashed[0], hashed[1])

    def _settled(self, stamp: tuple[Any, ...]) -> bool:
        """Whether a changed file may be loaded now: its bytes and mode as the last check
        saw them (its mtime or inode may have moved: a writer that rewrites the same bytes
        has nothing left to write), or written at least ``_SETTLE_SECONDS`` ago."""
        if _content(stamp) == self._seen:
            return True
        written: int = stamp[4]
        return _wall_ns() - written >= _SETTLE_SECONDS * 1_000_000_000

    def _waited_out(self, now: float) -> bool:
        """Whether the change being waited for has been pending ``_PENDING_LIMIT_SECONDS``."""
        since = self._pending_since
        return since is not None and now - since >= _PENDING_LIMIT_SECONDS

    def _holds_what_loaded(self, stamp: _FileStamp) -> bool:
        """Whether the file holds the bytes and mode the current policy was loaded from."""
        loaded = self._stamp
        return (
            stamp is not None and isinstance(loaded, tuple) and _content(stamp) == _content(loaded)
        )

    def _check_file(self, now: float) -> None:
        """One check of the file: load a settled change, wait for one that is not."""
        stamp = self._file_stamp()
        if stamp == self._stamp:
            self._seen, self._pending_since = _NONE_SEEN, None
        elif self._holds_what_loaded(stamp):
            # Touched, renamed or copied over with the same bytes: nothing new to load.
            self._stamp = stamp
            self._seen, self._pending_since = _NONE_SEEN, None
        elif stamp is None or self._settled(stamp):
            # A file that cannot be read has no write to wait for: its load is refused.
            self._reload_locked(stamp)
        elif self._waited_out(now):
            logger.warning(
                "policy_file_loading_unsettled",
                path=str(self.path),
                pending_seconds=_PENDING_LIMIT_SECONDS,
            )
            self._reload_locked(stamp)
        else:
            self._seen = _content(stamp)  # loaded at the next check if its bytes stay
            if self._pending_since is None:
                self._pending_since = now
                logger.warning(
                    "policy_file_change_pending",
                    path=str(self.path),
                    loads_within_seconds=_PENDING_LIMIT_SECONDS,
                )

    @property
    def loaded(self) -> LoadedPolicy:
        """The last policy that loaded."""
        return self._loaded

    @property
    def policy(self) -> SecurityPolicy:
        """The current policy (the last good one)."""
        return self._loaded.policy

    @property
    def config(self) -> AirlockConfig | None:
        """The ``AirlockConfig`` of the last good load's ``[airlock]`` table, or None."""
        return self._loaded.config

    def reload(self) -> bool:
        """Load the file now, settled or not. Returns whether it loaded; a failure is
        logged."""
        with self._lock:
            return self._reload_locked(self._file_stamp())

    def _reload_locked(self, stamp: _FileStamp) -> bool:
        """Load the file, ``stamp`` taken before the read: content newer than it is seen
        again as a change, never the reverse."""
        self._seen = _NONE_SEEN
        loaded = self._stamp
        if (
            stamp is not None
            and isinstance(loaded, tuple)
            and stamp[:2] == loaded[:2]
            and stamp[2] != loaded[2]
        ):
            # The same inode with another size: written in place, where a check can land
            # between the truncation and the last write (1.3.10).
            logger.warning(
                "policy_file_rewritten_in_place",
                path=str(self.path),
                hint="write the new policy to another file and rename it over this one",
            )
        # 1.3.10: the load reads the bytes ``stamp`` saw, or refuses them, so the stamp
        # recorded below is the stamp of what was loaded (a save that started after the
        # check was loaded part-written, and a rollback to the checked bytes never loaded).
        token = _EXPECTED_SHA256.set(_NO_FILE if stamp is None else stamp[-1])
        try:
            self._loaded = load_policy_file(
                self.path, refs=self._refs, previous=self._loaded.policy
            )
        except Exception as exc:  # noqa: BLE001 - any failed reload is a broken file
            self._broken = True
            self._hashed = None  # the next check reads the bytes again, whatever its stat
            # The wait ends with the attempt: a later change waits to settle afresh (left
            # set, the next change was past the limit at first sight and loaded cut short).
            self._pending_since = None
            # 1.3.10: tried again at the next check, whatever failed (a passing read
            # error, a write in progress), and without waiting for it to settle again.
            self._stamp = _NONE_SEEN
            self._seen = _NONE_SEEN if stamp is None else _content(stamp)
            # Logged once per error and file: tried again at every check, it would log a
            # line per call at ``check_interval=0``.
            failure = (str(exc), None if stamp is None else stamp[-1])
            if failure != self._failure:
                self._failure = failure
                logger.error(
                    "policy_file_reload_failed",
                    path=str(self.path),
                    error=str(exc),
                    keeping="none" if self._on_error == "deny" else "last good policy",
                )
            return False
        finally:
            _EXPECTED_SHA256.reset(token)
        self._stamp = stamp
        self._pending_since = None
        self._broken = False
        self._failure = None
        logger.info("policy_file_reloaded", path=str(self.path), sha256=self._loaded.sha256)
        return True

    def __call__(self, context: AirlockContext[Any] | None = None) -> SecurityPolicy | None:  # noqa: ARG002 - a resolver takes the call's context
        """The policy for a call: reloaded first when the file changed."""
        return self._current_load().policy

    def _current_load(self) -> LoadedPolicy:
        """What a call resolves (1.3.10; private until a minor release): the load whose
        policy :meth:`__call__` returns, its ``[airlock]`` config with it, reloaded first
        when the file changed. A caller that needs both reads them here, from one load:
        ``policy`` and ``config`` read one after the other can straddle a reload.

        Raises:
            PolicyFileError: The file did not load and ``on_reload_error`` is ``"deny"``.
        """
        now = self._clock()
        with self._lock:
            if now - self._checked >= self._interval:
                self._checked = now
                self._check_file(now)
            if self._broken and self._on_error == "deny":
                # Raised rather than None: the refusal then reads "the policy resolver
                # failed (PolicyFileError)" instead of a hint about returning a policy.
                raise PolicyFileError(
                    f"{self.path}: the policy file did not load; every call is refused until "
                    "it does (on_reload_error='deny')"
                )
            return self._loaded


# -----------------------------------------------------------------------------
# The JSON Schema
# -----------------------------------------------------------------------------

_REF_SCHEMA = {"$ref": "#/$defs/Ref"}
_ENV_SCHEMA = {"$ref": "#/$defs/Env"}


def _hint_schema(hint: Any, depth: int = 0) -> dict[str, Any]:  # noqa: PLR0911 - one return per annotation shape
    """The JSON Schema of a value the converter accepts for ``hint``."""
    if depth > 6 or hint is Any:
        return {}
    origin = typing.get_origin(hint)
    args = typing.get_args(hint)
    if origin in (typing.Union, types.UnionType):
        members = [_hint_schema(arg, depth + 1) for arg in args if arg is not type(None)]
        return members[0] if len(members) == 1 else {"anyOf": members}
    if origin is Literal:
        return {"enum": list(args)}
    if origin is not None and origin in _MAPPINGS:
        value = _hint_schema(args[1], depth + 1) if args else {}
        return {"type": "object", "additionalProperties": value}
    if origin is re.Pattern:
        return {"type": "string", "format": "regex"}
    if origin is tuple and args and args[-1] is not Ellipsis:
        items = [_hint_schema(arg, depth + 1) for arg in args]
        return {"type": "array", "prefixItems": items, "minItems": len(args), "maxItems": len(args)}
    if origin is not None and (origin in _SEQUENCES or origin in _SETS):
        return {"type": "array", "items": _hint_schema(args[0], depth + 1) if args else {}}
    if not isinstance(hint, type):
        return _REF_SCHEMA
    return _type_schema(hint, depth)


def _type_schema(hint: type, depth: int) -> dict[str, Any]:  # noqa: PLR0911 - one return per annotation shape
    simple = {bool: "boolean", int: "integer", float: "number", str: "string"}
    if hint in simple:
        return {"type": simple[hint]}
    if issubclass(hint, Flag):
        names = sorted(name for name in hint.__members__)
        return {"type": "array", "items": {"enum": names}}
    if issubclass(hint, Enum):
        return {"enum": [member.value for member in hint]}
    if hint is re.Pattern:
        return {"type": "string", "format": "regex"}
    if issubclass(hint, PurePath):
        return {"type": "string"}
    if is_dataclass(hint):
        return _table_schema(hint, depth + 1)
    return _REF_SCHEMA


def _table_schema(cls: type, depth: int = 0) -> dict[str, Any]:
    properties = {
        name: {"anyOf": [_hint_schema(hint, depth), _REF_SCHEMA, _ENV_SCHEMA]}
        for name, hint in sorted(_parameters(cls).items())
    }
    return {"type": "object", "additionalProperties": False, "properties": properties}


def policy_file_schema() -> dict[str, Any]:
    """The JSON Schema of a policy file (``agent_airlock/schemas/policy_v1.json``)."""
    schema = PolicyDocument.model_json_schema()
    properties = schema["properties"]
    for name, cls in _section_classes().items():
        properties[name] = {"anyOf": [_table_schema(cls), _REF_SCHEMA]}
    from .approvals import StandingGrant

    properties["standing_grants"] = {"type": "array", "items": _table_schema(StandingGrant)}
    properties["airlock"] = {
        "type": "object",
        "description": "An AirlockConfig, as AirlockConfig.from_toml reads its [airlock] table.",
    }
    defs = schema.setdefault("$defs", {})
    defs["Ref"] = RefValue.model_json_schema()
    defs["Env"] = {
        "type": "object",
        "additionalProperties": False,
        "required": ["env"],
        "properties": {"env": {"type": "string"}},
    }
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "agent-airlock policy file (v1)"
    return schema


def policy_file_schema_text() -> str:
    """The schema as ``agent_airlock/schemas/policy_v1.json`` holds it (sorted, indented)."""
    return json.dumps(policy_file_schema(), indent=2, sort_keys=True) + "\n"
