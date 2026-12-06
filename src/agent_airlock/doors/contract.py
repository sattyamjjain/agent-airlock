"""A tool's JSON Schema as the signature ``@Airlock`` checks a call against (0.14.0).

A door (``airlock check``, ``airlock serve``, ``airlock hook``) sees a tool only as its
name, its JSON Schema and the arguments of one call. :meth:`ToolContract.from_json_schema`
turns the schema into a keyword-only signature whose annotations carry the schema's
constraints, so ``@Airlock``'s strict validation and ghost-argument step check the call as
they check a Python tool:

- ``type`` (one or a list), ``enum`` and ``const`` (as ``Literal``), string ``minLength`` /
  ``maxLength`` / ``pattern``, numeric ``minimum`` / ``maximum`` / ``exclusiveMinimum`` /
  ``exclusiveMaximum``, array ``items`` / ``minItems`` / ``maxItems``, nested objects with
  ``properties`` / ``required`` / ``additionalProperties`` (a generated pydantic model),
  ``anyOf`` / ``oneOf`` (a union), and local ``$ref`` into ``$defs`` / ``definitions``;
- a property name that is not a Python identifier (Grep's ``-A``) gets a parameter name of
  its own, mapped back when the call's arguments are reported;
- ``x-airlock-role`` on a top-level property declares its role (``roles.py``);
- an object without ``additionalProperties: true`` is closed, whatever JSON Schema's
  default says: a key the schema does not declare is a ghost argument.

A keyword the contract cannot enforce (``uniqueItems``, ``not``, ``if``, ...) is refused
under ``strict`` (the default) rather than silently dropped, and a ``$ref`` outside the
document is always refused: it would make a lookup fetch a URL.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import keyword
import re
import types
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, create_model

from ..exceptions import AirlockError
from ..roles import ROLES

__all__ = ["ABSENT", "ContractError", "ToolContract"]


class ContractError(AirlockError):
    """A tool's JSON Schema cannot be turned into a contract; the message says where."""


class _Absent:
    """The default of an optional parameter the call left out (never sent to the tool)."""

    def __repr__(self) -> str:
        return "<absent>"


ABSENT = _Absent()

#: Keywords that describe rather than constrain: accepted and ignored.
_ANNOTATIONS = frozenset(
    {
        "description",
        "title",
        "default",
        "examples",
        "format",
        "$comment",
        "$schema",
        "$id",
        "deprecated",
        "readOnly",
        "writeOnly",
        "x-airlock-role",
    }
)

#: Keywords the contract enforces.
_ENFORCED = frozenset(
    {
        "type",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "enum",
        "const",
        "minLength",
        "maxLength",
        "pattern",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "minItems",
        "maxItems",
        "anyOf",
        "oneOf",
        "$ref",
        "$defs",
        "definitions",
    }
)

_SCALARS: dict[str, Any] = {
    "string": str,
    "integer": int,
    "number": int | float,
    "boolean": bool,
    "null": type(None),
}

_MAX_DEPTH = 32


def _python_name(key: str, taken: set[str]) -> str:
    """A parameter name for property ``key``: itself when it can be one, else a mangled
    identifier unique among ``taken``."""
    if key.isidentifier() and not keyword.iskeyword(key) and not key.startswith("_"):
        name = key
    else:
        name = "p_" + re.sub(r"\W", "_", key).strip("_")
        if not name.isidentifier() or keyword.iskeyword(name):
            name = "p_" + hashlib.sha256(key.encode()).hexdigest()[:8]
    while name in taken:
        name += "_"
    taken.add(name)
    return name


@dataclass
class _Builder:
    """The state of one schema's conversion: its definitions and generated models."""

    tool: str
    root: Mapping[str, Any]
    strict: bool
    models: int = 0
    resolving: set[str] = field(default_factory=set)

    def annotation(self, schema: Any, where: str, depth: int = 0) -> Any:  # noqa: PLR0911
        if depth > _MAX_DEPTH:
            raise ContractError(f"{self.tool}: {where} nests more than {_MAX_DEPTH} levels")
        if schema is True or schema == {}:
            return Any
        if not isinstance(schema, Mapping):
            raise ContractError(f"{self.tool}: {where} is not a schema object")
        self._known_keywords(schema, where)
        if "$ref" in schema:
            return self._ref(schema["$ref"], where, depth)
        if "const" in schema:
            return Literal[schema["const"]]
        if "enum" in schema:
            values = schema["enum"]
            if not isinstance(values, list) or not values:
                raise ContractError(f"{self.tool}: {where}.enum must be a non-empty array")
            return Literal[tuple(values)]
        for combinator in ("anyOf", "oneOf"):
            if combinator in schema:
                members = schema[combinator]
                if not isinstance(members, list) or not members:
                    raise ContractError(f"{self.tool}: {where}.{combinator} must be an array")
                return Union[  # noqa: UP007 - built from a runtime tuple
                    tuple(
                        self.annotation(member, f"{where}.{combinator}[{i}]", depth + 1)
                        for i, member in enumerate(members)
                    )
                ]
        declared = schema.get("type")
        if isinstance(declared, list):
            return Union[  # noqa: UP007 - built from a runtime tuple
                tuple(self._typed(schema, kind, where, depth) for kind in declared)
            ]
        if isinstance(declared, str):
            return self._typed(schema, declared, where, depth)
        if "properties" in schema:
            return self._typed(schema, "object", where, depth)
        return Any

    def _known_keywords(self, schema: Mapping[str, Any], where: str) -> None:
        unknown = sorted(
            key
            for key in schema
            if key not in _ENFORCED and key not in _ANNOTATIONS and not key.startswith("x-")
        )
        if unknown and self.strict:
            raise ContractError(
                f"{self.tool}: {where} uses {unknown}, which the contract cannot enforce; "
                "refused under strict (pass strict=False to drop them)"
            )
        role = schema.get("x-airlock-role")
        if role is not None and role not in ROLES:
            raise ContractError(f"{self.tool}: {where} has x-airlock-role {role!r}")

    def _ref(self, ref: Any, where: str, depth: int) -> Any:
        if not isinstance(ref, str) or not ref.startswith("#/"):
            raise ContractError(
                f"{self.tool}: {where} refers outside the schema ({ref!r}); only local "
                "#/$defs references are read"
            )
        if ref in self.resolving:
            raise ContractError(f"{self.tool}: {where} refers to itself ({ref})")
        target: Any = self.root
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, Mapping) or part not in target:
                raise ContractError(f"{self.tool}: {where} refers to {ref}, which is not defined")
            target = target[part]
        self.resolving.add(ref)
        try:
            return self.annotation(target, ref, depth + 1)
        finally:
            self.resolving.discard(ref)

    def _typed(self, schema: Mapping[str, Any], kind: Any, where: str, depth: int) -> Any:
        if kind == "string":
            return self._string(schema)
        if kind in ("integer", "number"):
            return self._number(schema, kind)
        if kind in ("boolean", "null"):
            return _SCALARS[kind]
        if kind == "array":
            item = self.annotation(schema.get("items", {}), f"{where}.items", depth + 1)
            bounds: dict[str, Any] = {
                k: v
                for k, v in (
                    ("min_length", schema.get("minItems")),
                    ("max_length", schema.get("maxItems")),
                )
                if v is not None
            }
            listed = list[item]  # type: ignore[valid-type]
            return Annotated[listed, Field(**bounds)] if bounds else listed
        if kind == "object":
            return self._object(schema, where, depth)
        raise ContractError(f"{self.tool}: {where} has unknown type {kind!r}")

    @staticmethod
    def _string(schema: Mapping[str, Any]) -> Any:
        bounds = {
            "min_length": schema.get("minLength"),
            "max_length": schema.get("maxLength"),
            "pattern": schema.get("pattern"),
        }
        bounds = {k: v for k, v in bounds.items() if v is not None}
        return Annotated[str, StringConstraints(**bounds)] if bounds else str

    @staticmethod
    def _number(schema: Mapping[str, Any], kind: str) -> Any:
        base = _SCALARS[kind]
        limits = (
            ("ge", schema.get("minimum")),
            ("le", schema.get("maximum")),
            ("gt", schema.get("exclusiveMinimum")),
            ("lt", schema.get("exclusiveMaximum")),
        )
        bounds: dict[str, Any] = {k: v for k, v in limits if isinstance(v, int | float)}
        return Annotated[base, Field(**bounds)] if bounds else base

    def _object(self, schema: Mapping[str, Any], where: str, depth: int) -> Any:
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if not isinstance(properties, Mapping) or not isinstance(required, list):
            raise ContractError(f"{self.tool}: {where}: properties is an object, required a list")
        open_ended = schema.get("additionalProperties", False) is not False
        if not properties:
            return dict[str, Any]
        taken: set[str] = set()
        fields: dict[str, Any] = {}
        for key, sub in properties.items():
            name = _python_name(str(key), taken)
            annotation = self.annotation(sub, f"{where}.{key}", depth + 1)
            default = ... if key in required else None
            optional = Union[annotation, None]  # type: ignore[valid-type]  # noqa: UP007
            fields[name] = (annotation if key in required else optional, Field(default, alias=key))
        self.models += 1
        config = ConfigDict(
            extra="allow" if open_ended else "forbid", strict=True, populate_by_name=False
        )
        return create_model(
            f"{re.sub(r'[^0-9A-Za-z_]', '_', self.tool)}_{self.models}",
            __config__=config,
            **fields,
        )


@dataclass(frozen=True)
class ToolContract:
    """A tool's call contract: the signature ``@Airlock`` checks, and how its parameters
    map to the schema's property names.

    Attributes:
        name: The tool's name.
        signature: Keyword-only parameters, one per top-level property; optional ones
            default to :data:`ABSENT`; ``**extra`` when the schema admits undeclared keys.
        wire_to_param: Property name to parameter name.
        roles: Parameter name to its ``x-airlock-role``.
        digest: SHA-256 of the canonical schema, so a cache can key on it.
    """

    name: str
    signature: inspect.Signature
    wire_to_param: Mapping[str, str]
    roles: Mapping[str, str]
    digest: str

    @property
    def param_to_wire(self) -> dict[str, str]:
        """Parameter name to property name."""
        return {param: wire for wire, param in self.wire_to_param.items()}

    @property
    def open_ended(self) -> bool:
        """Whether the schema admits keys it does not declare."""
        return any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in self.signature.parameters.values()
        )

    def shadowing(self, arguments: Mapping[str, Any]) -> list[str]:
        """Keys of ``arguments`` that are not properties but spell another property's
        parameter name (``p_A`` beside ``-A``): passed on, they would replace its value."""
        params = set(self.wire_to_param.values())
        return sorted(k for k in arguments if k not in self.wire_to_param and k in params)

    def to_params(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """A call's arguments, by property name, as keyword arguments by parameter name.
        A key the schema does not declare keeps its name (a ghost argument)."""
        return {self.wire_to_param.get(key, key): value for key, value in arguments.items()}

    def to_wire(self, params: Mapping[str, Any]) -> dict[str, Any]:
        """Keyword arguments back as the call's arguments, by property name, without the
        optional ones the call left out."""
        back = self.param_to_wire
        return {
            back.get(name, name): _plain(value)
            for name, value in params.items()
            if value is not ABSENT
        }

    @classmethod
    def from_json_schema(
        cls, name: str, schema: Mapping[str, Any] | None, *, strict: bool = True
    ) -> ToolContract:
        """Build the contract of tool ``name`` from its input JSON Schema.

        A missing schema is a tool that takes no arguments.

        Raises:
            ContractError: The schema is not an object schema, refers outside itself, uses
                a keyword ``strict`` cannot enforce, or nests too deeply.
        """
        if not isinstance(name, str) or not name:
            raise ContractError("a tool contract needs the tool's name")
        schema = schema if schema is not None else {"type": "object", "properties": {}}
        if not isinstance(schema, Mapping):
            raise ContractError(f"{name}: input schema is not an object")
        if schema.get("type", "object") != "object":
            raise ContractError(f"{name}: input schema's type is not object")
        builder = _Builder(tool=name, root=schema, strict=strict)
        builder._known_keywords(schema, "(root)")
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if not isinstance(properties, Mapping) or not isinstance(required, list):
            raise ContractError(f"{name}: properties must be an object and required an array")
        taken: set[str] = set()
        wire_to_param: dict[str, str] = {}
        roles: dict[str, str] = {}
        parameters: list[inspect.Parameter] = []
        for key, sub in properties.items():
            param = _python_name(str(key), taken)
            wire_to_param[str(key)] = param
            annotation = builder.annotation(sub, str(key))
            if isinstance(sub, Mapping) and "x-airlock-role" in sub:
                roles[param] = str(sub["x-airlock-role"])
            parameters.append(
                inspect.Parameter(
                    param,
                    inspect.Parameter.KEYWORD_ONLY,
                    annotation=annotation,
                    default=inspect.Parameter.empty if key in required else ABSENT,
                )
            )
        if schema.get("additionalProperties", False) is not False:
            extra = _python_name("extra", taken)
            parameters.append(
                inspect.Parameter(extra, inspect.Parameter.VAR_KEYWORD, annotation=Any)
            )
        canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"), default=str)
        return cls(
            name=name,
            signature=inspect.Signature(parameters),
            wire_to_param=types.MappingProxyType(wire_to_param),
            roles=types.MappingProxyType(roles),
            digest=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        )


def _plain(value: Any) -> Any:
    """A value as JSON data: a generated model back to its properties, by alias."""
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json", by_alias=True, exclude_unset=True)
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(v) for v in value]
    return value
