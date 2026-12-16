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
- ``x-airlock`` on a top-level property (0.17.0) is an object: ``role`` (as
  ``x-airlock-role``), ``max_bytes`` (the argument's JSON encoding may not be longer) and
  ``allow_hosts`` (a URL argument's host must match one; ``*.example.com`` matches
  subdomains). Both limits are checked before any gate runs (:meth:`ToolContract.limits`);
  an unknown key, a wrong type, or a limit on a nested property (which nothing would
  enforce) is refused when the contract is built;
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

from .._url_host import UnreadableURL, http_host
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
        "x-airlock",
    }
)

#: The keys an ``x-airlock`` object may hold, and the limits among them.
_EXTENSION_KEYS = frozenset({"role", "max_bytes", "allow_hosts"})
_LIMIT_KEYS = frozenset({"max_bytes", "allow_hosts"})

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
    """A model field name for property ``key`` (its alias): itself when it can be one,
    else a mangled identifier unique among ``taken``."""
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
        extension = schema.get("x-airlock")
        if depth > 0 and isinstance(extension, Mapping) and _LIMIT_KEYS & set(extension):
            raise ContractError(
                f"{self.tool}: {where} sets an x-airlock limit on a nested property; limits "
                "apply to top-level properties only, so it would never be checked"
            )
        if "$ref" in schema:
            self._no_siblings(schema, "$ref", where)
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
                if not self._no_siblings(schema, combinator, where):
                    rest = {k: v for k, v in schema.items() if k not in ("anyOf", "oneOf")}
                    return self.annotation(rest, where, depth)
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

    def _no_siblings(self, schema: Mapping[str, Any], keyword_: str, where: str) -> bool:
        """Whether ``keyword_`` stands alone among the keywords the contract enforces.

        A ``$ref`` or ``anyOf`` / ``oneOf`` beside ``type``, ``properties`` and the like
        would need both enforced at once, which the contract cannot do: refused under
        ``strict``; otherwise the combinator is dropped (False) and a ``$ref``'s siblings
        are ignored.

        Raises:
            ContractError: Under ``strict``, when it has enforced siblings.
        """
        siblings = sorted(
            key
            for key in schema
            if key in _ENFORCED and key not in (keyword_, "$defs", "definitions")
        )
        if not siblings:
            return True
        if self.strict:
            raise ContractError(
                f"{self.tool}: {where} combines {keyword_} with {siblings}, which the contract "
                "cannot enforce together; refused under strict"
            )
        return keyword_ == "$ref"

    def resolve(self, ref: Any, where: str) -> Mapping[str, Any]:
        """The schema a local ``$ref`` points at.

        Raises:
            ContractError: Not a local reference, or not defined.
        """
        if not isinstance(ref, str) or not ref.startswith("#/"):
            raise ContractError(
                f"{self.tool}: {where} refers outside the schema ({ref!r}); only local "
                "#/$defs references are read"
            )
        target: Any = self.root
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, Mapping) or part not in target:
                raise ContractError(f"{self.tool}: {where} refers to {ref}, which is not defined")
            target = target[part]
        if not isinstance(target, Mapping):
            raise ContractError(f"{self.tool}: {where} refers to {ref}, which is not a schema")
        return target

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
        if "x-airlock" in schema:
            _check_extension(self.tool, where, schema["x-airlock"], role)

    def _ref(self, ref: Any, where: str, depth: int) -> Any:
        target = self.resolve(ref, where)
        if ref in self.resolving:
            raise ContractError(f"{self.tool}: {where} refers to itself ({ref})")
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
                    ("min_length", self._bound(schema, "minItems", (int,))),
                    ("max_length", self._bound(schema, "maxItems", (int,))),
                )
                if v is not None
            }
            listed = list[item]  # type: ignore[valid-type]
            return Annotated[listed, Field(**bounds)] if bounds else listed
        if kind == "object":
            return self._object(schema, where, depth)
        raise ContractError(f"{self.tool}: {where} has unknown type {kind!r}")

    def _bound(self, schema: Mapping[str, Any], name: str, kinds: tuple[type, ...]) -> Any:
        """A bound keyword's value, which must be of ``kinds`` (never a bool).

        Raises:
            ContractError: A bound the contract would otherwise drop silently.
        """
        value = schema.get(name)
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, kinds):
            raise ContractError(f"{self.tool}: {name} is {value!r}, which is not a bound")
        return value

    def _string(self, schema: Mapping[str, Any]) -> Any:
        bounds = {
            "min_length": self._bound(schema, "minLength", (int,)),
            "max_length": self._bound(schema, "maxLength", (int,)),
            "pattern": self._bound(schema, "pattern", (str,)),
        }
        bounds = {k: v for k, v in bounds.items() if v is not None}
        return Annotated[str, StringConstraints(**bounds)] if bounds else str

    def _number(self, schema: Mapping[str, Any], kind: str) -> Any:
        base = _SCALARS[kind]
        limits = (
            ("ge", self._bound(schema, "minimum", (int, float))),
            ("le", self._bound(schema, "maximum", (int, float))),
            ("gt", self._bound(schema, "exclusiveMinimum", (int, float))),
            ("lt", self._bound(schema, "exclusiveMaximum", (int, float))),
        )
        bounds: dict[str, Any] = {k: v for k, v in limits if v is not None}
        return Annotated[base, Field(**bounds)] if bounds else base

    def _object(self, schema: Mapping[str, Any], where: str, depth: int) -> Any:
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if not isinstance(properties, Mapping) or not isinstance(required, list):
            raise ContractError(f"{self.tool}: {where}: properties is an object, required a list")
        _required_declared(self.tool, where, properties, required)
        additional = schema.get("additionalProperties", False)
        if isinstance(additional, Mapping) and additional:
            if properties:
                if self.strict:
                    raise ContractError(
                        f"{self.tool}: {where} types its additional properties beside named "
                        "ones, which the contract cannot enforce; refused under strict"
                    )
            else:
                value = self.annotation(additional, f"{where}.additionalProperties", depth + 1)
                return dict[str, value]  # type: ignore[valid-type]
        open_ended = additional is not False
        if not properties:
            if "additionalProperties" in schema and additional is False:
                # Explicitly closed and empty: an object with no keys at all.
                self.models += 1
                return create_model(
                    f"{re.sub(r'[^0-9A-Za-z_]', '_', self.tool)}_{self.models}",
                    __config__=ConfigDict(extra="forbid", strict=True),
                )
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


def _required_declared(
    tool: str, where: str, properties: Mapping[str, Any], required: list[Any]
) -> None:
    """A ``required`` name the schema does not declare could never be enforced.

    Raises:
        ContractError: Such a name, or one that is not a string.
    """
    missing = [name for name in required if not isinstance(name, str) or name not in properties]
    if missing:
        raise ContractError(f"{tool}: {where} requires {missing}, which it does not declare")


def _own_parameter(key: str) -> bool:
    """Whether property ``key`` can be a keyword parameter of its own."""
    return key.isidentifier() and not keyword.iskeyword(key) and not key.startswith("_")


@dataclass(frozen=True)
class ToolContract:
    """A tool's call contract: the signature ``@Airlock`` checks.

    A property whose name can be a Python parameter gets a keyword-only parameter; any
    other (``-A``, ``target-org``, a keyword, a leading underscore) travels through
    ``**extra`` under its own name, so every gate and every policy names it as the schema
    does, and :meth:`check_extras` holds it to its type (and refuses a key the schema does
    not declare when it is closed).

    Attributes:
        name: The tool's name.
        signature: Keyword-only parameters, one per property that can be one; optional ones
            default to :data:`ABSENT`; ``**extra`` when other properties exist or the
            schema admits undeclared keys.
        roles: Property name to its ``x-airlock-role`` (or ``x-airlock`` ``role``).
        digest: SHA-256 of the canonical schema, so a cache can key on it.
        extras: The model ``**extra`` is validated against, or None.
        limits: Property name to its ``x-airlock`` limits (``max_bytes``, ``allow_hosts``).
    """

    name: str
    signature: inspect.Signature
    roles: Mapping[str, str]
    digest: str
    extras: type[BaseModel] | None = None
    limits: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)

    def limit_violations(self, arguments: Mapping[str, Any]) -> list[str]:
        """What breaks an ``x-airlock`` limit in ``arguments``, one line each (empty: none).

        Checked on the arguments as sent, before any gate runs.
        """
        problems: list[str] = []
        for name, limits in self.limits.items():
            if name not in arguments:
                continue
            value = arguments[name]
            cap = limits.get("max_bytes")
            if cap is not None:
                size = len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
                if size > cap:
                    problems.append(f"argument {name!r} is {size} bytes; the tool allows {cap}")
            hosts = limits.get("allow_hosts")
            if hosts is not None and not _host_allowed(value, hosts):
                problems.append(f"argument {name!r} is not a URL on a host the tool allows")
        return problems

    @property
    def open_ended(self) -> bool:
        """Whether the schema admits keys it does not declare."""
        return self.extras is not None and self.extras.model_config.get("extra") == "allow"

    @property
    def own_parameters(self) -> frozenset[str]:
        """The properties that are keyword parameters of their own."""
        return frozenset(
            name
            for name, parameter in self.signature.parameters.items()
            if parameter.kind is inspect.Parameter.KEYWORD_ONLY
        )

    def check_extras(self, params: Mapping[str, Any]) -> None:
        """Validate the arguments that arrived through ``**extra``.

        Raises:
            pydantic.ValidationError: A wrong type, a missing required property, or, in a
                closed schema, a key it does not declare.
        """
        if self.extras is None:
            return
        own = self.own_parameters
        self.extras.model_validate({k: v for k, v in params.items() if k not in own})

    def to_wire(self, params: Mapping[str, Any]) -> dict[str, Any]:
        """Keyword arguments back as the call's arguments, as JSON data, without the
        optional ones the call left out."""
        return {name: _plain(value) for name, value in params.items() if value is not ABSENT}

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
        if "$ref" in schema:
            plain = {k: v for k, v in schema.items() if not (k == "type" and v == "object")}
            builder._no_siblings(plain, "$ref", "(root)")
            schema = {**builder.resolve(schema["$ref"], "(root)"), "$defs": schema.get("$defs", {})}
            if schema.get("type", "object") != "object":
                raise ContractError(f"{name}: input schema's $ref is not an object schema")
            builder._known_keywords(schema, "(root)")
        for combinator in ("anyOf", "oneOf", "allOf"):
            if combinator in schema and strict:
                raise ContractError(
                    f"{name}: the input schema's {combinator} cannot be a call signature; "
                    "refused under strict"
                )
        additional = schema.get("additionalProperties", False)
        if isinstance(additional, Mapping) and additional and strict:
            raise ContractError(
                f"{name}: the input schema types its additional properties, which the "
                "contract cannot enforce; refused under strict"
            )
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if not isinstance(properties, Mapping) or not isinstance(required, list):
            raise ContractError(f"{name}: properties must be an object and required an array")
        _required_declared(name, "(root)", properties, required)
        roles: dict[str, str] = {}
        limits: dict[str, Mapping[str, Any]] = {}
        parameters: list[inspect.Parameter] = []
        others: dict[str, Any] = {}
        taken: set[str] = set()
        read_roles: set[int] = set()  # the schema objects whose role was applied (1.3.0)
        for key, sub in properties.items():
            key = str(key)
            annotation = builder.annotation(sub, key)
            role = _property_role(builder, sub, key, read_roles)
            if role is not None:
                roles[key] = role
            extension = sub.get("x-airlock") if isinstance(sub, Mapping) else None
            if isinstance(extension, Mapping):
                found = {k: extension[k] for k in _LIMIT_KEYS if k in extension}
                if found:
                    limits[key] = types.MappingProxyType(found)
            if not _own_parameter(key):
                optional = Union[annotation, None]  # type: ignore[valid-type]  # noqa: UP007
                field_name = _python_name(key, taken)
                spec = Field(..., alias=key) if key in required else Field(None, alias=key)
                others[field_name] = (annotation if key in required else optional, spec)
                continue
            taken.add(key)
            parameters.append(
                inspect.Parameter(
                    key,
                    inspect.Parameter.KEYWORD_ONLY,
                    annotation=annotation,
                    default=inspect.Parameter.empty if key in required else ABSENT,
                )
            )
        _refuse_unread_roles(name, schema, read_roles)
        open_ended = schema.get("additionalProperties", False) is not False
        extras: type[BaseModel] | None = None
        if others or open_ended:
            extra_name = "extra"
            while extra_name in properties:
                extra_name += "_"
            parameters.append(
                inspect.Parameter(extra_name, inspect.Parameter.VAR_KEYWORD, annotation=Any)
            )
            config = ConfigDict(extra="allow" if open_ended else "forbid", strict=True)
            extras = create_model(
                f"{re.sub(r'[^0-9A-Za-z_]', '_', name)}_extras", __config__=config, **others
            )
        canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"), default=str)
        return cls(
            name=name,
            signature=inspect.Signature(parameters),
            roles=types.MappingProxyType(roles),
            digest=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            extras=extras,
            limits=types.MappingProxyType(limits),
        )


def _declared_role(schema: Any) -> str | None:
    """The role ``schema`` itself declares, by ``x-airlock-role`` or ``x-airlock.role``."""
    if not isinstance(schema, Mapping):
        return None
    if "x-airlock-role" in schema:
        return str(schema["x-airlock-role"])
    extension = schema.get("x-airlock")
    if isinstance(extension, Mapping) and "role" in extension:
        return str(extension["role"])
    return None


def _followed(builder: _Builder, schema: Any, where: str) -> list[Any]:
    """``schema`` and each schema its local ``$ref`` chain leads to, in order."""
    chain = [schema]
    seen: set[int] = set()
    while isinstance(schema, Mapping) and "$ref" in schema and id(schema) not in seen:
        seen.add(id(schema))
        schema = builder.resolve(schema["$ref"], where)
        chain.append(schema)
    return chain


def _property_role(builder: _Builder, sub: Any, key: str, read: set[int]) -> str | None:
    """The role of a top-level property (1.3.0): declared on it, on the schema its ``$ref``
    leads to, or on its array ``items`` (and theirs), the first found. Each schema whose role
    is applied is recorded in ``read``."""
    places = _followed(builder, sub, key)
    for node in list(places):
        if isinstance(node, Mapping) and "items" in node:
            places += _followed(builder, node["items"], f"{key}.items")
    role: str | None = None
    for node in places:
        declared = _declared_role(node)
        if declared is None:
            continue
        read.add(id(node))
        if role is None:
            role = declared
        elif declared != role:
            raise ContractError(f"{builder.tool}: {key} gives two different roles")
    return role


def _refuse_unread_roles(tool: str, schema: Any, read: set[int]) -> None:
    """Refuse a role declared where no check reads it (1.3.0): a nested property, an item
    of an item, a union member. Until then it was accepted as a known role and ignored."""
    stack = [schema]
    seen: set[int] = set()
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, Mapping):
            if _declared_role(node) is not None and id(node) not in read:
                raise ContractError(
                    f"{tool}: a role is read only on a top-level property, the schema its "
                    "$ref names or its array items; one declared deeper would not be applied"
                )
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)


def _check_extension(tool: str, where: str, extension: Any, role: Any) -> None:
    """Refuse an ``x-airlock`` object the contract could not enforce as written."""
    if not isinstance(extension, Mapping):
        raise ContractError(f"{tool}: {where} has an x-airlock that is not an object")
    unknown = sorted(set(extension) - _EXTENSION_KEYS)
    if unknown:
        raise ContractError(f"{tool}: {where} has x-airlock keys it does not define: {unknown}")
    if "role" in extension:
        if extension["role"] not in ROLES:
            raise ContractError(f"{tool}: {where} has x-airlock role {extension['role']!r}")
        if role is not None and role != extension["role"]:
            raise ContractError(f"{tool}: {where} gives two different roles")
    cap = extension.get("max_bytes")
    if "max_bytes" in extension and (type(cap) is not int or cap < 1):
        raise ContractError(f"{tool}: {where} x-airlock max_bytes must be a positive integer")
    hosts = extension.get("allow_hosts")
    if "allow_hosts" in extension and (
        not isinstance(hosts, list)
        or not hosts
        or not all(isinstance(h, str) and h.strip(".*") for h in hosts)
    ):
        raise ContractError(f"{tool}: {where} x-airlock allow_hosts must list host names")


def _host_allowed(value: Any, hosts: list[str]) -> bool:
    """Whether ``value`` is an http(s) URL whose host is one of ``hosts``, read as every
    common parser reads it (``_url_host.http_host``: a backslash or user information in
    the authority is refused, since a WHATWG client would connect elsewhere)."""
    if not isinstance(value, str):
        return False
    try:
        host = http_host(value)
    except UnreadableURL:
        return False
    if host is None:
        return False
    for allowed in hosts:
        allowed = allowed.rstrip(".").lower()
        if allowed.startswith("*."):
            if host.endswith(allowed[1:]):
                return True
        elif host == allowed:
            return True
    return False


def _plain(value: Any) -> Any:
    """A value as JSON data: a generated model back to its properties, by alias."""
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json", by_alias=True, exclude_unset=True)
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(v) for v in value]
    return value
