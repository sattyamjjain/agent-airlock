"""A tool's JSON Schema as the signature ``@Airlock`` checks a call against (0.14.0).

A door (``airlock check``, ``airlock serve``, ``airlock hook``) sees a tool only as its
name, its JSON Schema and the arguments of one call. :meth:`ToolContract.from_json_schema`
turns the schema into a keyword-only signature whose annotations carry the schema's
constraints, so ``@Airlock``'s strict validation and ghost-argument step check the call as
they check a Python tool:

- ``type`` (one or a list), ``enum`` and ``const`` (compared as JSON values, so ``1`` is
  not ``true``, with the keywords beside them applied too; at the root, to the arguments
  object as they are sent on, :meth:`ToolContract.admits`), string ``minLength`` /
  ``maxLength`` / ``pattern`` (since 1.3.10 a pattern the contract enforces is also read
  as ECMA-262 reads it, :mod:`._ecma_pattern`, and one it cannot read so is refused,
  whatever ``strict`` says; an in-process framework adapter's contract reads it as
  pydantic does only, as in 1.3.9, a Python tool's schema and an MCP server's alike), numeric
  ``minimum`` / ``maximum`` / ``exclusiveMinimum`` / ``exclusiveMaximum``, array
  ``items`` / ``minItems`` / ``maxItems``, nested objects with ``properties`` /
  ``required`` / ``additionalProperties`` (a generated pydantic model),
  ``anyOf`` / ``oneOf`` (a union), and local ``$ref`` into ``$defs`` / ``definitions``.
  With no ``type``, each of those keywords applies to the JSON kinds it governs, as JSON
  Schema reads it (a ``maximum`` to numbers only), and a value of another kind passes it;
- a nested property that is not required may be left out but not sent as ``null`` unless
  its schema admits ``null``;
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
import math
import re
import types
from collections.abc import Hashable, Mapping
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Annotated, Any, Union

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, create_model

from .._url_host import UnreadableURL, http_host
from ..exceptions import AirlockError
from ..roles import ROLES
from ._ecma_pattern import PatternUnreadable, ecma_pattern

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

#: Keywords that constrain one JSON kind; with no ``type`` beside them they apply to that
#: kind's values and every other kind passes them (``_Builder._untyped``).
_KIND_KEYWORDS = frozenset(
    {
        "minLength",
        "maxLength",
        "pattern",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "items",
        "minItems",
        "maxItems",
        "required",
        "additionalProperties",
    }
)
#: The JSON kinds a schema with no ``type`` admits (``number`` takes integers too).
_EVERY_KIND = ("number", "string", "array", "object", "boolean", "null")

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
    #: Read a ``pattern`` as ECMA-262 does too (1.3.10); False reads it as pydantic does
    #: only, as 1.3.9 did (an in-process adapter's contract).
    ecma_patterns: bool = True

    def annotation(self, schema: Any, where: str, depth: int = 0) -> Any:  # noqa: PLR0911 - one return per JSON Schema shape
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
        if "const" in schema or "enum" in schema:
            return self._listed(schema, where, depth)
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
        if _KIND_KEYWORDS & schema.keys():
            return self._untyped(schema, where, depth)
        return Any

    def _untyped(self, schema: Mapping[str, Any], where: str, depth: int) -> Any:
        """A schema with kind keywords and no ``type``: any JSON value, each kind held to
        the keywords that govern it (a ``maximum`` to a number, a ``maxLength`` to a
        string), as JSON Schema reads them."""
        return Union[  # noqa: UP007 - built from a runtime tuple
            tuple(self._typed(schema, kind, where, depth) for kind in _EVERY_KIND)
        ]

    def _listed(self, schema: Mapping[str, Any], where: str, depth: int) -> Any:
        """``const`` and ``enum``: the value must equal a listed one as JSON values are equal
        (:func:`_json_equal`), and the keywords beside them (``type``, bounds, lengths,
        ``pattern``, ...) apply too.

        Raises:
            ContractError: An ``enum`` that is not a non-empty array.
        """
        listed = _Listed.of(self.tool, where, schema)
        rest = {k: v for k, v in schema.items() if k not in ("const", "enum")}
        base = self.annotation(rest, where, depth) if rest else Any
        return Annotated[base, AfterValidator(listed.admit)]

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
            return self._string(schema, where)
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

    def _string(self, schema: Mapping[str, Any], where: str) -> Any:
        """A string, held to ``minLength`` / ``maxLength`` and to ``pattern`` read as
        ECMA-262 reads it (1.3.10, :mod:`._ecma_pattern`), beside pydantic's own reading.

        Raises:
            ContractError: A pattern with a construct the check cannot read as ECMA-262
                does, whatever ``strict`` says: dropped, it would admit any string.
        """
        pattern = self._bound(schema, "pattern", (str,))
        bounds = {
            "min_length": self._bound(schema, "minLength", (int,)),
            "max_length": self._bound(schema, "maxLength", (int,)),
            "pattern": pattern,
        }
        bounds = {k: v for k, v in bounds.items() if v is not None}
        base = Annotated[str, StringConstraints(**bounds)] if bounds else str
        if pattern is None or not self.ecma_patterns:
            return base
        try:
            checker = ecma_pattern(pattern)
        except PatternUnreadable as exc:
            shown = pattern if len(pattern) <= 80 else pattern[:77] + "..."
            raise ContractError(
                f"{self.tool}: {where} has a pattern ({shown!r}) with {exc.construct}, which "
                "the contract cannot check as JSON Schema (ECMA-262) reads it; refused"
            ) from None
        return Annotated[base, AfterValidator(checker.admit)]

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
            # A property that is not required may be left out (its default, never validated
            # and never dumped: ``_plain`` dumps only what was set), but a ``null`` sent for
            # it is held to its schema like any other value.
            default = ... if key in required else None
            fields[name] = (annotation, Field(default, alias=key))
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
        listed: The root's ``const`` / ``enum``, which the whole arguments object must match
            (:meth:`admits`), or None.
    """

    name: str
    signature: inspect.Signature
    roles: Mapping[str, str]
    digest: str
    extras: type[BaseModel] | None = None
    limits: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    listed: _Listed | None = None

    def admits(self, arguments: Mapping[str, Any]) -> bool:
        """Whether ``arguments`` (as they are sent on: :meth:`to_wire`) match the root's
        ``const`` / ``enum``; True when the schema lists none."""
        return self.listed is None or self.listed.holds(arguments)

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
                try:
                    size = len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
                except UnicodeEncodeError:  # a lone surrogate: no reader reads it one way
                    problems.append(f"argument {name!r} holds text that is not valid Unicode")
                    continue
                except (TypeError, ValueError, RecursionError):
                    problems.append(f"argument {name!r} cannot be written as JSON")
                    continue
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
        return cls._built(name, schema, strict=strict, ecma_patterns=True)

    @classmethod
    def _built(
        cls,
        name: str,
        schema: Mapping[str, Any] | None,
        *,
        strict: bool,
        ecma_patterns: bool,
    ) -> ToolContract:
        """:meth:`from_json_schema`, with ``ecma_patterns=False`` reading a ``pattern`` as
        pydantic does only (1.3.10; private until a minor release)."""
        if not isinstance(name, str) or not name:
            raise ContractError("a tool contract needs the tool's name")
        schema = schema if schema is not None else {"type": "object", "properties": {}}
        if not isinstance(schema, Mapping):
            raise ContractError(f"{name}: input schema is not an object")
        if schema.get("type", "object") != "object":
            raise ContractError(f"{name}: input schema's type is not object")
        builder = _Builder(tool=name, root=schema, strict=strict, ecma_patterns=ecma_patterns)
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
        listed = (
            _Listed.of(name, "(root)", schema) if "const" in schema or "enum" in schema else None
        )
        roles: dict[str, str] = {}
        limits: dict[str, Mapping[str, Any]] = {}
        parameters: list[inspect.Parameter] = []
        others: dict[str, Any] = {}
        taken: set[str] = set()
        roles.update(_schema_roles(builder, schema))
        for key, sub in properties.items():
            key = str(key)
            annotation = builder.annotation(sub, key)
            extension = sub.get("x-airlock") if isinstance(sub, Mapping) else None
            if isinstance(extension, Mapping):
                found = {k: extension[k] for k in _LIMIT_KEYS if k in extension}
                if found:
                    limits[key] = types.MappingProxyType(found)
            if not _own_parameter(key):
                # Left out, an optional one takes a default that is never validated; a
                # ``null`` sent for it is held to its schema, as for a parameter of its own.
                field_name = _python_name(key, taken)
                spec = Field(..., alias=key) if key in required else Field(None, alias=key)
                others[field_name] = (annotation, spec)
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
            listed=listed,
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


#: (1.3.0) Where a schema holds the schema of the same value (its role is that value's),
#: of another value (a nested property: a role there is read by no check), or of none.
_SAME_VALUE = ("items", "prefixItems", "anyOf", "oneOf", "allOf")
_OTHER_VALUE_MAPS = (
    "properties",
    "patternProperties",
    "dependentSchemas",
    "dependencies",
    "$defs",
    "definitions",
)
#: Keys whose value is data, never a schema: a role written there is no role.
_NOT_SCHEMAS = ("examples", "default", "const", "enum")
_OTHER_VALUE = (
    "additionalProperties",
    "unevaluatedProperties",
    "propertyNames",
    "contains",
    "additionalItems",
    "unevaluatedItems",
    "not",
    "if",
    "then",
    "else",
)


def schema_roles(tool: str, schema: Mapping[str, Any]) -> dict[str, str]:
    """The role each top-level property of a JSON Schema declares (``x-airlock-role``),
    read as a door contract reads it (1.3.0, :func:`_schema_roles`): the adapters that
    build a tool's signature from its schema (the Claude Agent SDK's ``input_schema``,
    LangGraph's ``tool_call_schema``) apply these too.

    Raises:
        ContractError: A property is given two roles, a ``path_segment`` role sits where no
            check reads it, or a ``$ref`` cannot be resolved.
    """
    return _schema_roles(_Builder(tool, schema, strict=False), schema)


def _schema_roles(builder: _Builder, schema: Mapping[str, Any]) -> dict[str, str]:
    """Each top-level property's role (1.3.0), read at every schema position the property's
    value reaches: the property, the schema its ``$ref`` names, its ``items`` /
    ``prefixItems`` and its ``anyOf`` / ``oneOf`` / ``allOf`` members, through further
    ``$ref``s. A position is a node together with the property it belongs to, so a
    ``$defs`` entry used at the top level and again in a nested property is read at both.
    A ``path_segment`` role reached where no check reads it (a nested property, a property
    of an item) is refused: it would let the value through unchecked. Any other role there
    is left alone, as before 1.3.0; ``examples``, ``default``, ``const`` and ``enum`` are
    values, never read for roles.

    Raises:
        ContractError: A property is given two different roles, or a ``path_segment`` role
            sits where no check reads it.
    """
    roles: dict[str, str] = {}
    seen: set[tuple[int, str | None]] = set()
    stack: list[tuple[Any, str | None, str]] = []
    properties = schema.get("properties", {})
    if isinstance(properties, Mapping):
        stack += [(sub, str(key), str(key)) for key, sub in properties.items()]
    # every other place at the root holds no top-level property's value: a role there is
    # one no check reads (root `allOf` members, `patternProperties`, `dependencies`)
    for key in (*_SAME_VALUE, *_OTHER_VALUE):
        child = schema.get(key)
        stack += [(c, None, "(root)") for c in (child if isinstance(child, list) else [child])]
    for key in _OTHER_VALUE_MAPS:
        mapping = schema.get(key)
        if (
            key != "properties"
            and key not in ("$defs", "definitions")
            and isinstance(mapping, Mapping)
        ):
            stack += [(c, None, f"(root).{k}") for k, c in mapping.items()]
    while stack:
        node, owner, where = stack.pop()
        if not isinstance(node, Mapping) or (id(node), owner) in seen:
            continue
        seen.add((id(node), owner))
        role = _declared_role(node)
        if role is not None and owner is not None:
            if roles.setdefault(owner, role) != role:
                raise ContractError(f"{builder.tool}: {owner} gives two different roles")
        elif role == "path_segment":
            raise ContractError(
                f"{builder.tool}: {where} has a path_segment role no check reads; a role is "
                "read on a top-level property, its $ref, its items and its anyOf / oneOf / "
                "allOf members"
            )
        for ref_key in ("$ref", "$dynamicRef", "$recursiveRef"):
            ref = node.get(ref_key)
            if isinstance(ref, str) and ref.startswith("#/"):
                stack.append((builder.resolve(ref, where), owner, where))
        for key in _SAME_VALUE:
            child = node.get(key)
            stack += [(c, owner, where) for c in (child if isinstance(child, list) else [child])]
        for key in _OTHER_VALUE_MAPS:
            mapping = node.get(key)
            if isinstance(mapping, Mapping) and key not in ("$defs", "definitions"):
                stack += [(c, None, f"{where}.{k}") for k, c in mapping.items()]
        stack += [(node.get(key), None, where) for key in _OTHER_VALUE]
    reached = {node_id for node_id, owner in seen if owner is not None}
    _refuse_unreached_segments(builder, schema, reached)
    return roles


def _refuse_unreached_segments(
    builder: _Builder, schema: Mapping[str, Any], reached: set[int]
) -> None:
    """Refuse a ``path_segment`` role on any schema object in ``schema`` that no
    top-level property's value reached (1.3.0): a place the walk does not model (an
    unknown keyword, a ``$dynamicRef`` to an anchor, a ``$defs`` entry nothing names) would
    otherwise drop the role silently. Values under ``examples``, ``default``, ``const`` and
    ``enum`` are data, and a ``properties`` map's own keys are names, never read for roles.

    Raises:
        ContractError: Such a role.
    """
    stack: list[tuple[Any, bool]] = [(schema, True)]
    seen: set[int] = set()
    while stack:
        node, is_schema = stack.pop()
        if isinstance(node, list):
            stack += [(item, is_schema) for item in node]
            continue
        if not isinstance(node, Mapping) or id(node) in seen:
            continue
        seen.add(id(node))
        if is_schema and id(node) not in reached and _declared_role(node) == "path_segment":
            raise ContractError(
                f"{builder.tool}: a path_segment role sits where no check reads it; a role is "
                "read on a top-level property, its $ref, its items and its anyOf / oneOf / "
                "allOf members"
            )
        for key, value in node.items():
            if key in _NOT_SCHEMAS or key in ("x-airlock",):
                continue
            if key in _OTHER_VALUE_MAPS and isinstance(value, Mapping):
                stack += [(child, True) for child in value.values()]
            else:
                stack.append((value, True))


def _json_equal(left: Any, right: Any) -> bool:
    """Whether two JSON values are equal as JSON Schema compares them: a boolean equals only
    a boolean (Python's ``True == 1`` does not count), numbers by value (``1`` and
    ``1.0``), and arrays and objects member by member."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    if isinstance(left, int | float) and isinstance(right, int | float):
        return left == right
    if isinstance(left, str) or isinstance(right, str):
        return isinstance(left, str) and isinstance(right, str) and left == right
    if left is None or right is None:
        return left is None and right is None
    if isinstance(left, Mapping) and isinstance(right, Mapping):
        return left.keys() == right.keys() and all(
            _json_equal(left[key], right[key]) for key in left
        )
    if isinstance(left, list | tuple) and isinstance(right, list | tuple):
        return len(left) == len(right) and all(map(_json_equal, left, right))
    return False


def _json_key(value: Any) -> Hashable:
    """A hashable key for ``value`` that equals another value's exactly when
    :func:`_json_equal` holds between them, so a value is looked up among listed ones in
    one step: kinds are tagged (``true`` is not ``1``), numbers are exact (``1`` is ``1.0``,
    ``2**53 + 1`` is not ``2.0**53``), arrays are tuples and objects frozen sets of their
    members. A value :func:`_json_equal` finds equal to nothing (``NaN``, a ``Decimal``)
    gets a key of its own."""
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int | float):
        if isinstance(value, float) and not math.isfinite(value):
            return ("number", value) if not math.isnan(value) else object()
        return ("number", Fraction(value) if isinstance(value, float) else int(value))
    if isinstance(value, str):
        return ("string", value)
    if value is None:
        return ("null",)
    if isinstance(value, Mapping):
        return ("object", frozenset((key, _json_key(item)) for key, item in value.items()))
    if isinstance(value, list | tuple):
        return ("array", tuple(_json_key(item) for item in value))
    return object()


@dataclass(frozen=True)
class _Listed:
    """A schema's ``const`` and ``enum``: a value must equal one value of each (as JSON
    values are equal, :func:`_json_equal`), looked up by :func:`_json_key`, so checking an
    array of n values against n listed ones takes linear time."""

    choices: tuple[frozenset[Hashable], ...]

    @classmethod
    def of(cls, tool: str, where: str, schema: Mapping[str, Any]) -> _Listed:
        """The ``const`` / ``enum`` of ``schema``.

        Raises:
            ContractError: An ``enum`` that is not a non-empty array.
        """
        choices: list[frozenset[Hashable]] = []
        if "const" in schema:
            choices.append(frozenset({_json_key(schema["const"])}))
        if "enum" in schema:
            values = schema["enum"]
            if not isinstance(values, list) or not values:
                raise ContractError(f"{tool}: {where}.enum must be a non-empty array")
            choices.append(frozenset(_json_key(item) for item in values))
        return cls(tuple(choices))

    def holds(self, value: Any) -> bool:
        """Whether ``value`` (JSON data) equals a listed value of each list."""
        key = _json_key(value)
        return all(key in listed for listed in self.choices)

    def admit(self, value: Any) -> Any:
        """The validator: ``value`` read as the JSON it is sent on as (a generated model
        as its members, :func:`_plain`).

        Raises:
            ValueError: It is not a listed value.
        """
        if not self.holds(_plain(value)):
            raise ValueError("the value is not one the schema lists")
        return value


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
