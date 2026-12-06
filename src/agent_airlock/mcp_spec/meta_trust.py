"""MCP 2026-07-28 ``_meta`` trust-boundary guard — treat ``_meta`` as untrusted input.

The MCP 2026-07-28 final spec makes every request **self-describing**: the client's
protocol version, client info, and capabilities now travel in a ``_meta`` object on
each call, so any stateless server instance can answer any request. Those fields are
**unsigned**. A server that keys an authorization or routing decision off them is
trusting attacker-controlled data. Akamai's 2026-06-25 review ("The New MCP
Specification: What Security Teams Must Prepare For",
https://www.akamai.com/blog/security-research/new-mcp-specification-security-teams-must-prepare)
put it plainly:

    "Because these fields lack cryptographic signing, if a server thoughtlessly
    trusts this metadata for routing or authorization decisions, a single malicious
    request can instantly lead to privilege escalation or cross-tenant data access."

This module provides the single contract check that closes that class, built **only**
on stdlib mapping traversal (no new detection engine, Pydantic-only core). It is a
**trust-boundary reading of the 2026-07-28 spec — not a SEP id and not a CVE.**

* :func:`validate_meta_trust` — deny-by-default. With a :class:`MetaPin` (the
  server-side, out-of-band declaration of the identity / protocol version /
  capabilities the caller is ENTITLED to — an OAuth claim, an mTLS identity, a
  deployment config), any ``_meta`` value that DISAGREES with the pin fails closed.
  With no pin, any ``_meta`` key that asserts a capability / role / scope / permission
  that would BROADEN what the call may do is refused (the operator opts into a
  narrower set). Type + shape discipline runs regardless: ``_meta`` must be a mapping,
  identity/role values must be scalar, keys that collide under case / unicode
  normalisation are refused (a confused-deputy vector), and total ``_meta`` size is
  capped.

  On any violation it raises :class:`MetaTrustError`, which carries a structured
  ``audit_event`` mapping in the same shape
  :class:`~agent_airlock.mcp_spec.header_integrity.HeaderBodyMismatchError` uses
  (``event`` / ``reason`` / the specific keys involved).

  Every copy is checked. ``_meta`` (and the ``meta`` alias) is read at the top level and
  under ``params`` (``params._meta`` is the spec's location); each copy that is not
  ``None`` must pass on its own, and copies that disagree are refused
  (``meta_conflicting_copies``). Until 0.10.28 the first copy found won, so a decoy
  top-level ``_meta`` (``{}`` or ``None``) hid an escalating ``params._meta``.

References:
    - MCP 2026-07-28 specification (final) — ``_meta`` on every request.
    - Akamai (2026-06-25): client-controlled metadata manipulation.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .._nesting import MAX_ENCODE_DEPTH, nesting_exceeds

__all__ = [
    "DEFAULT_ESCALATION_TOKENS",
    "DEFAULT_MAX_META_BYTES",
    "MCP_META_PREFIX",
    "RESERVED_PREFIX_RE",
    "MetaPin",
    "MetaTrustConfig",
    "MetaTrustError",
    "validate_meta_trust",
]

#: Word-tokens in a ``_meta`` key that mark it as identity / privilege-shaped —
#: asserting one is an authorization-broadening claim the server did not grant.
#: The operator can narrow this via :class:`MetaTrustConfig`.
DEFAULT_ESCALATION_TOKENS: frozenset[str] = frozenset(
    {
        "capability",
        "capabilities",
        "role",
        "roles",
        "scope",
        "scopes",
        "permission",
        "permissions",
        "admin",
        "tenant",
        "privilege",
        "privileges",
        "grant",
        "grants",
        "entitlement",
        "entitlements",
        "acl",
        "elevated",
        "sudo",
        "superuser",
    }
)

#: Tokens whose value is legitimately structured (a capabilities object / list) and
#: is validated by set-subset against the pin rather than by scalar discipline.
_CAPABILITY_TOKENS: frozenset[str] = frozenset({"capability", "capabilities"})

#: Default cap on the serialized size of a ``_meta`` block (bytes). Generous enough
#: that ordinary metadata (traceparent, progressToken, small annotations) passes.
DEFAULT_MAX_META_BYTES = 16384

#: Canonical MCP ``_meta`` key prefix. On the 2026-07-28 wire the reserved fields
#: arrive **namespaced** — ``io.modelcontextprotocol/protocolVersion`` (required on
#: every client request), ``io.modelcontextprotocol/clientInfo``,
#: ``io.modelcontextprotocol/clientCapabilities`` (required),
#: ``io.modelcontextprotocol/logLevel``, ``io.modelcontextprotocol/subscriptionId`` —
#: not as bare keys. A guard that only reads bare keys is a no-op on conformant traffic.
MCP_META_PREFIX = "io.modelcontextprotocol/"

#: The spec's ``_meta`` reservation rule (2026-07-28 ``basic/index``): "Any prefix
#: where the second label is ``modelcontextprotocol`` or ``mcp`` is reserved." So
#: ``io.modelcontextprotocol/``, ``dev.mcp/``, ``org.modelcontextprotocol.api/`` and
#: ``com.mcp.tools/`` all MATCH, but ``com.example.mcp/`` does NOT (``mcp`` is the
#: third label there, not the second).
RESERVED_PREFIX_RE = re.compile(
    r"^[A-Za-z0-9-]+\.(modelcontextprotocol|mcp)(\.[A-Za-z0-9.-]+)?/",
    re.IGNORECASE,
)

_SCALAR_TYPES = (str, int, float, bool, type(None))
_CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


@dataclass(frozen=True)
class MetaPin:
    """Server-side declaration of what a caller is ENTITLED to (established out of band).

    A pin is the authoritative record — an OAuth claim, an mTLS identity, deployment
    config — that ``_meta`` is checked *against*. Any field the pin sets that ``_meta``
    contradicts is a fail-closed denial. Fields left ``None`` are not pinned (``_meta``
    may carry them, but they are still subject to the no-pin escalation sweep unless a
    matching ``fields`` entry whitelists them).

    Attributes:
        protocol_version: The protocol version the caller may declare.
        client_name: The client name the caller may declare (``clientInfo.name``).
        client_version: The client version the caller may declare.
        capabilities: The entitled capability set. A ``_meta`` capability outside this
            set is an escalation and is denied.
        fields: Arbitrary ``_meta`` key → expected value. A present-but-different value
            is a denial; an entry here also whitelists that key from the escalation sweep.
    """

    protocol_version: str | None = None
    client_name: str | None = None
    client_version: str | None = None
    capabilities: frozenset[str] | None = None
    fields: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class MetaTrustConfig:
    """Tunables for :func:`validate_meta_trust` (deny-by-default; operator narrows).

    Raises:
        TypeError: ``escalation_tokens`` or ``meta_keys`` is a bare ``str`` (it would be
            read as its characters, so ``_meta`` would never be found).
    """

    escalation_tokens: frozenset[str] = DEFAULT_ESCALATION_TOKENS
    max_meta_bytes: int = DEFAULT_MAX_META_BYTES
    #: Keys under which the ``_meta`` block may live (top level or under ``params``).
    meta_keys: tuple[str, ...] = ("_meta", "meta")

    def __post_init__(self) -> None:
        for name in ("escalation_tokens", "meta_keys"):
            value = getattr(self, name)
            if isinstance(value, (str, bytes)):
                raise TypeError(
                    f"MetaTrustConfig.{name} must be a collection of str, not a bare "
                    f"{type(value).__name__}: {value!r}"
                )


class MetaTrustError(ValueError):
    """Raised when ``_meta`` is untrustworthy for an authorization / routing decision.

    Carries a structured, machine-readable :attr:`audit_event` in the same shape
    :class:`~agent_airlock.mcp_spec.header_integrity.HeaderBodyMismatchError` uses, so
    the ``@Airlock`` seam can log a record of the rejected request.
    """

    def __init__(self, message: str, audit_event: Mapping[str, Any]) -> None:
        super().__init__(message)
        #: Structured, machine-readable description of the rejection.
        self.audit_event: dict[str, Any] = dict(audit_event)


def _reject(reason: str, message: str, **specifics: Any) -> MetaTrustError:
    """Build the structured-audit-carrying rejection error (mirrors HeaderBodyMismatchError)."""
    audit_event: dict[str, Any] = {"event": "mcp.meta_trust.reject", "reason": reason}
    audit_event.update(specifics)
    return MetaTrustError(message, audit_event)


def _extract_meta_copies(
    request: Mapping[str, Any], meta_keys: tuple[str, ...]
) -> list[tuple[str, Any]]:
    """Every ``_meta`` copy, as ``(location, value)``, at the top level and under ``params``.

    A copy whose value is ``None`` is absent and is left out. A decoy (an empty mapping, or
    ``None``) at one location therefore never hides a copy at another: every copy is
    returned and checked.
    """
    containers: list[tuple[str, Mapping[str, Any]]] = [("", request)]
    params = request.get("params")
    if isinstance(params, Mapping):
        containers.append(("params.", params))
    copies: list[tuple[str, Any]] = []
    for prefix, container in containers:
        for key in meta_keys:
            if key in container and container[key] is not None:
                copies.append((f"{prefix}{key}", container[key]))
    return copies


def _copies_agree(first: Any, other: Any) -> bool:
    """Whether two ``_meta`` copies are equal (a comparison that raises is a disagreement)."""
    try:
        return bool(first == other)
    except Exception:  # noqa: BLE001 - an uncomparable copy is a disagreement
        return False


def _key_tokens(key: str) -> set[str]:
    """Split a ``_meta`` key into casefolded word tokens (camelCase + separators)."""
    tokens: set[str] = set()
    for part in re.split(r"[^0-9A-Za-z]+", key):
        for match in _CAMEL_RE.findall(part):
            tokens.add(match.casefold())
    return tokens


def _normalized_key(key: str) -> str:
    """NFKC + casefold — the form two keys collide on in a confused-deputy attack."""
    return unicodedata.normalize("NFKC", key).casefold()


def _is_scalar(value: Any) -> bool:
    return isinstance(value, _SCALAR_TYPES)


def _is_scalar_or_flat_scalar_list(value: Any) -> bool:
    if _is_scalar(value):
        return True
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return all(_is_scalar(item) for item in value)
    return False


def _is_broadening(value: Any) -> bool:
    """Whether an asserted value actually widens privilege (non-empty / truthy)."""
    return bool(value)


def _meta_capabilities(value: Any) -> set[str]:
    """Normalize a ``_meta`` capabilities value to the set of asserted capability names."""
    if isinstance(value, Mapping):
        return {str(k) for k, v in value.items() if v}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return {str(item) for item in value}
    if value:
        return {str(value)}
    return set()


def _check_size(meta: Mapping[str, Any], config: MetaTrustConfig) -> None:
    if nesting_exceeds(meta):
        # Explicit since 0.12.1: from Python 3.14 the encoder no longer raises at this depth.
        raise _reject(
            "meta_unserializable",
            f"_meta nests more than {MAX_ENCODE_DEPTH} levels — refusing untrusted shape",
        )
    try:
        size = len(json.dumps(meta, default=str).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        # Unserializable content is itself a shape violation → fail closed. That includes
        # nesting too deep for the encoder: until 0.10.28 its RecursionError escaped.
        raise _reject(
            "meta_unserializable",
            "_meta could not be serialized for size accounting — refusing untrusted shape",
        ) from None
    if size > config.max_meta_bytes:
        raise _reject(
            "meta_too_large",
            f"_meta is {size} bytes, over the {config.max_meta_bytes}-byte cap",
            size_bytes=size,
            limit_bytes=config.max_meta_bytes,
        )


def _check_duplicate_keys(meta: Mapping[str, Any]) -> None:
    """Refuse ``_meta`` whose keys collide — two ways, both confused-deputy vectors.

    1. **Case / unicode normalization** (NFKC + casefold): ``Role`` vs ``role``,
       fullwidth ``ｒｏｌｅ`` vs ``role``.
    2. **Reserved-prefix shadowing**: a bare ``protocolVersion`` alongside the
       conformant ``io.modelcontextprotocol/protocolVersion`` (or two reserved
       prefixes, e.g. ``com.mcp.tools/protocolVersion``) resolve to the same
       reserved short name but differ literally. NFKC + casefold alone does **not**
       catch this — those keys normalize to *different* strings (see
       :func:`_normalized_key`, which lower-cases and NFKC-folds but keeps the
       prefix), so it needs its own pass. ``com.example.mcp/`` is not reserved, so
       it never shadows a bare key.
    """
    seen: dict[str, str] = {}
    for key in meta:
        norm = _normalized_key(str(key))
        if norm in seen and seen[norm] != str(key):
            raise _reject(
                "meta_ambiguous_key",
                f"_meta keys {seen[norm]!r} and {key!r} collide under case/unicode "
                "normalization — a confused-deputy vector",
                key=str(key),
                collides_with=seen[norm],
                normalized_key=norm,
            )
        seen[norm] = str(key)

    # Reserved-prefix shadowing — a separate namespace from NFKC. A reserved-prefixed
    # key claims its post-slash short name; a bare key claims itself. A collision
    # therefore means a bare key and a reserved key (or two reserved keys) resolve to
    # the same reserved short name while differing literally.
    claimed: dict[str, str] = {}
    for key in meta:
        literal = str(key)
        short = _reserved_short_name(literal)
        name = short if short is not None else literal
        if name in claimed and claimed[name] != literal:
            raise _reject(
                "meta_reserved_key_shadowed",
                f"_meta keys {claimed[name]!r} and {literal!r} both resolve to the "
                f"reserved short name {name!r} but differ literally — a shadowed-pin vector",
                key=literal,
                collides_with=claimed[name],
            )
        claimed[name] = literal


def _check_pin(meta: Mapping[str, Any], pinned: MetaPin) -> None:
    """Deny any ``_meta`` value that disagrees with the entitled pin (fail-closed)."""
    checks: list[tuple[str, str | None, Any]] = [
        (
            "protocolVersion",
            pinned.protocol_version,
            _first(meta, "protocolVersion", "protocol_version"),
        ),
        ("clientInfo.name", pinned.client_name, _client_field(meta, "name", "client_name")),
        (
            "clientInfo.version",
            pinned.client_version,
            _client_field(meta, "version", "client_version"),
        ),
    ]
    for field_name, pin_value, meta_value in checks:
        if pin_value is not None and meta_value is not None and meta_value != pin_value:
            raise _reject(
                "meta_pin_disagreement",
                f"_meta {field_name}={meta_value!r} disagrees with the pinned {pin_value!r}",
                field=field_name,
                meta_value=meta_value,
                pin_value=pin_value,
            )
    if pinned.capabilities is not None:
        asserted = _collect_capabilities(meta)
        extra = asserted - pinned.capabilities
        if extra:
            raise _reject(
                "meta_capability_escalation",
                f"_meta asserts capabilities {sorted(extra)!r} outside the entitled set",
                offending_capabilities=sorted(extra),
                entitled=sorted(pinned.capabilities),
            )
    for key, expected in pinned.fields.items():
        if key in meta and meta[key] != expected:
            raise _reject(
                "meta_pin_disagreement",
                f"_meta {key!r}={meta[key]!r} disagrees with the pinned {expected!r}",
                field=key,
                meta_value=meta[key],
                pin_value=expected,
            )


def _collect_capabilities(meta: Mapping[str, Any]) -> set[str]:
    caps: set[str] = set()
    for key, value in meta.items():
        if _key_tokens(str(key)) & _CAPABILITY_TOKENS:
            caps |= _meta_capabilities(value)
    # Fold in the conformant 2026-07-28 wire field explicitly, regardless of how it
    # tokenizes: io.modelcontextprotocol/clientCapabilities (and the bare/aliased
    # forms) are resolved by preference so a namespaced capability set is checked
    # against the pin, not silently ignored.
    for name in ("clientCapabilities", "capabilities"):
        value = _resolve_meta(meta, name)
        if value is not None:
            caps |= _meta_capabilities(value)
    return caps


def _reserved_short_name(key: str) -> str | None:
    """Return the post-slash segment of ``key`` when it uses a reserved MCP prefix.

    ``io.modelcontextprotocol/protocolVersion`` -> ``protocolVersion``;
    ``com.mcp.tools/protocolVersion`` -> ``protocolVersion``;
    ``com.example.mcp/protocolVersion`` (NOT reserved) -> ``None``.
    """
    match = RESERVED_PREFIX_RE.match(key)
    if match is None:
        return None
    return key[match.end() :]


def _resolve_meta(meta: Mapping[str, Any], name: str) -> Any:
    """Resolve a logical ``_meta`` field to its value, preferring conformant forms.

    Preference order — so a conformant 2026-07-28 request wins over a spoofed bare
    key: the canonical ``io.modelcontextprotocol/<name>`` form first, then any other
    reserved-prefix key whose post-slash segment equals ``name``, then the bare
    ``name``. Returns ``None`` when no form is present.
    """
    namespaced = MCP_META_PREFIX + name
    if namespaced in meta:
        return meta[namespaced]
    for key in meta:
        if _reserved_short_name(str(key)) == name:
            return meta[key]
    if name in meta:
        return meta[name]
    return None


def _first(meta: Mapping[str, Any], *keys: str) -> Any:
    for name in keys:
        value = _resolve_meta(meta, name)
        if value is not None:
            return value
    return None


def _client_field(meta: Mapping[str, Any], nested: str, flat: str) -> Any:
    info = _resolve_meta(meta, "clientInfo")
    if isinstance(info, Mapping) and nested in info:
        return info[nested]
    return _resolve_meta(meta, flat)


def _sweep_escalation(
    meta: Mapping[str, Any], pinned: MetaPin | None, config: MetaTrustConfig
) -> None:
    """Refuse an identity / privilege-shaped key the caller is not entitled to assert."""
    for key, value in meta.items():
        tokens = _key_tokens(str(key))
        is_capability = bool(tokens & _CAPABILITY_TOKENS)
        is_escalation = bool(tokens & config.escalation_tokens) or str(key).casefold() in (
            config.escalation_tokens
        )
        if not is_escalation:
            continue
        # (c) Non-capability identity/role values must be scalar (a structured value at
        #     a role/tenant position is a classic confused-deputy vector).
        if not is_capability and not _is_scalar_or_flat_scalar_list(value):
            raise _reject(
                "meta_nonscalar_identity",
                f"_meta {key!r} is an identity/role field with a non-scalar value "
                f"{type(value).__name__} — refusing",
                field=str(key),
                value_type=type(value).__name__,
            )
        if not _is_broadening(value):
            continue
        if pinned is None:
            # (b) deny-by-default: the client asserts privilege the server cannot verify.
            raise _reject(
                "meta_capability_escalation" if is_capability else "meta_role_escalation",
                f"_meta {key!r} asserts a capability/role the server did not grant "
                "(no pin supplied) — refusing to trust client-controlled metadata",
                field=str(key),
                asserted=value if _is_scalar(value) else sorted(_meta_capabilities(value)),
            )
        # Pin supplied: capabilities are validated by subset in _check_pin; a pinned
        # ``fields`` entry whitelists its key. Any other broadening escalation key the
        # pin does not address is still an ungranted assertion → deny.
        if is_capability or str(key) in pinned.fields:
            continue
        raise _reject(
            "meta_role_escalation",
            f"_meta {key!r} asserts a role/scope the pin does not grant — refusing",
            field=str(key),
            asserted=value,
        )


def _check_copy(meta: Mapping[str, Any], pinned: MetaPin | None, config: MetaTrustConfig) -> None:
    """Every check one ``_meta`` copy must pass on its own."""
    # Type + shape discipline (runs regardless of pin).
    _check_size(meta, config)
    _check_duplicate_keys(meta)
    # Identity / privilege-shaped key sweep.
    _sweep_escalation(meta, pinned, config)
    if pinned is not None:
        _check_pin(meta, pinned)


def validate_meta_trust(
    request: Mapping[str, Any],
    *,
    pinned: MetaPin | None = None,
    config: MetaTrustConfig | None = None,
) -> None:
    """Reject a request whose ``_meta`` block cannot be trusted for authorization/routing.

    Reserved fields are resolved in both their bare and ``io.modelcontextprotocol/``
    namespaced forms (the 2026-07-28 wire shape), preferring the namespaced form, so a
    pin fires on conformant traffic; a bare key shadowing a namespaced one fails closed.

    Every ``_meta`` copy is checked: each one at the top level and under ``params`` (keys
    from ``config.meta_keys``) must pass on its own, and copies that disagree are refused,
    so a decoy at one location cannot hide another copy.

    Args:
        request: The request / tool-call mapping. ``_meta`` is looked for at the top
            level and under ``params`` (keys from ``config.meta_keys``).
        pinned: The server-side entitlement declaration to check ``_meta`` against. When
            supplied, any disagreeing ``_meta`` value fails closed. When omitted, any
            ``_meta`` key asserting a capability/role/scope/permission that would broaden
            the call is refused (deny-by-default).
        config: Tunables (escalation token set, size cap, ``_meta`` lookup keys).

    Raises:
        MetaTrustError: On any trust-boundary violation, including a request that is not
            a mapping (``meta_request_unreadable``) and ``_meta`` copies that disagree
            (``meta_conflicting_copies``). The error carries a structured
            ``audit_event`` mapping (``event`` / ``reason`` / the specific keys involved).
    """
    config = config or MetaTrustConfig()
    if not isinstance(request, Mapping):
        raise _reject(
            "meta_request_unreadable",
            f"request is a {type(request).__name__}, not a mapping — refusing rather than "
            "skipping its _meta",
            request_type=type(request).__name__,
        )
    copies = _extract_meta_copies(request, config.meta_keys)
    for location, meta in copies:
        if not isinstance(meta, Mapping):
            raise _reject(
                "meta_not_mapping",
                f"{location} must be a mapping, got {type(meta).__name__} — refusing "
                "untrusted shape",
                meta_type=type(meta).__name__,
                location=location,
            )
    for _location, meta in copies:
        _check_copy(meta, pinned, config)
    locations = [location for location, _meta in copies]
    first = copies[0][1] if copies else None
    for location, meta in copies[1:]:
        if not _copies_agree(first, meta):
            raise _reject(
                "meta_conflicting_copies",
                f"_meta copies at {locations!r} disagree ({location} differs from "
                f"{locations[0]}); a server reading one would trust a value the other "
                "contradicts — refusing",
                locations=locations,
            )
