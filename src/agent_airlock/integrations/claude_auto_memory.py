"""Claude Opus 4.7 Auto Memory / Auto Dream read/write guard (v0.5.2+).

Opus 4.7 GA (2026-04-16/17) introduced **Auto Memory** and **Auto Dream**
— filesystem-backed persistent notes that survive across sessions. Two
new risks:

1. **Memory poisoning.** An earlier-session prompt injection that gets
   consolidated into durable notes becomes a persistent compromise of
   every subsequent session that reads the same tenant's memory.
2. **Cross-tenant leakage.** A session running for tenant A pulling
   tenant B's notes because the memory path is not scoped.

This module wraps the read/write surface so every call is:

- **Tenant-scoped** — the path must begin with ``/memory/{tenant_id}/``.
- **Quota-bounded** — reads above ``max_read_bytes_per_call`` refused.
- **Redacted on write** — secrets are stripped before persistence
  using :func:`agent_airlock.sanitizer.sanitize_output` (the same
  redaction surface the audit log uses).
- **Observable** — every call emits an OpenTelemetry span
  ``airlock.auto_memory.read`` or ``.write`` with ``tenant_id``,
  ``bytes``, ``redacted_count`` attributes.

Usage::

    from agent_airlock.integrations.claude_auto_memory import (
        AutoMemoryAccessPolicy, guarded_read, guarded_write,
    )

    policy = AutoMemoryAccessPolicy(tenant_id="acct-42")
    guarded_read(policy, "/memory/acct-42/plan.md", raw_read_fn)
    guarded_write(policy, "/memory/acct-42/plan.md", "...",
                  raw_write_fn)

References
----------
- Anthropic — What's new in Claude 4.7 (2026-04-17):
  https://platform.claude.com/docs/en/about-claude/models/whats-new-claude-4-7
- Auto Dream mechanics write-up:
  https://claudefa.st/blog/guide/mechanics/auto-dream
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import unquote

from .._log import structlog
from ..exceptions import AirlockError
from ..sanitizer import sanitize_output

logger = structlog.get_logger("agent-airlock.integrations.claude_auto_memory")

_HMAC_ENV_VAR = "AIRLOCK_MEMORY_HMAC_KEY"
#: The shortest key, in encoded bytes, entries are signed or verified with (0.11.0): the
#: floor ``pack/signer.py`` and ``mcp_spec/manifest_only_mode.py`` already apply.
_HMAC_KEY_MIN = 32
_DEFAULT_MAX_CHAIN_DEPTH = 8


@dataclass
class AutoMemoryAccessPolicy:
    """Per-tenant access policy for Claude Opus 4.7 Auto Memory.

    Attributes:
        tenant_id: The tenant this session belongs to. All reads and
            writes must reference paths under ``/memory/{tenant_id}/``.
            It has to name one directory there: an empty or path-like id
            raises :class:`AutoMemoryTenantIdError` at construction.
        allowed_paths: Optional extra per-path allow-list WITHIN the
            tenant scope. Empty means "any path under the tenant root".
        max_read_bytes_per_call: Reject reads larger than this. Default
            64 KiB — matches the canonical Auto Dream note size.
        forbid_cross_tenant: If True (default), a path not under the
            tenant root raises :class:`AutoMemoryCrossTenantError`.
        redact_on_write: If True (default), every write passes through
            the sanitizer redaction surface before persisting.
    """

    tenant_id: str
    allowed_paths: list[str] = field(default_factory=list)
    max_read_bytes_per_call: int = 64_000
    forbid_cross_tenant: bool = True
    redact_on_write: bool = True

    def __post_init__(self) -> None:
        _require_tenant_id(self.tenant_id)


class AutoMemoryTenantIdError(AirlockError):
    """Raised when a tenant id does not name exactly one directory under ``/memory/``.

    Attributes:
        tenant_id: The id that was refused.
        reason: Why, in words safe to log.
    """

    def __init__(self, *, tenant_id: object, reason: str) -> None:
        self.tenant_id = tenant_id
        self.reason = reason
        shown = repr(tenant_id) if isinstance(tenant_id, str) else type(tenant_id).__name__
        super().__init__(f"auto-memory tenant id {shown} refused: {reason}")


class AutoMemoryCrossTenantError(AirlockError):
    """Raised when a session tries to read or write outside its tenant."""

    def __init__(self, *, tenant_id: str, attempted_path: str) -> None:
        self.tenant_id = tenant_id
        self.attempted_path = attempted_path
        super().__init__(
            f"tenant {tenant_id!r} attempted to access {attempted_path!r} "
            "(must begin with /memory/<tenant_id>/)"
        )


class AutoMemoryQuotaError(AirlockError):
    """Raised when a read exceeds the per-call byte quota."""

    def __init__(self, *, bytes_requested: int, limit: int) -> None:
        self.bytes_requested = bytes_requested
        self.limit = limit
        super().__init__(
            f"auto-memory read of {bytes_requested} bytes exceeds per-call limit {limit}"
        )


class MemoryProvenanceError(AirlockError):
    """Raised when a signed memory entry's HMAC does not verify.

    Motivating incident: Anthropic's 2026-04-19 default-on Auto Memory
    rollout created a class of cross-project memory reads. A tampered
    entry is indistinguishable from a legitimate one unless it's
    signed. This error fires when the signature check fails, and (with
    ``reason`` set) when ``AIRLOCK_MEMORY_HMAC_KEY`` is unset or shorter
    than 32 bytes, so nothing is signed or verified with it.
    """

    def __init__(self, *, tenant_id: str, path: str, reason: str | None = None) -> None:
        self.tenant_id = tenant_id
        self.path = path
        #: Why the key itself was refused (0.11.0), or None for a signature mismatch.
        self.reason = reason
        super().__init__(
            f"memory provenance key refused: {reason}"
            if reason is not None
            else f"memory provenance HMAC mismatch for tenant {tenant_id!r} "
            f"at {path!r} — entry was tampered with or signed with a "
            "different key"
        )


class MemoryChainTooDeepError(AirlockError):
    """Raised when a consolidation chain exceeds ``max_chain_depth``.

    Long chains are a poisoning signal — a hostile earlier session
    propagating into every downstream consolidation."""

    def __init__(self, *, depth: int, limit: int) -> None:
        self.depth = depth
        self.limit = limit
        super().__init__(
            f"consolidation chain depth {depth} exceeds limit {limit} — "
            "memory poisoning signal, refusing to consolidate further"
        )


@dataclass
class MemoryEntry:
    """A signed, provenance-tracked Auto Memory write (v0.5.3+).

    Attributes:
        tenant_id: Owning tenant.
        path: Absolute memory path under ``/memory/{tenant_id}/``.
        content: The (already-redacted) payload that was persisted.
        created_at: Unix timestamp when this entry was written.
        consolidated_from_session_id: The session that triggered this
            write (not necessarily the session whose content appears
            — see ``consolidation_chain``).
        consolidation_chain: Ordered list of session IDs that
            contributed to this entry. Latest-consolidation-last.
        sha256_before_redact: Hex digest of the pre-redaction payload.
            Stored so a later audit can detect silent content drift
            without revealing the plaintext.
        sha256_after_redact: Hex digest of the persisted payload.
        redacted_token_count: How many secrets the sanitizer
            stripped before persistence.
        signature: HMAC-SHA256 over the canonical JSON serialization
            of all the above fields, keyed from the
            ``AIRLOCK_MEMORY_HMAC_KEY`` env var (at least 32 bytes encoded).
    """

    tenant_id: str
    path: str
    content: str
    created_at: float = field(default_factory=time.time)
    consolidated_from_session_id: str | None = None
    consolidation_chain: list[str] = field(default_factory=list)
    sha256_before_redact: str = ""
    sha256_after_redact: str = ""
    redacted_token_count: int = 0
    signature: str = ""


def _signing_key() -> bytes:
    """Load the HMAC signing key from env. Fail closed if absent or too short.

    Until 0.11.0 any non-empty value was accepted, so a one-character key signed and
    verified entries. The error names the variable and the floor, never the value.

    Raises:
        MemoryProvenanceError: ``AIRLOCK_MEMORY_HMAC_KEY`` is unset, empty, or shorter
            than 32 bytes encoded.
    """
    raw = os.environ.get(_HMAC_ENV_VAR)
    reason = f"{_HMAC_ENV_VAR} missing or shorter than {_HMAC_KEY_MIN} bytes"
    if not raw:
        raise MemoryProvenanceError(
            tenant_id="<none>", path=f"<{_HMAC_ENV_VAR} unset>", reason=reason
        )
    key = raw.encode("utf-8")
    if len(key) < _HMAC_KEY_MIN:
        raise MemoryProvenanceError(
            tenant_id="<none>", path=f"<{_HMAC_ENV_VAR} too short>", reason=reason
        )
    return key


def _canonical_entry_bytes(entry: MemoryEntry) -> bytes:
    """Deterministic JSON serialization for stable HMAC computation.

    The ``signature`` field is excluded — we sign over everything
    else, then attach the result.
    """
    payload = asdict(entry)
    payload.pop("signature", None)
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_memory_entry(entry: MemoryEntry) -> str:
    """Compute + attach the HMAC-SHA256 signature on ``entry``.

    Returns the hex digest that was stored on ``entry.signature``.
    """
    sig = hmac.new(_signing_key(), _canonical_entry_bytes(entry), hashlib.sha256).hexdigest()
    entry.signature = sig
    return sig


def verify_memory_entry(entry: MemoryEntry) -> None:
    """Verify ``entry.signature`` or raise :class:`MemoryProvenanceError`."""
    expected = hmac.new(_signing_key(), _canonical_entry_bytes(entry), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, entry.signature):
        raise MemoryProvenanceError(tenant_id=entry.tenant_id, path=entry.path)


def consolidate_memory(
    tenant_id: str,
    path: str,
    content: str,
    source_session_ids: list[str],
    *,
    max_chain_depth: int = _DEFAULT_MAX_CHAIN_DEPTH,
) -> MemoryEntry:
    """Build a signed :class:`MemoryEntry` with a recorded chain.

    Args:
        tenant_id: Owning tenant. Must match the path prefix.
        path: Must start with ``/memory/{tenant_id}/``.
        content: The payload to persist. Passed through
            :func:`agent_airlock.sanitizer.sanitize_output`.
        source_session_ids: Ordered list of session IDs that
            contributed — the chain.
        max_chain_depth: Refuse to consolidate when the chain would
            exceed this length. Default 8.

    Raises:
        AutoMemoryTenantIdError: ``tenant_id`` does not name a tenant.
        AutoMemoryCrossTenantError: ``path`` is outside the tenant's root.
            Until 0.10.32 nothing checked it, so an entry could be signed
            for one tenant at a path inside another's root.
        MemoryChainTooDeepError: Chain length exceeds the limit.
        MemoryProvenanceError: Signing key is unset or shorter than 32 bytes.
    """
    _require_tenant_id(tenant_id)
    if _escapes_tenant_root(tenant_id, path):
        raise AutoMemoryCrossTenantError(tenant_id=tenant_id, attempted_path=path)
    if len(source_session_ids) > max_chain_depth:
        raise MemoryChainTooDeepError(depth=len(source_session_ids), limit=max_chain_depth)

    before_digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    sanitized = sanitize_output(content)
    after_digest = hashlib.sha256(sanitized.content.encode("utf-8")).hexdigest()

    latest = source_session_ids[-1] if source_session_ids else None
    entry = MemoryEntry(
        tenant_id=tenant_id,
        path=path,
        content=sanitized.content,
        consolidated_from_session_id=latest,
        consolidation_chain=list(source_session_ids),
        sha256_before_redact=before_digest,
        sha256_after_redact=after_digest,
        redacted_token_count=len(sanitized.detections),
    )
    sign_memory_entry(entry)

    _emit_span(
        "airlock.auto_memory.consolidate",
        {
            "tenant_id": tenant_id,
            "path": path,
            "chain_depth": len(source_session_ids),
            "redacted_count": entry.redacted_token_count,
        },
    )
    return entry


def _require_tenant_id(tenant_id: object) -> None:
    """Refuse a tenant id that does not name exactly one directory under ``/memory/``.

    Until 0.10.32 ``""`` was accepted: its root is ``/memory//``, which no tenant owns, so
    ``/memory//x.md`` passed the scope check. The path-like ids matter as much. Tenant
    ``"a/b"`` has the root ``/memory/a/b/``, inside tenant ``"a"``'s root, so ``"a"`` passes
    the scope check for ``"a/b"``'s notes; ``"."`` and ``".."`` have roots holding every
    tenant's. With these refused, no tenant's root contains another's.

    Until 0.10.33 three more shapes passed, each of which a store can read as another
    tenant's directory: ``"a."`` and ``"a "`` (Windows and SMB strip a trailing dot or
    space, so the root is ``a``'s), ``"a%2fb"`` (a store that percent-decodes paths reads
    ``a/b``, inside ``a``'s root), and a control character. Ids that differ only in case
    still collide on a case-insensitive store: that one is the operator's to rule out.

    Raises:
        AutoMemoryTenantIdError: The id is not a string, is empty, is only dots and
            whitespace, holds a ``/``, a ``\\``, a ``%`` or a control character, or
            starts or ends with whitespace or ends with a dot.
    """
    if not isinstance(tenant_id, str):
        reason = f"a tenant id is a string, not {type(tenant_id).__name__}"
    elif not tenant_id.replace(".", "").strip():
        reason = "it is empty, or only dots and whitespace, so it names no directory"
    elif any(separator in tenant_id for separator in ("/", "\\", "\x00")):
        reason = "it holds a path separator or a NUL, so its root is not one directory"
    elif "%" in tenant_id:
        reason = "it holds a %, which a store that percent-decodes paths reads as another name"
    elif any(ord(char) < 32 or ord(char) == 127 for char in tenant_id):
        reason = "it holds a control character"
    elif tenant_id != tenant_id.strip() or tenant_id.endswith("."):
        reason = (
            "it starts or ends with whitespace or ends with a dot, which some stores strip, "
            "so it can name another tenant's directory"
        )
    else:
        return
    raise AutoMemoryTenantIdError(tenant_id=tenant_id, reason=reason)


def _tenant_root(tenant_id: str) -> str:
    return f"/memory/{tenant_id}/"


def _escapes_tenant_root(tenant_id: str, path: str) -> bool:
    """Whether ``path`` lands outside ``/memory/<tenant_id>/``, traversal included.

    Until 0.10.24 the check was a bare prefix test, so ``/memory/<tenant>/../<other>/x``
    passed and reached another tenant's notes. A ``..`` segment (``/`` or ``\\`` separated)
    or a NUL is refused outright: no memory path needs one, and a backend may resolve it
    differently than a normaliser would. The prefix test itself is unchanged. A path that
    is not a string cannot be read as under the root, so it escapes it.

    Until 0.10.33 the segments were read only as written, so ``/memory/a/%2e%2e/b/x`` passed
    and a store that percent-decodes paths resolved it into ``b``'s root. Each decoded form
    is read too (to :data:`_MAX_DECODE_ROUNDS`, so ``%252e`` counts), and an encoded ``/``
    or ``\\`` is refused, since decoding it adds a separator the prefix test never saw.
    """
    if not isinstance(path, str):
        return True
    forms = _decoded_forms(path)
    if forms is None or _ENCODED_SEPARATOR.search(path):
        return True
    for form in forms:
        segments = form.replace("\\", "/").split("/")
        if ".." in segments or "\x00" in form:
            return True
    return not path.startswith(_tenant_root(tenant_id))


#: How many rounds of percent-decoding a memory path is read through; one that still
#: changes after this many is refused rather than read.
_MAX_DECODE_ROUNDS = 4
_ENCODED_SEPARATOR = re.compile(r"%(?:2f|5c)", re.IGNORECASE)


def _decoded_forms(path: str) -> list[str] | None:
    """``path`` and each percent-decoded form of it, or None if it never stops changing."""
    forms = [path]
    for _ in range(_MAX_DECODE_ROUNDS):
        decoded = unquote(forms[-1])
        if decoded == forms[-1]:
            return forms
        forms.append(decoded)
    return None


def _check_scope(policy: AutoMemoryAccessPolicy, path: str) -> None:
    # Again here, because the dataclass is mutable and construction is not the last word.
    _require_tenant_id(policy.tenant_id)
    if policy.forbid_cross_tenant and _escapes_tenant_root(policy.tenant_id, path):
        raise AutoMemoryCrossTenantError(
            tenant_id=policy.tenant_id,
            attempted_path=path,
        )
    if policy.allowed_paths and path not in policy.allowed_paths:
        # Allow-list is additive to scope; if set, path must appear verbatim.
        raise AutoMemoryCrossTenantError(
            tenant_id=policy.tenant_id,
            attempted_path=path,
        )


def _get_tracer() -> Any:
    """Return an OTel tracer if available, else a no-op stand-in."""
    try:
        from opentelemetry import trace

        return trace.get_tracer("agent_airlock.integrations.claude_auto_memory")
    except ImportError:  # pragma: no cover — no OTel; [mcp]'s FastMCP pulls it in for CI
        return None


def _emit_span(
    name: str,
    attributes: dict[str, Any],
) -> None:
    """Emit an OTel span carrying the audit attributes.

    If ``opentelemetry`` is not installed (it's an optional dep in
    agent-airlock) this falls back to a structlog line so the audit
    information is still captured.
    """
    tracer = _get_tracer()
    if tracer is not None:
        with tracer.start_as_current_span(name) as span:  # pragma: no cover
            for k, v in attributes.items():
                span.set_attribute(k, v)
        return
    logger.info(name, **attributes)


def guarded_read(
    policy: AutoMemoryAccessPolicy,
    path: str,
    raw_read: Callable[[str], bytes],
) -> bytes:
    """Execute a tenant-scoped, quota-bounded Auto Memory read.

    Args:
        policy: The tenant's access policy.
        path: Absolute memory path requested by the session.
        raw_read: The underlying read callable (``path -> bytes``).

    Returns:
        The bytes read.

    Raises:
        AutoMemoryCrossTenantError: Path outside the tenant root.
        AutoMemoryQuotaError: Read payload exceeds the quota.
    """
    _check_scope(policy, path)
    data = raw_read(path)
    if len(data) > policy.max_read_bytes_per_call:
        raise AutoMemoryQuotaError(
            bytes_requested=len(data),
            limit=policy.max_read_bytes_per_call,
        )
    _emit_span(
        "airlock.auto_memory.read",
        {
            "tenant_id": policy.tenant_id,
            "bytes": len(data),
            "path": path,
            "redacted_count": 0,
        },
    )
    return data


def guarded_write(
    policy: AutoMemoryAccessPolicy,
    path: str,
    content: str,
    raw_write: Callable[[str, str], None],
) -> int:
    """Execute a tenant-scoped, redaction-enforced Auto Memory write.

    Args:
        policy: The tenant's access policy.
        path: Absolute memory path to write.
        content: The string payload. Redacted before persistence when
            ``policy.redact_on_write`` is True (default).
        raw_write: The underlying write callable (``(path, content) -> None``).

    Returns:
        The number of secrets redacted (``0`` when
        ``redact_on_write=False`` or the payload was clean).

    Raises:
        AutoMemoryCrossTenantError: Path outside the tenant root.
    """
    _check_scope(policy, path)
    redacted_count = 0
    payload = content
    if policy.redact_on_write:
        result = sanitize_output(content)
        payload = result.content
        redacted_count = len(result.detections)
    raw_write(path, payload)
    _emit_span(
        "airlock.auto_memory.write",
        {
            "tenant_id": policy.tenant_id,
            "bytes": len(payload.encode("utf-8", errors="replace")),
            "path": path,
            "redacted_count": redacted_count,
        },
    )
    return redacted_count


__all__ = [
    "AutoMemoryAccessPolicy",
    "AutoMemoryCrossTenantError",
    "AutoMemoryQuotaError",
    "AutoMemoryTenantIdError",
    "guarded_read",
    "guarded_write",
]
