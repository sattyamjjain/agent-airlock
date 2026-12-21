"""Signed agent identity (v0.7.0+, #33).

Background
----------
Up through v0.6.1, :class:`agent_airlock.policy.AgentIdentity` was a
plain dataclass — any code in the agent's address space could mutate
or forge ``agent_id`` / ``session_id`` / ``roles``. That maps to
**OWASP 2026 ASI03 — Identity and Privilege Abuse**: the policy
engine trusts a value that the policy is supposed to gate.

This module ships **opt-in** ed25519 signing. The hard constraint is
*no behavior change by default*. Existing callers who pass an
unsigned :class:`AgentIdentity` to :class:`SecurityPolicy.check`
keep working. Since 1.4.0 ``SecurityPolicy(identity_keys=...)`` puts the
check on the ``@Airlock`` call path (:func:`call_identity_problem`): the host
puts the signed identity on the call's context metadata under
:data:`SIGNED_IDENTITY_KEY`, and a call whose identity is missing, unsigned by
a listed key, expired, or names another agent, session or more roles is
refused before the policy reads its roles.

Surface
-------
- :func:`sign_identity(identity, private_key) -> SignedAgentIdentity`
- :func:`verify_identity(signed, public_key) -> AgentIdentity`
- :class:`SignedAgentIdentity` — wire-shape carrier (agent_id +
  signature + canonical bytes), `verify`-friendly across processes
- :class:`IdentityVerificationError(AirlockError)` — raised by
  :func:`verify_identity` on tamper / signature mismatch / wrong key
- :func:`pubkey_fingerprint(public_key) -> str` — stable hex-encoded
  SHA-256 prefix of the raw 32-byte ed25519 public key. Useful as
  the ``signer`` field in downstream attestation envelopes (see
  @desiorac's note on issue #33: this lets a Merkle-chained
  attestation layer reference the signer without coupling runtimes).

Optional dep
------------
``pip install "agent-airlock[crypto]"`` pulls
`cryptography <https://cryptography.io>`_. The ``cryptography``
package is **not** imported at module load — callers that don't
sign or verify never pay the import cost. Tests skip when the extra
isn't installed.

Why ed25519
-----------
- Deterministic signatures (no nonce-reuse footgun).
- Small, fast: 64-byte signatures, ~0.05 ms verify on commodity HW.
- Standardised in RFC 8032; ``cryptography`` exposes it directly.
- @desiorac's external comment on issue #33 explicitly asked about
  ed25519 as the carrier — keeping the choice consistent with what
  the downstream attestation layer expects avoids a future
  algorithm-negotiation conversation.

Wire format
-----------
The signed payload is canonical JSON over a fixed key order::

    {"agent_id": "...", "metadata": {...}, "roles": [...], "session_id": "..."}

Keys are sorted, separators are ``(",", ":")`` (no whitespace), so
two equivalent identities always produce identical signed bytes.
The signature is the raw 64-byte ed25519 signature, hex-encoded for
JSON-friendliness.

Primary references
------------------
- Issue #33 — https://github.com/sattyamjjain/agent-airlock/issues/33
- @desiorac comment (Merkle-chained attestation interop) —
  https://github.com/sattyamjjain/agent-airlock/issues/33#issuecomment-4306659626
- OWASP Agentic 2026 Top 10 (ASI03) —
  https://genai.owasp.org/initiatives/agentic-security-initiative/
- ed25519 — RFC 8032: https://www.rfc-editor.org/rfc/rfc8032
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from typing import TYPE_CHECKING, Any

from ._log import structlog
from .exceptions import AirlockError
from .policy import AgentIdentity

if TYPE_CHECKING:
    # Keep the cryptography types out of the import-time path.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

logger = structlog.get_logger("agent-airlock.identity")


_INSTALL_HINT = (
    "ed25519 signing requires the `cryptography` package. "
    'Install the extra: pip install "agent-airlock[crypto]"'
)

#: The context-metadata key a host puts a call's signed identity under (1.4.0): a
#: :class:`SignedAgentIdentity` or its :meth:`SignedAgentIdentity.to_dict` form. Read
#: from the host's metadata only, never from a tool argument, which the model writes.
SIGNED_IDENTITY_KEY = "signed_identity"

#: Seconds of clock difference allowed on ``expires_at`` and ``not_before`` (1.4.0).
CLOCK_LEEWAY_SECONDS = 30.0


class IdentityVerificationError(AirlockError):
    """Raised when :func:`verify_identity` cannot verify a signed identity.

    Reasons:
    - Signature does not match the canonical bytes under the supplied
      public key.
    - The signed payload was tampered with after signing.
    - The wrong public key was used for verification.
    - The ``cryptography`` package is missing (we treat that as a
      verification failure rather than an opaque ImportError).
    """


@dataclass(frozen=True)
class SignedAgentIdentity:
    """A signed-on-the-wire :class:`AgentIdentity` envelope.

    Attributes:
        agent_id: Convenience copy of the inner ``agent_id`` so logs
            can show who's calling without verifying first.
        canonical_bytes: The exact JSON bytes that were signed. Stored
            so the verifier can recompute the signature input without
            re-canonicalising and risking a different key order.
        signature_hex: Hex-encoded 64-byte ed25519 signature.
        signer_fingerprint: Hex-encoded SHA-256 prefix (16 bytes / 32
            hex chars) of the raw ed25519 public key that produced
            this signature. Lets verifiers and downstream attestation
            layers identify which key without needing the full pubkey.
    """

    agent_id: str
    canonical_bytes: bytes
    signature_hex: str
    signer_fingerprint: str

    def to_dict(self) -> dict[str, str]:
        """The envelope as JSON-safe strings (1.4.0), for a host in another process.

        ``canonical_bytes`` travels as its UTF-8 text: it is the JSON that was signed.
        """
        return {
            "agent_id": self.agent_id,
            "canonical_json": self.canonical_bytes.decode("utf-8"),
            "signature_hex": self.signature_hex,
            "signer_fingerprint": self.signer_fingerprint,
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> SignedAgentIdentity:
        """Read the :meth:`to_dict` form back (1.4.0).

        Raises:
            IdentityVerificationError: A field is missing or is not a string, or
                ``canonical_json`` cannot be encoded as UTF-8.
        """
        fields = ("agent_id", "canonical_json", "signature_hex", "signer_fingerprint")
        values = [data.get(name) for name in fields]
        strings = [value for value in values if isinstance(value, str)]
        if len(strings) != len(fields):
            raise IdentityVerificationError(
                "a signed identity mapping needs str agent_id, canonical_json, "
                "signature_hex and signer_fingerprint"
            )
        agent_id, canonical, signature, fingerprint = strings
        try:
            canonical_bytes = canonical.encode("utf-8")
        except UnicodeEncodeError:  # a lone surrogate, as JSON's "\ud800" decodes
            raise IdentityVerificationError("canonical_json is not valid UTF-8 text") from None
        return cls(
            agent_id=agent_id,
            canonical_bytes=canonical_bytes,
            signature_hex=signature,
            signer_fingerprint=fingerprint,
        )


def _canonical_identity_bytes(identity: AgentIdentity) -> bytes:
    """Deterministic JSON serialisation for stable signing.

    Sorted keys, no whitespace, UTF-8. Excludes nothing — every
    field of the identity is part of the signature, so any later
    mutation invalidates the signature.
    """
    payload: dict[str, Any] = asdict(identity)
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def pubkey_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Return a stable hex-encoded SHA-256 prefix of an ed25519 public key.

    The fingerprint is the first 16 bytes of ``SHA-256(raw_pubkey)``,
    hex-encoded — short enough to log, long enough to be collision-
    resistant for any realistic deployment. This is the interop
    surface for downstream attestation layers (per @desiorac's note
    on issue #33: a Merkle-chained attestation layer can reference
    the signer by fingerprint without taking a runtime dep on this
    module).

    Args:
        public_key: An :class:`Ed25519PublicKey` from
            ``cryptography.hazmat.primitives.asymmetric.ed25519``.

    Returns:
        A 32-character lowercase hex string (16 bytes of SHA-256).
    """
    from cryptography.hazmat.primitives import serialization

    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:32]


def sign_identity(
    identity: AgentIdentity,
    private_key: Ed25519PrivateKey,
    *,
    expires_in: float | None = None,
) -> SignedAgentIdentity:
    """Sign an :class:`AgentIdentity` with an ed25519 private key.

    Args:
        identity: The plain identity to sign.
        private_key: An :class:`Ed25519PrivateKey`. Generate one with
            ``Ed25519PrivateKey.generate()``.
        expires_in: Seconds the signature stays good (1.4.0). Signs ``issued_at`` and
            ``expires_at`` (Unix seconds) into a copy of the identity's metadata; the
            identity passed in is not changed. ``SecurityPolicy(identity_keys=...)``
            refuses a signed identity with no ``expires_at``.

    Returns:
        A :class:`SignedAgentIdentity` carrying the canonical bytes,
        the hex signature, and the signer's fingerprint.

    Raises:
        IdentityVerificationError: ``cryptography`` is not installed.
        TypeError: ``identity.roles`` is not a list of str or ``identity.metadata`` not a
            dict (1.4.0: a str was signed as one role per character).
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey as _Priv,
        )
    except ImportError as exc:
        raise IdentityVerificationError(_INSTALL_HINT) from exc

    if not isinstance(private_key, _Priv):
        raise IdentityVerificationError(
            f"private_key is not an Ed25519PrivateKey; got {type(private_key).__name__}"
        )

    if not isinstance(identity.roles, list | tuple) or not all(
        isinstance(role, str) for role in identity.roles
    ):
        raise TypeError("identity.roles must be a list of str")
    if not isinstance(identity.metadata, dict):
        raise TypeError("identity.metadata must be a dict")
    if expires_in is not None:
        if isinstance(expires_in, bool) or not isinstance(expires_in, int | float):
            raise TypeError("expires_in must be a number of seconds")
        if not math.isfinite(expires_in):
            raise ValueError("expires_in must be finite")
        issued = time.time()
        identity = replace(
            identity,
            metadata={**identity.metadata, "issued_at": issued, "expires_at": issued + expires_in},
        )
    canonical = _canonical_identity_bytes(identity)
    signature = private_key.sign(canonical)
    fingerprint = pubkey_fingerprint(private_key.public_key())

    logger.debug(
        "agent_identity_signed",
        agent_id=identity.agent_id,
        fingerprint=fingerprint,
    )
    return SignedAgentIdentity(
        agent_id=identity.agent_id,
        canonical_bytes=canonical,
        signature_hex=signature.hex(),
        signer_fingerprint=fingerprint,
    )


def verify_identity(
    signed: SignedAgentIdentity,
    public_key: Ed25519PublicKey,
) -> AgentIdentity:
    """Verify a :class:`SignedAgentIdentity` and return the inner identity.

    Args:
        signed: The signed envelope to verify.
        public_key: The :class:`Ed25519PublicKey` that should have
            produced the signature.

    Returns:
        The verified :class:`AgentIdentity`. Mutating the returned
        object does NOT invalidate the original signature — callers
        who care about tamper-detection should keep the
        :class:`SignedAgentIdentity` and re-verify, not mutate.

    Raises:
        IdentityVerificationError: ``cryptography`` is missing, the
            signature is malformed, the signer fingerprint disagrees
            with ``public_key``, or the signature does not verify.
    """
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey as _Pub,
        )
    except ImportError as exc:
        raise IdentityVerificationError(_INSTALL_HINT) from exc

    if not isinstance(public_key, _Pub):
        raise IdentityVerificationError(
            f"public_key is not an Ed25519PublicKey; got {type(public_key).__name__}"
        )

    expected_fp = pubkey_fingerprint(public_key)
    if expected_fp != signed.signer_fingerprint:
        raise IdentityVerificationError(
            f"signer fingerprint mismatch: signed envelope claims "
            f"{signed.signer_fingerprint!r} but verifier holds "
            f"{expected_fp!r}"
        )

    try:
        signature = bytes.fromhex(signed.signature_hex)
    except ValueError as exc:
        raise IdentityVerificationError(f"signature_hex is not valid hex: {exc}") from exc

    try:
        public_key.verify(signature, signed.canonical_bytes)
    except InvalidSignature as exc:
        raise IdentityVerificationError(
            "ed25519 signature does not verify under the supplied public key — "
            "envelope was tampered with or signed with a different key"
        ) from exc

    payload = json.loads(signed.canonical_bytes.decode("utf-8"))
    return AgentIdentity(
        agent_id=payload["agent_id"],
        session_id=payload.get("session_id"),
        roles=list(payload.get("roles", [])),
        metadata=dict(payload.get("metadata", {})),
    )


def _fingerprint_of_raw(raw_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(raw_hex)).hexdigest()[:32]


def _envelope(value: Any) -> SignedAgentIdentity | None:
    """The host's signed identity as an envelope, or None when it cannot be read."""
    if isinstance(value, SignedAgentIdentity):
        if not (
            isinstance(value.agent_id, str)
            and isinstance(value.canonical_bytes, bytes)
            and isinstance(value.signature_hex, str)
            and isinstance(value.signer_fingerprint, str)
        ):
            return None
        return value
    if isinstance(value, Mapping):
        try:
            return SignedAgentIdentity.from_mapping(value)
        except IdentityVerificationError:
            return None
    return None


def _seconds(value: Any) -> float | None:
    """A Unix time a signed identity carries, or None when it is not a finite number."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        seconds = float(value)
    except OverflowError:  # a JSON integer past float range
        return None
    return seconds if math.isfinite(seconds) else None


def _time_problem(metadata: Mapping[str, Any], now: float) -> str | None:
    if "expires_at" not in metadata:
        return "identity_no_expiry"
    expires = _seconds(metadata["expires_at"])
    if expires is None:
        return "identity_no_expiry"
    if now > expires + CLOCK_LEEWAY_SECONDS:
        return "identity_expired"
    if "not_before" in metadata:
        not_before = _seconds(metadata["not_before"])
        if not_before is None:
            return "identity_malformed"
        if now + CLOCK_LEEWAY_SECONDS < not_before:
            return "identity_not_yet_valid"
    return None


def _signed_shapes_readable(canonical: bytes) -> bool:
    """True when the signed payload's roles are a list of str and its metadata an object.

    ``verify_identity`` builds its result with ``list()`` and ``dict()``, which would read a
    signed ``"roles": "admin"`` as five one-letter roles; this reads what was signed.
    """
    try:
        payload = json.loads(canonical)
    except (ValueError, RecursionError):
        return False
    if not isinstance(payload, dict):
        return False
    roles = payload.get("roles", [])
    metadata = payload.get("metadata", {})
    return (
        isinstance(roles, list)
        and all(isinstance(role, str) for role in roles)
        and isinstance(metadata, dict)
    )


def _mismatch(signed: AgentIdentity, caller: AgentIdentity) -> bool:
    """True when the call runs as anything the signed identity does not grant."""
    if signed.agent_id != caller.agent_id:
        return True
    if signed.session_id is not None and signed.session_id != caller.session_id:
        return True
    roles = caller.roles
    if not isinstance(roles, list | tuple) or not all(isinstance(r, str) for r in roles):
        return True  # roles that cannot be read are not roles the signature granted
    return not set(roles) <= set(signed.roles)


def call_identity_problem(
    value: Any,
    keys: Sequence[str],
    caller: AgentIdentity | None,
    *,
    now: float | None = None,
) -> str | None:
    """Why a call's signed identity does not admit it under ``keys``, or None (1.4.0).

    ``SecurityPolicy(identity_keys=...)`` runs this on the ``@Airlock`` call path. The
    identity must be a :class:`SignedAgentIdentity` (or its :meth:`to_dict` form) signed
    by one of ``keys`` (hex raw Ed25519 public keys), carry a finite ``expires_at`` in
    its signed metadata that has not passed (and a ``not_before`` that has, when given),
    and name the agent the call runs as, its session when it signs one, and at least the
    roles the call claims. Every failure is a refusal; nothing here raises.

    Args:
        value: What the host put on the call's context metadata, or None.
        keys: The trusted keys, as ``SecurityPolicy`` normalised them.
        caller: The identity the policy would judge the call by.
        now: Unix time to judge expiry at; the clock when None.

    Returns:
        A problem code: ``identity_missing``, ``identity_malformed``,
        ``identity_crypto_missing``, ``identity_unknown_signer``,
        ``identity_bad_signature``, ``identity_no_expiry``, ``identity_expired``,
        ``identity_not_yet_valid`` or ``identity_mismatch``; None when it admits the call.
    """
    if value is None or caller is None:
        return "identity_missing"
    envelope = _envelope(value)
    if envelope is None:
        return "identity_malformed"
    matching = [key for key in keys if _fingerprint_of_raw(key) == envelope.signer_fingerprint]
    if not matching:
        return "identity_unknown_signer"
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return "identity_crypto_missing"
    verified: AgentIdentity | None = None
    for key in matching:
        try:
            public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
            verified = verify_identity(envelope, public_key)
            break
        except (IdentityVerificationError, ValueError, TypeError, KeyError, AttributeError):
            continue
    if verified is None:
        return "identity_bad_signature"
    if not (
        isinstance(verified.agent_id, str)
        and (verified.session_id is None or isinstance(verified.session_id, str))
        and _signed_shapes_readable(envelope.canonical_bytes)
    ):
        return "identity_malformed"
    if envelope.agent_id != verified.agent_id:
        return "identity_mismatch"
    timing = _time_problem(verified.metadata, time.time() if now is None else now)
    if timing is not None:
        return timing
    if _mismatch(verified, caller):
        return "identity_mismatch"
    return None


__all__ = [
    "CLOCK_LEEWAY_SECONDS",
    "IdentityVerificationError",
    "SIGNED_IDENTITY_KEY",
    "SignedAgentIdentity",
    "call_identity_problem",
    "pubkey_fingerprint",
    "sign_identity",
    "verify_identity",
]
