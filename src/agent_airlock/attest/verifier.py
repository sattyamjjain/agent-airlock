"""Envelope verifier (v0.5.8+).

Consumers verify an envelope by checking the canonical payload bytes against the stored
signatures with the verifiers they trust; a verifier is only ever tried against a stored
signature carrying its own keyid. A failed verification raises
:class:`AttestationVerificationError`.

``require="any"`` (the default) accepts one valid signature from any configured verifier.
``require="all"`` (0.11.0) needs a valid signature for every configured verifier: given
both the HMAC key and the ML-DSA public key of a dual-signed envelope, it refuses a copy
whose ML-DSA signature was stripped, which ``"any"`` accepts on the HMAC one alone.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal, TypeVar

from .envelope import (
    AttestationEnvelope,
    AttestationVerificationError,
    canonical_payload_bytes,
)
from .signer import Verifier, _verifies

_V = TypeVar("_V", bound=Verifier)


def verify_envelope(
    envelope: AttestationEnvelope,
    verifiers: Sequence[_V],
    *,
    require: Literal["any", "all"] = "any",
) -> _V:
    """Verify ``envelope`` against the configured verifiers.

    Args:
        envelope: The envelope to check.
        verifiers: The verifiers to trust, :class:`~agent_airlock.attest.signer.Signer`
            instances included. Each is tried only against stored signatures with its
            keyid. Named ``signers`` before 0.11.0; a positional list works as it did.
        require: ``"any"`` accepts one valid signature from any of them; ``"all"`` needs,
            for every one of them, a stored signature under its keyid that verifies.

    Returns:
        For ``"any"``, the first verifier whose signature verified; for ``"all"``, the
        first configured verifier.

    Raises:
        AttestationVerificationError: The envelope has no signatures; no verifier matched
            (``"any"``); some verifier has no valid signature, its keyids named
            (``"all"``); or ``"all"`` was asked with no verifiers.
        ValueError: ``require`` is neither ``"any"`` nor ``"all"``.
    """
    if require not in ("any", "all"):
        raise ValueError(f"require must be 'any' or 'all', not {require!r}")
    if not envelope.signatures:
        raise AttestationVerificationError("envelope has no signatures attached")
    payload = canonical_payload_bytes(envelope)
    if require == "all":
        if not verifiers:
            raise AttestationVerificationError("require='all' needs at least one verifier")
        missing = [
            verifier.keyid
            for verifier in verifiers
            if not any(
                stored.keyid == verifier.keyid and _verifies(verifier, payload, stored.sig)
                for stored in envelope.signatures
            )
        ]
        if missing:
            raise AttestationVerificationError(f"no valid signature for keyids {missing}")
        return verifiers[0]
    for stored in envelope.signatures:
        for verifier in verifiers:
            if verifier.keyid == stored.keyid and _verifies(verifier, payload, stored.sig):
                return verifier
    raise AttestationVerificationError(
        f"no signer matched envelope keyids {[s.keyid for s in envelope.signatures]}"
    )


__all__ = ["verify_envelope"]
