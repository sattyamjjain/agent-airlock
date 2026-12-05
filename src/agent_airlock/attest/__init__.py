"""``airlock attest``: signed verdict envelopes and run receipts (v0.5.8+).

Motivation
----------
[Anthropic Project Deal launched 2026-04-25](https://www.anthropic.com/features/project-deal)
makes verdicts financially load-bearing. Auditors and procurement
reviewers will ask "prove this verdict was emitted by an unmodified
airlock at version X with policy Y at timestamp Z." This module
ships an in-toto/DSSE-style envelope and a run receipt, each signed by a
pluggable signer, so a recorded verdict can be checked later.

Surfaces
--------
- :class:`AttestationEnvelope`: the signed payload; :func:`build_envelope` builds and signs
  one, :func:`verify_envelope` checks it (``require="all"`` needs every configured key).
- :class:`Receipt`: :func:`build_receipt` and :func:`verify_receipt`.
- :class:`Signer` and :class:`Verifier` protocols. HMAC-SHA256 signers
  (:class:`FileSigner`, :class:`EnvSigner`, and :class:`KMSStubSigner`, a dev-only stub
  with a public key) are symmetric: whoever can verify can sign. :class:`MLDSASigner` and
  :class:`MLDSAVerifier` (0.11.0) sign with an ML-DSA private key and verify with its
  public key alone; they need ``agent-airlock[crypto]`` on a ``cryptography`` backend with
  ML-DSA.

Nothing here runs on the ``@Airlock`` call path: envelopes and receipts are built by the
caller, or by ``airlock attest receipt emit``, which needs a signer flag. No KMS or
Sigstore Fulcio signer is implemented.
"""

from __future__ import annotations

from .envelope import (
    AttestationEnvelope,
    AttestationVerificationError,
    build_envelope,
)
from .receipt import (
    RECEIPT_SCHEMA_VERSION,
    Guarantee,
    LayerContract,
    Receipt,
    ReceiptFormatError,
    ReceiptVerdict,
    ReceiptVerificationError,
    build_receipt,
    derive_contract_from_verdicts,
    hash_inputs,
    receipt_from_dict,
    receipt_from_json,
    receipt_to_json,
    verify_receipt,
)
from .signer import (
    AttestationKeyError,
    EnvSigner,
    FileSigner,
    KMSStubSigner,
    MLDSASigner,
    MLDSAVerifier,
    Signer,
    Verifier,
)
from .verifier import verify_envelope

__all__ = [
    "AttestationEnvelope",
    "AttestationKeyError",
    "AttestationVerificationError",
    "EnvSigner",
    "FileSigner",
    "Guarantee",
    "KMSStubSigner",
    "LayerContract",
    "MLDSASigner",
    "MLDSAVerifier",
    "RECEIPT_SCHEMA_VERSION",
    "Receipt",
    "ReceiptFormatError",
    "ReceiptVerdict",
    "ReceiptVerificationError",
    "Signer",
    "Verifier",
    "build_envelope",
    "build_receipt",
    "derive_contract_from_verdicts",
    "hash_inputs",
    "receipt_from_dict",
    "receipt_from_json",
    "receipt_to_json",
    "verify_envelope",
    "verify_receipt",
]
