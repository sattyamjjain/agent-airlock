"""Receipt keys you can publish, rotate and revoke (0.17.0).

Receipts were signed with an HMAC key (shared, so it proves only to its holders) or an
ML-DSA key (one verifier per file). Nothing said which keys were current, which had been
retired, or which were withdrawn after a leak. This module adds:

- :class:`Ed25519Signer` / :class:`Ed25519Verifier`: a public-key signature anyone holding
  the public key can check (``[crypto]`` extra). The keyid is derived from the public key.
- A **JWKS** (RFC 7517 JSON Web Key Set) to publish verification keys, each with an
  optional validity window (``nbf`` / ``exp``, seconds since the epoch) and a
  ``revoked`` flag.
- :class:`Keyring`: verifies a receipt only with a key that is published, not revoked, and
  was valid at the receipt's own timestamp. Rotation is publishing the next key and giving
  the old one an ``exp``: receipts it signed before then still verify; ones claiming a
  later time do not. Revocation refuses every receipt under that key, whatever its time.

``airlock attest keys generate | jwks | revoke`` manage the files, and
``airlock attest receipt verify --jwks FILE`` verifies against a set.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .receipt import Receipt, ReceiptVerificationError, verify_receipt
from .signer import AttestationKeyError

__all__ = ["Ed25519Signer", "Ed25519Verifier", "KeyEntry", "Keyring", "generate_ed25519"]


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _crypto() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:  # pragma: no cover - exercised without the extra
        raise AttestationKeyError("Ed25519 receipt keys need agent-airlock[crypto]") from exc
    return ed25519


def _keyid(raw_public: bytes) -> str:
    return "ed25519:" + hashlib.sha256(raw_public).hexdigest()[:16]


class Ed25519Verifier:
    """Checks Ed25519 signatures under one public key."""

    def __init__(self, raw_public: bytes) -> None:
        if len(raw_public) != 32:
            raise AttestationKeyError("an Ed25519 public key is 32 bytes")
        self._key = _crypto().Ed25519PublicKey.from_public_bytes(raw_public)
        self.raw_public = raw_public
        self.keyid: str = _keyid(raw_public)

    def verify(self, payload: bytes, signature: str) -> bool:
        from cryptography.exceptions import InvalidSignature

        try:
            self._key.verify(bytes.fromhex(signature), payload)
        except (InvalidSignature, ValueError):
            return False
        return True

    def to_jwk(self) -> dict[str, Any]:
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": _b64(self.raw_public),
            "kid": self.keyid,
            "use": "sig",
        }


class Ed25519Signer(Ed25519Verifier):
    """Signs receipts with an Ed25519 private key (a PKCS#8 PEM file, read once)."""

    def __init__(self, private_key_path: str | Path) -> None:
        from cryptography.hazmat.primitives import serialization

        path = Path(private_key_path)
        try:
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        except (OSError, ValueError, TypeError) as exc:
            raise AttestationKeyError(f"cannot read an Ed25519 private key from {path}") from exc
        if not isinstance(key, _crypto().Ed25519PrivateKey):
            raise AttestationKeyError(f"{path} is not an Ed25519 private key")
        self._private = key
        raw = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        super().__init__(raw)

    def sign(self, payload: bytes) -> str:
        return str(self._private.sign(payload).hex())


def generate_ed25519(directory: str | Path) -> tuple[Path, Path, str]:
    """Write a new key pair under ``directory`` (private key mode 0600); return
    ``(private_path, public_path, keyid)``."""
    from cryptography.hazmat.primitives import serialization

    key = _crypto().Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    keyid = _keyid(raw)
    folder = Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    name = keyid.replace(":", "-")
    private_path, public_path = folder / f"{name}.key.pem", folder / f"{name}.pub.pem"
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    public_path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return private_path, public_path, keyid


@dataclass(frozen=True)
class KeyEntry:
    verifier: Ed25519Verifier
    not_before: float | None = None
    not_after: float | None = None
    revoked: bool = False

    def valid_at(self, when: float) -> bool:
        if self.revoked:
            return False
        if self.not_before is not None and when < self.not_before:
            return False
        return not (self.not_after is not None and when >= self.not_after)


class Keyring:
    """Published receipt keys with validity windows and revocation (see the module docstring)."""

    def __init__(self, entries: Iterable[KeyEntry] = ()) -> None:
        self._entries: dict[str, KeyEntry] = {}
        for entry in entries:
            if entry.verifier.keyid in self._entries:
                # Two entries for one key: which window or revocation holds is ambiguous.
                raise AttestationKeyError(f"key {entry.verifier.keyid!r} is listed twice")
            self._entries[entry.verifier.keyid] = entry

    def __contains__(self, keyid: object) -> bool:
        return keyid in self._entries

    @classmethod
    def from_jwks(cls, document: Mapping[str, Any]) -> Keyring:
        """Read a JWKS; a key it cannot use (not Ed25519, a kid that does not match its key)
        is an error, never skipped.

        Raises:
            AttestationKeyError: The set or one of its keys is malformed.
        """
        keys = document.get("keys") if isinstance(document, Mapping) else None
        if not isinstance(keys, list):
            raise AttestationKeyError("a JWKS needs a 'keys' list")
        entries = []
        for jwk in keys:
            if (
                not isinstance(jwk, Mapping)
                or jwk.get("kty") != "OKP"
                or jwk.get("crv") != "Ed25519"
            ):
                raise AttestationKeyError("only Ed25519 (OKP) keys are read from a receipt JWKS")
            verifier = Ed25519Verifier(_unb64(str(jwk.get("x", ""))))
            if jwk.get("kid") != verifier.keyid:
                raise AttestationKeyError(f"kid {jwk.get('kid')!r} does not match its key")
            revoked = jwk.get("revoked", False)
            if not isinstance(revoked, bool):
                raise AttestationKeyError(
                    f"kid {verifier.keyid!r}: 'revoked' must be true or false"
                )
            entries.append(
                KeyEntry(
                    verifier,
                    _number(jwk.get("nbf"), "nbf"),
                    _number(jwk.get("exp"), "exp"),
                    revoked,
                )
            )
        return cls(entries)

    @classmethod
    def load(cls, path: str | Path) -> Keyring:
        try:
            return cls.from_jwks(json.loads(Path(path).read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError) as exc:
            raise AttestationKeyError(f"cannot read the JWKS {path}") from exc

    def to_jwks(self) -> dict[str, Any]:
        keys = []
        for entry in self._entries.values():
            jwk = entry.verifier.to_jwk()
            if entry.not_before is not None:
                jwk["nbf"] = int(entry.not_before)
            if entry.not_after is not None:
                jwk["exp"] = int(entry.not_after)
            if entry.revoked:
                jwk["revoked"] = True
            keys.append(jwk)
        return {"keys": keys}

    def with_entry(self, entry: KeyEntry) -> Keyring:
        """A copy with ``entry`` added.

        Raises:
            AttestationKeyError: The key is already published (re-adding it would replace
                its window and could clear a revocation; revoke, or edit by hand).
        """
        if entry.verifier.keyid in self._entries:
            raise AttestationKeyError(f"key {entry.verifier.keyid!r} is already published")
        return Keyring([*self._entries.values(), entry])

    def _replaced(self, entry: KeyEntry) -> Keyring:
        return Keyring([*[e for k, e in self._entries.items() if k != entry.verifier.keyid], entry])

    def revoked(self, keyid: str) -> Keyring:
        """A copy with ``keyid`` revoked.

        Raises:
            AttestationKeyError: No key has that id.
        """
        entry = self._entries.get(keyid)
        if entry is None:
            raise AttestationKeyError(f"no key {keyid!r} in this keyring")
        return self._replaced(KeyEntry(entry.verifier, entry.not_before, entry.not_after, True))

    def verify(self, receipt: Receipt) -> Ed25519Verifier:
        """Verify ``receipt`` with a published key valid at the receipt's timestamp.

        Raises:
            ReceiptVerificationError: The key is unknown, revoked, outside its window at the
                receipt's time, the timestamp cannot be read, or the signature fails.
        """
        entry = self._entries.get(receipt.signature_keyid)
        if entry is None:
            raise ReceiptVerificationError(f"key {receipt.signature_keyid!r} is not published")
        if entry.revoked:
            raise ReceiptVerificationError(f"key {receipt.signature_keyid!r} is revoked")
        when = _timestamp(receipt.ts)
        if not entry.valid_at(when):
            raise ReceiptVerificationError(
                f"key {receipt.signature_keyid!r} was not valid at the receipt's time {receipt.ts}"
            )
        accepted: Sequence[Ed25519Verifier] = [entry.verifier]
        return verify_receipt(receipt, accepted)


def _number(value: Any, name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise AttestationKeyError(f"JWK {name} must be a finite number of seconds since the epoch")
    return float(value)


def _timestamp(text: str) -> float:
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ReceiptVerificationError(f"the receipt's timestamp {text!r} cannot be read") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()
