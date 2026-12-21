"""Pluggable signers and verifiers for attestation envelopes and receipts.

Five implementations ship:

- :class:`FileSigner`: an HMAC-SHA256 key read from a file on every use.
- :class:`EnvSigner`: an HMAC-SHA256 key read from an environment variable.
- :class:`KMSStubSigner`: an HMAC-SHA256 placeholder with a fixed, public dev-only key. It
  is not a KMS signer: no KMS or Sigstore Fulcio signer is implemented.
- :class:`MLDSASigner` (0.11.0): ML-DSA (FIPS 204) signing with a PKCS#8 PEM private key.
- :class:`MLDSAVerifier` (0.11.0): ML-DSA verification with an SPKI PEM public key alone.

HMAC is symmetric: whoever holds the key to verify a signature can also make one. ML-DSA is
not: :class:`MLDSAVerifier` holds only the public key, so a third party can check an
envelope or receipt without being able to sign one. ML-DSA needs ``cryptography`` (the
``[crypto]`` extra) built with ML-DSA support; :func:`agent_airlock._pq.mldsa_available`
decides, and both ML-DSA classes refuse to load a key when it says no.

The two HMAC signers that read a caller's key refuse one shorter than 32 bytes, as the pack
signer does (``pack/signer.py``).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .. import _pq
from ..exceptions import AirlockError

#: The shortest HMAC key :class:`FileSigner` and :class:`EnvSigner` accept, in bytes.
_KEY_MIN = 32

#: An ML-DSA signature as stored: lowercase hex, one spelling per signature.
_LOWER_HEX = re.compile(r"[0-9a-f]+")

#: ``cryptography`` loads an ML-DSA private key only in seed form; OpenSSL 3.5 writes seed
#: and expanded key together unless told otherwise.
_OPENSSL_SEED_ONLY = "seed-only (openssl pkey ... -provparam ml-dsa.output_formats=seed-only)"


class AttestationKeyError(AirlockError):
    """A signing or verification key is missing, too short, unreadable or the wrong type.

    Also raised when ML-DSA is asked for and the installed ``cryptography`` cannot do it,
    and when an :class:`MLDSAVerifier`, which holds no private key, is asked to sign.
    """


class Verifier(Protocol):
    """Anything that can check a signature made under one keyid.

    Every :class:`Signer` is one; :class:`MLDSAVerifier` is one that cannot sign.
    """

    @property
    def keyid(self) -> str: ...

    def verify(self, payload: bytes, signature: str) -> bool: ...


def _verifies(verifier: Verifier, payload: bytes, signature: str) -> bool:
    """Whether ``verifier`` accepts ``signature`` over ``payload``.

    True only for a literal ``True``; an exception the verifier raises (a missing key, an
    unset variable) counts as not verified, so the caller refuses.
    """
    try:
        return verifier.verify(payload, signature) is True
    except Exception:  # a verifier that cannot check is one that refuses
        return False


class Signer(Protocol):
    """A :class:`Verifier` that can also sign."""

    keyid: str

    def sign(self, payload: bytes) -> str: ...

    def verify(self, payload: bytes, signature: str) -> bool: ...


@dataclass
class FileSigner:
    """HMAC-SHA256 with the key bytes read from ``key_path`` on every use.

    Raises:
        AttestationKeyError: The file holds fewer than 32 bytes (at sign or verify time).
        OSError: The file cannot be read.
    """

    keyid: str
    key_path: Path

    def _key(self) -> bytes:
        key = self.key_path.read_bytes()
        if len(key) < _KEY_MIN:
            raise AttestationKeyError(
                f"signing key in {self.key_path} shorter than {_KEY_MIN} bytes"
            )
        return key

    def sign(self, payload: bytes) -> str:
        return hmac.new(self._key(), payload, hashlib.sha256).hexdigest()

    def verify(self, payload: bytes, signature: str) -> bool:
        return hmac.compare_digest(self.sign(payload), signature)


@dataclass
class EnvSigner:
    """HMAC-SHA256 with the key read from an environment variable on every use.

    Raises:
        AttestationKeyError: The variable is unset, empty, or under 32 bytes as UTF-8.
    """

    keyid: str
    env_var: str = "AIRLOCK_ATTEST_SIGNING_KEY"

    def _key(self) -> bytes:
        raw = os.environ.get(self.env_var, "")
        if not raw:
            raise AttestationKeyError(f"signing key env {self.env_var!r} not set")
        key = raw.encode("utf-8")
        if len(key) < _KEY_MIN:
            raise AttestationKeyError(f"{self.env_var} shorter than {_KEY_MIN} bytes")
        return key

    def sign(self, payload: bytes) -> str:
        return hmac.new(self._key(), payload, hashlib.sha256).hexdigest()

    def verify(self, payload: bytes, signature: str) -> bool:
        return hmac.compare_digest(self.sign(payload), signature)


@dataclass
class KMSStubSigner:
    """Placeholder for AWS / GCP KMS / Sigstore Fulcio. **Not implemented.**

    Uses HMAC-SHA256 with a dev-only key so the envelope shape, CLI, and
    ``verify_envelope`` flow can be exercised end-to-end. It is not a KMS
    signer and does not become one by being installed.

    Production deployments must substitute their own :class:`Signer`. This
    docstring previously pointed at a "v0.5.9 KMS adapter"; that release
    shipped long ago without it, so there is no version to wait for.
    """

    keyid: str = "kms-stub"
    dev_only_key: bytes = b"do-not-use-in-prod-this-is-a-dev-only-stub-key"

    def sign(self, payload: bytes) -> str:
        return hmac.new(self.dev_only_key, payload, hashlib.sha256).hexdigest()

    def verify(self, payload: bytes, signature: str) -> bool:
        return hmac.compare_digest(self.sign(payload), signature)


# ---------------------------------------------------------------------------
# ML-DSA (FIPS 204), 0.11.0
# ---------------------------------------------------------------------------


def _require_mldsa() -> None:
    """Refuse unless ``cryptography`` is installed and its backend can do ML-DSA.

    Raises:
        AttestationKeyError: ``cryptography`` is missing, or has no ML-DSA.
    """
    try:
        import cryptography  # noqa: F401 - probes the [crypto] extra before the ML-DSA check
    except ImportError as exc:
        raise AttestationKeyError(
            "ML-DSA keys need the cryptography package: pip install 'agent-airlock[crypto]'"
        ) from exc
    if not _pq.mldsa_available():
        raise AttestationKeyError(_pq.MLDSA_UNAVAILABLE)


def _read_key_file(path: Path, what: str) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise AttestationKeyError(f"cannot read ML-DSA {what} {path}: {reason}") from exc


def _mldsa_keyid(alg: str, public_key: Any) -> str:
    """``mldsa65:`` plus the first 16 hex characters of SHA-256 over the raw public key."""
    raw: bytes = public_key.public_bytes_raw()
    digits = alg.removeprefix("ML-DSA-")
    return f"mldsa{digits}:{hashlib.sha256(raw).hexdigest()[:16]}"


def _mldsa_verify(public_key: Any, alg: str, payload: bytes, signature: str) -> bool:
    """Check a lowercase-hex ML-DSA signature (empty context). Never raises."""
    if not isinstance(signature, str):
        return False
    if len(signature) != 2 * _pq.MLDSA_SIGNATURE_BYTES[alg]:
        return False
    if _LOWER_HEX.fullmatch(signature) is None:
        return False
    try:
        public_key.verify(bytes.fromhex(signature), payload)
    except Exception:  # InvalidSignature, or anything the backend raises: not verified
        return False
    return True


class MLDSAVerifier:
    """Verify ML-DSA-44/65/87 signatures with a public key alone.

    Args:
        public_key_path: An SPKI (``-----BEGIN PUBLIC KEY-----``) PEM file holding an
            ML-DSA public key. The parameter set comes from the key.

    Attributes:
        keyid: ``mldsa44:``, ``mldsa65:`` or ``mldsa87:`` and the first 16 hex characters
            of SHA-256 over the raw public key; the :class:`MLDSASigner` of the matching
            private key records the same one.
        alg: The parameter set's name, e.g. ``"ML-DSA-65"``.

    Raises:
        AttestationKeyError: ``cryptography`` is missing or lacks ML-DSA, the file cannot
            be read, or it is not an ML-DSA public key.
    """

    def __init__(self, public_key_path: Path | str) -> None:
        _require_mldsa()
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        path = Path(public_key_path)
        data = _read_key_file(path, "public key")
        try:
            key = load_pem_public_key(data)
        except Exception as exc:  # ValueError, UnsupportedAlgorithm: refuse whatever it was
            raise AttestationKeyError(
                f"{path} is not a PEM public key ({type(exc).__name__})"
            ) from exc
        alg = _pq.mldsa_alg_of(key)
        if alg is None:
            raise AttestationKeyError(f"{path} holds a {type(key).__name__}, not ML-DSA")
        self.public_key_path = path
        self.alg = alg
        self.keyid = _mldsa_keyid(alg, key)
        self._public_key: Any = key

    def sign(self, payload: bytes) -> str:  # noqa: ARG002 - the Signer protocol's signature
        """Refuse: a verifier holds no private key.

        Raises:
            AttestationKeyError: Always.
        """
        raise AttestationKeyError(
            f"MLDSAVerifier {self.keyid} holds only a public key and cannot sign; "
            "use MLDSASigner with the private key"
        )

    def verify(self, payload: bytes, signature: str) -> bool:
        """Whether ``signature`` (lowercase hex) is this key's signature over ``payload``.

        False, never an exception, for a wrong signature, the wrong length, or text that is
        not lowercase hex.
        """
        return _mldsa_verify(self._public_key, self.alg, payload, signature)

    def __repr__(self) -> str:
        return f"MLDSAVerifier(keyid={self.keyid!r})"


class MLDSASigner:
    """Sign with an ML-DSA-44/65/87 private key (FIPS 204, empty context).

    Signatures are lowercase hex: 4,840, 6,618 or 9,254 characters for ML-DSA-44, 65
    and 87, against 64 for HMAC-SHA256.

    Args:
        private_key_path: An unencrypted PKCS#8 (``-----BEGIN PRIVATE KEY-----``) PEM file
            holding an ML-DSA private key. The parameter set comes from the key.
            ``cryptography`` reads only the seed form: OpenSSL 3.5's ``genpkey`` writes
            seed and expanded key together by default, which it refuses, so write it with
            ``-provparam ml-dsa.output_formats=seed-only``.

    Attributes:
        keyid: As :attr:`MLDSAVerifier.keyid`, from the key's public half.
        alg: The parameter set's name, e.g. ``"ML-DSA-65"``.

    Raises:
        AttestationKeyError: ``cryptography`` is missing or lacks ML-DSA, the file cannot
            be read, it is encrypted or not a PEM private key, or the key is not ML-DSA.
    """

    def __init__(self, private_key_path: Path | str) -> None:
        _require_mldsa()
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        path = Path(private_key_path)
        data = _read_key_file(path, "private key")
        try:
            key = load_pem_private_key(data, password=None)
        except Exception as exc:  # ValueError, TypeError (encrypted), UnsupportedAlgorithm
            hint = ""
            if b"-----BEGIN PRIVATE KEY-----" in data:
                hint = f"; an ML-DSA key from OpenSSL must be written {_OPENSSL_SEED_ONLY}"
            raise AttestationKeyError(
                f"{path} is not an unencrypted PKCS#8 PEM private key cryptography can load "
                f"({type(exc).__name__}){hint}"
            ) from exc
        alg = _pq.mldsa_alg_of(key)
        if alg is None:
            raise AttestationKeyError(f"{path} holds a {type(key).__name__}, not ML-DSA")
        public_key = key.public_key()
        self.private_key_path = path
        self.alg = alg
        self.keyid = _mldsa_keyid(alg, public_key)
        self._private_key: Any = key
        self._public_key: Any = public_key

    def sign(self, payload: bytes) -> str:
        """The ML-DSA signature over ``payload``, as lowercase hex."""
        signature: bytes = self._private_key.sign(payload)
        return signature.hex()

    def verify(self, payload: bytes, signature: str) -> bool:
        """As :meth:`MLDSAVerifier.verify`, with this key's public half."""
        return _mldsa_verify(self._public_key, self.alg, payload, signature)

    def __repr__(self) -> str:
        return f"MLDSASigner(keyid={self.keyid!r})"


__all__ = [
    "AttestationKeyError",
    "EnvSigner",
    "FileSigner",
    "KMSStubSigner",
    "MLDSASigner",
    "MLDSAVerifier",
    "Signer",
    "Verifier",
]
