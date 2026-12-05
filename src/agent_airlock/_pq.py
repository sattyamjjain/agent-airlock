"""Post-quantum names and the ML-DSA availability probe (0.11.0).

One place for what several modules need to agree on: the RFC 9964 JOSE/COSE names of the
ML-DSA parameter sets and their key and signature sizes (FIPS 204), the key-exchange groups
that count as post-quantum hybrids (RFC 10024 for TLS, OpenSSH's names for SSH), and whether
the installed ``cryptography`` backend can sign and verify ML-DSA at all.

``cryptography`` exposes ML-DSA from 48.0 when built against OpenSSL 3.5 or newer, AWS-LC or
BoringSSL. A distro or source build of a newer release against an older OpenSSL still lacks
it, so a version floor is not proof: callers ask :func:`mldsa_available` and refuse when it
says no. Imports nothing from the package and nothing third-party at module level, so
``bare-install`` loads it.
"""

from __future__ import annotations

import functools
from typing import Any

#: The ML-DSA parameter sets by their RFC 9964 ``alg`` names, with the raw public key size in
#: bytes (FIPS 204, table 2).
MLDSA_PUBLIC_KEY_BYTES: dict[str, int] = {
    "ML-DSA-44": 1312,
    "ML-DSA-65": 1952,
    "ML-DSA-87": 2592,
}

#: Signature size in bytes for each parameter set (FIPS 204, table 2).
MLDSA_SIGNATURE_BYTES: dict[str, int] = {
    "ML-DSA-44": 2420,
    "ML-DSA-65": 3309,
    "ML-DSA-87": 4627,
}

#: What to install when the probe fails, worded for an error message.
MLDSA_UNAVAILABLE = (
    "ML-DSA is unavailable in this cryptography backend: it needs cryptography>=48 built "
    "against OpenSSL>=3.5, AWS-LC or BoringSSL (pip install 'agent-airlock[crypto]')"
)

#: Key-exchange groups that combine or replace a classical exchange with ML-KEM or
#: Streamlined NTRU Prime: the TLS names of RFC 10024 and the IANA TLS registry, and
#: OpenSSH's names (``ssh -Q kex`` on OpenSSH 10.5 lists the four SSH ones). Compared
#: case-folded (:func:`is_pq_key_exchange`).
PQ_KEY_EXCHANGE_GROUPS: frozenset[str] = frozenset(
    {
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "MLKEM512",
        "MLKEM768",
        "MLKEM1024",
        "mlkem768x25519-sha256",
        "mlkem768nistp256-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
    }
)

_PQ_GROUPS_FOLDED = frozenset(name.casefold() for name in PQ_KEY_EXCHANGE_GROUPS)

#: Substrings that mark an algorithm name as a post-quantum one, compared case-folded with
#: ``-`` and ``_`` dropped: ML-DSA, ML-KEM and SLH-DSA in any spelling OpenSSL, OpenSSH or a
#: JOSE header uses (``ML-DSA-65``, ``mldsa65``, ``mldsa44-ed25519``, ``SLH-DSA-SHA2-128s``).
_PQ_ALGORITHM_MARKERS = ("mldsa", "mlkem", "slhdsa")


def is_pq_key_exchange(name: object) -> bool:
    """Whether ``name`` is one of :data:`PQ_KEY_EXCHANGE_GROUPS`, in any case."""
    return isinstance(name, str) and name.strip().casefold() in _PQ_GROUPS_FOLDED


def is_pq_algorithm_name(name: object) -> bool:
    """Whether an algorithm or key-type name names ML-DSA, ML-KEM or SLH-DSA."""
    if not isinstance(name, str):
        return False
    folded = name.casefold().replace("-", "").replace("_", "")
    return any(marker in folded for marker in _PQ_ALGORITHM_MARKERS)


@functools.cache
def mldsa_available() -> bool:
    """Whether the installed ``cryptography`` can sign and verify ML-DSA.

    Generates an ML-DSA-44 key and checks a signature over a fixed message, once per
    process. Any failure, an ``ImportError`` included, is a no: callers refuse rather than
    skip. Tests reset it with ``mldsa_available.cache_clear()``.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        return False
    try:
        key = mldsa.MLDSA44PrivateKey.generate()
        key.public_key().verify(key.sign(b"agent-airlock-probe"), b"agent-airlock-probe")
    except Exception:  # UnsupportedAlgorithm, or anything else the backend raises
        return False
    return True


def mldsa_alg_of(key: object) -> str | None:
    """The RFC 9964 name of an ML-DSA public or private key object, else None.

    Reads the class through ``cryptography``'s own abstract classes, so a key of any other
    type, or a missing or ML-DSA-less ``cryptography``, is None.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        return None
    classes: tuple[tuple[str, Any, Any], ...] = (
        ("ML-DSA-44", mldsa.MLDSA44PublicKey, mldsa.MLDSA44PrivateKey),
        ("ML-DSA-65", mldsa.MLDSA65PublicKey, mldsa.MLDSA65PrivateKey),
        ("ML-DSA-87", mldsa.MLDSA87PublicKey, mldsa.MLDSA87PrivateKey),
    )
    for alg, public_class, private_class in classes:
        if isinstance(key, (public_class, private_class)):
            return alg
    return None


def mldsa_public_key_from_raw(alg: str, raw: bytes) -> Any:
    """Load a raw ML-DSA public key for the parameter set ``alg`` names.

    Raises:
        ValueError: ``alg`` is not an ML-DSA name, or ``raw`` is not that set's key size.
        ImportError: ``cryptography`` has no ML-DSA module.
    """
    expected = MLDSA_PUBLIC_KEY_BYTES.get(alg)
    if expected is None:
        raise ValueError(f"not an ML-DSA algorithm name: {alg!r}")
    if len(raw) != expected:
        raise ValueError(f"{alg} public key must be {expected} bytes, got {len(raw)}")
    from cryptography.hazmat.primitives.asymmetric import mldsa

    loaders: dict[str, Any] = {
        "ML-DSA-44": mldsa.MLDSA44PublicKey,
        "ML-DSA-65": mldsa.MLDSA65PublicKey,
        "ML-DSA-87": mldsa.MLDSA87PublicKey,
    }
    return loaders[alg].from_public_bytes(raw)


__all__ = [
    "MLDSA_PUBLIC_KEY_BYTES",
    "MLDSA_SIGNATURE_BYTES",
    "MLDSA_UNAVAILABLE",
    "PQ_KEY_EXCHANGE_GROUPS",
    "is_pq_algorithm_name",
    "is_pq_key_exchange",
    "mldsa_alg_of",
    "mldsa_available",
    "mldsa_public_key_from_raw",
]
