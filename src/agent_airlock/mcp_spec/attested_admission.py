"""MCP Attested Tool-Server Admission (RFC arXiv:2605.24248).

Implements the three additive mechanisms described in Metere (May 2026):

1. **Offline-signed clearance assertion** — server publishes a JWS-compact
   token at a well-known URI (default ``/.well-known/mcp-clearance``); the
   host verifies the signature against a **pinned trust root** before any
   tool dispatch. The trust root is supplied by the operator and is never
   network-fetched on the hot path.
2. **Deny-by-default per-server tool allowlist** — admitting a server is
   not the same as trusting its every tool. The verified clearance carries
   an explicit list of tool names the host will permit; everything else
   is denied.
3. **Flavor-gated enforcement** — ``WARN`` (log only, admit) vs ``ENFORCE``
   (hard deny on missing / invalid / expired clearance).

Every admission decision is emitted as an
:class:`agent_airlock.attest.ReceiptVerdict` on the
``guard="mcp_attested_admission"`` channel, so the existing
``airlock attest`` DSSE pipeline picks the verdicts up unchanged — this
module does **not** invent a new log.

Failure model: **fail closed.** If ``enforcement_mode == ENFORCE`` and the
clearance is absent, malformed, has an invalid signature, or is stale beyond
``max_clearance_age`` (or has a past ``exp``), the admission is denied.
Malformed includes an ``iat`` / ``exp`` that is not a finite, representable
number of seconds and an ``iat`` more than ``max_clock_skew`` in the future
(v0.10.28: until then a non-numeric ``exp`` was ignored, a future ``iat``
never aged, and ``NaN`` / ``Infinity`` raised out of :func:`verify_clearance`).
``WARN`` mode emits the same verdict tagged ``"warn"`` and admits.

This module requires the ``[attested]`` extra
(``pip install agent-airlock[attested]``) for the offline asymmetric
verifier (Ed25519, RSA-PSS and, since 0.11.0, ML-DSA-44/65/87 (FIPS 204, RFC 9964
identifiers) over JWS-compact via ``cryptography``). The crypto bindings are imported
lazily inside :func:`verify_clearance` so the base install stays zero-runtime-dep. ML-DSA
needs a backend that has it (``cryptography>=48`` on OpenSSL 3.5+, AWS-LC or BoringSSL):
:func:`agent_airlock._pq.mldsa_available` decides, and a pinned ML-DSA root on a backend
without it is refused, never skipped.

Since 0.11.0 the JWS header's ``alg`` must name the pinned key's algorithm (``EdDSA`` or
``Ed25519`` for Ed25519, ``PS256`` for RSA, the exact ``ML-DSA-*`` name for ML-DSA): the
key still chooses the check, and a header that disagrees, names ``none`` or is missing is
refused. A ``crit`` header is refused (RFC 7515 4.1.11). A JWKS root picks its key by the
header's ``kid``, or needs exactly one usable key without one, and ignores entries of a key
type it does not know (RFC 7517 section 5). Every failure, a trust root that cannot be
loaded included, is a decision: :func:`admit_server_tool` never raises.

References
----------
- Metere, A. *Attested Tool-Server Admission: A Security Extension to the
  Model Context Protocol.* arXiv:2605.24248 (2026).
  https://arxiv.org/abs/2605.24248
"""

from __future__ import annotations

import base64
import http.client
import json
import math
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Any, Literal

from .. import _pq
from .._log import structlog
from .._pq import MLDSA_PUBLIC_KEY_BYTES, MLDSA_UNAVAILABLE, mldsa_alg_of, mldsa_public_key_from_raw
from ..attest.receipt import ReceiptVerdict, ReceiptVerdictKind
from ..exceptions import AirlockError

logger = structlog.get_logger("agent-airlock.mcp_spec.attested_admission")


EnforcementMode = Literal["WARN", "ENFORCE"]
"""Flavor gate from the RFC. ``ENFORCE`` denies on missing/invalid/expired
clearance; ``WARN`` admits with a logged warning."""


DEFAULT_WELL_KNOWN_PATH = "/.well-known/mcp-clearance"
DEFAULT_MAX_AGE = timedelta(days=30)
#: How far ahead of the host's clock a clearance ``iat`` may be (the kill switch's
#: broadcast allows the same 300 s). Further ahead is refused: a future ``iat`` would
#: otherwise stay "fresh" until ``max_clearance_age`` after that future time.
DEFAULT_CLOCK_SKEW = timedelta(minutes=5)
#: The largest clearance document read (0.11.0). An ML-DSA-87 clearance is under 10 KiB;
#: until 0.11.0 the default fetcher read a response of any size.
MAX_CLEARANCE_BYTES = 256 * 1024


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class ClearanceVerificationError(AirlockError):
    """Base for any clearance-verification failure."""


class MissingClearance(ClearanceVerificationError):
    """Server returned no document at the well-known URI."""


class InvalidClearanceSignature(ClearanceVerificationError):
    """The offline signature failed verification against the pinned trust root."""


class ExpiredClearance(ClearanceVerificationError):
    """The clearance ``iat`` is older than ``max_clearance_age``, or
    ``exp`` is in the past."""


class MalformedClearance(ClearanceVerificationError):
    """The clearance document failed schema validation.

    Since v0.10.28 that includes an ``iat`` or ``exp`` that is not a finite number of
    seconds a UTC datetime can hold (a string, ``null``, a boolean, ``NaN``,
    ``Infinity``, an out-of-range value) and an ``iat`` further in the future than
    ``max_clock_skew``.
    """


class TrustRootError(ClearanceVerificationError):
    """The pinned trust root cannot verify this clearance (0.11.0).

    A PEM that does not hold the key type its field names, a JWKS with no usable key (or
    more than one when the header names no ``kid``), a malformed JWK, an RSA modulus under
    2,048 bits, an ML-DSA root on a ``cryptography`` backend without ML-DSA, or no
    ``cryptography`` at all. Until 0.11.0 these raised ``ValueError`` / ``KeyError`` /
    ``RuntimeError`` out of :func:`admit_server_tool`, in WARN mode too, with no decision.
    """


class ToolNotAdmitted(ClearanceVerificationError):
    """The tool name is not in the verified per-server allowlist.

    Reserved for callers that prefer to raise on deny rather than read
    :attr:`AdmissionDecision.admitted` — :func:`admit_tool` itself returns
    a decision and never raises this.
    """


# ---------------------------------------------------------------------------
# Config + result types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustRoot:
    """Pinned public-key material used to verify clearance signatures.

    Exactly one of ``ed25519_pem`` / ``rsa_pem`` / ``mldsa_pem`` / ``jwks`` must be set.
    Network resolution of trust roots is **not** supported — the entire
    point of a pinned root is that it cannot be substituted at runtime.

    Attributes:
        key_id: Operator-chosen identifier for this trust root. Recorded
            in audit verdicts so reviewers can correlate a verified
            decision to the key that signed it.
        ed25519_pem: PEM-encoded Ed25519 public key
            (PKCS#8 SubjectPublicKeyInfo).
        rsa_pem: PEM-encoded RSA public key
            (PKCS#8 SubjectPublicKeyInfo), modulus of at least 2,048 bits.
        mldsa_pem: PEM-encoded ML-DSA-44, -65 or -87 public key
            (SubjectPublicKeyInfo, RFC 9881), 0.11.0. The key's class fixes the
            parameter set, and the clearance's ``alg`` must name it.
        jwks: A JWKS-shaped mapping (``{"keys": [...]}``). Supported ``kty``
            values: ``OKP`` (``crv`` ``Ed25519``), ``RSA`` and, since 0.11.0,
            ``AKP`` (RFC 9964: ``alg`` ``ML-DSA-44/65/87`` and the raw key in
            ``pub``). The key is chosen by the clearance header's ``kid``; with
            no ``kid`` exactly one usable key must be listed. Entries of other
            key types, or with a ``use`` other than ``sig``, are ignored.

    Each field is bound to its key type: an RSA key in ``ed25519_pem`` is refused
    (until 0.11.0 any PEM was loaded and its own type decided the check).
    """

    key_id: str
    ed25519_pem: bytes | None = None
    rsa_pem: bytes | None = None
    jwks: Mapping[str, Any] | None = None
    mldsa_pem: bytes | None = None

    def __post_init__(self) -> None:
        fields = (self.ed25519_pem, self.rsa_pem, self.mldsa_pem, self.jwks)
        if sum(1 for x in fields if x is not None) != 1:
            raise ValueError(
                "TrustRoot: exactly one of ed25519_pem, rsa_pem, mldsa_pem, jwks must be set"
            )


@dataclass(frozen=True)
class AttestedAdmissionConfig:
    """Operator-facing configuration for the attested-admission preset.

    Construct one per host process and pin it for the lifetime of that
    process — rotating trust roots at runtime is a deliberate operation
    that should re-construct this object.

    Attributes:
        trust_root: Pinned public-key material (PEM or JWKS). Required
            for any actual verification call; can be left ``None`` only on
            placeholder configs.
        clearance_well_known_path: URI path the host fetches relative to
            each MCP server's origin. Defaults to
            ``/.well-known/mcp-clearance``.
        enforcement_mode: ``ENFORCE`` (deny on missing/invalid/expired)
            or ``WARN`` (log only, admit).
        max_clearance_age: Clearance is considered fresh iff
            ``now() - iat <= max_clearance_age``.
        max_clock_skew: How far in the future ``iat`` may be before the
            clearance is refused as malformed (default
            :data:`DEFAULT_CLOCK_SKEW`). Must not be negative.
        fetcher: Optional callable ``(server_url, path) -> bytes`` that
            injects a custom transport — used by tests and air-gapped
            operators who load clearances from disk. Falls back to the
            stdlib HTTPS fetcher when ``None``.
        clock: Optional ``() -> datetime`` for deterministic tests.
            Falls back to ``datetime.now(timezone.utc)``.
    """

    trust_root: TrustRoot | None = None
    clearance_well_known_path: str = DEFAULT_WELL_KNOWN_PATH
    enforcement_mode: EnforcementMode = "ENFORCE"
    max_clearance_age: timedelta = DEFAULT_MAX_AGE
    fetcher: Callable[[str, str], bytes] | None = None
    clock: Callable[[], datetime] | None = None
    max_clock_skew: timedelta = DEFAULT_CLOCK_SKEW

    def __post_init__(self) -> None:
        if self.enforcement_mode not in ("WARN", "ENFORCE"):
            raise ValueError(
                f"enforcement_mode must be 'WARN' or 'ENFORCE'; got {self.enforcement_mode!r}"
            )
        if self.max_clearance_age <= timedelta(0):
            raise ValueError("max_clearance_age must be a positive timedelta")
        if self.max_clock_skew < timedelta(0):
            raise ValueError("max_clock_skew must not be a negative timedelta")


@dataclass(frozen=True)
class AdmittedClearance:
    """Output of :func:`verify_clearance` — a parsed + verified clearance.

    Attributes:
        server_id: The ``sub`` claim from the verified payload.
        issuer: The ``iss`` claim.
        iat: Parsed issued-at as a UTC :class:`datetime`.
        exp: Parsed expiry, or ``None`` if the clearance carried no ``exp``.
        allowed_tools: The verified per-server tool allowlist.
        fingerprint: SHA-256 hex of the raw clearance bytes. Recorded in
            every verdict so an auditor can correlate a decision to the
            exact bytes that produced it.
        raw: The full decoded payload, retained for debugging.
    """

    server_id: str
    issuer: str
    iat: datetime
    exp: datetime | None
    allowed_tools: frozenset[str]
    fingerprint: str
    raw: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AdmissionDecision:
    """Result of admitting one tool against a verified clearance."""

    admitted: bool
    server_id: str
    tool_name: str
    reason: str
    clearance_fingerprint: str | None
    verdict: ReceiptVerdict

    def as_log_fields(self) -> dict[str, Any]:
        """Return a flat dict suitable for structlog ``logger.info(**fields)``."""
        return {
            "guard": "mcp_attested_admission",
            "admitted": self.admitted,
            "server_id": self.server_id,
            "tool_name": self.tool_name,
            "reason": self.reason,
            "clearance_fingerprint": self.clearance_fingerprint,
        }


# ---------------------------------------------------------------------------
# Fetcher (stdlib only)
# ---------------------------------------------------------------------------


def _default_fetcher(server_url: str, path: str) -> bytes:
    """Fetch the clearance document from ``{server_url}{path}`` over HTTPS.

    Stdlib-only — uses :mod:`urllib.request`. Operators who need a custom
    transport (mTLS, IPC, on-disk) inject a ``fetcher`` callable on
    :class:`AttestedAdmissionConfig` instead.

    Raises:
        MissingClearance: 404/410, a URL that cannot be requested, or any connection error,
            a read that times out included.
    """
    url = server_url.rstrip("/") + path
    try:
        # URL is operator-pinned via AttestedAdmissionConfig at config
        # time (operator supplies the MCP server origin + well-known
        # path), not arbitrary user input — the scheme allowlist is the
        # operator's responsibility to configure. Bandit B310 / ruff S310
        # are both false-positives here.
        with urllib.request.urlopen(url, timeout=5.0) as resp:  # noqa: S310  # nosec B310 - operator-pinned URL, not user input
            data: bytes = resp.read(MAX_CLEARANCE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 410):
            raise MissingClearance(f"server {server_url} has no clearance document") from exc
        raise MissingClearance(f"clearance fetch failed: HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise MissingClearance(f"clearance fetch failed: {exc.reason}") from exc
    except (OSError, http.client.HTTPException, ValueError) as exc:
        # Raised by the read, after urlopen returned (until 0.10.36 a TimeoutError escaped,
        # in WARN mode too), or by a URL urlopen does not take.
        raise MissingClearance(f"clearance fetch failed: {type(exc).__name__}") from exc
    if len(data) > MAX_CLEARANCE_BYTES:
        raise MalformedClearance(f"clearance document is larger than {MAX_CLEARANCE_BYTES} bytes")
    return data


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


def _b64url_decode(s: str) -> bytes:
    """Decode unpadded base64url, refusing every other spelling (0.11.0).

    Only the canonical encoding of the decoded bytes is accepted: until 0.11.0 characters
    outside the alphabet were dropped and non-zero trailing bits ignored, so one signature
    had many encodings, each with its own clearance fingerprint.

    Raises:
        ValueError: not a string, or not the canonical unpadded base64url of its bytes.
    """
    if not isinstance(s, str) or not s.isascii():
        raise ValueError("not a base64url string")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != s:
        raise ValueError("not canonical unpadded base64url")
    return raw


def _fingerprint(blob: bytes) -> str:
    """SHA-256 hex of the raw clearance bytes."""
    return sha256(blob).hexdigest()


def _utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


def _claim_time(claim: str, value: object) -> datetime:
    """A NumericDate claim as a UTC datetime, or :class:`MalformedClearance`.

    A boolean is not a number here (``True`` would read as one second past the epoch),
    and ``NaN``, ``Infinity`` (which ``json.loads`` accepts) and a value no datetime can
    hold are refused instead of raising ``ValueError`` / ``OverflowError`` out of
    :func:`verify_clearance` (until v0.10.28 they did).
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MalformedClearance(
            f"clearance {claim!r} must be a number of seconds since the epoch; "
            f"got {type(value).__name__}"
        )
    try:
        seconds = float(value)
        if not math.isfinite(seconds):
            raise ValueError(f"{seconds!r} is not finite")
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (ValueError, OverflowError, OSError) as exc:
        raise MalformedClearance(
            f"clearance {claim!r}={value!r} is not a representable time: {exc}"
        ) from exc


_INSTALL_HINT = "agent-airlock[attested] extra not installed; pip install 'agent-airlock[attested]'"

#: The ``alg`` values a clearance header may carry for each kind of pinned key (0.11.0).
#: ``Ed25519`` is the fully-specified name of RFC 9864; ``EdDSA`` the older one.
_ED25519_ALGS = frozenset({"EdDSA", "Ed25519"})
_RSA_ALGS = frozenset({"PS256"})
_RSA_MIN_BITS = 2048


def _crypto() -> Any:
    """The ``cryptography`` names this module verifies with, or :class:`TrustRootError`."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError as exc:  # pragma: no cover - env-level guard
        raise TrustRootError(_INSTALL_HINT) from exc
    return ed25519, rsa, load_pem_public_key


def _require_mldsa() -> None:
    if not _pq.mldsa_available():
        raise TrustRootError(MLDSA_UNAVAILABLE)


def _key_kind(public_key: Any) -> str:
    """``"ed25519"``, ``"rsa"`` or an ML-DSA name; :class:`TrustRootError` for anything else."""
    ed25519, rsa, _ = _crypto()
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "ed25519"
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < _RSA_MIN_BITS:
            raise TrustRootError(
                f"RSA trust root is {public_key.key_size} bits; at least {_RSA_MIN_BITS} required"
            )
        return "rsa"
    alg = mldsa_alg_of(public_key)
    if alg is not None:
        return alg
    raise TrustRootError(f"unsupported public key type: {type(public_key).__name__}")


def _pem_key(pem: bytes, field_name: str, kinds: frozenset[str]) -> Any:
    """Load ``pem`` and require its key type to be one ``field_name`` stands for."""
    _, _, load_pem_public_key = _crypto()
    try:
        public_key = load_pem_public_key(pem)
    except Exception as exc:  # ValueError, TypeError, UnsupportedAlgorithm
        raise TrustRootError(
            f"{field_name} does not load as a public key: {type(exc).__name__}"
        ) from exc
    kind = _key_kind(public_key)
    if kind not in kinds:
        raise TrustRootError(f"{field_name} holds a {kind} key, not the key type it names")
    return public_key


def _jwk_bytes(jwk: Mapping[str, Any], member: str) -> bytes:
    value = jwk.get(member)
    if not isinstance(value, str) or not value:
        raise TrustRootError(f"JWK {jwk.get('kty')!r} entry has no string {member!r}")
    try:
        return _b64url_decode(value)
    except ValueError as exc:
        raise TrustRootError(f"JWK {member!r} is not base64url") from exc


def _jwk_key(jwk: Mapping[str, Any]) -> Any:
    """The public key one JWK entry holds; :class:`TrustRootError` when it is malformed."""
    ed25519, rsa, _ = _crypto()
    kty = jwk.get("kty")
    try:
        if kty == "OKP":
            if jwk.get("crv") != "Ed25519":
                raise TrustRootError(f"OKP JWK curve {jwk.get('crv')!r} is not Ed25519")
            return ed25519.Ed25519PublicKey.from_public_bytes(_jwk_bytes(jwk, "x"))
        if kty == "RSA":
            n = int.from_bytes(_jwk_bytes(jwk, "n"), "big")
            e = int.from_bytes(_jwk_bytes(jwk, "e"), "big")
            key = rsa.RSAPublicNumbers(e=e, n=n).public_key()
            _key_kind(key)  # the modulus floor
            return key
        # AKP (RFC 9964): the parameter set is the entry's own ``alg``.
        alg = jwk.get("alg")
        if not isinstance(alg, str) or alg not in MLDSA_PUBLIC_KEY_BYTES:
            raise TrustRootError(f"AKP JWK alg {alg!r} is not an ML-DSA parameter set")
        _require_mldsa()
        return mldsa_public_key_from_raw(alg, _jwk_bytes(jwk, "pub"))
    except TrustRootError:
        raise
    except Exception as exc:  # ValueError from a bad key, TypeError, UnsupportedAlgorithm
        raise TrustRootError(
            f"JWK {kty!r} entry is not a usable key: {type(exc).__name__}"
        ) from exc


#: Key types a JWKS root can use; entries of any other ``kty`` are ignored (RFC 7517 s. 5).
_JWK_KTYS = frozenset({"OKP", "RSA", "AKP"})


def _jwks_key(jwks: object, kid: str | None) -> tuple[Any, Mapping[str, Any]]:
    """Pick the JWKS entry the clearance names by ``kid``, or its one usable entry."""
    keys = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(keys, (list, tuple)) or not keys:
        raise TrustRootError("JWKS trust root has no 'keys' list")
    usable: list[Mapping[str, Any]] = []
    for entry in keys:
        if not isinstance(entry, Mapping):
            raise TrustRootError("JWKS entry is not an object")
        if entry.get("kty") in _JWK_KTYS and entry.get("use", "sig") == "sig":
            usable.append(entry)
    chosen = usable if kid is None else [e for e in usable if e.get("kid") == kid]
    if len(chosen) != 1:
        which = "no key" if not chosen else f"{len(chosen)} keys"
        named = "" if kid is None else f" with kid {kid!r}"
        raise TrustRootError(f"JWKS trust root has {which}{named} this verifier can use")
    return _jwk_key(chosen[0]), chosen[0]


def _load_pubkey(trust_root: TrustRoot, header: Mapping[str, Any]) -> Any:
    """The pinned public key for this clearance, bound to the field it came from."""
    if trust_root.ed25519_pem is not None:
        return _pem_key(trust_root.ed25519_pem, "ed25519_pem", frozenset({"ed25519"}))
    if trust_root.rsa_pem is not None:
        return _pem_key(trust_root.rsa_pem, "rsa_pem", frozenset({"rsa"}))
    if trust_root.mldsa_pem is not None:
        _require_mldsa()
        return _pem_key(trust_root.mldsa_pem, "mldsa_pem", frozenset(MLDSA_PUBLIC_KEY_BYTES))
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise MalformedClearance("clearance header 'kid' is not a string")
    key, jwk = _jwks_key(trust_root.jwks, kid)
    jwk_alg = jwk.get("alg")
    if jwk_alg is not None and jwk_alg != header.get("alg"):
        raise MalformedClearance(
            f"clearance header alg {header.get('alg')!r} is not the JWK's alg {jwk_alg!r}"
        )
    return key


def _check_alg(header: Mapping[str, Any], public_key: Any) -> None:
    """The header ``alg`` must name the pinned key's algorithm (0.11.0)."""
    alg = header.get("alg")
    if not isinstance(alg, str) or not alg:
        raise MalformedClearance("clearance header has no string 'alg'")
    kind = _key_kind(public_key)
    allowed = {"ed25519": _ED25519_ALGS, "rsa": _RSA_ALGS}.get(kind, frozenset({kind}))
    if alg not in allowed:
        raise MalformedClearance(
            f"clearance header alg {alg!r} does not match the pinned {kind} key "
            f"(expected one of {sorted(allowed)})"
        )


def _verify_signature(public_key: Any, signed_bytes: bytes, signature: bytes) -> None:
    """Verify ``signature`` over ``signed_bytes`` against the pinned key.

    Ed25519: plain ``public_key.verify(sig, msg)``.
    RSA: PSS with MGF1-SHA256 and ``salt_length=PSS.MAX_LENGTH`` — matches
    the JOSE ``PS256`` profile.
    ML-DSA (0.11.0): ``public_key.verify(sig, msg)`` with the empty context RFC 9964
    requires; a signature made under any other context does not verify.

    Raises:
        InvalidClearanceSignature: signature does not validate.
        TrustRootError: the key is of no supported type, or ``cryptography`` is missing.
    """
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.padding import MGF1, PSS
    except ImportError as exc:  # pragma: no cover - env-level guard
        raise TrustRootError(_INSTALL_HINT) from exc

    kind = _key_kind(public_key)
    try:
        if kind == "rsa":
            public_key.verify(
                signature,
                signed_bytes,
                PSS(mgf=MGF1(hashes.SHA256()), salt_length=PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
        else:
            public_key.verify(signature, signed_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise InvalidClearanceSignature("clearance signature did not verify") from exc


def verify_clearance(
    blob: bytes,
    cfg: AttestedAdmissionConfig,
) -> AdmittedClearance:
    """Parse + verify a JWS-compact clearance document.

    Expected payload shape (JSON, base64url-encoded as the JWS body)::

        {
          "iss": "https://mcp.example.com",
          "sub": "<server-id>",
          "iat": <unix-ts>,
          "exp": <unix-ts>,          # optional
          "tools": ["read", "search"]
        }

    Args:
        blob: Raw bytes returned by the fetcher. Must be a JWS-compact
            token (``header.payload.signature``, base64url segments).
        cfg: Configuration carrying the pinned trust root + max age.

    Raises:
        MalformedClearance: bad encoding / missing required claims /
            no trust root configured / a header ``alg`` that does not name the
            pinned key's algorithm / a ``crit`` header / a document over
            :data:`MAX_CLEARANCE_BYTES`.
        TrustRootError: the pinned trust root cannot verify (wrong key type for
            its field, no usable JWKS key, ML-DSA unavailable, no ``cryptography``).
        InvalidClearanceSignature: signature did not verify.
        ExpiredClearance: clearance is older than ``max_clearance_age``,
            or ``exp`` is in the past.
    """
    if cfg.trust_root is None:
        raise MalformedClearance(
            "AttestedAdmissionConfig has no trust_root; cannot verify clearance"
        )

    if not isinstance(blob, (bytes, bytearray)):
        raise MalformedClearance(f"clearance fetcher returned {type(blob).__name__}, not bytes")
    if len(blob) > MAX_CLEARANCE_BYTES:
        raise MalformedClearance(f"clearance document is larger than {MAX_CLEARANCE_BYTES} bytes")
    try:
        text = bytes(blob).decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise MalformedClearance("clearance bytes are not valid UTF-8") from exc
    parts = text.split(".")
    if len(parts) != 3:
        raise MalformedClearance("clearance is not a JWS compact token")
    header_b64, payload_b64, sig_b64 = parts

    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except (ValueError, json.JSONDecodeError, RecursionError) as exc:
        # RecursionError: a deeply nested header or payload (0.11.0; it escaped until then).
        raise MalformedClearance(f"clearance encoding invalid: {type(exc).__name__}") from exc

    if not isinstance(header, dict):
        raise MalformedClearance("clearance header is not a JSON object")
    if not isinstance(payload, dict):
        raise MalformedClearance("clearance payload is not a JSON object")

    if "crit" in header:
        # RFC 7515 4.1.11: a recipient that does not understand a listed extension must
        # reject the JWS. This verifier understands none.
        raise MalformedClearance("clearance header 'crit' names extensions this verifier lacks")
    public_key = _load_pubkey(cfg.trust_root, header)
    _check_alg(header, public_key)
    signed = f"{header_b64}.{payload_b64}".encode("ascii")
    _verify_signature(public_key, signed, signature)

    # Schema checks (post-signature so an attacker can't probe schema by
    # crafting unsigned payloads).
    sub = payload.get("sub")
    iss = payload.get("iss")
    tools = payload.get("tools")
    if not isinstance(sub, str) or not sub:
        raise MalformedClearance("clearance missing string 'sub'")
    if not isinstance(iss, str) or not iss:
        raise MalformedClearance("clearance missing string 'iss'")
    if "iat" not in payload:
        raise MalformedClearance("clearance missing numeric 'iat'")
    if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
        raise MalformedClearance("clearance 'tools' must be a list of strings")
    iat_dt = _claim_time("iat", payload["iat"])
    # An ``exp`` that is present must be a time: until v0.10.28 a string, ``null`` or any
    # other non-number was ignored, so the clearance never expired.
    exp_dt = _claim_time("exp", payload["exp"]) if "exp" in payload else None

    now = (cfg.clock or _utcnow)()
    if iat_dt > now + cfg.max_clock_skew:
        # A future ``iat`` would never age past ``max_clearance_age`` until long after
        # it was issued (v0.10.28; until then it was accepted).
        raise MalformedClearance(
            f"clearance issued at {iat_dt.isoformat()} is in the future by more than "
            f"max_clock_skew={cfg.max_clock_skew}"
        )
    if (now - iat_dt) > cfg.max_clearance_age:
        raise ExpiredClearance(
            f"clearance issued at {iat_dt.isoformat()} is older than "
            f"max_clearance_age={cfg.max_clearance_age}"
        )
    # RFC 7519 4.1.4: a token "MUST NOT be accepted for processing" on or after ``exp``.
    # Until 0.10.29 this compared with ``<``, so a clearance was accepted at ``now == exp``
    # (handles and task admissions already expire at their deadline, with ``>=``).
    if exp_dt is not None and exp_dt <= now:
        raise ExpiredClearance(f"clearance expired at {exp_dt.isoformat()}")

    return AdmittedClearance(
        server_id=sub,
        issuer=iss,
        iat=iat_dt,
        exp=exp_dt,
        allowed_tools=frozenset(tools),
        fingerprint=_fingerprint(blob),
        raw=payload,
    )


# ---------------------------------------------------------------------------
# Admission
# ---------------------------------------------------------------------------


def _verdict(
    *,
    admitted: bool,
    server_id: str,
    tool_name: str,
    reason: str,
    fingerprint: str | None,
    warn: bool,
    key_id: str | None = None,
) -> ReceiptVerdict:
    """Build the per-decision :class:`ReceiptVerdict`.

    ``warn`` is true only when the config is in WARN mode AND the
    decision would otherwise have been a deny — that's the only case in
    which the verdict kind differs from a plain allow/block.
    """
    kind: ReceiptVerdictKind = "warn" if warn else ("allow" if admitted else "block")
    return ReceiptVerdict(
        guard="mcp_attested_admission",
        verdict=kind,
        tool_name=f"{server_id}:{tool_name}",
        detail=(
            f"reason={reason}; clearance_fp={fingerprint or '<none>'}; key_id={key_id or '<none>'}"
        ),
    )


def admit_tool(
    *,
    server_id: str,
    tool_name: str,
    clearance: AdmittedClearance | None,
    cfg: AttestedAdmissionConfig,
    error: ClearanceVerificationError | None = None,
) -> AdmissionDecision:
    """Decide whether ``tool_name`` from ``server_id`` may run.

    Pure function — no I/O, no audit emission. Callers (e.g.
    ``MCPProxyGuard``) are responsible for logging the returned
    :attr:`AdmissionDecision.verdict` through the existing audit / attest
    pipeline.

    Args:
        server_id: The MCP server identity the host is dispatching to.
            Compared to the verified clearance's ``sub`` claim.
        tool_name: The MCP tool being invoked.
        clearance: The result of :func:`verify_clearance`, or ``None`` if
            verification failed.
        cfg: The runtime config (used for ``enforcement_mode``).
        error: If ``clearance`` is ``None``, the verification error that
            explains why; used to build the deny reason. Ignored when
            ``clearance`` is not ``None``.

    Returns:
        :class:`AdmissionDecision` — ``admitted`` is True iff the
        clearance verified and the tool is in the allowlist, OR the
        config is in ``WARN`` mode.
    """
    warn_mode = cfg.enforcement_mode == "WARN"
    key_id = cfg.trust_root.key_id if cfg.trust_root is not None else None

    if clearance is None:
        reason = (
            f"clearance_verification_failed: {type(error).__name__}: {error}"
            if error is not None
            else "clearance_unavailable"
        )
        admitted = warn_mode  # WARN admits, ENFORCE denies
        return AdmissionDecision(
            admitted=admitted,
            server_id=server_id,
            tool_name=tool_name,
            reason=reason,
            clearance_fingerprint=None,
            verdict=_verdict(
                admitted=admitted,
                server_id=server_id,
                tool_name=tool_name,
                reason=reason,
                fingerprint=None,
                warn=warn_mode,  # the "would-have-denied" case
                key_id=key_id,
            ),
        )

    if clearance.server_id != server_id:
        reason = (
            f"clearance_subject_mismatch: clearance sub={clearance.server_id!r} "
            f"!= dispatched server_id={server_id!r}"
        )
        admitted = warn_mode
        return AdmissionDecision(
            admitted=admitted,
            server_id=server_id,
            tool_name=tool_name,
            reason=reason,
            clearance_fingerprint=clearance.fingerprint,
            verdict=_verdict(
                admitted=admitted,
                server_id=server_id,
                tool_name=tool_name,
                reason=reason,
                fingerprint=clearance.fingerprint,
                warn=warn_mode,
                key_id=key_id,
            ),
        )

    if tool_name not in clearance.allowed_tools:
        reason = f"tool_not_in_allowlist: {tool_name!r} not in {sorted(clearance.allowed_tools)!r}"
        admitted = warn_mode
        return AdmissionDecision(
            admitted=admitted,
            server_id=server_id,
            tool_name=tool_name,
            reason=reason,
            clearance_fingerprint=clearance.fingerprint,
            verdict=_verdict(
                admitted=admitted,
                server_id=server_id,
                tool_name=tool_name,
                reason=reason,
                fingerprint=clearance.fingerprint,
                warn=warn_mode,
                key_id=key_id,
            ),
        )

    # Happy path — admitted by the verified allowlist.
    return AdmissionDecision(
        admitted=True,
        server_id=server_id,
        tool_name=tool_name,
        reason="admitted_by_allowlist",
        clearance_fingerprint=clearance.fingerprint,
        verdict=_verdict(
            admitted=True,
            server_id=server_id,
            tool_name=tool_name,
            reason="admitted_by_allowlist",
            fingerprint=clearance.fingerprint,
            warn=False,
            key_id=key_id,
        ),
    )


def admit_server_tool(
    *,
    server_url: str,
    server_id: str,
    tool_name: str,
    cfg: AttestedAdmissionConfig,
) -> AdmissionDecision:
    """High-level orchestrator: fetch → verify → admit.

    Convenience wrapper that runs the full pipeline against a config. On
    any verification error, falls through to :func:`admit_tool` with
    ``clearance=None`` so the WARN/ENFORCE gate still fires.

    Args:
        server_url: Origin to fetch the clearance from (e.g.
            ``"https://mcp.example.com"``).
        server_id: Expected ``sub`` claim — usually a stable server identity.
        tool_name: MCP tool being invoked.
        cfg: Operator-pinned configuration.
    """
    fetcher = cfg.fetcher or _default_fetcher
    err: ClearanceVerificationError | None = None
    clearance: AdmittedClearance | None = None
    try:
        blob = fetcher(server_url, cfg.clearance_well_known_path)
        clearance = verify_clearance(blob, cfg)
    except Exception as exc:
        # Every input ends in a decision (0.11.0): a custom fetcher's own exception, or a
        # bug in a verifier branch, is a failed verification, named by its type only. Until
        # 0.11.0 anything but a ClearanceVerificationError escaped, in WARN mode too.
        err = (
            exc
            if isinstance(exc, ClearanceVerificationError)
            else ClearanceVerificationError(f"clearance check raised {type(exc).__name__}")
        )
        logger.warning(
            "attested_admission.verification_failed",
            server_url=server_url,
            server_id=server_id,
            error_type=type(exc).__name__,
            error=str(err),
            mode=cfg.enforcement_mode,
        )

    decision = admit_tool(
        server_id=server_id,
        tool_name=tool_name,
        clearance=clearance,
        cfg=cfg,
        error=err,
    )
    logger.info(
        "attested_admission.decision",
        mode=cfg.enforcement_mode,
        **decision.as_log_fields(),
    )
    return decision


__all__ = [
    "DEFAULT_CLOCK_SKEW",
    "DEFAULT_MAX_AGE",
    "DEFAULT_WELL_KNOWN_PATH",
    "MAX_CLEARANCE_BYTES",
    "AdmissionDecision",
    "AdmittedClearance",
    "AttestedAdmissionConfig",
    "ClearanceVerificationError",
    "EnforcementMode",
    "ExpiredClearance",
    "InvalidClearanceSignature",
    "MalformedClearance",
    "MissingClearance",
    "ToolNotAdmitted",
    "TrustRoot",
    "TrustRootError",
    "admit_server_tool",
    "admit_tool",
    "verify_clearance",
]
