"""Fail-opens fixed in 0.11.0, each with the input that got through before.

The proxy's audience/issuer check imported PyJWT and admitted every token without it, ran no
check at all for a request with no ``Authorization`` header (or one spelled in another case),
and the credential-scope check skipped its age and audience checks for a token it could not
read. Attested admission let ``ValueError`` / ``KeyError`` / ``RuntimeError`` /
``RecursionError`` escape ``admit_server_tool`` with no decision, in WARN mode too, loaded any
PEM whatever field it sat in, and accepted many encodings of one signature. The step 2.7
transport declaration took any truthy value as "authenticated" and "tls".
"""

from __future__ import annotations

import base64
import builtins
import json
import math
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

cryptography = pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization  # noqa: E402 - after the cryptography importorskip
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402 - after the cryptography importorskip
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402 - after the cryptography importorskip
from cryptography.hazmat.primitives.asymmetric.rsa import (  # noqa: E402 - after the cryptography importorskip
    generate_private_key as rsa_generate,
)

from agent_airlock.mcp_proxy_guard import (  # noqa: E402 - after the cryptography importorskip
    CredentialScope,
    MCPProxyConfig,
    MCPProxyGuard,
    MCPSecurityError,
    _decode_unverified_claims,
)
from agent_airlock.mcp_spec import attested_admission  # noqa: E402 - after the cryptography importorskip
from agent_airlock.mcp_spec.attested_admission import (  # noqa: E402 - after the cryptography importorskip
    AttestedAdmissionConfig,
    MalformedClearance,
    TrustRoot,
    TrustRootError,
    admit_server_tool,
    verify_clearance,
)
from agent_airlock.safe_types import (  # noqa: E402 - after the cryptography importorskip
    UnsafeDeserializationGuard,
    UnsafeDeserializationVerdict,
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jwt(claims: dict[str, Any]) -> str:
    """A compact JWS with the given claims and a dummy signature (never verified here)."""
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps(claims).encode())
    return f"{header}.{payload}.{_b64url(b'not-a-real-signature')}"


def _proxy(**config: Any) -> MCPProxyGuard:
    config.setdefault("block_token_passthrough", False)
    config.setdefault("bind_to_session", False)
    return MCPProxyGuard(MCPProxyConfig(**config))


def _request(**headers: str) -> dict[str, Any]:
    return {"headers": headers}


# ---------------------------------------------------------------------------
# MCPProxyGuard: audience and issuer
# ---------------------------------------------------------------------------


class TestTheTokenCheckDoesNotNeedPyJWT:
    """Until 0.11.0 ``import jwt`` failing returned True: every token was admitted."""

    @pytest.fixture(autouse=True)
    def _no_pyjwt(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setitem(sys.modules, "jwt", None)

    def test_a_wrong_audience_is_refused(self) -> None:
        guard = _proxy(required_token_audience="aud-expected")
        token = _jwt({"aud": "aud-other", "iss": "i"})
        with pytest.raises(MCPSecurityError) as err:
            guard.validate_request(_request(Authorization=f"Bearer {token}"))
        assert err.value.violation_type == "invalid_token"

    def test_a_wrong_issuer_is_refused(self) -> None:
        guard = _proxy(required_token_issuer="https://issuer.example")
        token = _jwt({"aud": "a", "iss": "https://evil.example"})
        with pytest.raises(MCPSecurityError):
            guard.validate_request(_request(Authorization=f"Bearer {token}"))

    def test_matching_claims_are_admitted(self) -> None:
        guard = _proxy(
            required_token_audience="aud-expected", required_token_issuer="https://i.example"
        )
        token = _jwt({"aud": ["x", "aud-expected"], "iss": "https://i.example"})
        guard.validate_request(_request(Authorization=f"Bearer {token}"))

    @pytest.mark.parametrize(
        "token",
        [
            "only.two",
            "a..c",
            f"{_b64url(b'{}')}.{_b64url(b'[1, 2]')}.{_b64url(b'sig')}",  # array payload
            _jwt({"aud": ["aud-expected", 7]}),  # aud list holding a non-string
            _jwt({"aud": {"value": "aud-expected"}}),
            f"{_b64url(b'{}')}.not*base64.{_b64url(b'sig')}",
            f"{_b64url(b'{}')}.{_b64url(b'[' * 5000)}.{_b64url(b'sig')}",
        ],
    )
    def test_an_unreadable_token_is_refused(self, token: str) -> None:
        guard = _proxy(required_token_audience="aud-expected")
        with pytest.raises(MCPSecurityError):
            guard.validate_request(_request(Authorization=f"Bearer {token}"))


class TestTheAuthorizationHeaderIsReadInAnyCase:
    def test_no_header_is_refused_when_an_audience_is_required(self) -> None:
        guard = _proxy(required_token_audience="aud-expected")
        with pytest.raises(MCPSecurityError) as err:
            guard.validate_request(_request())
        assert err.value.violation_type == "missing_token"

    def test_no_header_is_fine_when_nothing_is_required(self) -> None:
        _proxy().validate_request(_request())

    def test_an_upper_case_header_is_checked(self) -> None:
        guard = _proxy(required_token_audience="aud-expected")
        token = _jwt({"aud": "aud-other"})
        with pytest.raises(MCPSecurityError):
            guard.validate_request(_request(AUTHORIZATION=f"Bearer {token}"))

    def test_two_spellings_with_different_values_are_refused(self) -> None:
        guard = _proxy(required_token_audience="aud-expected")
        good = _jwt({"aud": "aud-expected"})
        bad = _jwt({"aud": "aud-other"})
        request = {"headers": {"Authorization": f"Bearer {good}", "AUTHORIZATION": bad}}
        with pytest.raises(MCPSecurityError) as err:
            guard.validate_request(request)
        assert err.value.violation_type == "conflicting_headers"


class TestTheStdlibDecoderMatchesPyJWT:
    @pytest.mark.parametrize(
        "claims",
        [{"aud": "a", "iss": "b", "iat": 1}, {"aud": ["a", "b"], "nested": {"k": [1, 2]}}, {}],
    )
    def test_same_claims_as_an_unverified_pyjwt_decode(self, claims: dict[str, Any]) -> None:
        jwt = pytest.importorskip("jwt")
        token = _jwt(claims)
        assert _decode_unverified_claims(token) == jwt.decode(
            token, options={"verify_signature": False}
        )


# ---------------------------------------------------------------------------
# MCPProxyGuard: per-tool credential scopes
# ---------------------------------------------------------------------------


def _scoped(**scope: Any) -> MCPProxyGuard:
    return _proxy(tool_scopes={"tool": CredentialScope(**scope)})


class TestAnUnreadableTokenFailsTheScopeCheck:
    """Until 0.11.0 an undecodable token skipped age, freshness and audience checks."""

    @pytest.mark.parametrize(
        "scope",
        [{"allowed_audiences": ["aud-x"]}, {"require_fresh_token": True}, {}],
    )
    def test_an_undecodable_token_is_refused(self, scope: dict[str, Any]) -> None:
        with pytest.raises(MCPSecurityError) as err:
            _scoped(**scope).validate_tool_credentials("tool", token="not-a-jwt")
        assert err.value.violation_type == "missing_credentials"

    def test_no_token_is_refused_when_an_audience_is_required(self) -> None:
        with pytest.raises(MCPSecurityError):
            _scoped(allowed_audiences=["aud-x"]).validate_tool_credentials("tool")

    def test_no_token_and_no_claim_checks_still_passes(self) -> None:
        _scoped().validate_tool_credentials("tool")

    @pytest.mark.parametrize("iat", ["1700000000", True, math.nan, math.inf, [1]])
    def test_an_iat_that_is_not_a_number_is_refused(self, iat: object) -> None:
        with pytest.raises(MCPSecurityError):
            _scoped().validate_tool_credentials("tool", token_claims={"iat": iat})

    def test_a_non_list_audience_is_a_mismatch_not_a_crash(self) -> None:
        with pytest.raises(MCPSecurityError) as err:
            _scoped(allowed_audiences=["aud-x"]).validate_tool_credentials(
                "tool", token_claims={"aud": 12}
            )
        assert err.value.violation_type == "audience_mismatch"


# ---------------------------------------------------------------------------
# Attested admission: every input ends in a decision
# ---------------------------------------------------------------------------


def _now() -> int:
    return int(datetime.now(tz=UTC).timestamp())


def _signed(priv: Any, header: dict[str, Any], payload: dict[str, Any] | None = None) -> bytes:
    body = payload or {"iss": "https://i", "sub": "srv", "iat": _now(), "tools": ["read"]}
    h = _b64url(json.dumps(header).encode())
    p = _b64url(json.dumps(body).encode())
    return f"{h}.{p}.{_b64url(priv.sign(f'{h}.{p}'.encode()))}".encode()


def _pem(public_key: Any) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _admit(root: TrustRoot, blob: bytes | Any, mode: str = "ENFORCE", **cfg: Any) -> Any:
    config = AttestedAdmissionConfig(
        trust_root=root,
        enforcement_mode=mode,  # type: ignore[arg-type]
        fetcher=cfg.pop("fetcher", lambda _u, _p: blob),
        max_clearance_age=timedelta(days=1),
        **cfg,
    )
    return admit_server_tool(
        server_url="https://srv", server_id="srv", tool_name="read", cfg=config
    )


def _ed_blob() -> tuple[bytes, Ed25519PrivateKey]:
    priv = Ed25519PrivateKey.generate()
    return _signed(priv, {"alg": "EdDSA"}), priv


def _roots_that_cannot_load() -> list[tuple[str, TrustRoot]]:
    mldsa_pub = _pem(mldsa.MLDSA65PrivateKey.generate().public_key())
    rsa_pub = _pem(rsa_generate(public_exponent=65537, key_size=2048).public_key())
    return [
        ("mldsa key in ed25519_pem", TrustRoot(key_id="k", ed25519_pem=mldsa_pub)),
        ("rsa key in ed25519_pem", TrustRoot(key_id="k", ed25519_pem=rsa_pub)),
        ("garbage pem", TrustRoot(key_id="k", ed25519_pem=b"-----BEGIN nothing")),
        ("jwk missing x", TrustRoot(key_id="k", jwks={"keys": [{"kty": "OKP", "crv": "Ed25519"}]})),
        (
            "jwk x not a string",
            TrustRoot(key_id="k", jwks={"keys": [{"kty": "OKP", "crv": "Ed25519", "x": 5}]}),
        ),
        ("only unknown kty", TrustRoot(key_id="k", jwks={"keys": [{"kty": "EC", "x": "AA"}]})),
        ("keys is a mapping", TrustRoot(key_id="k", jwks={"keys": {"kty": "OKP"}})),
        ("jwks is a list", TrustRoot(key_id="k", jwks=[1, 2])),  # type: ignore[arg-type]
        (
            "okp on the wrong curve",
            TrustRoot(
                key_id="k",
                jwks={"keys": [{"kty": "OKP", "crv": "X25519", "x": _b64url(bytes(32))}]},
            ),
        ),
    ]


class TestATrustRootThatCannotLoadIsADecision:
    @pytest.mark.parametrize(("label", "root"), _roots_that_cannot_load())
    def test_enforce_refuses_with_a_receipt(self, label: str, root: TrustRoot) -> None:
        blob, _ = _ed_blob()
        decision = _admit(root, blob)
        assert decision.admitted is False, label
        assert decision.verdict.verdict == "block"
        assert "TrustRootError" in decision.reason or "MalformedClearance" in decision.reason

    @pytest.mark.parametrize(("label", "root"), _roots_that_cannot_load())
    def test_warn_admits_and_logs(self, label: str, root: TrustRoot) -> None:
        blob, _ = _ed_blob()
        decision = _admit(root, blob, mode="WARN")
        assert decision.admitted is True, label
        assert decision.verdict.verdict == "warn"

    def test_an_rsa_key_under_2048_bits_is_refused(self) -> None:
        small = rsa_generate(public_exponent=65537, key_size=1024)
        with pytest.raises(TrustRootError):
            verify_clearance(
                b"e30.e30.AA",
                AttestedAdmissionConfig(
                    trust_root=TrustRoot(key_id="k", rsa_pem=_pem(small.public_key()))
                ),
            )

    def test_the_key_id_is_recorded_in_the_verdict(self) -> None:
        blob, priv = _ed_blob()
        decision = _admit(TrustRoot(key_id="op-key-7", ed25519_pem=_pem(priv.public_key())), blob)
        assert decision.admitted is True
        assert "key_id=op-key-7" in decision.verdict.detail


class TestAClearanceThatBreaksTheParserIsADecision:
    def test_a_deeply_nested_header_is_malformed(self) -> None:
        priv = Ed25519PrivateKey.generate()
        h = _b64url(b"[" * 200_000)
        blob = f"{h}.{_b64url(b'{}')}.{_b64url(b'sig')}".encode()
        root = TrustRoot(key_id="k", ed25519_pem=_pem(priv.public_key()))
        assert _admit(root, blob).admitted is False
        with pytest.raises(MalformedClearance):
            verify_clearance(blob, AttestedAdmissionConfig(trust_root=root))

    def test_a_non_canonical_signature_encoding_is_refused(self) -> None:
        blob, priv = _ed_blob()
        head, body, sig = blob.decode().split(".")
        root = TrustRoot(key_id="k", ed25519_pem=_pem(priv.public_key()))
        assert _admit(root, blob).admitted is True
        # Until 0.11.0 a character outside the alphabet was dropped: same signature,
        # different bytes, different fingerprint.
        spoofed = f"{head}.{body}.{sig[:5]}*{sig[5:]}".encode()
        assert _admit(root, spoofed).admitted is False

    def test_a_crit_header_is_refused(self) -> None:
        priv = Ed25519PrivateKey.generate()
        blob = _signed(priv, {"alg": "EdDSA", "crit": ["exp"]})
        root = TrustRoot(key_id="k", ed25519_pem=_pem(priv.public_key()))
        decision = _admit(root, blob)
        assert decision.admitted is False
        assert "crit" in decision.reason

    def test_an_oversized_document_is_refused(self) -> None:
        priv = Ed25519PrivateKey.generate()
        root = TrustRoot(key_id="k", ed25519_pem=_pem(priv.public_key()))
        big = b"a" * (attested_admission.MAX_CLEARANCE_BYTES + 1)
        assert _admit(root, big).admitted is False

    @pytest.mark.parametrize("returned", ["text, not bytes", None, 42])
    def test_a_fetcher_that_returns_no_bytes_is_refused(self, returned: object) -> None:
        priv = Ed25519PrivateKey.generate()
        root = TrustRoot(key_id="k", ed25519_pem=_pem(priv.public_key()))
        assert _admit(root, returned).admitted is False

    @pytest.mark.parametrize("error", [OSError("disk"), KeyError("x"), RuntimeError("boom")])
    def test_a_fetcher_that_raises_is_a_decision(self, error: Exception) -> None:
        priv = Ed25519PrivateKey.generate()
        root = TrustRoot(key_id="k", ed25519_pem=_pem(priv.public_key()))

        def fetcher(_url: str, _path: str) -> bytes:
            raise error

        refused = _admit(root, b"", fetcher=fetcher)
        assert refused.admitted is False
        assert type(error).__name__ in refused.reason
        warned = _admit(root, b"", mode="WARN", fetcher=fetcher)
        assert warned.admitted is True and warned.verdict.verdict == "warn"

    def test_a_missing_cryptography_is_a_decision(self, monkeypatch: pytest.MonkeyPatch) -> None:
        blob, priv = _ed_blob()
        root = TrustRoot(key_id="k", ed25519_pem=_pem(priv.public_key()))
        real_import = builtins.__import__

        def no_cryptography(name: str, *args: Any, **kwargs: Any) -> Any:
            if name.startswith("cryptography"):
                raise ImportError(name)
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", no_cryptography)
        decision = _admit(root, blob)
        assert decision.admitted is False
        assert "TrustRootError" in decision.reason


# ---------------------------------------------------------------------------
# Step 2.7: the transport declaration takes booleans only
# ---------------------------------------------------------------------------


class TestTheTransportDeclarationTakesBooleans:
    @pytest.mark.parametrize(
        "declared",
        [
            {"authenticated": "no", "tls": "no"},
            {"authenticated": 1, "tls": 1},
            {"auth": "false", "encrypted": "false"},
            {"authenticated": True, "tls": "yes"},
        ],
    )
    def test_a_truthy_non_boolean_is_not_a_declaration(self, declared: dict[str, Any]) -> None:
        guard = UnsafeDeserializationGuard(require_authenticated_transport=True)
        decision = guard.evaluate({"payload": b"plain bytes"}, transport=declared)
        assert decision.verdict is UnsafeDeserializationVerdict.DENY_UNAUTHENTICATED_TRANSPORT

    def test_true_booleans_still_declare_it(self) -> None:
        guard = UnsafeDeserializationGuard(require_authenticated_transport=True)
        decision = guard.evaluate(
            {"payload": b"plain bytes"}, transport={"authenticated": True, "tls": True}
        )
        assert decision.verdict is not UnsafeDeserializationVerdict.DENY_UNAUTHENTICATED_TRANSPORT
