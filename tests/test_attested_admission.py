"""Tests for MCP Attested Tool-Server Admission (RFC arXiv:2605.24248).

These tests exercise the full pipeline — clearance fetch → offline
signature verification → per-server allowlist admission — using
in-process generated key pairs. No signing key ever leaves the test
process, so committing them to the repo is impossible.

Coverage matrix:

- Signed-valid clearance admits **only** allowlisted tools.
- Tampered signature denies under ENFORCE, warns under WARN.
- Expired clearance (stale ``iat``) denies under ENFORCE, warns under WARN.
- Explicit ``exp`` in the past denies regardless of ``iat`` freshness.
- Server with no clearance document (missing well-known doc) denies
  under ENFORCE, warns under WARN.
- Subject-mismatch (clearance ``sub`` != dispatched ``server_id``)
  denies under ENFORCE, warns under WARN.
- RSA-PSS trust roots verify in addition to the Ed25519 default.
- JWKS-shaped trust roots verify (OKP; RSA and AKP since 0.11.0), the key chosen by
  ``kid``.
- ML-DSA-44/65/87 trust roots (0.11.0), the header ``alg`` bound to the pinned key,
  and NIST ACVP sigVer known answers through the same backend call.
- The audit receipt fingerprint matches the SHA-256 of the raw bytes.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

# These tests require the [attested] extra; skip the whole module if
# cryptography is not importable so a base-install CI matrix still runs
# the rest of the suite cleanly.
cryptography = pytest.importorskip("cryptography")
from cryptography.exceptions import InvalidSignature  # noqa: E402 - after the cryptography importorskip
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402 - after the cryptography importorskip
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402 - after the cryptography importorskip
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.padding import MGF1, PSS  # noqa: E402 - after the cryptography importorskip
from cryptography.hazmat.primitives.asymmetric.rsa import (  # noqa: E402 - after the cryptography importorskip
    generate_private_key as rsa_generate,
)

from agent_airlock.mcp_spec.attested_admission import (  # noqa: E402 - after the cryptography importorskip
    AdmissionDecision,
    AttestedAdmissionConfig,
    ClearanceVerificationError,
    ExpiredClearance,
    InvalidClearanceSignature,
    MalformedClearance,
    MissingClearance,
    TrustRoot,
    TrustRootError,
    admit_server_tool,
    admit_tool,
    verify_clearance,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _ed25519_sign_clearance(payload: dict[str, Any], priv: Ed25519PrivateKey) -> bytes:
    """Build a JWS-compact token signed with Ed25519. Returns raw bytes
    suitable for handing to ``verify_clearance``."""
    header = {"alg": "EdDSA", "typ": "MCP-CLEARANCE"}
    h_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = priv.sign(signing_input)
    return f"{h_b64}.{p_b64}.{_b64url(sig)}".encode("ascii")


def _rsa_sign_clearance(payload: dict[str, Any], priv: Any) -> bytes:
    header = {"alg": "PS256", "typ": "MCP-CLEARANCE"}
    h_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = priv.sign(
        signing_input,
        PSS(mgf=MGF1(hashes.SHA256()), salt_length=PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return f"{h_b64}.{p_b64}.{_b64url(sig)}".encode("ascii")


def _ed25519_pubkey_pem(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _now_unix() -> int:
    return int(datetime.now(tz=UTC).timestamp())


@pytest.fixture
def ed25519_keypair() -> tuple[Ed25519PrivateKey, bytes]:
    priv = Ed25519PrivateKey.generate()
    return priv, _ed25519_pubkey_pem(priv)


@pytest.fixture
def ed25519_config(
    ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
) -> tuple[Ed25519PrivateKey, AttestedAdmissionConfig]:
    priv, pem = ed25519_keypair
    cfg = AttestedAdmissionConfig(
        trust_root=TrustRoot(key_id="test-ed25519-2026", ed25519_pem=pem),
        enforcement_mode="ENFORCE",
        max_clearance_age=timedelta(days=30),
    )
    return priv, cfg


def _make_clearance(
    priv: Ed25519PrivateKey,
    *,
    server_id: str = "srv-alpha",
    iat: int | None = None,
    exp: int | None = None,
    tools: list[str] | None = None,
    issuer: str = "https://mcp.example.com",
) -> bytes:
    payload: dict[str, Any] = {
        "iss": issuer,
        "sub": server_id,
        "iat": iat if iat is not None else _now_unix(),
        "tools": tools if tools is not None else ["read", "search"],
    }
    if exp is not None:
        payload["exp"] = exp
    return _ed25519_sign_clearance(payload, priv)


# ---------------------------------------------------------------------------
# Happy path — signed-valid admits only allowlisted tools
# ---------------------------------------------------------------------------


class TestSignedValidClearance:
    def test_admits_allowlisted_tool(
        self,
        ed25519_config: tuple[Ed25519PrivateKey, AttestedAdmissionConfig],
    ) -> None:
        priv, cfg = ed25519_config
        clearance = verify_clearance(_make_clearance(priv, tools=["read", "search"]), cfg)

        decision = admit_tool(
            server_id="srv-alpha",
            tool_name="read",
            clearance=clearance,
            cfg=cfg,
        )

        assert decision.admitted is True
        assert decision.verdict.verdict == "allow"
        assert decision.reason == "admitted_by_allowlist"
        assert decision.clearance_fingerprint == clearance.fingerprint

    def test_denies_non_allowlisted_tool(
        self,
        ed25519_config: tuple[Ed25519PrivateKey, AttestedAdmissionConfig],
    ) -> None:
        priv, cfg = ed25519_config
        clearance = verify_clearance(_make_clearance(priv, tools=["read"]), cfg)

        decision = admit_tool(
            server_id="srv-alpha",
            tool_name="write",
            clearance=clearance,
            cfg=cfg,
        )

        assert decision.admitted is False
        assert decision.verdict.verdict == "block"
        assert "tool_not_in_allowlist" in decision.reason
        assert decision.clearance_fingerprint == clearance.fingerprint

    def test_warn_mode_admits_non_allowlisted_with_warn_verdict(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        priv, pem = ed25519_keypair
        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="test", ed25519_pem=pem),
            enforcement_mode="WARN",
        )
        clearance = verify_clearance(_make_clearance(priv, tools=["read"]), cfg)

        decision = admit_tool(
            server_id="srv-alpha",
            tool_name="write",
            clearance=clearance,
            cfg=cfg,
        )

        assert decision.admitted is True  # WARN admits
        assert decision.verdict.verdict == "warn"


# ---------------------------------------------------------------------------
# Tampered signature
# ---------------------------------------------------------------------------


class TestTamperedSignature:
    def test_enforce_denies(
        self,
        ed25519_config: tuple[Ed25519PrivateKey, AttestedAdmissionConfig],
    ) -> None:
        priv, cfg = ed25519_config
        good = _make_clearance(priv)
        # Flip a byte in the payload segment.
        h, p, s = good.decode().split(".")
        # Re-encode the payload b64 with one base64 char swapped (still
        # valid b64 but decodes to different bytes).
        tampered_p = "A" + p[1:] if p[0] != "A" else "B" + p[1:]
        tampered = f"{h}.{tampered_p}.{s}".encode()

        with pytest.raises((InvalidClearanceSignature, MalformedClearance)):
            verify_clearance(tampered, cfg)

        # End-to-end via admit_server_tool also denies.
        decision = admit_server_tool(
            server_url="https://mcp.example.com",
            server_id="srv-alpha",
            tool_name="read",
            cfg=AttestedAdmissionConfig(
                trust_root=cfg.trust_root,
                enforcement_mode="ENFORCE",
                fetcher=lambda _u, _p: tampered,
            ),
        )
        assert decision.admitted is False
        assert decision.verdict.verdict == "block"

    def test_warn_mode_admits_with_warn_verdict(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        priv, pem = ed25519_keypair
        good = _make_clearance(priv)
        h, p, s = good.decode().split(".")
        tampered_p = "A" + p[1:] if p[0] != "A" else "B" + p[1:]
        tampered = f"{h}.{tampered_p}.{s}".encode()

        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="test", ed25519_pem=pem),
            enforcement_mode="WARN",
            fetcher=lambda _u, _p: tampered,
        )

        decision = admit_server_tool(
            server_url="https://mcp.example.com",
            server_id="srv-alpha",
            tool_name="read",
            cfg=cfg,
        )
        assert decision.admitted is True
        assert decision.verdict.verdict == "warn"
        assert decision.clearance_fingerprint is None
        assert "clearance_verification_failed" in decision.reason


# ---------------------------------------------------------------------------
# Expiry
# ---------------------------------------------------------------------------


class TestExpiry:
    def test_stale_iat_denies_under_enforce(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        priv, pem = ed25519_keypair
        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="test", ed25519_pem=pem),
            enforcement_mode="ENFORCE",
            max_clearance_age=timedelta(days=1),
        )
        stale = _make_clearance(
            priv,
            iat=_now_unix() - int(timedelta(days=2).total_seconds()),
        )
        with pytest.raises(ExpiredClearance):
            verify_clearance(stale, cfg)

    def test_stale_iat_warns_under_warn(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        priv, pem = ed25519_keypair
        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="test", ed25519_pem=pem),
            enforcement_mode="WARN",
            max_clearance_age=timedelta(days=1),
            fetcher=lambda _u, _p: _make_clearance(
                priv, iat=_now_unix() - int(timedelta(days=2).total_seconds())
            ),
        )
        decision = admit_server_tool(
            server_url="https://mcp.example.com",
            server_id="srv-alpha",
            tool_name="read",
            cfg=cfg,
        )
        assert decision.admitted is True
        assert decision.verdict.verdict == "warn"
        assert "ExpiredClearance" in decision.reason

    def test_explicit_exp_in_past_denies(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        priv, pem = ed25519_keypair
        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="test", ed25519_pem=pem),
            enforcement_mode="ENFORCE",
        )
        blob = _make_clearance(
            priv,
            iat=_now_unix() - 60,
            exp=_now_unix() - 30,  # Already expired
        )
        with pytest.raises(ExpiredClearance):
            verify_clearance(blob, cfg)


class TestExpiryBoundary:
    """0.10.29: a clearance is expired at its ``exp`` second (RFC 7519 4.1.4).

    Raised in modelcontextprotocol/python-sdk#3729: under RFC 7519 a token must not be
    accepted on or after ``exp``. ``verify_clearance`` compared with ``<``, so a clearance
    was accepted at ``now == exp``.
    """

    _NOW = datetime(2026, 10, 31, 12, 0, 0, tzinfo=UTC)

    def _verify(self, keypair: tuple[Ed25519PrivateKey, bytes], exp_offset: int) -> Any:
        priv, pem = keypair
        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="test", ed25519_pem=pem),
            enforcement_mode="ENFORCE",
            clock=lambda: self._NOW,
        )
        now = int(self._NOW.timestamp())
        blob = _make_clearance(priv, iat=now - 60, exp=now + exp_offset)
        return verify_clearance(blob, cfg)

    def test_exp_equal_to_now_is_expired(
        self, ed25519_keypair: tuple[Ed25519PrivateKey, bytes]
    ) -> None:
        with pytest.raises(ExpiredClearance):
            self._verify(ed25519_keypair, 0)

    def test_exp_one_second_ahead_is_admitted(
        self, ed25519_keypair: tuple[Ed25519PrivateKey, bytes]
    ) -> None:
        assert self._verify(ed25519_keypair, 1).server_id == "srv-alpha"

    def test_exp_one_second_behind_is_expired(
        self, ed25519_keypair: tuple[Ed25519PrivateKey, bytes]
    ) -> None:
        with pytest.raises(ExpiredClearance):
            self._verify(ed25519_keypair, -1)

    def test_a_handle_at_its_deadline_is_expired(self) -> None:
        """Control: handles already expire at the deadline (``>=``)."""
        from agent_airlock.handles import IssuedHandle

        handle = IssuedHandle(
            handle="h", issuer="tool", scope="s", run_id="r", issued_at=100.0, ttl_seconds=10.0
        )
        assert handle.is_expired(now=110.0) is True
        assert handle.is_expired(now=109.999) is False

    def test_a_task_admission_at_its_expiry_is_refused(self) -> None:
        """Control: a task's authorizing token expires at ``expires_at`` (``>=``)."""
        from agent_airlock.mcp_spec.tasks_lifecycle_guard import (
            TaskLifecycleError,
            admit_task,
            check_task_op,
            new_registry,
        )

        registry = new_registry()
        admit_task(registry, "task-1", scopes="tasks", issuer="as", principal="p", expires_at=500.0)
        check = {"live_scopes": "tasks", "live_issuer": "as", "principal": "p"}
        check_task_op(registry, "tasks/get", "task-1", now=499.0, **check)
        with pytest.raises(TaskLifecycleError):
            check_task_op(registry, "tasks/get", "task-1", now=500.0, **check)


# ---------------------------------------------------------------------------
# Missing well-known document
# ---------------------------------------------------------------------------


class TestMissingClearance:
    def test_enforce_denies(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        _, pem = ed25519_keypair

        def _absent(_u: str, _p: str) -> bytes:
            raise MissingClearance("404")

        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="test", ed25519_pem=pem),
            enforcement_mode="ENFORCE",
            fetcher=_absent,
        )

        decision = admit_server_tool(
            server_url="https://mcp.example.com",
            server_id="srv-alpha",
            tool_name="read",
            cfg=cfg,
        )
        assert decision.admitted is False
        assert decision.verdict.verdict == "block"
        assert "MissingClearance" in decision.reason

    def test_warn_admits(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        _, pem = ed25519_keypair

        def _absent(_u: str, _p: str) -> bytes:
            raise MissingClearance("404")

        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="test", ed25519_pem=pem),
            enforcement_mode="WARN",
            fetcher=_absent,
        )

        decision = admit_server_tool(
            server_url="https://mcp.example.com",
            server_id="srv-alpha",
            tool_name="read",
            cfg=cfg,
        )
        assert decision.admitted is True
        assert decision.verdict.verdict == "warn"


# ---------------------------------------------------------------------------
# Subject mismatch
# ---------------------------------------------------------------------------


class TestSubjectMismatch:
    def test_enforce_denies(
        self,
        ed25519_config: tuple[Ed25519PrivateKey, AttestedAdmissionConfig],
    ) -> None:
        priv, cfg = ed25519_config
        clearance = verify_clearance(_make_clearance(priv, server_id="srv-alpha"), cfg)

        decision = admit_tool(
            server_id="srv-beta",  # Different
            tool_name="read",
            clearance=clearance,
            cfg=cfg,
        )
        assert decision.admitted is False
        assert "clearance_subject_mismatch" in decision.reason


# ---------------------------------------------------------------------------
# Fingerprint stability
# ---------------------------------------------------------------------------


class TestFingerprint:
    def test_fingerprint_is_sha256_of_raw_bytes(
        self,
        ed25519_config: tuple[Ed25519PrivateKey, AttestedAdmissionConfig],
    ) -> None:
        from hashlib import sha256

        priv, cfg = ed25519_config
        blob = _make_clearance(priv)
        clearance = verify_clearance(blob, cfg)

        assert clearance.fingerprint == sha256(blob).hexdigest()


# ---------------------------------------------------------------------------
# RSA-PSS trust root
# ---------------------------------------------------------------------------


class TestRSATrustRoot:
    def test_rsa_pss_verifies(self) -> None:
        priv = rsa_generate(public_exponent=65537, key_size=2048)
        pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="test-rsa", rsa_pem=pem),
            enforcement_mode="ENFORCE",
        )
        payload = {
            "iss": "https://mcp.example.com",
            "sub": "srv-alpha",
            "iat": _now_unix(),
            "tools": ["read"],
        }
        blob = _rsa_sign_clearance(payload, priv)

        clearance = verify_clearance(blob, cfg)
        decision = admit_tool(
            server_id="srv-alpha",
            tool_name="read",
            clearance=clearance,
            cfg=cfg,
        )
        assert decision.admitted is True


# ---------------------------------------------------------------------------
# JWKS trust root (OKP / Ed25519)
# ---------------------------------------------------------------------------


class TestJWKSTrustRoot:
    def test_jwks_okp_verifies(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        priv, _ = ed25519_keypair
        raw_pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        jwks = {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "kid": "test-1",
                    "x": base64.urlsafe_b64encode(raw_pub).rstrip(b"=").decode("ascii"),
                }
            ]
        }
        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="test-jwks", jwks=jwks),
            enforcement_mode="ENFORCE",
        )
        clearance = verify_clearance(_make_clearance(priv), cfg)
        decision = admit_tool(
            server_id="srv-alpha",
            tool_name="read",
            clearance=clearance,
            cfg=cfg,
        )
        assert decision.admitted is True


# ---------------------------------------------------------------------------
# Pure-function discipline & config validation
# ---------------------------------------------------------------------------


class TestConfigValidation:
    def test_trust_root_rejects_zero_keys(self) -> None:
        with pytest.raises(ValueError, match="exactly one"):
            TrustRoot(key_id="t")

    def test_trust_root_rejects_two_keys(self) -> None:
        with pytest.raises(ValueError, match="exactly one"):
            TrustRoot(
                key_id="t",
                ed25519_pem=b"-----BEGIN PUBLIC KEY-----\n...",
                rsa_pem=b"-----BEGIN PUBLIC KEY-----\n...",
            )

    def test_config_rejects_unknown_mode(self) -> None:
        with pytest.raises(ValueError, match="enforcement_mode"):
            AttestedAdmissionConfig(enforcement_mode="MAYBE")  # type: ignore[arg-type]

    def test_config_rejects_nonpositive_max_age(self) -> None:
        with pytest.raises(ValueError, match="positive timedelta"):
            AttestedAdmissionConfig(max_clearance_age=timedelta(0))

    def test_verify_without_trust_root_raises_malformed(self) -> None:
        cfg = AttestedAdmissionConfig(enforcement_mode="ENFORCE")
        with pytest.raises(MalformedClearance, match="no trust_root"):
            verify_clearance(b"a.b.c", cfg)

    def test_admit_tool_returns_admissiondecision(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        _, pem = ed25519_keypair
        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="t", ed25519_pem=pem),
            enforcement_mode="ENFORCE",
        )
        decision = admit_tool(
            server_id="s",
            tool_name="t",
            clearance=None,
            cfg=cfg,
            error=ClearanceVerificationError("forced"),
        )
        assert isinstance(decision, AdmissionDecision)
        assert decision.admitted is False
        assert decision.verdict.guard == "mcp_attested_admission"


# ---------------------------------------------------------------------------
# Malformed inputs
# ---------------------------------------------------------------------------


class TestMalformedInputs:
    def test_non_jws_compact_raises(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        _, pem = ed25519_keypair
        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="t", ed25519_pem=pem),
        )
        with pytest.raises(MalformedClearance):
            verify_clearance(b"not-a-jws-token", cfg)

    def test_missing_sub_raises(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        priv, pem = ed25519_keypair
        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="t", ed25519_pem=pem),
        )
        # Build a valid signature over a payload missing 'sub'.
        payload = {
            "iss": "x",
            "iat": _now_unix(),
            "tools": ["read"],
        }
        blob = _ed25519_sign_clearance(payload, priv)
        with pytest.raises(MalformedClearance, match="sub"):
            verify_clearance(blob, cfg)


# ---------------------------------------------------------------------------
# MCPProxyGuard integration
# ---------------------------------------------------------------------------


class TestPresetFactoryDiscoverable:
    """The `mcp_attested_admission_defaults` factory must appear in
    `policy_presets.list_active()` so `airlock graph` and the OWASP
    coverage matrix can enumerate it without ad-hoc package walking."""

    def test_factory_returns_attested_admission_config(self) -> None:
        from agent_airlock.mcp_spec.attested_admission import AttestedAdmissionConfig
        from agent_airlock.policy_presets import mcp_attested_admission_defaults

        cfg = mcp_attested_admission_defaults()
        assert isinstance(cfg, AttestedAdmissionConfig)
        assert cfg.enforcement_mode == "ENFORCE"  # deny-by-default
        assert cfg.clearance_well_known_path == "/.well-known/mcp-clearance"
        assert cfg.max_clearance_age == timedelta(days=30)
        assert cfg.trust_root is None  # operator must supply

    def test_factory_listed_by_list_active(self) -> None:
        from agent_airlock.policy_presets import list_active

        names = {meta.preset_id for meta in list_active()}
        assert "mcp_attested_admission_defaults" in names

    def test_factory_round_trip_with_trust_root(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        from agent_airlock.policy_presets import mcp_attested_admission_defaults

        _, pem = ed25519_keypair
        cfg = mcp_attested_admission_defaults(
            trust_root=TrustRoot(key_id="op-pinned", ed25519_pem=pem),
            enforcement_mode="WARN",
            max_clearance_age_days=7,
        )
        assert cfg.enforcement_mode == "WARN"
        assert cfg.max_clearance_age == timedelta(days=7)
        assert cfg.trust_root is not None
        assert cfg.trust_root.key_id == "op-pinned"


class TestMCPProxyGuardIntegration:
    def test_audit_tool_admission_delegates(
        self,
        ed25519_keypair: tuple[Ed25519PrivateKey, bytes],
    ) -> None:
        from agent_airlock.mcp_proxy_guard import MCPProxyConfig, MCPProxyGuard

        priv, pem = ed25519_keypair
        cfg = AttestedAdmissionConfig(
            trust_root=TrustRoot(key_id="t", ed25519_pem=pem),
            enforcement_mode="ENFORCE",
            fetcher=lambda _u, _p: _make_clearance(priv, tools=["read"]),
        )
        guard = MCPProxyGuard(MCPProxyConfig(attested_admission=cfg))

        decision = guard.audit_tool_admission(
            server_url="https://mcp.example.com",
            server_id="srv-alpha",
            tool_name="read",
        )
        assert decision.admitted is True
        assert decision.verdict.guard == "mcp_attested_admission"

    def test_audit_tool_admission_unconfigured_raises(self) -> None:
        from agent_airlock.mcp_proxy_guard import (
            MCPProxyConfig,
            MCPProxyGuard,
            MCPSecurityError,
        )

        guard = MCPProxyGuard(MCPProxyConfig())
        with pytest.raises(MCPSecurityError, match="attested_admission"):
            guard.audit_tool_admission(
                server_url="https://x",
                server_id="srv-alpha",
                tool_name="read",
            )


# ---------------------------------------------------------------------------
# 0.11.0: ML-DSA trust roots, the header alg bound to the key, JWKS key choice
# ---------------------------------------------------------------------------

_FIXTURES = Path(__file__).parent / "fixtures" / "mldsa"
_MLDSA_NAMES = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


@pytest.fixture
def mldsa_module() -> Any:
    """``cryptography``'s ML-DSA module; CI's no-skip step turns a skip here red."""
    return pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")


def _mldsa_private(mldsa_module: Any, alg: str) -> Any:
    digits = alg.rsplit("-", 1)[1]
    return getattr(mldsa_module, f"MLDSA{digits}PrivateKey").generate()


def _sign_jws(
    priv: Any,
    header: dict[str, Any],
    payload: dict[str, Any] | None = None,
    *,
    context: bytes | None = None,
) -> bytes:
    body = payload or {
        "iss": "https://mcp.example.com",
        "sub": "srv-alpha",
        "iat": _now_unix(),
        "tools": ["read"],
    }
    h_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p_b64 = _b64url(json.dumps(body, separators=(",", ":")).encode())
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = priv.sign(signing_input, context) if context else priv.sign(signing_input)
    return f"{h_b64}.{p_b64}.{_b64url(sig)}".encode("ascii")


def _spki_pem(public_key: Any) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _cfg(root: TrustRoot, blob: bytes = b"", mode: str = "ENFORCE") -> AttestedAdmissionConfig:
    return AttestedAdmissionConfig(
        trust_root=root,
        enforcement_mode=mode,  # type: ignore[arg-type]
        fetcher=lambda _u, _p: blob,
    )


def _admit(root: TrustRoot, blob: bytes, mode: str = "ENFORCE") -> AdmissionDecision:
    return admit_server_tool(
        server_url="https://mcp.example.com",
        server_id="srv-alpha",
        tool_name="read",
        cfg=_cfg(root, blob, mode),
    )


class TestMLDSATrustRoot:
    @pytest.mark.parametrize("alg", _MLDSA_NAMES)
    def test_a_clearance_signed_with_each_parameter_set_admits(
        self, mldsa_module: Any, alg: str
    ) -> None:
        priv = _mldsa_private(mldsa_module, alg)
        root = TrustRoot(key_id=f"op-{alg}", mldsa_pem=_spki_pem(priv.public_key()))
        blob = _sign_jws(priv, {"alg": alg, "typ": "MCP-CLEARANCE"})
        clearance = verify_clearance(blob, _cfg(root))
        assert clearance.allowed_tools == frozenset({"read"})
        decision = _admit(root, blob)
        assert decision.admitted is True
        assert decision.verdict.verdict == "allow"

    def test_a_tampered_payload_is_refused(self, mldsa_module: Any) -> None:
        priv = _mldsa_private(mldsa_module, "ML-DSA-65")
        root = TrustRoot(key_id="k", mldsa_pem=_spki_pem(priv.public_key()))
        head, _, sig = _sign_jws(priv, {"alg": "ML-DSA-65"}).decode().split(".")
        forged = _b64url(
            json.dumps(
                {"iss": "x", "sub": "srv-alpha", "iat": _now_unix(), "tools": ["read", "write"]}
            ).encode()
        )
        with pytest.raises(InvalidClearanceSignature):
            verify_clearance(f"{head}.{forged}.{sig}".encode(), _cfg(root))

    def test_a_44_signature_under_a_65_root_is_refused(self, mldsa_module: Any) -> None:
        signer = _mldsa_private(mldsa_module, "ML-DSA-44")
        pinned = _mldsa_private(mldsa_module, "ML-DSA-65")
        root = TrustRoot(key_id="k", mldsa_pem=_spki_pem(pinned.public_key()))
        with pytest.raises(MalformedClearance, match="does not match"):
            verify_clearance(_sign_jws(signer, {"alg": "ML-DSA-44"}), _cfg(root))
        with pytest.raises(InvalidClearanceSignature):
            verify_clearance(_sign_jws(signer, {"alg": "ML-DSA-65"}), _cfg(root))

    def test_a_signature_under_a_non_empty_context_is_refused(self, mldsa_module: Any) -> None:
        """RFC 9964 signs with the empty context; any other context must not verify."""
        priv = _mldsa_private(mldsa_module, "ML-DSA-65")
        root = TrustRoot(key_id="k", mldsa_pem=_spki_pem(priv.public_key()))
        blob = _sign_jws(priv, {"alg": "ML-DSA-65"}, context=b"mcp-clearance")
        with pytest.raises(InvalidClearanceSignature):
            verify_clearance(blob, _cfg(root))

    def test_an_ml_dsa_key_in_ed25519_pem_is_refused(self, mldsa_module: Any) -> None:
        priv = _mldsa_private(mldsa_module, "ML-DSA-65")
        root = TrustRoot(key_id="k", ed25519_pem=_spki_pem(priv.public_key()))
        with pytest.raises(TrustRootError, match="ed25519_pem holds a ML-DSA-65 key"):
            verify_clearance(_sign_jws(priv, {"alg": "ML-DSA-65"}), _cfg(root))

    def test_a_backend_without_ml_dsa_refuses_with_a_receipt(
        self, mldsa_module: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock import _pq

        priv = _mldsa_private(mldsa_module, "ML-DSA-65")
        root = TrustRoot(key_id="k", mldsa_pem=_spki_pem(priv.public_key()))
        blob = _sign_jws(priv, {"alg": "ML-DSA-65"})
        monkeypatch.setattr(_pq, "mldsa_available", lambda: False)
        with pytest.raises(TrustRootError, match="ML-DSA is unavailable"):
            verify_clearance(blob, _cfg(root))
        refused = _admit(root, blob)
        assert refused.admitted is False and refused.verdict.verdict == "block"
        warned = _admit(root, blob, mode="WARN")
        assert warned.admitted is True and warned.verdict.verdict == "warn"


class TestJWSAlgBinding:
    @pytest.mark.parametrize("alg", ["EdDSA", "Ed25519"])
    def test_both_ed25519_names_are_accepted(
        self, ed25519_keypair: tuple[Ed25519PrivateKey, bytes], alg: str
    ) -> None:
        priv, pem = ed25519_keypair
        root = TrustRoot(key_id="k", ed25519_pem=pem)
        assert verify_clearance(_sign_jws(priv, {"alg": alg}), _cfg(root)).server_id == "srv-alpha"

    @pytest.mark.parametrize(
        "header",
        [{"alg": "PS256"}, {"alg": "ML-DSA-65"}, {"alg": "none"}, {"alg": ""}, {"alg": 7}, {}],
    )
    def test_a_header_that_does_not_name_the_key_is_refused(
        self, ed25519_keypair: tuple[Ed25519PrivateKey, bytes], header: dict[str, Any]
    ) -> None:
        priv, pem = ed25519_keypair
        root = TrustRoot(key_id="k", ed25519_pem=pem)
        with pytest.raises(MalformedClearance):
            verify_clearance(_sign_jws(priv, header), _cfg(root))
        assert _admit(root, _sign_jws(priv, header)).admitted is False

    def test_an_rsa_root_needs_ps256(self) -> None:
        priv = rsa_generate(public_exponent=65537, key_size=2048)
        root = TrustRoot(key_id="k", rsa_pem=_spki_pem(priv.public_key()))
        payload = {"iss": "i", "sub": "srv-alpha", "iat": _now_unix(), "tools": ["read"]}
        good = _rsa_sign_clearance(payload, priv)
        assert verify_clearance(good, _cfg(root)).server_id == "srv-alpha"
        head, body, sig = good.decode().split(".")
        relabelled = _b64url(json.dumps({"alg": "RS256"}).encode())
        with pytest.raises(MalformedClearance):
            verify_clearance(f"{relabelled}.{body}.{sig}".encode(), _cfg(root))


class TestJWKSKeySelection:
    def _okp(self, priv: Ed25519PrivateKey, kid: str) -> dict[str, Any]:
        raw = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        return {"kty": "OKP", "crv": "Ed25519", "x": _b64url(raw), "kid": kid}

    def _akp(self, priv: Any, alg: str, kid: str) -> dict[str, Any]:
        return {
            "kty": "AKP",
            "alg": alg,
            "pub": _b64url(priv.public_key().public_bytes_raw()),
            "kid": kid,
        }

    def test_an_akp_key_is_chosen_by_kid_beside_an_okp_key(self, mldsa_module: Any) -> None:
        ed = Ed25519PrivateKey.generate()
        ml = _mldsa_private(mldsa_module, "ML-DSA-65")
        jwks = {"keys": [self._okp(ed, "ed-1"), self._akp(ml, "ML-DSA-65", "ml-1")]}
        root = TrustRoot(key_id="k", jwks=jwks)
        assert verify_clearance(_sign_jws(ml, {"alg": "ML-DSA-65", "kid": "ml-1"}), _cfg(root))
        assert verify_clearance(_sign_jws(ed, {"alg": "EdDSA", "kid": "ed-1"}), _cfg(root))
        with pytest.raises(InvalidClearanceSignature):
            verify_clearance(_sign_jws(ed, {"alg": "ML-DSA-65", "kid": "ml-1"}), _cfg(root))

    def test_no_kid_with_two_usable_keys_is_refused(self, mldsa_module: Any) -> None:
        ed = Ed25519PrivateKey.generate()
        ml = _mldsa_private(mldsa_module, "ML-DSA-65")
        root = TrustRoot(
            key_id="k", jwks={"keys": [self._okp(ed, "a"), self._akp(ml, "ML-DSA-65", "b")]}
        )
        with pytest.raises(TrustRootError, match="2 keys"):
            verify_clearance(_sign_jws(ed, {"alg": "EdDSA"}), _cfg(root))

    def test_an_unknown_kty_is_skipped(self) -> None:
        ed = Ed25519PrivateKey.generate()
        jwks = {"keys": [{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}, self._okp(ed, "a")]}
        root = TrustRoot(key_id="k", jwks=jwks)
        assert verify_clearance(_sign_jws(ed, {"alg": "EdDSA"}), _cfg(root))

    def test_an_encryption_key_is_not_used(self) -> None:
        ed = Ed25519PrivateKey.generate()
        root = TrustRoot(key_id="k", jwks={"keys": [{**self._okp(ed, "a"), "use": "enc"}]})
        with pytest.raises(TrustRootError, match="no key"):
            verify_clearance(_sign_jws(ed, {"alg": "EdDSA"}), _cfg(root))

    def test_a_kid_no_key_has_is_refused(self) -> None:
        ed = Ed25519PrivateKey.generate()
        root = TrustRoot(key_id="k", jwks={"keys": [self._okp(ed, "a")]})
        with pytest.raises(TrustRootError, match="kid 'b'"):
            verify_clearance(_sign_jws(ed, {"alg": "EdDSA", "kid": "b"}), _cfg(root))

    def test_an_akp_key_of_the_wrong_length_is_refused(self, mldsa_module: Any) -> None:
        ml = _mldsa_private(mldsa_module, "ML-DSA-65")
        entry = self._akp(ml, "ML-DSA-65", "a")
        entry["pub"] = _b64url(ml.public_key().public_bytes_raw()[:-1])
        with pytest.raises(TrustRootError):
            verify_clearance(
                _sign_jws(ml, {"alg": "ML-DSA-65"}),
                _cfg(TrustRoot(key_id="k", jwks={"keys": [entry]})),
            )

    def test_an_akp_alg_the_header_does_not_repeat_is_refused(self, mldsa_module: Any) -> None:
        ml = _mldsa_private(mldsa_module, "ML-DSA-44")
        root = TrustRoot(key_id="k", jwks={"keys": [self._akp(ml, "ML-DSA-44", "a")]})
        with pytest.raises(MalformedClearance):
            verify_clearance(_sign_jws(ml, {"alg": "ML-DSA-65"}), _cfg(root))

    def test_a_non_string_kid_is_refused(self) -> None:
        ed = Ed25519PrivateKey.generate()
        root = TrustRoot(key_id="k", jwks={"keys": [self._okp(ed, "a")]})
        with pytest.raises(MalformedClearance, match="kid"):
            verify_clearance(_sign_jws(ed, {"alg": "EdDSA", "kid": 1}), _cfg(root))


class TestMLDSAKnownAnswers:
    """NIST ACVP ML-DSA sigVer vectors through the same backend call the verifier makes.

    A clearance round trip only shows the backend agrees with itself; these cases were
    produced by NIST's ACVP server (provenance in the fixture file).
    """

    def test_every_case_verifies_as_nist_says(self, mldsa_module: Any) -> None:
        doc = json.loads((_FIXTURES / "acvp_sigver_external_pure.json").read_text())
        assert {c["parameterSet"] for c in doc["cases"]} == set(_MLDSA_NAMES)
        from agent_airlock._pq import mldsa_public_key_from_raw

        for case in doc["cases"]:
            key = mldsa_public_key_from_raw(case["parameterSet"], bytes.fromhex(case["pk"]))
            message, context = bytes.fromhex(case["message"]), bytes.fromhex(case["context"])
            signature = bytes.fromhex(case["signature"])
            try:
                if context:
                    key.verify(signature, message, context)
                else:
                    key.verify(signature, message)
                verified = True
            except (InvalidSignature, ValueError):
                verified = False
            assert verified is case["testPassed"], (case["parameterSet"], case["tcId"])
