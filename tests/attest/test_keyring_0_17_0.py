"""Receipt keys you can publish, rotate and revoke (Ed25519, JWKS, validity windows)."""

from __future__ import annotations

import dataclasses
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agent_airlock.attest.keyring import Ed25519Signer, KeyEntry, Keyring, generate_ed25519
from agent_airlock.attest.receipt import ReceiptVerificationError, build_receipt
from agent_airlock.attest.signer import AttestationKeyError
from agent_airlock.cli import attest as cli


def _receipt(signer: Ed25519Signer, when: datetime) -> object:
    return build_receipt(
        policy_bundle_hash="sha256:" + "a" * 64,
        inputs={"q": 1},
        inputs_hash=None,
        model_id="m",
        verdicts=[],
        signer=signer,
        ts=when,
    )


def _at(year: int) -> datetime:
    return datetime(year, 1, 1, tzinfo=UTC)


@pytest.fixture
def keys(tmp_path: Path) -> tuple[Ed25519Signer, Ed25519Signer]:
    first, _, _ = generate_ed25519(tmp_path / "k1")
    second, _, _ = generate_ed25519(tmp_path / "k2")
    return Ed25519Signer(first), Ed25519Signer(second)


class TestRotationAndRevocation:
    def test_an_old_key_verifies_receipts_from_its_window_only(
        self, keys: tuple[Ed25519Signer, Ed25519Signer]
    ) -> None:
        old, new = keys
        cutover = _at(2027).timestamp()
        ring = Keyring([KeyEntry(old, not_after=cutover), KeyEntry(new, not_before=cutover)])
        assert ring.verify(_receipt(old, _at(2026))).keyid == old.keyid  # type: ignore[arg-type]
        with pytest.raises(ReceiptVerificationError, match="not valid at"):
            ring.verify(_receipt(old, _at(2028)))  # type: ignore[arg-type]
        assert ring.verify(_receipt(new, _at(2028))).keyid == new.keyid  # type: ignore[arg-type]

    def test_a_revoked_key_verifies_nothing(
        self, keys: tuple[Ed25519Signer, Ed25519Signer]
    ) -> None:
        old, _ = keys
        ring = Keyring([KeyEntry(old)]).revoked(old.keyid)
        with pytest.raises(ReceiptVerificationError, match="revoked"):
            ring.verify(_receipt(old, _at(2026)))  # type: ignore[arg-type]

    def test_an_unpublished_key_or_a_changed_receipt_fails(
        self, keys: tuple[Ed25519Signer, Ed25519Signer]
    ) -> None:
        old, new = keys
        ring = Keyring([KeyEntry(old)])
        with pytest.raises(ReceiptVerificationError, match="not published"):
            ring.verify(_receipt(new, _at(2026)))  # type: ignore[arg-type]
        changed = dataclasses.replace(_receipt(old, _at(2026)), model_id="other")  # type: ignore[type-var]
        with pytest.raises(ReceiptVerificationError):
            ring.verify(changed)


class TestTheJwks:
    def test_round_trip(self, keys: tuple[Ed25519Signer, Ed25519Signer]) -> None:
        old, _ = keys
        ring = Keyring([KeyEntry(old, not_before=10.0, not_after=20.0)]).revoked(old.keyid)
        back = Keyring.from_jwks(json.loads(json.dumps(ring.to_jwks())))
        assert back.to_jwks() == ring.to_jwks()
        assert "d" not in ring.to_jwks()["keys"][0]  # never a private part

    @pytest.mark.parametrize(
        "jwk",
        [
            {"kty": "RSA", "n": "x", "e": "AQAB", "kid": "r"},
            {"kty": "OKP", "crv": "Ed25519", "x": "AAAA", "kid": "short"},
        ],
    )
    def test_a_key_it_cannot_use_is_an_error(self, jwk: dict[str, str]) -> None:
        with pytest.raises(AttestationKeyError):
            Keyring.from_jwks({"keys": [jwk]})

    def test_a_kid_that_does_not_match_its_key_is_an_error(
        self, keys: tuple[Ed25519Signer, Ed25519Signer]
    ) -> None:
        jwk = keys[0].to_jwk() | {"kid": keys[1].keyid}
        with pytest.raises(AttestationKeyError, match="does not match"):
            Keyring.from_jwks({"keys": [jwk]})


def test_the_cli_publishes_signs_verifies_and_revokes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["keys", "generate", "--out", str(tmp_path / "keys")]) == 0
    private = next((tmp_path / "keys").glob("*.key.pem"))
    public = next((tmp_path / "keys").glob("*.pub.pem"))
    assert private.stat().st_mode & 0o077 == 0
    jwks = tmp_path / "jwks.json"
    assert cli.main(["keys", "add", "--jwks", str(jwks), "--public", str(public)]) == 0
    receipt = tmp_path / "receipt.json"
    emit = [
        "receipt",
        "emit",
        "--policy-bundle-hash",
        "sha256:" + "b" * 64,
        "--inputs-hash",
        "sha256:" + "c" * 64,
        "--model-id",
        "m",
        "--ed25519-private-key",
        str(private),
        "--output",
        str(receipt),
    ]
    assert cli.main(emit) == 0
    assert cli.main(["receipt", "verify", str(receipt), "--jwks", str(jwks)]) == 0
    kid = json.loads(jwks.read_text())["keys"][0]["kid"]
    assert cli.main(["keys", "revoke", "--jwks", str(jwks), "--kid", kid]) == 0
    assert cli.main(["receipt", "verify", str(receipt), "--jwks", str(jwks)]) == 1
    assert "revoked" in capsys.readouterr().err
    # Review finding: adding the key again replaced its entry and cleared the revocation.
    assert cli.main(["keys", "add", "--jwks", str(jwks), "--public", str(public)]) != 0
    assert json.loads(jwks.read_text())["keys"][0]["revoked"] is True
    assert cli.main(["receipt", "verify", str(receipt), "--jwks", str(jwks)]) == 1


class TestAmbiguousSetsAreErrors:
    """Review findings: a duplicate kid let the last entry win (a revoked copy could be
    overridden), ``"revoked": "true"`` read as not revoked, and NaN disabled expiry."""

    def test_a_kid_listed_twice(self, keys: tuple[Ed25519Signer, Ed25519Signer]) -> None:
        jwk = keys[0].to_jwk()
        with pytest.raises(AttestationKeyError, match="listed twice"):
            Keyring.from_jwks({"keys": [jwk | {"revoked": True}, jwk]})

    @pytest.mark.parametrize("value", ["true", 1, None])
    def test_revoked_must_be_a_boolean(
        self, keys: tuple[Ed25519Signer, Ed25519Signer], value: object
    ) -> None:
        with pytest.raises(AttestationKeyError, match="true or false"):
            Keyring.from_jwks({"keys": [keys[0].to_jwk() | {"revoked": value}]})

    def test_a_window_that_is_not_finite(self, keys: tuple[Ed25519Signer, Ed25519Signer]) -> None:
        document = {"keys": [keys[0].to_jwk() | {"exp": float("nan")}]}
        with pytest.raises(AttestationKeyError, match="finite"):
            Keyring.from_jwks(document)

    def test_with_entry_refuses_a_published_key(
        self, keys: tuple[Ed25519Signer, Ed25519Signer]
    ) -> None:
        ring = Keyring([KeyEntry(keys[0])]).revoked(keys[0].keyid)
        with pytest.raises(AttestationKeyError, match="already published"):
            ring.with_entry(KeyEntry(keys[0]))
