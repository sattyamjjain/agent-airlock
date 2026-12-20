"""ML-DSA signing for ``airlock attest`` (0.11.0), and the fixes that came with it.

- :class:`MLDSASigner` / :class:`MLDSAVerifier`: ML-DSA-44/65/87 round trips, verification
  with the public key alone, tampering, a spoofed keyid, signature spellings.
- ``verify_envelope(require="all")``: a dual-signed envelope stripped of its ML-DSA
  signature is refused.
- The ``cryptography`` backend without ML-DSA, or no ``cryptography`` at all: refused with
  an error naming ``agent-airlock[crypto]``.
- 32-byte floors on :class:`FileSigner` and :class:`EnvSigner`.
- The CLI: no silent dev-stub fallback (exit 2), malformed input is exit 1 with ``FAIL:``.

Keys are generated in the test process; none is committed.
"""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path
from typing import Any

import pytest

cryptography = pytest.importorskip("cryptography")

from agent_airlock import _pq  # noqa: E402 - after the cryptography importorskip
from agent_airlock.attest import (  # noqa: E402 - after the cryptography importorskip
    AttestationEnvelope,
    AttestationKeyError,
    AttestationVerificationError,
    EnvSigner,
    FileSigner,
    KMSStubSigner,
    MLDSASigner,
    MLDSAVerifier,
    Receipt,
    ReceiptVerificationError,
    Verifier,
    build_envelope,
    build_receipt,
    receipt_from_json,
    receipt_to_json,
    verify_envelope,
    verify_receipt,
)
from agent_airlock.attest.envelope import (  # noqa: E402 - after the cryptography importorskip
    AttestationSignature,
    canonical_payload_bytes,
)
from agent_airlock.cli.attest import main as attest_main  # noqa: E402 - after the cryptography importorskip
from agent_airlock.exceptions import AirlockError  # noqa: E402 - after the cryptography importorskip

#: The CI ``test`` job installs ``[crypto]`` (``cryptography>=48`` wheels, ML-DSA built in)
#: and runs this file in its no-skip step, so this skip fails CI there rather than hiding.
needs_mldsa = pytest.mark.skipif(not _pq.mldsa_available(), reason=_pq.MLDSA_UNAVAILABLE)

_HMAC_KEY = b"k" * 32
_PARAMETER_SETS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


def _mldsa_key(alg: str = "ML-DSA-65") -> Any:
    from cryptography.hazmat.primitives.asymmetric import mldsa

    classes = {
        "ML-DSA-44": mldsa.MLDSA44PrivateKey,
        "ML-DSA-65": mldsa.MLDSA65PrivateKey,
        "ML-DSA-87": mldsa.MLDSA87PrivateKey,
    }
    return classes[alg].generate()


def _write_keys(directory: Path, key: Any, stem: str = "mldsa") -> tuple[Path, Path]:
    """Write ``key`` as PKCS#8 and its public half as SPKI PEM; return both paths."""
    from cryptography.hazmat.primitives import serialization

    private = directory / f"{stem}.pem"
    public = directory / f"{stem}.pub.pem"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return private, public


def _envelope(signer: Any = None, verdict: str = "block") -> AttestationEnvelope:
    return build_envelope(
        agent_id="agent-buyer",
        guard="pr_metadata",
        verdict=verdict,
        airlock_version="0.11.0",
        policy_id="claude-code-ci@2026.12",
        ts_epoch=1_700_000_000.0,
        details={"matches": 2},
        signer=signer,
    )


def _receipt(signer: Any) -> Receipt:
    return build_receipt(
        policy_bundle_hash="abc",
        inputs=None,
        inputs_hash="deadbeef",
        model_id="claude-opus-5",
        verdicts=[],
        signer=signer,
    )


def _with_signatures(
    envelope: AttestationEnvelope, *signatures: AttestationSignature
) -> AttestationEnvelope:
    return dataclasses.replace(envelope, signatures=tuple(signatures))


@pytest.fixture
def mldsa_files(tmp_path: Path) -> tuple[Path, Path]:
    return _write_keys(tmp_path, _mldsa_key())


@needs_mldsa
class TestMLDSARoundTrip:
    @pytest.mark.parametrize("alg", _PARAMETER_SETS)
    def test_each_parameter_set_signs_and_verifies(self, tmp_path: Path, alg: str) -> None:
        private, public = _write_keys(tmp_path, _mldsa_key(alg))
        signer = MLDSASigner(private)
        verifier = MLDSAVerifier(public)
        digits = alg.removeprefix("ML-DSA-")
        assert signer.alg == verifier.alg == alg
        assert signer.keyid == verifier.keyid
        assert signer.keyid.startswith(f"mldsa{digits}:")
        assert len(signer.keyid) == len(f"mldsa{digits}:") + 16

        envelope = _envelope(signer)
        stored = envelope.signatures[0]
        assert stored.keyid == signer.keyid
        assert len(stored.sig) == 2 * _pq.MLDSA_SIGNATURE_BYTES[alg]
        assert stored.sig == stored.sig.lower()
        assert verify_envelope(envelope, [verifier]) is verifier
        assert verify_envelope(envelope, [signer]) is signer

    def test_a_public_key_alone_verifies_an_envelope_from_disk(
        self, tmp_path: Path, mldsa_files: tuple[Path, Path]
    ) -> None:
        private, public = mldsa_files
        saved = tmp_path / "envelope.json"
        saved.write_text(_envelope(MLDSASigner(private)).to_json(indent=2), encoding="utf-8")
        private.unlink()
        loaded = AttestationEnvelope.from_dict(json.loads(saved.read_text(encoding="utf-8")))
        verifier = MLDSAVerifier(public)
        assert verify_envelope(loaded, [verifier]) is verifier

    def test_a_public_key_alone_verifies_a_receipt(self, mldsa_files: tuple[Path, Path]) -> None:
        private, public = mldsa_files
        text = receipt_to_json(_receipt(MLDSASigner(private)))
        verifier = MLDSAVerifier(public)
        assert verify_receipt(receipt_from_json(text), [verifier]) is verifier

    def test_the_keyid_is_the_public_key_fingerprint(self, mldsa_files: tuple[Path, Path]) -> None:
        import hashlib

        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        _, public = mldsa_files
        raw = load_pem_public_key(public.read_bytes()).public_bytes_raw()
        expected = "mldsa65:" + hashlib.sha256(raw).hexdigest()[:16]
        assert MLDSAVerifier(public).keyid == expected

    def test_a_verifier_cannot_sign(self, mldsa_files: tuple[Path, Path]) -> None:
        verifier = MLDSAVerifier(mldsa_files[1])
        with pytest.raises(AttestationKeyError, match="only a public key"):
            verifier.sign(b"payload")
        with pytest.raises(AttestationKeyError):
            _envelope(verifier)

    def test_repr_names_the_keyid_only(self, mldsa_files: tuple[Path, Path]) -> None:
        signer = MLDSASigner(mldsa_files[0])
        assert repr(signer) == f"MLDSASigner(keyid={signer.keyid!r})"
        assert repr(MLDSAVerifier(mldsa_files[1])) == f"MLDSAVerifier(keyid={signer.keyid!r})"


@needs_mldsa
class TestMLDSARefusals:
    def test_a_tampered_envelope_is_refused(self, mldsa_files: tuple[Path, Path]) -> None:
        private, public = mldsa_files
        signed = _envelope(MLDSASigner(private))
        tampered = _with_signatures(_envelope(verdict="allow"), *signed.signatures)
        with pytest.raises(AttestationVerificationError):
            verify_envelope(tampered, [MLDSAVerifier(public)])

    def test_a_tampered_receipt_is_refused(self, mldsa_files: tuple[Path, Path]) -> None:
        private, public = mldsa_files
        receipt = _receipt(MLDSASigner(private))
        evil = dataclasses.replace(receipt, model_id="evil-model")
        with pytest.raises(ReceiptVerificationError):
            verify_receipt(evil, [MLDSAVerifier(public)])

    def test_another_key_under_a_spoofed_keyid_is_refused(
        self, tmp_path: Path, mldsa_files: tuple[Path, Path]
    ) -> None:
        _, public = mldsa_files
        victim = MLDSAVerifier(public)
        attacker_private, _ = _write_keys(tmp_path, _mldsa_key(), stem="attacker")
        attacker = MLDSASigner(attacker_private)
        unsigned = _envelope()
        forged_sig = attacker.sign(canonical_payload_bytes(unsigned))
        spoofed = _with_signatures(unsigned, AttestationSignature(victim.keyid, forged_sig))
        with pytest.raises(AttestationVerificationError):
            verify_envelope(spoofed, [victim])
        forged_receipt = dataclasses.replace(_receipt(attacker), signature_keyid=victim.keyid)
        with pytest.raises(ReceiptVerificationError):
            verify_receipt(forged_receipt, [victim])

    def test_a_verifier_is_never_tried_against_another_keyid(
        self, mldsa_files: tuple[Path, Path]
    ) -> None:
        signed = _envelope(MLDSASigner(mldsa_files[0]))

        @dataclasses.dataclass
        class Spy:
            keyid: str = "someone-else"
            calls: int = 0

            def verify(self, payload: bytes, signature: str) -> bool:
                self.calls += 1
                return True

        spy = Spy()
        with pytest.raises(AttestationVerificationError):
            verify_envelope(signed, [spy])
        with pytest.raises(ReceiptVerificationError):
            verify_receipt(_receipt(MLDSASigner(mldsa_files[0])), [spy])
        assert spy.calls == 0

    @pytest.mark.parametrize(
        "spell",
        [
            pytest.param(str.upper, id="uppercase"),
            pytest.param(lambda s: s[:-2], id="short"),
            pytest.param(lambda s: s + "00", id="long"),
            pytest.param(lambda s: "zz" + s[2:], id="not-hex"),
            pytest.param(lambda s: s[:2] + " " + s[3:], id="space"),
            pytest.param(lambda s: s[:-1] + "\n", id="newline"),
            pytest.param(lambda s: "", id="empty"),
        ],
    )
    def test_other_spellings_are_false_not_raised(
        self, mldsa_files: tuple[Path, Path], spell: Any
    ) -> None:
        signer = MLDSASigner(mldsa_files[0])
        verifier = MLDSAVerifier(mldsa_files[1])
        good = signer.sign(b"payload")
        assert verifier.verify(b"payload", good) is True
        assert verifier.verify(b"payload", spell(good)) is False
        assert signer.verify(b"payload", spell(good)) is False

    def test_a_non_string_signature_is_false(self, mldsa_files: tuple[Path, Path]) -> None:
        verifier = MLDSAVerifier(mldsa_files[1])
        assert verifier.verify(b"payload", None) is False  # type: ignore[arg-type]
        assert verifier.verify(b"payload", b"00") is False  # type: ignore[arg-type]

    def test_another_parameter_set_is_false(self, tmp_path: Path) -> None:
        small, _ = _write_keys(tmp_path, _mldsa_key("ML-DSA-44"), stem="small")
        _, big = _write_keys(tmp_path, _mldsa_key("ML-DSA-65"), stem="big")
        assert MLDSAVerifier(big).verify(b"payload", MLDSASigner(small).sign(b"payload")) is False

    def test_a_signature_with_a_context_is_false(self, tmp_path: Path) -> None:
        key = _mldsa_key()
        _, public = _write_keys(tmp_path, key)
        with_context = key.sign(b"payload", b"airlock").hex()
        assert MLDSAVerifier(public).verify(b"payload", with_context) is False
        assert MLDSAVerifier(public).verify(b"payload", key.sign(b"payload").hex()) is True

    def test_keys_that_are_not_ml_dsa_are_refused(self, tmp_path: Path) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        ed = Ed25519PrivateKey.generate()
        ed_private, ed_public = _write_keys(tmp_path, ed, stem="ed25519")
        with pytest.raises(AttestationKeyError, match="not ML-DSA"):
            MLDSASigner(ed_private)
        with pytest.raises(AttestationKeyError, match="not ML-DSA"):
            MLDSAVerifier(ed_public)

        private, public = _write_keys(tmp_path, _mldsa_key())
        with pytest.raises(AttestationKeyError, match="not an unencrypted PKCS#8"):
            MLDSASigner(public)
        with pytest.raises(AttestationKeyError, match="not a PEM public key"):
            MLDSAVerifier(private)

        encrypted = tmp_path / "encrypted.pem"
        encrypted.write_bytes(
            _mldsa_key().private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(b"passphrase"),
            )
        )
        with pytest.raises(AttestationKeyError, match="not an unencrypted PKCS#8"):
            MLDSASigner(encrypted)
        with pytest.raises(AttestationKeyError, match="cannot read"):
            MLDSASigner(tmp_path / "missing.pem")
        with pytest.raises(AttestationKeyError, match="cannot read"):
            MLDSAVerifier(tmp_path / "missing.pub.pem")

    def test_the_key_error_is_an_airlock_error(self) -> None:
        assert issubclass(AttestationKeyError, AirlockError)


def _dual_signed(tmp_path: Path) -> tuple[AttestationEnvelope, FileSigner, MLDSAVerifier]:
    """An envelope with an HMAC and an ML-DSA signature, and a verifier for each."""
    hmac_path = tmp_path / "hmac.key"
    hmac_path.write_bytes(_HMAC_KEY)
    hmac_signer = FileSigner(keyid="hmac", key_path=hmac_path)
    private, public = _write_keys(tmp_path, _mldsa_key())
    mldsa_signer = MLDSASigner(private)
    unsigned = _envelope()
    payload = canonical_payload_bytes(unsigned)
    dual = _with_signatures(
        unsigned,
        AttestationSignature(hmac_signer.keyid, hmac_signer.sign(payload)),
        AttestationSignature(mldsa_signer.keyid, mldsa_signer.sign(payload)),
    )
    return dual, hmac_signer, MLDSAVerifier(public)


@needs_mldsa
class TestRequireAll:
    def test_both_signatures_present_passes(self, tmp_path: Path) -> None:
        dual, hmac_signer, mldsa_verifier = _dual_signed(tmp_path)
        verifiers: list[Verifier] = [hmac_signer, mldsa_verifier]
        assert verify_envelope(dual, verifiers, require="all") is hmac_signer
        assert verify_envelope(dual, verifiers) is hmac_signer

    def test_the_ml_dsa_signature_stripped_is_refused(self, tmp_path: Path) -> None:
        dual, hmac_signer, mldsa_verifier = _dual_signed(tmp_path)
        stripped = _with_signatures(dual, dual.signatures[0])
        verifiers: list[Verifier] = [hmac_signer, mldsa_verifier]
        with pytest.raises(AttestationVerificationError) as raised:
            verify_envelope(stripped, verifiers, require="all")
        message = str(raised.value)
        assert mldsa_verifier.keyid in message
        assert "'hmac'" not in message
        assert dual.signatures[0].sig not in message
        # "any" is satisfied by the HMAC signature alone: that is what "all" is for.
        assert verify_envelope(stripped, verifiers) is hmac_signer

    def test_an_invalid_ml_dsa_signature_is_refused(self, tmp_path: Path) -> None:
        dual, hmac_signer, mldsa_verifier = _dual_signed(tmp_path)
        broken = _with_signatures(
            dual,
            dual.signatures[0],
            AttestationSignature(mldsa_verifier.keyid, "0" * len(dual.signatures[1].sig)),
        )
        with pytest.raises(AttestationVerificationError, match="mldsa65:"):
            verify_envelope(broken, [hmac_signer, mldsa_verifier], require="all")

    def test_no_verifiers_is_refused(self, tmp_path: Path) -> None:
        dual, _, _ = _dual_signed(tmp_path)
        with pytest.raises(AttestationVerificationError, match="at least one verifier"):
            verify_envelope(dual, [], require="all")
        with pytest.raises(AttestationVerificationError):
            verify_envelope(dual, [])

    def test_an_unknown_mode_is_an_error(self, tmp_path: Path) -> None:
        dual, hmac_signer, _ = _dual_signed(tmp_path)
        with pytest.raises(ValueError, match="require"):
            verify_envelope(dual, [hmac_signer], require="most")  # type: ignore[arg-type]

    def test_only_a_literal_true_verifies(self) -> None:
        envelope = _envelope(KMSStubSigner())

        @dataclasses.dataclass
        class Truthy:
            keyid: str = "kms-stub"

            def verify(self, payload: bytes, signature: str) -> bool:
                return "yes"  # type: ignore[return-value]

        with pytest.raises(AttestationVerificationError):
            verify_envelope(envelope, [Truthy()])


class TestHMACKeyFloors:
    def test_a_31_byte_key_file_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "short.key"
        path.write_bytes(b"x" * 31)
        signer = FileSigner(keyid="file", key_path=path)
        with pytest.raises(AttestationKeyError, match="shorter than 32 bytes"):
            signer.sign(b"payload")
        with pytest.raises(AttestationKeyError, match="shorter than 32 bytes"):
            signer.verify(b"payload", "00")

    def test_a_32_byte_key_file_is_accepted(self, tmp_path: Path) -> None:
        path = tmp_path / "ok.key"
        path.write_bytes(b"x" * 32)
        signer = FileSigner(keyid="file", key_path=path)
        assert signer.verify(b"payload", signer.sign(b"payload")) is True

    def test_a_31_byte_env_key_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_ATTEST_SIGNING_KEY", "y" * 31)
        with pytest.raises(AttestationKeyError, match="shorter than 32 bytes"):
            EnvSigner(keyid="env").sign(b"payload")

    def test_a_32_byte_env_key_is_accepted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_ATTEST_SIGNING_KEY", "y" * 32)
        signer = EnvSigner(keyid="env")
        assert signer.verify(b"payload", signer.sign(b"payload")) is True

    def test_the_env_floor_counts_utf8_bytes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_ATTEST_SIGNING_KEY", "é" * 16)  # 16 chars, 32 bytes
        EnvSigner(keyid="env").sign(b"payload")

    def test_an_unset_env_key_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("AIRLOCK_ATTEST_SIGNING_KEY", raising=False)
        with pytest.raises(AttestationKeyError, match="not set"):
            EnvSigner(keyid="env").sign(b"payload")

    def test_a_short_key_never_verifies_an_envelope(self, tmp_path: Path) -> None:
        path = tmp_path / "short.key"
        path.write_bytes(b"x" * 31)
        signer = FileSigner(keyid="file", key_path=path)
        forged = _with_signatures(_envelope(), AttestationSignature("file", "0" * 64))
        with pytest.raises(AttestationVerificationError):
            verify_envelope(forged, [signer])


@pytest.fixture
def probe_reset() -> Any:
    """Clear the cached ML-DSA probe before and after, so no answer leaks across tests.

    Holds the real function: a test's ``monkeypatch`` may still have it replaced when this
    fixture's teardown runs.
    """
    probe = _pq.mldsa_available
    probe.cache_clear()
    yield
    probe.cache_clear()


class TestMLDSAUnavailable:
    def test_a_false_probe_refuses_both_classes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        probe_reset: None,
    ) -> None:
        monkeypatch.setattr(_pq, "mldsa_available", lambda: False)
        for cls in (MLDSASigner, MLDSAVerifier):
            with pytest.raises(AttestationKeyError) as raised:
                cls(tmp_path / "never-read.pem")
            assert str(raised.value) == _pq.MLDSA_UNAVAILABLE
            assert "agent-airlock[crypto]" in str(raised.value)

    def test_a_backend_without_mldsa_fails_the_real_probe(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        probe_reset: None,
    ) -> None:
        import cryptography.hazmat.primitives.asymmetric as asymmetric

        monkeypatch.delattr(asymmetric, "mldsa", raising=False)
        monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.mldsa", None)
        _pq.mldsa_available.cache_clear()
        assert _pq.mldsa_available() is False
        with pytest.raises(AttestationKeyError, match=r"agent-airlock\[crypto\]"):
            MLDSAVerifier(tmp_path / "never-read.pem")

    def test_no_cryptography_names_the_extra(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setitem(sys.modules, "cryptography", None)
        with pytest.raises(AttestationKeyError, match=r"pip install 'agent-airlock\[crypto\]'"):
            MLDSASigner(tmp_path / "never-read.pem")

    def test_the_cli_exits_1_naming_the_extra(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        probe_reset: None,
    ) -> None:
        monkeypatch.setattr(_pq, "mldsa_available", lambda: False)
        rc = attest_main([*_EMIT, "--mldsa-private-key", str(tmp_path / "k.pem")])
        assert rc == 1
        assert "agent-airlock[crypto]" in capsys.readouterr().err


_EMIT = [
    "receipt",
    "emit",
    "--policy-bundle-hash",
    "abc",
    "--inputs-hash",
    "deadbeef",
    "--model-id",
    "claude-opus-5",
]


def _stub_envelope_file(tmp_path: Path) -> Path:
    path = tmp_path / "envelope.json"
    path.write_text(_envelope(KMSStubSigner()).to_json(indent=2), encoding="utf-8")
    return path


def _stub_receipt_file(tmp_path: Path) -> Path:
    path = tmp_path / "receipt.json"
    path.write_text(receipt_to_json(_receipt(KMSStubSigner())), encoding="utf-8")
    return path


class TestAttestCLI:
    """No silent dev-stub key, and no traceback for a bad file or key."""

    def test_verify_with_no_key_flag_exits_2(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A stub-signed envelope verified until 0.11.0 with no flag at all: the CLI fell
        # back to the public dev-only key.
        assert attest_main(["verify", str(_stub_envelope_file(tmp_path))]) == 2
        err = capsys.readouterr().err
        assert "--mldsa-public-key" in err and "--kms-stub" in err and "--key-file" in err

    def test_receipt_verify_with_no_key_flag_exits_2(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert attest_main(["receipt", "verify", str(_stub_receipt_file(tmp_path))]) == 2
        assert "--mldsa-public-key" in capsys.readouterr().err

    def test_receipt_emit_with_no_key_flag_exits_2(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        out = tmp_path / "r.json"
        assert attest_main([*_EMIT, "--output", str(out)]) == 2
        assert "--mldsa-private-key" in capsys.readouterr().err
        assert not out.exists()

    def test_kms_stub_still_works_when_passed(self, tmp_path: Path) -> None:
        assert attest_main(["verify", str(_stub_envelope_file(tmp_path)), "--kms-stub"]) == 0
        receipt = str(_stub_receipt_file(tmp_path))
        assert attest_main(["receipt", "verify", receipt, "--kms-stub"]) == 0

    @pytest.mark.parametrize(
        "body",
        [
            pytest.param(b'{"_type": 1', id="truncated"),
            pytest.param(b"[1, 2]", id="list"),
            pytest.param(b"7", id="number"),
            pytest.param(b"\xff\xfe", id="not-utf8"),
            pytest.param(b"[" * 100_000 + b"]" * 100_000, id="deep"),
            pytest.param(
                json.dumps(
                    {
                        "_type": "https://airlock.dev/attestation/v1",
                        "predicate_type": "x",
                        "subject": 5,
                        "predicate": {},
                        "signatures": [],
                    }
                ).encode(),
                id="subject-not-object",
            ),
        ],
    )
    @pytest.mark.parametrize("command", ["verify", "receipt verify"])
    def test_a_malformed_file_exits_1(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        body: bytes,
        command: str,
    ) -> None:
        path = tmp_path / "input.json"
        path.write_bytes(body)
        assert attest_main([*command.split(), str(path), "--kms-stub"]) == 1
        assert capsys.readouterr().err.startswith("FAIL: ")

    def test_a_missing_file_exits_1(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert attest_main(["verify", str(tmp_path / "absent.json"), "--kms-stub"]) == 1
        assert capsys.readouterr().err.startswith("FAIL: ")

    def test_a_short_key_file_exits_1(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        key = tmp_path / "short.key"
        key.write_bytes(b"x" * 31)
        rc = attest_main(["verify", str(_stub_envelope_file(tmp_path)), "--key-file", str(key)])
        assert rc == 1
        assert "shorter than 32 bytes" in capsys.readouterr().err

    def test_an_unset_env_var_exits_1(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.delenv("AIRLOCK_TEST_UNSET_KEY", raising=False)
        rc = attest_main([*_EMIT, "--env-var", "AIRLOCK_TEST_UNSET_KEY"])
        assert rc == 1
        assert "not set" in capsys.readouterr().err

    def test_two_signing_keys_exit_2(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        key = tmp_path / "k.key"
        key.write_bytes(_HMAC_KEY)
        assert attest_main([*_EMIT, "--key-file", str(key), "--kms-stub"]) == 2
        assert "one signature" in capsys.readouterr().err

    def test_a_keyid_with_no_key_it_names_exits_2(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert attest_main([*_EMIT, "--kms-stub", "--keyid", "mine"]) == 2
        assert "--keyid" in capsys.readouterr().err


@needs_mldsa
class TestAttestCLIMLDSA:
    def test_emit_with_the_private_key_and_verify_with_the_public_key(
        self,
        tmp_path: Path,
        mldsa_files: tuple[Path, Path],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        private, public = mldsa_files
        out = tmp_path / "r.json"
        assert attest_main([*_EMIT, "--mldsa-private-key", str(private), "--output", str(out)]) == 0
        keyid = MLDSAVerifier(public).keyid
        assert json.loads(out.read_text(encoding="utf-8"))["signature"]["keyid"] == keyid
        capsys.readouterr()
        assert attest_main(["receipt", "verify", str(out), "--mldsa-public-key", str(public)]) == 0
        assert keyid in capsys.readouterr().out
        assert attest_main(["receipt", "verify", str(out), "--kms-stub"]) == 1

    def test_a_keyid_override_on_an_ml_dsa_key_exits_2(
        self, mldsa_files: tuple[Path, Path]
    ) -> None:
        argv = [*_EMIT, "--mldsa-private-key", str(mldsa_files[0]), "--keyid", "mine"]
        assert attest_main(argv) == 2

    def test_verify_an_envelope_with_the_public_key(
        self, tmp_path: Path, mldsa_files: tuple[Path, Path]
    ) -> None:
        private, public = mldsa_files
        path = tmp_path / "envelope.json"
        path.write_text(_envelope(MLDSASigner(private)).to_json(), encoding="utf-8")
        assert attest_main(["verify", str(path), "--mldsa-public-key", str(public)]) == 0

    def test_require_all_on_the_command_line(self, tmp_path: Path) -> None:
        dual, hmac_signer, _ = _dual_signed(tmp_path)
        public = tmp_path / "mldsa.pub.pem"
        flags = ["--key-file", str(hmac_signer.key_path), "--keyid", "hmac"]
        flags += ["--mldsa-public-key", str(public), "--require", "all"]
        both = tmp_path / "both.json"
        both.write_text(dual.to_json(), encoding="utf-8")
        assert attest_main(["verify", str(both), *flags]) == 0
        stripped = tmp_path / "stripped.json"
        stripped.write_text(_with_signatures(dual, dual.signatures[0]).to_json(), encoding="utf-8")
        assert attest_main(["verify", str(stripped), *flags]) == 1
        assert attest_main(["verify", str(stripped), *flags[:-2]]) == 0
