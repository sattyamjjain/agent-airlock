"""``airlock attest`` CLI (v0.5.8+).

Subcommands:
    verify <envelope-path>          Verify a saved envelope JSON file.
    receipt emit                    Sign and write a run receipt.
    receipt verify <receipt-path>   Verify a saved receipt.

Each one needs a key flag: ``--key-file``, ``--env-var`` or ``--kms-stub`` (HMAC-SHA256),
or ``--mldsa-private-key`` (emit) / ``--mldsa-public-key`` (the two verify commands).
Since 0.11.0 there is no default key: without one the command exits 2 (until then it fell
back to the public dev-only stub key). A malformed input file or an unusable key exits 1
with a ``FAIL:`` line, not a traceback.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .._owner_only import write_owner_only
from ..attest import (
    AttestationEnvelope,
    AttestationVerificationError,
    EnvSigner,
    FileSigner,
    KMSStubSigner,
    MLDSASigner,
    MLDSAVerifier,
    Receipt,
    ReceiptFormatError,
    ReceiptVerdict,
    Signer,
    Verifier,
    build_receipt,
    derive_contract_from_verdicts,
    receipt_from_json,
    receipt_to_json,
    verify_envelope,
    verify_receipt,
)
from ..exceptions import AirlockError

_SIGN_FLAGS = "--key-file, --env-var, --kms-stub or --mldsa-private-key"
_VERIFY_FLAGS = "--key-file, --env-var, --kms-stub or --mldsa-public-key"

#: What parsing a hostile or truncated JSON file can raise beyond the format errors.
_MALFORMED = (ValueError, KeyError, TypeError, AttributeError, RecursionError)


class _UsageError(AirlockError):
    """A missing or contradictory flag: exit 2, as argparse does."""


def _load_envelope(path: Path) -> AttestationEnvelope:
    try:
        return AttestationEnvelope.from_dict(json.loads(path.read_text(encoding="utf-8")))
    except AttestationVerificationError:
        raise
    except _MALFORMED as exc:
        raise AttestationVerificationError(
            f"{path} is not a readable envelope ({type(exc).__name__})"
        ) from exc


def _load_receipt(path: Path) -> Receipt:
    try:
        return receipt_from_json(path.read_text(encoding="utf-8"))
    except ReceiptFormatError:
        raise
    except _MALFORMED as exc:
        raise ReceiptFormatError(
            f"{path} is not a readable receipt ({type(exc).__name__})"
        ) from exc


def _hmac_keys(args: argparse.Namespace) -> list[Signer]:
    """The HMAC signers the flags name, each key read once now.

    ``FileSigner`` and ``EnvSigner`` read their key lazily, so a missing, unset or short
    key would otherwise surface only as "no signer matched". Reading it here turns it into
    an error that names the key.
    """
    if args.keyid and not (args.key_file or args.env_var):
        raise _UsageError(
            "--keyid names the --key-file or --env-var key; --kms-stub's keyid is fixed and "
            "an ML-DSA keyid is derived from the public key"
        )
    keys: list[Signer] = []
    if args.key_file:
        keys.append(FileSigner(keyid=args.keyid or "file", key_path=Path(args.key_file)))
    if args.env_var:
        keys.append(EnvSigner(keyid=args.keyid or "env", env_var=args.env_var))
    if args.kms_stub:
        keys.append(KMSStubSigner())
    for key in keys:
        key.sign(b"")
    return keys


def _build_verifiers(args: argparse.Namespace) -> list[Verifier]:
    """Every key the verify flags name; none is a usage error, never a default key."""
    if not (args.key_file or args.env_var or args.kms_stub or args.mldsa_public_key):
        raise _UsageError(f"no verification key given: pass {_VERIFY_FLAGS}")
    verifiers: list[Verifier] = list(_hmac_keys(args))
    if args.mldsa_public_key:
        verifiers.append(MLDSAVerifier(Path(args.mldsa_public_key)))
    return verifiers


def _build_signer(args: argparse.Namespace) -> Signer:
    """The one key ``receipt emit`` signs with: a receipt holds one signature."""
    given = [
        flag
        for flag, value in (
            ("--key-file", args.key_file),
            ("--env-var", args.env_var),
            ("--kms-stub", args.kms_stub),
            ("--mldsa-private-key", args.mldsa_private_key),
            ("--ed25519-private-key", getattr(args, "ed25519_private_key", None)),
        )
        if value
    ]
    if not given:
        raise _UsageError(f"no signing key given: pass one of {_SIGN_FLAGS}")
    if len(given) > 1:
        raise _UsageError(f"a receipt holds one signature: pass one of {', '.join(given)}")
    if args.mldsa_private_key:
        if args.keyid:
            raise _UsageError("--keyid does not apply to an ML-DSA key: its keyid is derived")
        return MLDSASigner(Path(args.mldsa_private_key))
    if getattr(args, "ed25519_private_key", None):
        if args.keyid:
            raise _UsageError("--keyid does not apply to an Ed25519 key: its keyid is derived")
        from ..attest.keyring import Ed25519Signer

        return Ed25519Signer(Path(args.ed25519_private_key))
    return _hmac_keys(args)[0]


def _cmd_verify(args: argparse.Namespace) -> int:
    verifiers = _build_verifiers(args)
    envelope = _load_envelope(Path(args.envelope_path))
    if args.require == "all":
        verify_envelope(envelope, verifiers, require="all")
        names = ", ".join(repr(v.keyid) for v in verifiers)
        print(f"OK: envelope verified by every key: {names}")
        return 0
    verifier = verify_envelope(envelope, verifiers)
    print(f"OK: envelope verified by {verifier.keyid!r}")
    return 0


def _read_verdicts(path: Path) -> list[ReceiptVerdict]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except _MALFORMED as exc:
        raise ReceiptFormatError(f"{path} is not readable JSON ({type(exc).__name__})") from exc
    if not isinstance(raw, list):
        raise ReceiptFormatError("verdicts JSON must be a list of objects")
    return [
        ReceiptVerdict(
            guard=str(v.get("guard", "")),
            verdict=str(v.get("verdict", "allow")),  # type: ignore[arg-type]
            tool_name=str(v.get("tool_name", "")),
            detail=str(v.get("detail", "")),
        )
        for v in raw
        if isinstance(v, dict)
    ]


def _cmd_receipt_emit(args: argparse.Namespace) -> int:
    # ``--assumes`` only makes sense alongside ``--contract``; reject
    # combinations that imply intent without the opt-in flag.
    if getattr(args, "assumes", None) and not getattr(args, "contract", False):
        print(
            "--assumes requires --contract (the assumes list is part of the LayerContract block)",
            file=sys.stderr,
        )
        return 1

    signer = _build_signer(args)
    verdicts = _read_verdicts(Path(args.verdicts_json)) if args.verdicts_json else []

    contract = None
    if getattr(args, "contract", False):
        assumes: tuple[str, ...] = ()
        if getattr(args, "assumes", None):
            assumes = tuple(s.strip() for s in str(args.assumes).split(",") if s.strip())
        contract = derive_contract_from_verdicts(verdicts, assumes=assumes)

    receipt = build_receipt(
        policy_bundle_hash=args.policy_bundle_hash,
        inputs=None,
        inputs_hash=args.inputs_hash,
        model_id=args.model_id,
        verdicts=verdicts,
        signer=signer,
        run_id=args.run_id,
        contract=contract,
    )
    text = receipt_to_json(receipt)
    if args.output:
        write_owner_only(args.output, text)
        print(f"OK: receipt written to {args.output}")
    else:
        print(text)
    return 0


def _cmd_receipt_verify(args: argparse.Namespace) -> int:
    receipt = _load_receipt(Path(args.receipt_path))
    if args.jwks:
        if args.key_file or args.env_var or args.kms_stub or args.mldsa_public_key:
            raise _UsageError("--jwks verifies on its own: pass it without other key flags")
        from ..attest.keyring import Keyring

        published = Keyring.load(args.jwks).verify(receipt)
        print(
            f"OK: receipt {receipt.run_id} verified by {published.keyid!r} (valid at {receipt.ts})"
        )
        return 0
    verifiers = _build_verifiers(args)
    verifier = verify_receipt(receipt, verifiers)
    print(f"OK: receipt {receipt.run_id} verified by {verifier.keyid!r}")
    return 0


def _epoch(text: str | None) -> float | None:
    if text is None:
        return None
    from datetime import UTC, datetime

    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise _UsageError(f"not an ISO 8601 time: {text!r}") from exc
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).timestamp()


def _write_jwks(path: Path, document: dict[str, object]) -> None:
    import json

    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _cmd_keys_generate(args: argparse.Namespace) -> int:
    from ..attest.keyring import generate_ed25519

    private, public, keyid = generate_ed25519(args.out)
    print(f"{keyid}\n  private: {private}\n  public:  {public}")
    return 0


def _cmd_keys_add(args: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives import serialization

    from ..attest.keyring import Ed25519Verifier, KeyEntry, Keyring

    try:
        key = serialization.load_pem_public_key(Path(args.public).read_bytes())
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    except (ValueError, TypeError) as exc:
        raise _UsageError(f"{args.public} is not an Ed25519 public key") from exc
    path = Path(args.jwks)
    keyring = Keyring.load(path) if path.exists() else Keyring()
    entry = KeyEntry(Ed25519Verifier(raw), _epoch(args.not_before), _epoch(args.not_after))
    if entry.verifier.keyid in keyring:
        raise _UsageError(
            f"{entry.verifier.keyid} is already in {path}; adding it again could clear a "
            "revocation, so it is refused"
        )
    _write_jwks(path, keyring.with_entry(entry).to_jwks())
    print(f"published {entry.verifier.keyid} in {path}")
    return 0


def _cmd_keys_revoke(args: argparse.Namespace) -> int:
    from ..attest.keyring import Keyring

    path = Path(args.jwks)
    _write_jwks(path, Keyring.load(path).revoked(args.kid).to_jwks())
    print(f"revoked {args.kid} in {path}")
    return 0


def _add_signer_args(p: argparse.ArgumentParser, *, signs: bool) -> None:
    p.add_argument("--key-file", help="HMAC-SHA256 key bytes from a file (at least 32 bytes)")
    p.add_argument(
        "--env-var", help="HMAC-SHA256 key from this environment variable (at least 32 bytes)"
    )
    p.add_argument(
        "--kms-stub",
        action="store_true",
        help="the dev-only HMAC stub; its key is public, so it proves nothing",
    )
    p.add_argument("--keyid", help="keyid recorded for the --key-file / --env-var key")
    if signs:
        p.add_argument(
            "--mldsa-private-key",
            metavar="PATH",
            help="sign with an ML-DSA private key (PKCS#8 PEM); needs agent-airlock[crypto]",
        )
        p.add_argument(
            "--ed25519-private-key",
            metavar="PATH",
            help="sign with an Ed25519 private key (PKCS#8 PEM); needs agent-airlock[crypto]",
        )
    else:
        p.add_argument(
            "--mldsa-public-key",
            metavar="PATH",
            help="verify with an ML-DSA public key (SPKI PEM); needs agent-airlock[crypto]",
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="airlock attest", description="airlock attest")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_verify = sub.add_parser("verify", help="verify a signed attestation envelope")
    p_verify.add_argument("envelope_path")
    _add_signer_args(p_verify, signs=False)
    p_verify.add_argument(
        "--require",
        choices=("any", "all"),
        default="any",
        help=(
            "any: one valid signature from any given key (default); all: a valid signature "
            "for every given key"
        ),
    )
    p_verify.set_defaults(func=_cmd_verify)

    p_receipt = sub.add_parser("receipt", help="agent-run receipts (Feature A / v0.6.0)")
    receipt_sub = p_receipt.add_subparsers(dest="receipt_cmd", required=True)

    p_emit = receipt_sub.add_parser("emit", help="emit a signed receipt")
    p_emit.add_argument("--policy-bundle-hash", required=True)
    p_emit.add_argument("--inputs-hash", required=True)
    p_emit.add_argument("--model-id", required=True)
    p_emit.add_argument("--run-id", help="run id (default: random)")
    p_emit.add_argument("--verdicts-json", help="path to verdicts JSON list")
    p_emit.add_argument("--output", help="write receipt to file (default: stdout)")
    p_emit.add_argument(
        "--contract",
        action="store_true",
        help=(
            "embed a derived LayerContract (assume/guarantee) block in "
            "the receipt (v0.8.5+; opt-in)"
        ),
    )
    p_emit.add_argument(
        "--assumes",
        help=(
            "comma-separated list of upstream-guarantee identifiers to "
            "embed in the contract's `assumes` list (requires --contract)"
        ),
    )
    _add_signer_args(p_emit, signs=True)
    p_emit.set_defaults(func=_cmd_receipt_emit)

    p_rverify = receipt_sub.add_parser("verify", help="verify a saved receipt")
    p_rverify.add_argument("receipt_path")
    _add_signer_args(p_rverify, signs=False)
    p_rverify.add_argument(
        "--jwks", metavar="FILE", help="verify with the published keys in this JWKS (0.17.0)"
    )
    p_rverify.set_defaults(func=_cmd_receipt_verify)

    p_keys = sub.add_parser("keys", help="Ed25519 receipt keys: generate, publish, revoke")
    keys_sub = p_keys.add_subparsers(dest="keys_cmd", required=True)
    p_gen = keys_sub.add_parser("generate", help="write a new key pair")
    p_gen.add_argument("--out", required=True, metavar="DIR")
    p_gen.set_defaults(func=_cmd_keys_generate)
    p_add = keys_sub.add_parser("add", help="publish a public key in a JWKS (created if new)")
    p_add.add_argument("--jwks", required=True, metavar="FILE")
    p_add.add_argument("--public", required=True, metavar="PEM")
    p_add.add_argument("--not-before", metavar="ISO", help="the key is valid from this time")
    p_add.add_argument("--not-after", metavar="ISO", help="the key is valid until this time")
    p_add.set_defaults(func=_cmd_keys_add)
    p_rev = keys_sub.add_parser("revoke", help="revoke a published key")
    p_rev.add_argument("--jwks", required=True, metavar="FILE")
    p_rev.add_argument("--kid", required=True)
    p_rev.set_defaults(func=_cmd_keys_revoke)

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except _UsageError as exc:
        print(f"airlock attest: {exc}", file=sys.stderr)
        return 2
    except (AirlockError, OSError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = ["main"]
