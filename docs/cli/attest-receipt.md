# `airlock attest receipt` — signed evidence that a run was gated

**Landed in v0.6.0.** Implementation `src/agent_airlock/attest/`; CLI
`src/agent_airlock/cli/attest.py`. ML-DSA signing landed in 0.11.0.

A receipt is a small signed JSON document asserting: *this run, against this policy
bundle, over these inputs, on this model, produced these verdicts.* It exists so a
claim about a past run can be checked by someone who was not there.

## Emit

```console
$ airlock attest receipt emit \
    --policy-bundle-hash abc123 \
    --inputs-hash def456 \
    --model-id claude-opus-5 \
    --mldsa-private-key key.pem \
    --output receipt.json
OK: receipt written to receipt.json
```

```json
{
  "inputs_hash": "def456",
  "model_id": "claude-opus-5",
  "policy_bundle_hash": "abc123",
  "run_id": "run_7a5b2fdcde234f0c9c06d001be1359e2",
  "schema_version": 1,
  "signature": { "keyid": "mldsa65:d57adaf8af683a75", "sig": "4a2cec1f03…" },
  "ts": "2026-09-12T16:05:49Z",
  "verdicts": []
}
```

| flag | meaning |
|---|---|
| `--policy-bundle-hash` | hash of the bundle the run was gated by (**required**) |
| `--inputs-hash` | hash of the run's inputs (**required**) |
| `--model-id` | model the run used (**required**) |
| one key flag | exactly one of the signing flags below (**required** since 0.11.0) |
| `--run-id` | defaults to a random id |
| `--verdicts-json PATH` | a JSON list of verdicts to embed |
| `--output PATH` | defaults to stdout |
| `--contract` | embed a derived `LayerContract` (assume/guarantee) block |
| `--assumes` | comma-separated upstream-guarantee identifiers |

A receipt holds one signature, so `emit` refuses two key flags.

## Verify

```console
$ airlock attest receipt verify receipt.json --mldsa-public-key pub.pem
OK: receipt run_7a5b2fdcde234f0c9c06d001be1359e2 verified by 'mldsa65:d57adaf8af683a75'
```

`airlock attest verify <envelope>` is the sibling for attestation envelopes and takes the
same key flags. An envelope can carry several signatures, so it also takes
`--require any|all`: `any` (the default) accepts one valid signature from any key you
pass, `all` needs a valid signature for every key you pass. Pass both keys of a
dual-signed envelope with `--require all` and a copy with one signature removed is
refused; under `any` it would pass on the signature that is left.

## Signing keys

The three subcommands (`attest verify`, `attest receipt emit`, `attest receipt verify`)
share one key-selection surface:

| flag | key | used by |
|---|---|---|
| `--key-file PATH` | HMAC-SHA256 key bytes from a file, at least 32 bytes | all three |
| `--env-var NAME` | HMAC-SHA256 key from an environment variable, at least 32 bytes as UTF-8 | all three |
| `--kms-stub` | the dev-only HMAC stub, whose key is in the source code | all three |
| `--keyid NAME` | the keyid recorded for the `--key-file` / `--env-var` key | all three |
| `--mldsa-private-key PATH` | an ML-DSA private key, PKCS#8 PEM | `receipt emit` |
| `--mldsa-public-key PATH` | an ML-DSA public key, SPKI PEM | both verify commands |

Since 0.11.0 there is no default key: a command given no key flag exits 2 and names the
flags. Until then it fell back to the `--kms-stub` key without saying so, and anyone can
sign with that key. `--keyid` with no `--key-file` or `--env-var` also exits 2: the stub's
keyid is fixed and an ML-DSA keyid is derived from the public key.

Exit codes: `0` verified or written; `1` with a `FAIL:` line when a signature does not
verify, an input file is missing or malformed, or a key cannot be used (too short, an unset
variable, not ML-DSA, ML-DSA unavailable); `2` for a missing or contradictory flag.

### HMAC keys are shared secrets

`--key-file`, `--env-var` and `--kms-stub` are HMAC-SHA256. Verifying an HMAC signature
takes the same key that made it, so **anyone who can verify a receipt can also forge
one**: verification proves possession of the shared key, not authorship. The
`--kms-stub` key is public, so a stub signature proves nothing at all. There is no KMS and
no Sigstore Fulcio implementation in this package; `KMSStubSigner` is named "stub"
because it is one.

### ML-DSA keys verify with the public half

`--mldsa-private-key` signs with ML-DSA, the lattice-based signature scheme NIST
standardised as FIPS 204 (parameter sets ML-DSA-44, 65 and 87; the key decides which).
A verifier needs only the public key, so you can hand `pub.pem` to an auditor who can
then check receipts without being able to make one. The keyid is `mldsa65:` (or
`mldsa44:` / `mldsa87:`) followed by the first 16 hex characters of SHA-256 over the raw
public key, and a key is only ever tried against a signature carrying its own keyid.

ML-DSA needs `pip install "agent-airlock[crypto]"`, which installs `cryptography>=48`.
The PyPI wheels of those releases include ML-DSA; a `cryptography` built against an older
OpenSSL does not, and then the ML-DSA flags exit 1 with an error saying what to install.
`airlock` checks by signing and verifying once, not by version number.

Generate a key pair with OpenSSL 3.5 or newer:

```console
$ openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -out key.pem
$ openssl pkey -in key.pem -pubout -out pub.pem
$ chmod 600 key.pem
```

`-provparam ml-dsa.output_formats=seed-only` matters: by default OpenSSL writes the seed
and the expanded private key together, a form `cryptography` does not load. An existing key
converts with `openssl pkey -in old.pem -provparam ml-dsa.output_formats=seed-only -out key.pem`.
The public key needs no conversion.

Or with Python and `cryptography`:

```python
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

key = mldsa.MLDSA65PrivateKey.generate()
Path("key.pem").write_bytes(
    key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
)
Path("key.pem").chmod(0o600)
Path("pub.pem").write_bytes(
    key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
)
```

The private key file must be unencrypted PKCS#8; keep it readable only by the account
that signs.

**Size.** An ML-DSA signature is much larger than an HMAC tag, and receipts store it as
hex: ML-DSA-65's 3,309-byte signature is 6,618 hex characters, against 64 for
HMAC-SHA256 (ML-DSA-44: 2,420 bytes, 4,840 characters; ML-DSA-87: 4,627 bytes, 9,254
characters). The receipt above, with no verdicts, is 344 bytes signed with HMAC and 6,914
bytes signed with ML-DSA-65. The public key is 1,952 bytes for ML-DSA-65 (a 2,726-byte PEM file).

### From Python

```python
from pathlib import Path

from agent_airlock.attest import (
    FileSigner,
    MLDSAVerifier,
    receipt_from_json,
    verify_envelope,
    verify_receipt,
)

auditor = MLDSAVerifier(Path("pub.pem"))
receipt = receipt_from_json(Path("receipt.json").read_text(encoding="utf-8"))
verify_receipt(receipt, [auditor])

# A dual-signed envelope: every key must have a valid signature on it.
hmac_key = FileSigner(keyid="ops-hmac", key_path=Path("hmac.key"))
verify_envelope(envelope, [hmac_key, auditor], require="all")
```

`MLDSASigner(Path("key.pem"))` signs. `verify_envelope` and `verify_receipt` raise
`AttestationVerificationError` / `ReceiptVerificationError` on a refusal, and an unusable
key raises `AttestationKeyError` when the signer or verifier is built (ML-DSA) or first
used (HMAC).

## Honest scope — read this before relying on a receipt

- **A signature says who signed, not that the content is true.** An ML-DSA signature
  shows the holder of the private key signed these bytes. How the verifier came to trust
  `pub.pem` is up to you: the keyid is a fingerprint for picking a key, not a trust
  anchor, and nothing here handles key distribution, rotation or revocation. An HMAC
  signature shows only that someone held the shared key.

- A receipt records **hashes you supply**. Nothing checks that
  `--policy-bundle-hash` is the bundle that actually gated the run, or that
  `--inputs-hash` matches real inputs. The receipt binds them together and signs the
  binding; it does not attest that you computed them honestly. Pair it with
  [`policy_bundle.lock`](policy-bundle-lock.md), which is the piece that makes a
  bundle hash reproducible.

- `ts` is the signer's own clock. No timestamp authority countersigns it.

- `verdicts` is whatever `--verdicts-json` contained, or empty. The operator feeds
  them in; there is no in-process collector that harvests them automatically, and no
  sliding-window store behind them. Both remain unbuilt.

- The envelope and receipt formats are airlock's own. They borrow field names from
  in-toto and DSSE, but in-toto and Sigstore tooling cannot verify them.

## See also

- [LayerContract](../attest/layer-contract.md) — the assume/guarantee block `--contract` embeds
- [`airlock policy-bundle-lock`](policy-bundle-lock.md) — making the bundle hash mean something

## Publishing, rotating and revoking keys (0.17.0)

An HMAC key proves a receipt only to whoever holds the same key, and an ML-DSA key is one
file per verifier. Ed25519 receipt keys can be published as a JWKS (RFC 7517) that anyone
verifies against, with a validity window per key and revocation:

```console
$ airlock attest keys generate --out ./keys                      # private key written 0600
$ airlock attest keys add --jwks jwks.json --public ./keys/ed25519-....pub.pem \
      --not-before 2027-01-01T00:00:00Z
$ airlock attest receipt emit ... --ed25519-private-key ./keys/ed25519-....key.pem --output r.json
$ airlock attest receipt verify r.json --jwks jwks.json
$ airlock attest keys revoke --jwks jwks.json --kid ed25519:...
```

`receipt verify --jwks` accepts a receipt only when its key is published, not revoked, and
was valid at the receipt's own timestamp (`nbf` and `exp` on the key, seconds since the
epoch). To rotate, publish the next key and give the old one an `exp` (`--not-after` when
you add it, or in the JWKS by hand): receipts it signed before then still verify, and one
it signs claiming a later time does not. `keys add` refuses a key the JWKS already holds
(exit 2), since adding it again could clear its revocation. Revoking a key refuses every
receipt under it, whatever its time. A JWKS key that is not Ed25519, whose `kid` does not
match its key or is listed twice, whose `revoked` is not `true` or `false`, or whose `nbf`
or `exp` is not a finite number is an error rather than skipped. The keyid is derived from
the public key (`ed25519:<16 hex>`). Needs `agent-airlock[crypto]`.

What it cannot do: a receipt's timestamp is the signer's claim, so a key stolen before its
`exp` can still sign receipts dated inside the window. Revoke a key you think is exposed.
