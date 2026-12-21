# Post-quantum signatures and checks

agent-airlock encrypts nothing and makes no key exchange of its own, so the "harvest now,
decrypt later" threat does not reach it. What a quantum computer running Shor's algorithm
would break here is a signature check: Ed25519 and RSA verify the clearance a tool server
presents to [attested admission](#attested-admission-ml-dsa-trust-roots), and Ed25519 signs an
agent identity. Everything else the package signs or hashes uses HMAC-SHA256 or SHA-256, which
Shor's algorithm does not break. The generated
[cryptography inventory](../security/cryptography.md) lists every use, module by module.

Since 0.11.0 airlock can verify and make ML-DSA signatures (FIPS 204), and two opt-in checks
look at what agents and hosts do with classical cryptography:

| What | Where | Needs |
|---|---|---|
| ML-DSA-44/65/87 trust roots for tool-server clearances | `TrustRoot(mldsa_pem=...)`, RFC 9964 `AKP` JWKs | `[attested]` |
| ML-DSA signatures on `airlock attest` envelopes and receipts | `MLDSASigner`, `MLDSAVerifier`, `--mldsa-*` flags | `[crypto]` |
| Ask about or deny classical key generation and SSH key-exchange downgrades | `ShellCommandPolicy(quantum_vulnerable=...)` | none |
| Refuse calls whose host declared no post-quantum hybrid key exchange | `SecurityPolicy(require_pq_key_exchange=True)` | none |

It does not make TLS post-quantum, sign or verify OAuth tokens, or change how its releases are
signed: [below](#what-airlock-does-not-do).

## Is ML-DSA available here?

`cryptography` exposes ML-DSA from 48.0 when it is built against OpenSSL 3.5 or newer,
AWS-LC or BoringSSL. The wheels on PyPI bundle a recent OpenSSL, so
`pip install "agent-airlock[attested,crypto]"` gets it on Linux, macOS (arm64) and Windows. A
distribution or source build against an older OpenSSL does not, whatever its version number, so
airlock probes the backend instead of trusting the version: it signs and verifies once, per
process, and an ML-DSA trust root or signer refuses when the probe fails. `airlock doctor`
reports the probe's answer in its "Crypto environment" section.

## Attested admission: ML-DSA trust roots

Pin an ML-DSA public key (SubjectPublicKeyInfo PEM, RFC 9881) the way you pin an Ed25519 one:

```python
from pathlib import Path

from agent_airlock.mcp_spec.attested_admission import TrustRoot
from agent_airlock.policy_presets import mcp_attested_admission_defaults

config = mcp_attested_admission_defaults(
    trust_root=TrustRoot(key_id="ops-2026-12", mldsa_pem=Path("signing-pub.pem").read_bytes()),
    enforcement_mode="ENFORCE",
)
```

The key's class fixes the parameter set. The clearance is a JWS compact token whose header
`alg` must be that set's RFC 9964 name (`ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`), signed with
the empty context RFC 9964 requires; a signature under any other context does not verify. A
JWKS root takes the same keys as `AKP` entries:

```json
{"keys": [
  {"kty": "AKP", "alg": "ML-DSA-65", "kid": "ops-2026-12", "pub": "<base64url raw key>"},
  {"kty": "OKP", "crv": "Ed25519", "kid": "ops-2025", "x": "<base64url raw key>"}
]}
```

Since 0.11.0 every trust root is checked more strictly, whatever its algorithm:

- The header `alg` must name the pinned key's algorithm: `EdDSA` or `Ed25519` for Ed25519,
  `PS256` for RSA, the exact ML-DSA name for ML-DSA. A missing `alg`, `none`, or any other value
  is refused. The pinned key still chooses the check; the header cannot pick a weaker one.
- A JWKS key is chosen by the header's `kid`; with no `kid`, exactly one usable key must be
  listed. Entries of a key type airlock does not know are skipped (RFC 7517 section 5), so an
  issuer can publish an ML-DSA key next to its Ed25519 one before every verifier understands it.
  An entry whose `use` is not `sig` is not used.
- Each PEM field holds the key type it names: an RSA key in `ed25519_pem` is refused. RSA
  moduli under 2,048 bits and OKP keys on any curve but Ed25519 are refused.
- A `crit` header is refused (RFC 7515 section 4.1.11).
- Every failure is a decision. A trust root that cannot be loaded, a backend without ML-DSA, or
  a clearance the parser cannot read is refused under `ENFORCE` and logged and admitted under
  `WARN`, with a receipt verdict, never an exception out of `admit_server_tool`.

The verifier's ML-DSA path is checked against NIST's ACVP known-answer vectors
(`tests/fixtures/mldsa/`, with their source commit and hash), not only against signatures the
same library made.

Dual signatures (an Ed25519 and an ML-DSA signature on one clearance) are not supported: a
clearance is a single-signature JWS, and composite JOSE signatures are still an IETF draft. If
they are added, every pinned signature will have to verify. Accepting any one of them would let
an attacker strip the ML-DSA half.

## `airlock attest`: ML-DSA envelopes and receipts

The HMAC-SHA256 signers verify only with the secret key, so anyone who can verify a receipt
can also forge one. `MLDSASigner` signs with an ML-DSA private key and `MLDSAVerifier` checks the
signature with the public key alone, so a third party can verify a receipt without being able
to make one. See [Attest receipt](../cli/attest-receipt.md) for the flags.

`verify_envelope(..., require="all")` (`airlock attest verify --require all`) needs a valid
signature from every verifier you pass. Use
it for an envelope signed twice (HMAC and ML-DSA, during a migration): with the default
`require="any"`, stripping the ML-DSA signature would leave an envelope that still verifies.

## Commands that generate classical keys

`ShellCommandPolicy(quantum_vulnerable="ask")` (or `"deny"`) reads the command lines an agent
runs and flags `ssh-keygen` and `openssl` generating RSA, ECDSA, Ed25519 or DH keys, and an
`ssh`, `scp` or `sftp` whose `-o KexAlgorithms=` leaves out every post-quantum hybrid. It reads
the command line, not what a server negotiates. Details and the exact cases are in
[Shell commands](shell-commands.md#quantum-vulnerable-key-generation-and-key-exchange).

## Requiring a post-quantum key exchange

airlock never sees the TLS handshake of the transport that carried a tool call, so it cannot
check the key exchange itself. `SecurityPolicy(require_pq_key_exchange=True)` checks what the
host declares instead: the call's context metadata must carry
`{"transport": {"key_exchange": "X25519MLKEM768"}}` (or another hybrid group, such as
`mlkem768x25519-sha256` for SSH), or the call is refused at step 2.2. A tool argument never
counts. On Python 3.15 a host reads the negotiated group from `ssl.SSLSocket.group()`.

## Sizes

ML-DSA keys and signatures are much larger than Ed25519's (FIPS 204, table 2):

| Algorithm | Public key | Signature |
|---|---|---|
| Ed25519 | 32 bytes | 64 bytes |
| ML-DSA-44 | 1,312 bytes | 2,420 bytes |
| ML-DSA-65 | 1,952 bytes | 3,309 bytes |
| ML-DSA-87 | 2,592 bytes | 4,627 bytes |

An ML-DSA-65 clearance is about 4.5 KB of base64url; an attest receipt stores the signature as
6,618 hex characters. Verifying is fast in native code; the cost is bytes, not CPU.

## Making keys

With OpenSSL 3.5 or newer:

```bash
openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only \
  -out signing-key.pem
openssl pkey -in signing-key.pem -pubout -out signing-pub.pem
```

`-provparam ml-dsa.output_formats=seed-only` matters for a key airlock signs with: by default
OpenSSL writes the seed and the expanded key together, and `cryptography` refuses to load that
private key (checked with OpenSSL 4.1.1 and `cryptography` 50.0.2). Convert an existing one with
`openssl pkey -in old.pem -provparam ml-dsa.output_formats=seed-only -out signing-key.pem`. A
public key (`-pubout`) loads either way, so a trust root needs no conversion.

Or with `cryptography`:

```python
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

key = mldsa.MLDSA65PrivateKey.generate()
private_pem = key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
)
public_pem = key.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
)
```

Keep the private key out of the repository and out of the agent's reach.

## What airlock does not do

- **TLS.** airlock does not terminate or configure TLS. A Python linked against OpenSSL 3.5 or
  newer offers the `X25519MLKEM768` hybrid by default on outbound connections, including the
  HTTPS requests airlock makes itself (the attested-admission fetcher and the registry
  release-age lookup), unless a system crypto policy says otherwise; an older OpenSSL does not.
  `airlock doctor` says which one this interpreter has.
- **Tokens.** airlock reads the claims of a token the host already verified (step 0.6 and
  `MCPProxyGuard`); it does not verify token signatures, so it neither accepts nor refuses
  ML-DSA-signed tokens. No mainstream identity provider issues them yet.
- **Releases.** PyPI's attestations for agent-airlock are made by PyPI Trusted Publishing with
  Sigstore, which signs with ECDSA P-256. A post-quantum path for them does not exist yet.
- **Signed agent identity** stays Ed25519, whether the host verifies it or, since 1.4.0,
  `SecurityPolicy(identity_keys=...)` does on the call path.
- **SLH-DSA, FN-DSA and HQC** are not supported: `cryptography` has no SLH-DSA, and FN-DSA and
  HQC have no final NIST standard.
