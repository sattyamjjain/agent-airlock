---
date: 2026-12-05
decided_by: Sattyam Jain (maintainer), approving the post-quantum plan ("Lets do all of them with a full plan")
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: session 2026-12-05 (PR #584); released in 0.11.0
---
Every path through attested admission ends in a decision and an audit record, in WARN mode
too. The pinned key's type chooses the check (Ed25519, RSA-PSS, ML-DSA-44/65/87), and the JWS
header `alg` must name it, so `none` is refused. A JWKS key is picked by `kid`, base64url is
decoded strictly, and a missing `cryptography` or a backend that cannot verify ML-DSA is a
`TrustRootError` decision, never an exception.

Why: the plan's Phase 0 found `alg: none` accepted, and any key other than Ed25519 or RSA (an
ML-DSA key is exactly that case) raising a bare `ValueError` that escaped `admit_server_tool`
with no decision and no audit record. The same plan rejected "quantum-safe" wording and any
new core dependency.
