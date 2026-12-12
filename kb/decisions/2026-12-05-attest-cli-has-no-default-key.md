---
date: 2026-12-05
decided_by: Sattyam Jain (maintainer), approving the PQC plan ("Lets do all of them with a full plan")
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-12-05; PR #584 (0.11.0), phase 2 of the PQC plan
---
`airlock attest` has no default key: with no key flag it exits 2. `MLDSASigner` / `MLDSAVerifier` sign receipts so a third party verifies with the public key alone; they need `[crypto]` on a backend with ML-DSA. HMAC signers stay, with a 32-byte key floor.

Why: the CLI used to fall back silently to the public dev key, which let anyone forge a passing receipt. The same plan rejected "quantum-safe" wording and any new core dependency.
