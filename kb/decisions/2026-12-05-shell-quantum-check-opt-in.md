---
date: 2026-12-05
decided_by: Sattyam Jain (maintainer), approving the PQC plan ("Lets do all of them with a full plan")
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-05; PR #584 (0.11.0)
---
`ShellCommandPolicy(quantum_vulnerable="ask"|"deny")` reads commands that generate a classical key (`ssh-keygen -t rsa`, `openssl genrsa`) or narrow ssh's key exchange. It is off by default and never blocks unless set to `deny`. A `KexAlgorithms` list counts as a downgrade when its first entry is classical, even if a post-quantum one follows, because SSH uses the first match. Claude flagged that rule for Sattyam's review, and it shipped unchanged in 0.11.0.

Why: no existing tool had rules for this. Airlock encrypts nothing, so these are command checks, not transport encryption. Off by default keeps every existing policy's verdicts and digest.
