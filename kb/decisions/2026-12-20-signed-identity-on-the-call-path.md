---
date: 2026-12-20
decided_by: Sattyam Jain
recorded_by: Claude session
area: call-path
status: accepted
source: session 2026-12-20; the Q1 programme freeze lifted for this item
---
Sattyam asked for the OWASP ASI03 (Identity and Privilege Abuse) row to say what it leaves
out, and for the part the call path can reach to be fixed. Until 1.4.0 `identity.py` could
sign and verify an `AgentIdentity`, but nothing on the `@Airlock` call path verified one, so
a policy that required an identity accepted any `agent_id` a caller set, and step 0.6 read a
token's `aud` but never its `exp`.

What was built, and why each choice:

- `SecurityPolicy.identity_keys`, raw Ed25519 public keys as hex. Keys, not a callback, so a
  policy file can set it and the digest and delegation can compare it.
- The identity comes from host metadata (`signed_identity`), as token claims and the
  transport declaration do: the model writes the arguments.
- The check runs before reauth and `policy.check()`, so a forged identity never spends a rate
  token, reads a role or reaches an approver.
- An expiry is required. A signed identity with none would admit calls forever after the key
  that signed it leaked.
- A signed session binds the call to it; fewer roles than signed are admitted, more are not.
- Without `cryptography` every call is refused, since the core stays Pydantic-only.
- Token `exp` / `nbf` are refused only when present, so a host that sends only `aud` keeps
  working; an unreadable one is refused.
- Both are checked again after an approver answers: a person can take longer than an
  identity or token lives (round 1 of the reviews found the gap).
- Where only `policy.check()` runs there is no host metadata, so such a policy refuses
  every call there rather than skip the check; `require_pq_key_exchange` had the same
  silent gap and is refused the same way.

ASI03 stays Partial. The agentic coverage YAML gained an optional `not_covered` list, rendered
on the page, naming what the row leaves out (memory and cached credentials between tasks,
token intent beyond audience and time, device-code phishing, key issuance and revocation,
permissions gained outside a `DelegationLease`).
