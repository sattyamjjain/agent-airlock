---
date: 2026-12-15
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-15 (second work order of the day, answered when asked how the SafeURL host-spelling fix should go out); fixes released in 1.2.0
---
The `SafeURL` / `EndpointPolicy` host-spelling fix went through a private advisory
(GHSA-w7qh-w6q2-hcr8): drafted before the fix was pushed, the fix shipped inside the 1.2.0
release PR under neutral wording, and the advisory was published once 1.2.0 was on PyPI.
The `ShellCommandPolicy` change of the same day (`$'...'` words, `su -c`) went out as an
ordinary public PR (#712): a rule a line meets only when decoded, under a policy whose
`default` is `"allow"`, is hardening of rules, not a bypass of a check that claims to refuse
it.

Why: `SafeURL`'s documentation says it refuses private, loopback and metadata hosts, so a
spelling that passed it is a bypass of a stated check (the 2026-11-01 and 2026-11-28
rulings). The shell rules never claimed to see through quoting a shell decodes, and
`default="ask"` or `"deny"` already caught those lines.
