---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: session 2026-12-12 (0.20.0 work order, "do all the best recommended")
---
From 0.20.0 an empty `allowed_tools` refuses every tool: `SecurityPolicy.default_deny` defaults to `True`. `default_deny=False` is the opt-out back to the older reading (every tool not denied), and `allowed_tools=["*"]` allows every tool whatever `default_deny` says. The 0.10.29 `FutureWarning` is removed. Policies the library builds whose purpose is not tool naming (`STRICT_POLICY`, `BUSINESS_HOURS_POLICY`, the guard-carrying presets and settings bundles, the default bases of `compose_policy`, `InstalledPack.attach`, `red_team` and `openclaw_cve_2026_41349_defaults`) say `allowed_tools=["*"]`, so they admit the tools they admitted before. Every policy that leaves `default_deny` unset gets a new digest (its canonical payload says `true`), and those that gained `["*"]` move too; both are listed as behaviour changes, not re-pinned silently. The hook self-test fails a policy file whose allowlist is empty, since it would refuse every call.

Why: the flip was promised in 0.10.29 and ruled for a minor release (2026-11-01-empty-allowlist-flip-waits-for-a-minor.md); a deployment that never set the flag was the one left open. Saying `["*"]` in the library's own policies keeps their meaning visible in `allowed_tools`, where `airlock access-review` and `airlock policy coverage` read it, instead of leaning on a flag.
