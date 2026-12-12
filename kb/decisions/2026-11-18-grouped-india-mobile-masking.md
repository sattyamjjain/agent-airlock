---
date: 2026-11-18
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-11-18; PR #506 (0.10.36)
---
A +91 mobile number written in 5-5 groups is masked by default: one separator between the groups, and a prefix (+91, 91 or a leading 0) required. A bare 5-5 number with no prefix is out of scope. Without a locale the generic PHONE detector masks it; INDIA_MOBILE runs only with `pii_locales=["in"]`.

Why: 5-5 is the common written form in India. Without a prefix the pattern would match any two 5-digit numbers.
