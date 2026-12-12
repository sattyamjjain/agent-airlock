---
date: 2026-10-29
decided_by: Sattyam Jain (maintainer), his spec for PR #396
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: PR #396 (0.10.28), 2026-10-29
---
A `ToolArgSinkGuard` refusal names the argument and the offending token (the shell metacharacter, the option up to `=`, the dispatch name), never the whole value and never the deny pattern.

Why: Sattyam's spec for the guard. Claude flagged that naming the token departs from the 0.10.25 convention of withholding what matched (`2026-10-17-refusals-show-only-the-positive-space.md`); the spec stood and shipped.
