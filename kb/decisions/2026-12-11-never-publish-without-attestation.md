---
date: 2026-12-11
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: 0.18.3 and 0.19.0 releases, 2026-12-11
---
If Sigstore or Rekor fails (an HTTP 500) during a publish, re-run the job until attestation
succeeds. Never ship a version without its attestation, and never change the workflow to get
past the failure.

Why: attestation is a provenance control. 0.19.0's PyPI attestation passed on the second
attempt, with nothing uploaded by the first; 0.18.3's serve-image attestation passed on the
sixth.
