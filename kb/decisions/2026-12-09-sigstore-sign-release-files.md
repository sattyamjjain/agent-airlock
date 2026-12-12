---
date: 2026-12-09
decided_by: Claude Code session (under the standing approval)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: session 2026-12-09; shipped in 0.18.2
---
Every GitHub release carries Sigstore bundles for the wheel and the sdist, signed keyless by
`publish.yml`, beside the SBOM and `SHA256SUMS`. RELEASES.md shows how to verify them.

Why: OpenSSF Scorecard's Signed-Releases scored 0 because release assets were unsigned. It
reads the last five releases, so the score climbs as signed releases go out; nothing should
claim it fixed at once.
