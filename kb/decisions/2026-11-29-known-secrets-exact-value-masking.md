---
date: 2026-11-29
decided_by: Sattyam Jain (maintainer), work order
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-11-29; PR #556 (0.10.38)
---
`known_secrets`, and `known_secret_env` (variable names read at call time, missing ones skipped), mask values of 8+ characters wherever they appear exactly, URL-encoded or base64-encoded. Shorter values are ignored with one warning per call that does not name the value. Matches are masked as the existing PASSWORD type when `mask_secrets` is on. Their detections carry type and span only, never the value.

Why: masking is label- or shape-based, so a bare high-entropy value with no label passes. The host often holds the exact value it handed a tool, and an exact-value list closes what no pattern can. No new type, because a new SensitiveDataType is public API.
