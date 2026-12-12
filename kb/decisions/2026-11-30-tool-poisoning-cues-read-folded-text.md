---
date: 2026-11-30
decided_by: Sattyam Jain (maintainer), work order
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-11-30; PR #561 (0.10.39)
---
The tool-output trust guard reads every tool-poisoning pattern over each lenient form of the text (NFKC, invisible characters dropped or spaced: `_text_fold._lenient_forms`). The `hidden_characters` marker reads the raw text. The server-card check and scan-tools' SCAN002 share these detectors.

Why: zero-width characters inside the cue words cut the guard's MCPTox detections from 896 to 37.
