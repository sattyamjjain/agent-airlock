---
date: 2026-11-30
decided_by: Sattyam Jain (work order)
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: 0.10.39 work order, 2026-11-30; first labelled in the 0.10.38 PR, 2026-11-28
---
The MCPTox scan-tools figure 896/1,338 (67.0%) is always labelled in-sample: in its
`RESULTS.md`, in PRs and anywhere it is quoted. The earlier 157/1,338 (11.7%) run stays on
the record beside it. The zero-width perturbed 1,209/1,338 is never quoted as a detection
rate.

Why: the 0.10.38 tool-poisoning cues were written while reading that corpus, so the figure
measures fit, not detection. The perturbation inserts the hidden-character cue itself, so
313 one-cue descriptions gain a second cue.
