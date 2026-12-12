---
date: 2026-12-06
decided_by: Claude Code session (0.15.0), under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: Phase 3 (0.15.0) session, 2026-12-06
---
On PydanticAI 2.x the adapter registers the sanitiser with `Agent.output_validator` and masks the agent's final output, keeping its type; a dataclass output is masked field by field. An output that no longer validates as its own type after masking is withheld (`OutputWithheldError`), never returned raw.

Why: 2.x removed `output_validate`. Until 0.15.0 the adapter only warned and model output went out unmasked. Returning the raw value when masking breaks validation would leak exactly what masking found.
