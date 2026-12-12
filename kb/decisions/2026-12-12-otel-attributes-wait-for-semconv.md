---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-12-12 (closing the open questions, "do all the best recommended")
---
Airlock's spans do not add `gen_ai.tool.type`, `gen_ai.agent.name`, an opt-in refusal result, `gen_ai.tool.description` or opt-in masked arguments until the OpenTelemetry GenAI conventions settle names for guard decisions (open-telemetry/semantic-conventions-genai#239). Airlock keeps its `airlock.*` decision attributes meanwhile.

Why: names chosen ahead of the conventions would need a breaking rename later (2026-12-07-standard-otel-names-migration.md).
