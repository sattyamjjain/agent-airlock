---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: domain
status: accepted
source: session 2026-12-12 (closing the open questions, "do all the best recommended")
---
Four proposed non-goals are accepted. Airlock builds no prompt-injection classifier of its own, no approval UI or request queue, no fleet dashboard or management plane, and seeks no SOC 2 or ISO 27001 for the project. A hosted service, an Airlock gateway and native ports to other languages were already ruled out.

Why: eight vendors sell injection classifiers and adaptive attacks beat detectors, while Airlock already integrates Model Armor and OpenAI guardrails; the host owns the approval channel; OpenTelemetry into existing backends covers fleet views; SOC 2 and ISO 27001 apply only to a hosted service or paid support, neither of which exists.
