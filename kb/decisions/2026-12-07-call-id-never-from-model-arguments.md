---
date: 2026-12-07
decided_by: Claude Code session (Phase 5 build and review), under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: call-path
status: accepted
source: session 2026-12-07; PR #611 (0.17.0)
---
At-most-once dispatch (step 6.5) keys on the call id the host set (context metadata) first, then the id an adapter set with `tool_call_scope`, then the id on a framework's own call-context object, verified by `is_framework_object`. A pydantic model among the arguments never supplies it, only the run wrapper can. The id is cleared for the call's duration, so a guarded call nested inside the tool does not inherit it.

Why: the fallback lets an irreversible tool behind the Anthropic adapter run at most once per `tool_use` id. But model JSON becomes a pydantic model wherever an annotation names its class, so an id read from one could be chosen by the model, and a leaked id would make a nested call look like a replay.
