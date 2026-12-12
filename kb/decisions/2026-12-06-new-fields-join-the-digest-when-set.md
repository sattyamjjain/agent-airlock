---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving completeness plan item 1.2
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: completeness plan item 1.2; PR #593 (0.13.0)
---
The guard fields of a `SecurityPolicy` (sequence guard, contradiction gate, deserialization guard, tool-arg sink guard, argument secret guard, trace redaction, a non-default `stdio_mode`, the bound `guards` and a non-default `enforcement`) are part of the frozen-policy digest, written by one shared serializer rather than a `canonical()` per class. Each joins the digest only when set, so a policy that does not use it keeps the digest it had.

Why: these fields were outside the digest, so clearing a guard or changing its settings after `freeze()` still passed `verify_frozen()`. Adding them only when set keeps every existing frozen policy verifying.
