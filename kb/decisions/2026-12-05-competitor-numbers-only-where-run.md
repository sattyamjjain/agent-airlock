---
date: 2026-12-05
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: pitch-deck session, 2026-12-05 ("yes" to a comparison slide framed as "where each tool fits")
---
Competitor numbers appear only where the comparison was actually run. The only head-to-head
is Docker MCP Gateway (gateway 0/12 malformed calls blocked, Airlock 12/12), worded as "a
different layer". LlamaFirewall and Invariant stay "scope-claimed, not re-run". Comparisons
are framed as "where each tool fits", never "Airlock beats everyone", and tools the repo has
never compared (Lakera, cloud-vendor guardrails) are left out.

Why: the repo publishes only comparisons it ran. Docker's gateway never claims to check
argument types, so its 0/12 is not a failure on its own terms.
