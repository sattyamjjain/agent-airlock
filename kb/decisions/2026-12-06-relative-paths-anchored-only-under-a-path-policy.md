---
date: 2026-12-06
decided_by: Claude session, under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: doors
status: superseded-by 2026-12-21-door-arguments-as-sent-under-a-base-directory.md
source: 0.14.0 review fixes, session 2026-12-06
---
A hook payload with a relative path and no working directory is refused. Relative paths in
MCP tool arguments are anchored to the agent's directory, and checked, only when the policy
checks filesystem paths (`DecisionEngine.checks_paths()`).

Why: anchoring every relative-looking value would refuse GitHub-style `owner/name`
arguments under policies that never asked for path checks.
