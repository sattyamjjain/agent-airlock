---
date: 2026-12-13
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: second fail-open review of feat/0.20.0, 2026-12-13 (0.20.0 work order, "do all the best recommended")
---
A bare `"*"` in `allowed_tools` is the catch-all, read the way an empty allowlist under `default_deny=False` is: delegation admits every tool under it, `airlock policy coverage` and `assert_policy_covers` class a tool only it admits as `admitted_by_default` (uncovered), and `airlock access-review` reports `every_tool_allowed`. A narrower pattern on the same list still names the tools it matches. `PERMISSIVE_POLICY` and `STRICT_POLICY` report as catch-alls.

Why: 0.20.0 moved the built-in policies from an empty allowlist to `["*"]`. Without this reading the coverage gate passed `assert_policy_covers(["delete_everything"], STRICT_POLICY)`, which raised before, and the access review stopped saying STRICT_POLICY allows every tool, both quieter than the code they describe.
