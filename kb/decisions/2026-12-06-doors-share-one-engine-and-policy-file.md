---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: doors
status: accepted
source: completeness plan approval in session, 2026-12-06 (release map)
---
Build the engine first (guard protocol, declarative policy file, shadow mode; 0.13.0), then
the doors (0.14.0 on). Every door runs the one `DecisionEngine` and loads the same policy
file. This reversed the gap analysis's proposed order, which put the doors first and the
whole engine later.

Why: every hook and server should read the same declarative policy and guard list, not a
stopgap `--preset` flag that would later have to be migrated.
