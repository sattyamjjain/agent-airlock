---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving the completeness plan's Phase 2 (item 2.1)
recorded_by: Sattyam Jain
area: call-path
status: accepted
source: session 2026-12-06; completeness plan item 2.1; 0.14.0
---
A tool can declare what each argument is: `path`, `url`, `command`, `free_text` or `secret_ok` (`@argument_roles`, or `x-airlock-role` in a door's JSON Schema). A `free_text` argument is never read as a path, URL, shell input or payload by steps 2.7, 2.75, 3, 5 or the adapted guards at 2.78; `path` and `url` are always checked. Roles come only from the tool, never from the model. An argument with no role is still read by shape.

Why: a Write tool's `content` and an Edit's `old_string` were path-checked by shape, so ordinary file text that mentioned `/etc/...` was refused. A role the model could set would let it switch a check off.
