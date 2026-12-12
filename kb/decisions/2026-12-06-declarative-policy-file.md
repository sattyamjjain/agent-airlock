---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving completeness plan item 1.6
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: completeness plan item 1.6; PR #593 (0.13.0)
---
A policy can come from one TOML or JSON file (`policy_file.py`, `airlock policy check`). The file is read strictly: an unknown key, a wrong type, a repeated key or a non-finite number is refused, naming where. It imports no code: a callable or store is `{ ref = ... }` from the loading code, a secret is `{ env = ... }`. Its JSON Schema is generated and byte-diffed. `PolicyFile` reloads on change, keeps the last good policy when a reload fails (or refuses every call, `on_reload_error="deny"`), refuses a file writable by group or others, and carries rate buckets, revoked grants and the state of unchanged guards across a reload. Every public `SecurityPolicy` field is in the file or in `_NOT_IN_FILE` with a reason.

Why: until 0.13.0 a policy existed only as Python, so a hook or server could not load the one a Python host used. A reload that dropped state would reset meters and revive revoked grants, which fails open.
