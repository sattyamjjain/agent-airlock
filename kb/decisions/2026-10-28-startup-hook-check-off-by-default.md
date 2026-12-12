---
date: 2026-10-28
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: sandbox-and-execution
status: superseded-by 2026-11-18-startup-hook-check-warns-by-default.md
source: 0.10.27 release, PR #389 (CHANGELOG 2026-10-28); reason recalled in the 2026-11-18 session
---
The new startup-hook self-check (step 0.5, `startup_hook_check`) ships opt-in: `off` by default, with `warn` and `deny` available.

Why: `warn` was noisy. Hooks almost every install has (setuptools' `distutils-precedence.pth`, the `sitecustomize` Debian and Ubuntu ship, virtualenv's `_virtualenv.pth`, editable-install finders) all showed as findings, and there was no way yet to tell them from a malicious hook.
