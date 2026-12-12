---
date: 2026-12-07
decided_by: Claude Code session, under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: policies-and-presets
status: superseded-by 2026-12-09-cel-extra-on-python-3-15.md
source: session 2026-12-07; 0.17.0
---
The `[cel]` extra installs only below Python 3.15 (marker `python_version < '3.15'`). CEL tests skip visibly on 3.15, and the docs send 3.15 users to Cedar or OPA.

Why: `cel-python` needs `google-re2`, which had no CPython 3.15 wheel and failed to build from source.
