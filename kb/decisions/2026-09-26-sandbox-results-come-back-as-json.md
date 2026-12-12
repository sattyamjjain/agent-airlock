---
date: 2026-09-26
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: sandbox-and-execution
status: accepted
source: maintainer session 2026-09-26; 0.10.17 (CHANGELOG)
---
Every sandbox backend (E2B, Docker, Modal) runs the same payload, and its outcome comes back to the host as JSON. Nothing a sandbox prints is ever unpickled on the host. A result therefore arrives as JSON types: tuples as lists, anything JSON cannot encode as its `str()`. The same release made each E2B sandbox single-use and keyed the pool by API key, timeout and pool size.

Why: `ModalBackend` unpickled the envelope the sandbox printed. Code in the sandbox controls that output, so it could print its own pickle and run code on the host; a tripwire confirmed the escape. Pickle may only travel into the sandbox, never out.
