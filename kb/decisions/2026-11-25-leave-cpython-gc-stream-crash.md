---
date: 2026-11-25
decided_by: Claude Code session (during the airgap deadlock fix), reported to Sattyam Jain
recorded_by: Sattyam Jain
area: sandbox-and-execution
status: accepted
source: session 2026-11-25; deadlock fix PR #536
---
Airlock does not work around the CPython 3.11-and-older crash where garbage collection runs inside `ContextVar.set` and a finalizer that sets a context variable there corrupts the interpreter or segfaults. The cleanup of a guarded stream (`_guard_stream`) is such a finalizer. It stays a documented residual while Python 3.11 is supported.

Why: it is an interpreter bug that happens with or without Airlock. The workaround, running the cleanup under `copy_context()`, would break a tool that resets its own context variables on an explicit `close()`.
