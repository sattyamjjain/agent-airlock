---
date: 2026-10-10
decided_by: Sattyam Jain (maintainer), merging the fixes and approving the release
recorded_by: Sattyam Jain
area: call-path
status: accepted
source: /init re-run #2 session 2026-10-10; PR #313 (0.10.24)
---
The argument-value gates (steps 2.7, 2.75, 2.76, 3 and 5) read every argument a call passes, through `_arg_walk`: positional arguments by parameter name, containers down to their keys, and the tool author's own pydantic models and dataclasses. The run wrapper and agent-framework objects are skipped. Since 0.10.28 a framework's own model is walked only where the tool's annotations name its class.

Why: until 0.10.24 these gates read only keyword arguments and only top-level `str`. A positional argument, a list of paths, a `pathlib.Path`, an `AnyUrl` or a nested pickle walked past every one of them. Any gate that reads less is a fail-open.
