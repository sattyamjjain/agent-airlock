---
date: 2026-12-02
decided_by: Sattyam Jain (maintainer), work order
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: work order 2026-12-02 (PR #566); released in 0.10.40
---
`StdioCommandInjectionGuard` refuses `%NAME%` (with its `:~a,b` and `:x=y` forms) and
`!NAME!` in the arguments when the command, or the target of `cmd /c`, ends in `.cmd` or
`.bat` or is `cmd` / `cmd.exe`. The verdict is `DENY_BATCH_EXPANSION`, and the fix hint says
to pass the value through the environment. A lone `%` (`100%`, `50% off`) passes, and
non-batch commands are unaffected.

Why: cmd.exe expands these after the check has run. cross-spawn's CVE-2026-137199 advisory
body was not read, so this closes that form only, and the CHANGELOG says it is not claimed to
match that advisory.
