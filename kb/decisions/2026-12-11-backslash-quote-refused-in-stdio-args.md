---
date: 2026-12-11
decided_by: Sattyam Jain (maintainer), work order
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: work order 2026-12-11 (PR #656); released in 0.19.0; GHSA-m6qr-m48x-3xhh, CVE-2026-137198
---
One or more backslashes right before a double quote in an argv element is refused:
`DENY_BACKSLASH_QUOTE` in `StdioCommandInjectionGuard`, rule `backslash_quote` in
`validate_stdio_command`. It applies to a `.cmd`, `.bat` or `cmd` target on any host, and to
any command when evaluating for Windows. For batch targets a trailing backslash run is refused
too. `airlock run` gets the rule through `validate_stdio_command`.

Why: cross-spawn before 7.1.0 and 6.0.7 split such an argument into extra arguments on
Windows. The advisory's `C:\some\dir\\` example shows a trailing run triggers it through
cmd.exe as well.
