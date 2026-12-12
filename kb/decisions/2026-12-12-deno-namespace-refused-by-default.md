---
date: 2026-12-12
decided_by: Claude (maintainer session), under Sattyam Jain's standing approval of 2026-12-06
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: adaptive red-team seed 0 session, 2026-12-12 (PR #664); released in 0.19.1
---
`CodeSandboxBridgeGuard` refuses the whole `Deno` namespace except five read-only members
(`version`, `build`, `errors`, `inspect`, `noColor`). A computed member and the namespace used
as a value are refused too. This replaced a list of dangerous members.

Why: seed 0 of the adaptive red-team showed the member list let `*Sync` calls, `connectTls`,
`readDir` and a backtick-quoted `child_process` through. A short list of read-only members
cannot miss the next host API. Accepted cost: prose such as `# runtimes: Node, Deno` inside a
code argument is refused; the preset's scoping to code-execution tools keeps that rare.
