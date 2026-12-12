---
date: 2026-11-02
decided_by: Claude (maintainer session), shipped on Sattyam Jain's approval in 0.10.31
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: 0.10.31 session, 2026-11-02 (CVE-2026-120338); memory notes
---
`code_sandbox_bridge_defaults()` denies every bridge group (Pyodide to JavaScript, the Deno
host API, Node host modules) instead of warning, and scopes `CodeSandboxBridgeGuard` to
code-execution tool names (`execute_code`, `code_interpreter`, `run_code` and the like).

Why: the generative-UI tool behind CVE-2026-120338 runs Python and Prefab components only.
Its legitimate code never imports `js`, so a deny costs real users nothing, while a warn
would let the disclosed escape run.
