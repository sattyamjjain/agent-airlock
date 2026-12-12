---
date: 2026-12-12
decided_by: Claude (maintainer session), under Sattyam Jain's standing approval of 2026-12-06
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: bridge guard PR #673 session, 2026-12-12 (0.19.3); RESULTS.md F25
---
`CodeSandboxBridgeGuard` screens the names a string shows, joining pieces that are all
literals. Names the program computes are declared out of reach in its Honest scope, each with
a test, and no fourth review round chased them: a module reached through a call result, a
global stored in a variable, `(function(){ return this })()`, a module imported under another
name, an f-string field with a format spec. Node's `node -e` globals are refused only by their
Node-only members, so `http.get(url)` stays admitted: httpx and urllib3 objects named `http`
spell it the same way. `extra_bridges` adds it for a deployment that needs it.

Why: diminishing returns. These belong to the "name the program computes" class the guard
already declared out of reach; the real fix is a sandbox runtime whose host API is unreachable.
