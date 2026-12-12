---
date: 2026-11-07
decided_by: Claude (maintainer session), as a default; Sattyam Jain has not ruled
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: superseded-by 2026-12-12-issuer-trailing-slash-stays-lenient.md
source: session 2026-11-07 (issuer binding, 0.10.32); kept on 2026-11-10 after it was explained to Sattyam
---
The RFC 8414 issuer check (`from_discovery`) and the `iss` check share `_normalize_issuer`,
which forgives a trailing slash and nothing else. Host, tenant, port and case still refuse.
This is a provisional default: the strict reading is still Sattyam's call (open question).

Why: the work order and a named test required the shared normalizer, so the two checks
cannot disagree. Strict matching has no security gain and could refuse a real server that
writes its issuer with a slash, since RFC 8414 strips it when building the discovery URL.
Against it: RFC 8414 section 3.3 says "identical", and MCP 2026-07-28 says clients must not
normalize `iss`.
