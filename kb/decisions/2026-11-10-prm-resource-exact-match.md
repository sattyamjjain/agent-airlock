---
date: 2026-11-10
decided_by: Claude (maintainer session), implementing Sattyam Jain's work order
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: session 2026-11-10, folded into 0.10.32 (PR #458); CVE-2026-123272 (mcp-go), CVE-2026-123271 (ChatCLI)
---
`validate_protected_resource` requires a protected resource metadata document's `resource`
to be the server URL the client asked for, compared with the token audience key
(`_audience_key`): case in scheme and host, a trailing slash and a default port are forgiven,
nothing else. There is no path-prefix match, unlike mcp-go's fix. After a fallback to the root
well-known URL the caller passes the origin. A `resource` holding userinfo is refused.

Why: RFC 9728 section 3.3 asks for identical values, and sharing the audience key means this
check and the token audience check cannot disagree. The canonical form drops userinfo, so two
values differing only there would compare equal without the extra refusal.
