---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: session 2026-12-12 (closing the open questions, "do all the best recommended")
---
The OAuth issuer checks keep forgiving a single trailing slash on an otherwise exact issuer match, as the 2026-11-07 default did. They do not move to RFC 8414 section 3.3's byte-exact comparison.

Why: authorization servers and clients in the wild disagree on the trailing slash, so exact matching refuses working setups, while a slash cannot change the origin or path a token is bound to. The maintainer confirmed the default on 2026-12-12.
