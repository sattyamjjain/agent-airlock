---
date: 2026-12-19
decided_by: Claude session, under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: doors
status: accepted
source: session 2026-12-19, the 1.3.6 release
---
The 1.3.6 door readings shipped the way the 1.3.3 to 1.3.5 fixes did: the work sat on a
local branch, went into the release PR as one commit under neutral wording, with tests
under neutral names (`tests/doors/test_number_literals.py`,
`tests/doors/test_reading_review_1_3_6.py`, `tests/doors/test_proxy_routing.py`), and the
docs and kb described it only after PyPI served 1.3.6. Two advisories were published
after that.

GHSA-37hj-ch5m-m6vv counts a call the doors decided on a value other than the one the
tool reads: a number past a double's range, with more digits than a double carries, or past
2^53 where readers disagree, and the contract classes the review found (a keyword in a
schema with no `type`, `const` and `enum` compared as Python values, a root `const` or
`enum`, a nested optional `null`, keys equal under casefold).

GHSA-wcrf-625q-c868 counts what `airlock run` passed undecided or unmasked: a client
message without an `id` (a `tools/call` included) and the answers to requests other than
`tools/call`. Its severity is medium because the official MCP SDK servers ignore a
`tools/call` without an `id`; a server whose JSON-RPC layer runs one ran the tool.

Not counted, and public: a server's own requests and notifications other than log
messages still pass unmasked (an open question for Sattyam), and the in-process depth limit
added when `test (3.14)` showed that Python 3.14's `json` writes values 3.13 refused.

Why: the 2026-11-01 ruling sends a bypass of a stated check to a private advisory first.
The doors' docs said a request is parsed strictly and decided against the tool's schema,
and `airlock run`'s said every `tools/call` is checked and results are masked.
