---
date: 2026-12-22
decided_by: Sattyam Jain
recorded_by: Claude session
area: releases-and-distribution
status: accepted
source: 'asked in session 2026-12-22 which wording wins when the GitHub About text and pyproject differ; answer: "pyproject takes About"'
---
The package description is the text Sattyam set as the GitHub About text on 2026-12-20:
"Checks every AI agent tool call before it runs ...". `pyproject.toml` `[project].description`
carries it word for word, and `docs/distribution/README-WEDGE.md` quotes it.

`pyproject.toml` stays the source the publish gate reads: `publish.yml` refuses to publish
while the live About text differs from `[project].description`. The next change to the
wording goes into `pyproject.toml` first, in a pull request, and the About text is pasted
from it before the release that ships it.

Why: the About text was rewritten on 2026-12-20 to say that the same decision also runs in
front of coding agents, MCP servers and gateways, which the older wording ("in-process",
"self-healing retries") left out. The 1.3.10 publish then failed on the gate, and the About
text had to be set back for the run. Moving pyproject to the newer text keeps the gate
green without reverting the wording he chose.
