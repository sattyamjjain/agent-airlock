---
date: 2026-12-11
decided_by: Sattyam Jain (maintainer), relayed by forme-48
recorded_by: Sattyam Jain
area: argument-value-gates
status: superseded-by 2026-12-12-shell-read-deny-and-urls.md
source: session 2026-12-11; PR #647 (0.18.3)
---
The PortSwigger "client attestation" payload gets a fixture that records every verdict, misses included, and no new detector. The misses stay as tests: under `shell_command_defaults()`, `cat` and `rg` read any file (`~/.claude/settings.json`, `/proc/self/environ`) and `git log` prints the git email; `curl` to the cloud metadata address is only asked about, because the web-fetch check does not read URLs inside shell commands; and a post-back of what the model already knows needs no tool call.

Why: the item was to measure the published payload against Airlock and publish the result, not to build. A shell read-deny list, like `redirect_deny`, is the candidate fix and needs its own decision.
