---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: package-install-checks
status: accepted
source: work order in session, 2026-12-12 ("do these"); PR #671, for 0.19.3
---
`airlock run` judges a command that fetches nothing by the installed packages it runs
(console script, pipx or `uv tool` link, `python -m`, `uv run`, npm global bin,
`node <path>`), and refuses a version listed as malware. This check is malware only: no
release-age check. A plain script no package owns is admitted unchecked.

Why: `zotero-mcp-server` 0.18.1 (MAL-2026-21771) was harmless to install; its payload ran on
`zotero-mcp serve`. The install has already happened, so a fresh legitimate update must not
stop a launch.
