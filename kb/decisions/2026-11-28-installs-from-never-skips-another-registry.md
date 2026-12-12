---
date: 2026-11-28
decided_by: Claude session following Sattyam Jain's 0.10.37 work order
recorded_by: Sattyam Jain
area: package-install-checks
status: accepted
source: session 2026-11-28; PR #552 (0.10.37)
---
`installs_from` never skips an install written in another registry's command. A guard set
to `pypi` still judges `npm i x`; the installer's own registry is forced for each spec it
names.

Why: otherwise an agent could install npm malware past a guard scoped to PyPI just by
writing the npm command.
