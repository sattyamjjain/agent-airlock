---
date: 2026-11-28
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: package-install-checks
status: accepted
source: work order in session, 2026-11-28; released as 0.10.37 from the same PR (#552)
---
`OIDCPublishWindowGuard` reads installs written as commands (`command`, `cmd`, `argv`):
`npm i`, `npx -y`, `pip install`, `uvx` and the command-plus-args form each get exactly the
verdict their `package` argument would. Shell text is split by the shell policy's own
scanner. What cannot be inspected (`-r FILE`, `-c FILE`, `-e`, local paths, substitution)
is refused; a command with no install stays allowed.

Why: GHSA-pm3r-rxg9-cj5j (tzero-mcp) and GHSA-v3pr-5www-qwjr (the qwen-tts family) were
installed through shell commands that the `package` argument never saw. Released at once
because a gate default reaches users only on release.
