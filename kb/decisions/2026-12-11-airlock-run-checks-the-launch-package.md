---
date: 2026-12-11
decided_by: Sattyam Jain (maintainer); review fixes by the Claude session
recorded_by: Sattyam Jain
area: package-install-checks
status: accepted
source: work order WO1 in session, 2026-12-11, and its review; PR #656, shipped in 0.19.0
---
`airlock run` checks the package a launcher fetches before it starts the server, and
refuses the launch with "the server command is refused (<verdict>)". It runs every
`OIDCPublishWindowGuard` the policy binds, whatever tools the binding names, or the preset's
guard for the launcher's registry when none is bound. It reads the command through the
guard's own install reader. A check that cannot run refuses. `--no-package-check` skips it.

Why: before 0.19.0 `airlock run` let `npx -y gate-local-mcp@1.19.2` (MAL-2026-21078) and
`uvx pearlrunner` (MAL-2026-21162) start: a launcher installs its package at launch,
outside any tool call. The first version kept a five-name launcher table and ran one guard;
the review replaced both so a launch is judged as a tool call would be.
