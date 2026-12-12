---
date: 2026-11-28
decided_by: Sattyam Jain (maintainer), relayed by a peer session (forme-82) at the reporter's request
recorded_by: Sattyam Jain
area: cve-triage-and-fixtures
status: accepted
source: session 2026-11-28 (PRs #555 and #556, released in 0.10.38)
---
A fix for a privately reported gap says nothing public about the gap until the fix ships: no
issue, no probe inputs in the PR, no list of earlier misses. When the release is on PyPI the
hold ends, and the reporter gets the PR, release and README links. Applied first to the two
tool-poisoning gaps fixed in 0.10.38. Bypass inputs that our own audits find stay out of
public PR bodies too, in private notes.

Why: the reporter asked for quiet disclosure, and a public bypass before the fix ships puts
every user at risk.
