---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: sandbox-and-execution
status: accepted
source: session 2026-12-12 (0.20.0 work order, "do all the best recommended")
---
The startup-hook check recognises coverage.py's `a1_coverage.pth` as benign, by exact content, place, module resolution and `RECORD` ownership, as the four earlier kinds are. Its line must be one coverage shipped (read from every release wheel, 7.13.0 to 7.18.0), the `coverage` package must resolve beside it with no extension module in its place, and coverage's own `RECORD` must claim the hook and no other distribution's any of its files. coloredlogs' `coloredlogs.pth` and a legacy namespace package's `*-nspkg.pth` stay findings, as in 0.19.3; a user who trusts one accepts it with `AirlockConfig.startup_hook_allowlist`, by file name and SHA-256. The file-list reading every benign kind shares, setuptools' included, fails closed on a `RECORD` that cannot be opened and matches names case-folded with `./` resolved.

Why: coverage's hook is on every CI that uses pytest-cov, and under `-W error` the first guarded call raised the check's `RuntimeWarning`. The first proposal recognised coloredlogs and nspkg hooks too; the review showed that a namespace line naming a regular package, a dotted name another directory provides, or a name a meta-path finder serves lets another wheel's module load in its place while the recognizer said benign, and that coloredlogs imports humanfriendly at start-up beyond any ownership check. No content and ownership check rules those out, so the maintainer narrowed this to coverage (session 2026-12-13, through the lead).
