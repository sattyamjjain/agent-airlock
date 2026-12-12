---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: sandbox-and-execution
status: accepted
source: session 2026-12-12 (0.20.0 work order, "do all the best recommended")
---
The startup-hook check recognises coverage.py's `a1_coverage.pth`, coloredlogs' `coloredlogs.pth` and a legacy namespace package's `*-nspkg.pth` as benign, by exact content, place, module resolution and `RECORD` ownership, as the four earlier kinds are. Each line must be one the package shipped, read from its release wheels (coverage 7.13.0 to 7.18.0, coloredlogs 5.2 to 15.0.1, setuptools 5.4 to 84.2.1 for the five nspkg shapes). These three must also be claimed in a `RECORD`: coverage's and coloredlogs' by that package alone, a namespace file by exactly one distribution. A namespace line is not recognised for a standard-library name, a package another `sys.path` directory provides first, or a name that finds an extension module. Any look-alike with extra code stays a finding, and an unreadable `RECORD` fails closed.

Why: coverage's hook is on every CI that uses pytest-cov, and under `-W error` the first guarded call raised the check's `RuntimeWarning`. Content alone is forgeable, and each namespace line puts a module in `sys.modules` before any import, so a line for `json` or for a package installed elsewhere would hand later imports to its directory.
