---
date: 2026-12-11
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: package-install-checks
status: accepted
source: work order WO2 in session, 2026-12-11; PR #657, shipped in 0.19.0
---
The preset refuses a spec that installs from a URL off the npm registry, a git spec, npm's
`user/repo` shorthand or a PEP 508 direct reference (`DENY_NON_REGISTRY_SOURCE`), and an
npm version whose manifest names such a dependency (`DENY_NON_REGISTRY_DEPENDENCY`), unless
the host is in `allowed_source_hosts`. Local paths are out of scope and allowed. A guard
built by hand has both checks off, so existing direct-construction tests keep passing.

Why: no list, release age or malware lookup can judge code fetched from outside a
registry. MAL-2026-21564 shipped a tarball URL; MAL-2026-21623 and MAL-2026-21130 hid the
payload in a git or URL dependency.
