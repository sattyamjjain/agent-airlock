---
date: 2026-11-10
decided_by: Claude session in the malware-feed work, merged by Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: package-install-checks
status: accepted
source: session 2026-11-10 (0.10.32 malware advisory feed); PR #458
---
`OIDCPublishWindowGuard` refuses to build with `blocked_packages` unless `installs_from`
names the registry (`npm`, `pypi` or `any`). A whole-package entry is matched only in the
registry the argument's syntax names, else the one `installs_from` names. Exact
`(ecosystem, name, version)` pairs still match in either registry.

Why: npm malware squats real PyPI names. 589 npm whole-package malware names are real PyPI
projects (82 in the top 15,000, `pydantic` and `typing-extensions` among them), so reading
a bare name in both registries would refuse them for every pip tool.
