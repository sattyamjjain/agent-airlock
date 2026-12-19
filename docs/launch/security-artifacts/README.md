# Launch-day security artifacts (v0.5.0)

Snapshot generated 2026-04-18 from the launch-readiness run. These are
PRE-LAUNCH evidence, not runtime outputs.

## Files

| File | Tool | Scope | Status |
|---|---|---|---|
| `bandit.txt` | `bandit -r src/agent_airlock/` | All source | **0 issues** across High / Medium / Low |
| `pip-audit-core.json` | `pip-audit` | Runtime deps only (pydantic, structlog + transitives) | **0 known CVEs** |

At this snapshot there was no SBOM: the local `cyclonedx-py environment`
output was dominated by the maintainer's anaconda install and was not
meaningful. Since 0.12.1 `publish.yml` builds a CycloneDX SBOM of the
wheel installed in a fresh virtual environment and attaches it, with
`SHA256SUMS`, to each GitHub release.

## Regenerating

```bash
# bandit
bandit -r src/agent_airlock/ -f txt -o docs/launch/security-artifacts/bandit.txt

# pip-audit core
printf 'pydantic>=2.0,<3.0\nstructlog>=24.0\n' > /tmp/deps.txt
pip-audit -r /tmp/deps.txt --format=json \
  -o docs/launch/security-artifacts/pip-audit-core.json
```

## Why not `safety`?

`safety` v3 has a runtime dependency on `scipy`/`nltk` that conflicts with
NumPy 2.x in some conda-distributed environments (observed on the launch
laptop). `pip-audit` uses the PyPA-canonical OSV DB and runs without that
stack, so it's the tool of record here.

## Why a global-env pip-audit?

The `pip-audit.json` full-env report is kept as context, not as a
launch-blocker. At this snapshot `agent-airlock` shipped two runtime deps
(`pydantic`, `structlog`), and the core audit above covers them. Since
0.8.59 structlog is the `[logging]` extra, and the installed core depends
only on Pydantic. The full-env report picks up every
data-science package on the maintainer's laptop, which is noise.
