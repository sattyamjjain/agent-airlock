---
paths:
  - "pyproject.toml"
  - "CHANGELOG.md"
  - "CITATION.cff"
  - "RELEASES.md"
  - ".github/workflows/**"
  - "packaging/**"
  - "docs/distribution/**"
  - "requirements/**"
  - "scripts/update_test_badge.py"
  - "security-insights.yml"
  - "src/agent_airlock/__init__.py"
  - "src/agent_airlock/_api_status.py"
---
# Releases and distribution: read before changing
- `[Unreleased]` stays empty: feature PRs carry owed CHANGELOG lines in their body, and the release PR writes them under the new dated heading (UTC day of the merge).
- Tag `vX.Y.Z` on the squash-merge commit at once, then push each client tag in its own `git push` and check each registry workflow ran.
- Never publish without attestation: on a Sigstore or Rekor error, re-run the job.
- CITATION: an X.Y.0 cites itself in its release PR; a patch release PR moves it to the newest version already on PyPI.
- Run `make test-badge` in a fresh venv with CI's extras, run the full suite yourself (the badge accepts failures), and move every hand-written count copy in the same commit.
- PyPI publishes only through Trusted Publishing; never add a PyPI token. Registry accounts, trusted publishers and tokens are Sattyam's.
- Homebrew formula and conda recipe move only after the version has been on PyPI for a day; take the sha256 from PyPI.
- Keep every action SHA-pinned and every tool lock installable on Python 3.11; drop a required check before removing its CI job.
- A patch while `main` holds features is cut from `release/X.Y.x` at the minor's last tag; `ci.yml` and `codeql.yml` run on `release/**`, `docs.yml` stays `main`-only.
Full context: kb/areas/releases-and-distribution.md
