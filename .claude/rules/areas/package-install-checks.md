---
paths:
  - "src/agent_airlock/mcp_spec/oidc_publish_window_guard.py"
  - "src/agent_airlock/mcp_spec/malware_lookup.py"
  - "src/agent_airlock/mcp_spec/malware_advisory_feed.py"
  - "src/agent_airlock/mcp_spec/release_age.py"
  - "src/agent_airlock/mcp_spec/install_command.py"
  - "src/agent_airlock/mcp_spec/installed_command.py"
  - "src/agent_airlock/cli/run.py"
  - "src/agent_airlock/data/malware_blast_*.json"
  - "scripts/refresh_malware_blast.py"
  - "src/agent_airlock/data/oidc_*.json"
---
# Package install checks: read before changing
- Check order is fixed: lists, non-registry source, malware (snapshot then OSV), advisories, npm dependencies, release age. A malware hit always wins.
- The preset (`npm_oidc_publish_window_guard_defaults`) is on by default for release age (168 h), OSV, advisories (warn) and non-registry checks; a hand-built guard stays off. Changing either set of defaults is Sattyam's call and a release-type question.
- Unknown age is `deny`; unknown malware status is `allow` with a note; a missing advisory answer never refuses. Do not flip these without his ruling.
- `installs_from` is required with `blocked_packages`, and never skips an install that names another registry.
- Only exact-version registry answers are cached; one OSV request per version serves malware and advisories.
- Never hand-edit a `malware_blast_*.json`; refresh with the script in its own PR, keep older files, never delete one a test loads by name. The stale-snapshot warning (over 30 days, lookup off or failed) is a once-per-process log line, never a `RuntimeWarning` or a refusal, and its log call may not raise.
- `airlock run`'s installed-command check is malware only (no release age); anything unread is an owner with an empty version, never "no owner".
- `airlock run` refuses a server command the shell walk cannot follow once the checks it can run admit it; only top-level inline code (the interpreter at the top runs it by its own words: `_runs_inline_code`, never `_wrapper` alone and never inline code a command it starts runs), an empty command and an `env` / `sudo` prefix setting just `PATH`, `PYTHONPATH`, `PYTHONUSERBASE` or `HOME` (what the installed check follows) keep their reading. Install readers call `_innermost_argvs(strict=True)`, which also refuses a program xargs or find names from input.
- What names a Python is `install_command._python_name` (with `_launcher_words` for `py -3.12`): every install reader and the shell walk read that one fold; never a name list of your own, and never make such a name a wrapper (allow rules read it as written).
- Never put a real embedded token in a fixture; refusal text redacts user information.
Full context: kb/areas/package-install-checks.md
