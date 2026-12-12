# Knowledge base

`kb/` holds what the code cannot tell you: the maintainer's rulings, the rules behind the
gates, and why things are the way they are. `kb/README.md` says what goes where and in what
format. Read it before you add or change anything in `kb/`. (The public MkDocs site is
`docs/`; nothing in `kb/` is published there.)

## Keep it current

- When the user states a project rule, passes on a ruling, or corrects you on one, write a
  decision file in `kb/decisions/` straight away. Then update the area page so it states the
  new truth. Do not wait for the commit: a long session is compacted and loses early detail.
- Before you work in an area, read its page. If your change makes anything in it false, fix
  the page in the same change.
- If a planned change contradicts a recorded rule or decision, and the user has not already
  said the rule changed, ask before you implement. Ask once, while planning, at most three
  questions. Record each answer as a decision.
- Record only what a new developer who reads only the code could plausibly get wrong, or
  undo. Bug fixes, refactors, styling and dependency bumps need no update.
- Edit pages in place so they state the present. Never add dated notes: history lives in
  `kb/decisions/`.
- `kb/` is committed to a public repository. Never write a credential, a contact detail, an
  account's security status or anything the maintainer keeps confidential into it.
- The files go with the next commit. Keep your own work in progress in `CLAUDE.local.md`,
  which is never committed.

## Areas

One line per area: its page, what it covers, and the code it applies to. The globs are in
each area's `.claude/rules/areas/<area>.md`.

- [Call path](areas/call-path.md): the `@Airlock` gates, steps 0 to 8, shadow mode and the
  refusal shape. `core.py`, `context.py`, `guards.py`, `config.py` and their helpers.
- [Policies and presets](areas/policies-and-presets.md): `SecurityPolicy`, policy files,
  presets and packs, delegation, run and effect guards, budgets, approvals, quarantine.
  `policy*.py`, `delegation.py`, `presets/`.
- [Argument value gates](areas/argument-value-gates.md): shell commands, tool-arg sinks,
  secrets in arguments, SSRF and endpoints, filesystem paths, the network airgap.
  `shell_command_policy.py`, `ssrf_egress_guard.py`, `network.py`, `safe_types.py`.
- [MCP spec and CVE guards](areas/mcp-spec-and-cve-guards.md): per-CVE and per-spec guards,
  the code-sandbox bridge guard, the read-only SQL guard. `mcp_spec/`.
- [Package install checks](areas/package-install-checks.md): the publish-window guard,
  malware and advisory lookups, release age, non-registry sources, `airlock run`'s package
  and installed-command checks. `mcp_spec/oidc_publish_window_guard.py`, `cli/run.py`.
- [Doors](areas/doors.md): `airlock serve`, `check`, `hook`, `run` and `permission-prompt`,
  gateway plug-ins, plugins and hook bundles, the clients. `doors/`, `cli/`, `plugins/`,
  `clients/`.
- [Framework adapters](areas/framework-adapters.md): the agent SDK integrations and the
  FastMCP layer. `integrations/`, `mcp/`, `tests/integrations/`.
- [Output, audit and telemetry](areas/output-audit-telemetry.md): sanitising, output policy
  and trust, the audit log, OTel, SIEM export, attest receipts. `sanitizer.py`, `audit*.py`,
  `telemetry.py`, `siem.py`, `attest/`.
- [Sandbox and execution](areas/sandbox-and-execution.md): the E2B, Docker and Modal
  backends, startup hooks, the kill switch, streams. `sandbox*.py`, `runtime/`,
  `kill_switch/`, `Dockerfile`.
- [Benchmarks and red team](areas/benchmarks-and-red-team.md): benchmark honesty, the date
  gates, the adaptive red team. `benchmarks/`, `BENCHMARK.md`, `docs/benchmarks/`.
- [CVE triage and fixtures](areas/cve-triage-and-fixtures.md): triage, signed fixtures, the
  catalog, VEX. `tests/cves/`, `corpus/`, `docs/cves/`, `vex/`.
- [Claims, docs and standards](areas/claims-docs-and-standards.md): the claims gates, README
  shape, the docs site, the OWASP, AIUC-1 and frameworks maps. `README.md`, `docs/`,
  `scripts/check_*.py`, `SECURITY.md`.
- [Releases and distribution](areas/releases-and-distribution.md): the release checklist,
  version surfaces, tags, PyPI and the client registries, Homebrew and conda, CITATION.
  `pyproject.toml`, `CHANGELOG.md`, `.github/workflows/`, `packaging/`.

## Also here

- `kb/domain/overview.md`: what Airlock is and is not, in the maintainer's terms
- `kb/domain/people.md`: who decides what, and who to ask
- `kb/domain/glossary.md`: project terms and what they map to in the code
- `kb/open-questions.md`: what is still unanswered, and who must answer it
