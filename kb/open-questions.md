# Open questions

Questions nobody has answered yet, each with who must answer it. When one is
answered, record the answer as a decision and delete the question here.

## Product and project

- **Who will be the second maintainer, and which three public adopters will 1.0 cite?**
  Discussions #635 and #636 are open; `ADOPTERS.md` lists nobody
  ([finish line](decisions/2026-12-10-finish-line-is-1-0.md)). Ask: Sattyam Jain.
  Raised 2026-12-06 by Sattyam Jain.
- **Which of the proposed non-goals are accepted: no prompt-injection classifier of its own,
  no approval UI, no fleet dashboard, no SOC 2?** No hosted service, no own gateway and thin
  clients instead of native ports are already decided. Ask: Sattyam Jain. Raised 2026-12-06
  by Sattyam Jain.
- **Does the standing approval end with the completeness program, or stay after 1.0?** It
  was given for the program and has since covered work-order PRs too
  ([decision](decisions/2026-12-06-standing-approval-completeness-program.md)). Ask: Sattyam
  Jain. Raised 2026-12-12 by Sattyam Jain.
- **Remove `firewall` and `mcp-server` from the repo's GitHub topics?** Both contradict the
  positioning ([decision](decisions/2026-06-13-type-checker-not-firewall.md)); both were
  still set on 2026-12-12. Ask: Sattyam Jain (repo setting). Raised 2026-12-07 by Sattyam
  Jain.
- **Does "merge all open PRs" cover PRs in `sattyamjjain/homebrew-tap`?** Its Dependabot
  PR #1 has been left open since 2026-12-11 for this reason. Ask: Sattyam Jain. Raised
  2026-12-11 by Sattyam Jain.
- **Refresh or drop the stale Show HN and blog drafts in `docs/launch/`?** Ask: Sattyam
  Jain. Raised 2026-12-09 by Sattyam Jain.
- **Will GitHub assign CVE IDs to GHSA-52hc-jp32-qrr3, GHSA-x5gw-p3qx-957x and
  GHSA-frh2-wmph-r344, or should the request be raised again?** Requested 2026-11-01; none
  assigned on 2026-12-12. Ask: GitHub, through Sattyam Jain. Raised 2026-11-10 by Sattyam
  Jain.
- **Does the empty-allowlist default still flip to deny, and in which minor release?** The
  2026-11-01 ruling planned it for 0.11.0; 0.11.0 to 0.19.3 shipped without it, `policy.py`
  still has `default_deny: bool = False`, and the `FutureWarning` still promises "a future
  minor release" ([decision](decisions/2026-11-01-empty-allowlist-flip-waits-for-a-minor.md)).
  Ask: Sattyam Jain. Raised 2026-12-12 by Sattyam Jain.
- **Did 0.19.3 fit the patch rule?** `RELEASES.md` lets a patch add only an off-by-default
  check or one that refuses more on a path that already fails closed. 0.19.3 refuses
  malware-listed installed packages at `airlock run` launch by default; that fits only if
  the launch path counts as already failing closed
  ([decision](decisions/2026-12-11-patch-vs-minor-rule.md)). Ask: Sattyam Jain. Raised
  2026-12-12 by Sattyam Jain.
- **Is the open-weights AgentDojo run dropped or only deferred?** `ROADMAP.md` says it waits
  on an API-budget decision; on 2026-12-10 the AgentDojo budget left the essentials list.
  Ask: Sattyam Jain. Raised 2026-12-12 by Sattyam Jain.
- **Why did OWASP ASI10 move from monitor-only to Partial on 2026-12-08?** The record holds
  no reason ([decision](decisions/2026-12-08-owasp-asi10-partial.md)). Ask: Sattyam Jain.
  Raised 2026-12-12 by Sattyam Jain.

## Guards and checks

- **Should the issuer checks match RFC 8414 exactly, with no trailing-slash leniency?**
  `_normalize_issuer` still forgives a trailing slash, as Claude's default
  ([decision](decisions/2026-11-07-issuer-trailing-slash-lenient.md)). Ask: Sattyam Jain.
  Raised 2026-11-07 by Sattyam Jain.
- **Should the shell policy get a read-deny list, like `redirect_deny`, for files such as
  `~/.claude/settings.json` and `/proc/self/environ`?** The PortSwigger misses are kept as
  tests ([decision](decisions/2026-12-11-portswigger-misses-published-not-fixed.md)). Ask:
  Sattyam Jain. Raised 2026-12-11 by Sattyam Jain.
- **What happens to the bundled malware snapshot now that a live OSV lookup exists: refresh
  it on a schedule, warn when it is old, or retire it?** The newest file is
  `malware_blast_2026_11_20.json` and no workflow refreshes it
  ([refresh rules](decisions/2026-11-11-malware-snapshot-refresh-rules.md)). Ask: Sattyam
  Jain. Raised 2026-11-21 by Sattyam Jain.
- **Should the startup-hook check treat `a1_coverage.pth`, legacy `*-nspkg.pth` and
  `coloredlogs.pth` as benign?** They raise findings under the `warn` default. Ask: Sattyam
  Jain. Raised 2026-11-18 by Sattyam Jain.
- **Re-triage CVE-2026-85620 and CVE-2026-85787?** Their out-of-scope rows in
  `tests/cves/README.md` say blocking them needs a SQL parser the core forbids, but
  `ReadOnlySQLGuard` (0.10.34) refuses `SELECT * FROM pg_read_file('/etc/passwd')`. The
  CVE-2026-118378 module also says Airlock has no SQL parser. Ask: Sattyam Jain. Raised
  2026-12-12 by Sattyam Jain.
- **Triage CVE-2026-77383 by hand?** It was left for the watcher on 2026-11-25, but the
  watcher reads only CVEs NVD published in the last 7 days, and no issue was filed. Ask:
  Sattyam Jain. Raised 2026-11-25 by Sattyam Jain.
- **Should `validate_stdio_command` count a lone `&` as a metacharacter, as
  `StdioCommandInjectionGuard` does?** `StdioGuardConfig.metachars` has `&&` and `$` but not
  `&`; `DEFAULT_SHELL_METACHARS` has `&` but not `$`. Ask: Sattyam Jain. Raised 2026-12-11
  by Sattyam Jain.
- **Should CI run the E2B sandbox leg?** `@Airlock(sandbox=True)` dispatches only to E2B, but
  no CI job installs `[sandbox]` or holds an E2B key, so `tests/test_sandbox_integration.py`
  always skips; Modal is tested only against a mock. Ask: Sattyam Jain. Raised 2026-12-06 by
  Sattyam Jain.

## Output, audit and telemetry

- **Should audit previews and log lines also mask the configured `known_secrets`?** Only
  the output sanitizer applies them; `audit._masked` uses the default detectors, so a known
  secret passed as an argument can reach the audit file. Ask: Sattyam Jain. Raised
  2026-11-29 by Sattyam Jain.
- **Which deferred AIUC-1 items get built: a size cap for dict and list results (B009),
  output validation (B008.3), confidentiality markers (A004)?** All three read "Partly" in
  the map. Ask: Sattyam Jain. Raised 2026-12-05 by Sattyam Jain.
- **Should Airlock's spans set `gen_ai.tool.type`, `gen_ai.agent.name` and an opt-in
  refusal result?** A third-party trace checker read Airlock refusals as tool errors on
  2026-12-11; none of the three is set today. Ask: Sattyam Jain. Raised 2026-12-11 by
  Sattyam Jain.
- **Will the OpenTelemetry GenAI conventions adopt names for guard decisions on the
  tool-call span?** The planned switch to standard names waits on it
  ([decision](decisions/2026-12-07-standard-otel-names-migration.md)). Ask: the
  semantic-conventions-genai maintainers (#239). Raised 2026-12-08 by Sattyam Jain.

## Doors and adapters

- **Does Cursor's hook answer `allow` also skip Cursor's own approval prompt?** Cursor's
  docs do not say ([decision](decisions/2026-12-06-cursor-hook-answers-allow.md)). Ask:
  Cursor's documentation or a live test, through Sattyam Jain. Raised 2026-12-06 by Sattyam
  Jain.
- **Do the Copilot CLI and Gemini CLI hook bundles load and fail closed under their real
  hosts?** CI validates only Claude Code's bundle, Codex was checked live once on
  2026-12-08, and Gemini CLI's hook timeout and failure mode are unverified. Ask: Sattyam
  Jain (needs those hosts). Raised 2026-12-06 by Sattyam Jain.
- **Add an adapter for openai-agents 1.x?** The extra is capped below 1.0
  ([decision](decisions/2026-12-11-openai-agents-capped-below-1.md)). Ask: Sattyam Jain.
  Raised 2026-12-11 by Sattyam Jain.
- **Should `google_adk_plugin` and the Managed Agents gate get a real-SDK entry in the
  `integrations` job?** The rule is a real-SDK CI test for every adapter
  ([decision](decisions/2026-12-06-adapters-tested-against-real-sdks.md)); the plugin is
  tested only with a runner stand-in and the gate only under `tests/live`, and the Gemini
  and GPT shape adapters and Model Armor have none. Ask: Sattyam Jain. Raised 2026-12-12 by
  Sattyam Jain.
- **Why are the strands, agent-framework, agno, dspy, llama-index and haystack extras
  outside `[all]`?** Only crewai and semantic-kernel have recorded reasons. Ask: Sattyam
  Jain. Raised 2026-12-12 by Sattyam Jain.

## Red-team

- **How, if at all, do the remaining adaptive red-team seeds run: the bridge guard's seeds
  7 to 9, and the SQL guard's seeds 1 to 9 after a safety stop cut off seed 1?** All are
  `n=0` in `benchmarks/adaptive_redteam/RESULTS.md`. Ask: Sattyam Jain. Raised 2026-12-12 by
  Sattyam Jain.
