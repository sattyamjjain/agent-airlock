---
owners: [Sattyam Jain]
last_verified: 2026-12-12
---
# Claims, docs and standards maps

Everything the project says about itself: the README, the docs site, `SECURITY.md`,
`ROADMAP.md`, `GOVERNANCE.md`, plugin and listing copy, and the maps to outside standards
(OWASP, AIUC-1, MITRE ATLAS and others). The repo's rule, which Sattyam approved as a ground
rule of the program: "a claim is gated by a test, or it is not made." Most surfaces have a
test that fails when prose drifts from code.

The gate mechanics are in `scripts/CLAUDE.md` and `tests/CLAUDE.md`. Benchmark numbers are
claims too; their rules are on the [benchmarks page](benchmarks-and-red-team.md).

## The claims rule

- **No capability claim without code and a test behind it**
  ([why](../decisions/2026-12-06-claims-need-code-and-test.md)). That covers README, docs,
  preset descriptions, plugin and listing copy, and outward material outside the repo (the
  pitch deck, launch posts, upstream contributions).
- **Reports and advisories.** `SECURITY.md` alone states the response targets; other pages
  link to it. A vulnerability report names a commit and carries a reproducer a person has
  run, whoever or whatever wrote it. Each published advisory sits in one class of the threat
  model's table (`tests/test_security_docs_1_4_0.py`) and names the tests that hold its fix
  (`tests/test_advisory_regressions_1_4_0.py`). A row is right only if each test it names
  fails on the release before the fix: check that once, when you add the row. Test names stay
  neutral until the fix is on PyPI.
- **Words.** Standards: "maps to" or "produces evidence for". Never "compliant",
  "certified" or "quantum-safe" (same decision). Positioning: a type-checker and contract
  layer for AI tool calls, never a "firewall"
  ([why](../decisions/2026-06-13-type-checker-not-firewall.md)). The GitHub topics follow
  it: no `firewall`, no `mcp-server`
  ([why](../decisions/2026-12-12-repo-topics-and-launch-drafts.md)). "Deny-by-default" only
  where the `SecurityPolicy` is named (`SecurityPolicy` or `default_deny` in the same
  string): since 0.20.0 a policy is deny-by-default, but `@Airlock()` with no policy checks
  no tool name, so the library as a whole is not
  ([why](../decisions/2026-12-12-deny-by-default-names-the-policy.md));
  `tests/test_marketplace_metadata.py` gates self-descriptions.
- **No map, no claim.** The deck dropped NIST AI RMF and ISO 42001 because the repo has
  neither map. Do not claim a competitor gap that was not checked in its code.
- **No result from a private, unreproducible environment** goes in public docs
  ([why](../decisions/2026-12-07-no-unreproducible-results-in-docs.md)).
- **Docs describe today's code, and examples are real.** Audit entries and failure messages
  in docs are captured from real runs. `scripts/check_docs_api.py` checks that every
  documented `agent_airlock` name exists. When a docstring contradicts the code, fix one of
  them so they agree.
- **Dated history stays.** "Until 0.10.x it did X" lines are deliberate. A claim that was
  true at its stated date is not wrong. Claude once wrongly told Sattyam such a line was
  false.
- **A behaviour change that contradicts old docs** is called out in the PR and in
  `CHANGELOG.md`.
- **Precision in public text.** Name which tests ran; never a bare "no regressions". Say
  what was not verified. Never call an old fix "new" or "recent" because its CVE record is
  new. Write "every confirmed finding is fixed" when one finding was settled by
  documentation.
- **A security gap stays private until its fix is on PyPI**: no public issue, neutral PR
  wording ([why](../decisions/2026-11-28-security-gaps-private-until-shipped.md)).
- **Agent findings can be wrong too.** Check an audit agent's finding against the code
  before editing, and spot-check the evidence before accepting a Full to Partial downgrade
  ([why](../decisions/2026-11-10-mcp-top10-five-rows-partial.md)).

## The README

The README is gated by `tests/test_readme_shape.py`: at most 3,000 words (whitespace split,
so a markdown link counts as one word), at most 400 lines, the first code block within 50
lines, no table of contents. Its framework and version-pin claims are gated too. As of
2026-12-19 it stands at 2,998 words and 381 lines (W1 of the Q1 2027 programme): there is
almost no room.

- **The ceiling is never raised to fit new text.** New material goes to `docs/`
  ([why](../decisions/2026-09-12-readme-size-ceiling.md)). The README has no per-guard,
  shell-policy or output-trust sections. A "one line in the README" ask becomes one clause in
  a security-table row or a line in the right guide (`docs/guide/shell-commands.md`,
  `docs/guide/tool-output-trust.md`, `docs/guide/oauth-issuer.md`, `docs/cli/run.md`,
  `docs/COMPATIBILITY.md` for version floors and caps).
- **To make room, cut detail another page already covers**, and check first that no gate
  pins the phrase. The MCP Top-10 table cells must contain the YAML's control phrases word
  for word (`TestReadmeAgreement`), so they cannot be trimmed. The Agentic table's parity
  test compares only IDs, names and labels. Dropping linked lists frees little, since each
  link is one word.
- **The name in prose is "Agent Airlock"** ([why](../decisions/2026-12-29-product-name-is-agent-airlock.md));
  `agent-airlock` is the package. The docs site loads no font from Google: keep `theme.font: false`.
- **Precedent for an outside request:** forme-82's 37-word footnote went into the README
  verbatim after 65 words of duplicated detail were cut
  ([why](../decisions/2026-11-29-forme-82-footnote-in-readme.md)).
- **Limitations section** (#499): what Airlock does not do, kept honest as features land
  ([why](../decisions/2026-11-16-readme-limitations-section.md)). The longer list is
  `docs/security/limits.md`, which says Airlock does not detect prompt injection.
- The test-count badge block is generated; its procedure is on the
  [releases page](releases-and-distribution.md#the-release-checklist). A release named
  beside a test count in `docs/distribution/` must be the badge's
  (`test_distribution_test_count_versions_match_the_badge`).
- **Lists the code owns are read from their owner, never from a copy.** Frameworks:
  `_FRAMEWORKS` in `tests/test_readme_framework_claims.py` is the one table (19 frameworks,
  23 modules, every other `integrations/` module excused by name with a reason), and the
  README counts, its Complete Examples table, both skill copies and `listing.json` are
  checked against it. Hook hosts: `cli/hook._HOSTS`, read by `tests/test_outward_surfaces.py`
  for the skill, `listing.json` and the awesome-list draft; the same module holds each
  client's registry install line and the `docs/COMPATIBILITY.md` floors to the pyproject
  extras. A new adapter, host or client moves those surfaces in the same PR.

## The docs site

MkDocs, built from `docs/` and deployed to `gh-pages` by `docs.yml`. There is no committed
`site/`.

- Every page is in the nav or listed in `not_in_nav` with a reason
  (`tests/test_claims_gates_0_12_1.py`). Before 0.12.1, 46 pages were published but
  unreachable.
- Snippet-included files (`BENCHMARK.md`, the `RESULTS.md` files) use absolute links.
- CI's `docs` job runs `mkdocs build --strict`. mkdocs comes with the `[docs]` extra, so a
  local strict build can be silently skipped: check that it ran. Before pushing a docs
  change, run the link, docs-API, OWASP and AIUC-1, and README-shape tests.
- Machine-dependent timings stay out of the guides (nothing gates them). Describe cost
  structurally and keep measured numbers in the PR body or the benchmarks pages.
- `docs/launch/` keeps the superseded 2026-09-15 submissions record and the security
  artifacts. The September Show HN and gateway-post drafts were deleted on 2026-12-12, after
  launch posts were dropped on 2026-12-10
  ([why](../decisions/2026-12-12-repo-topics-and-launch-drafts.md)).

## SECURITY.md, ROADMAP, GOVERNANCE, AGENTS

- **SECURITY.md names only the current minor line.** The version gate reads any version in
  that sentence as supported, so the previous-minor rule is stated without a number.
- **Response targets**: acknowledge within 3 business days, triage within 7 days, fix
  critical or high-severity issues within 30 days
  ([why](../decisions/2026-12-06-security-response-targets.md)). There is no 48-hour
  promise. Trap: the "retired 48-hour SLA" in older notes was agent-audit-kit's, not
  Airlock's.
- `SECURITY.md` must list every published GHSA (`check_security_advisories.py` in
  `version-tag-guard`), describe the sandbox as E2B-only, and not deny the approval ledgers.
- **ROADMAP.md** is the public view of the completeness program: phases, no issue counts
  (gated, after it once said "zero open issues" while three were open). Its wording follows
  what is measured ("per-call overhead", not "end-to-end").
- **GOVERNANCE.md** carries no personal detail beyond the GitHub handle.
- **AGENTS.md** is the contributor contract. Do not weaken its forbidden patterns.

## Standards maps

All maps are YAML rendered into `docs/` pages that tests byte-diff. Regenerate in the same
PR as any YAML change.

**OWASP (three matrices: Agentic Top 10, MCP Top 10, LLM Top 10).** Each row's
`last_verified` must be at most 30 days old (UTC), or CI's `test` job fails on every PR, with
no code change. All three were re-verified on 2026-12-08: every PR goes red from 2027-01-08,
so re-verify by 2027-01-07 (issue #630).

- **Re-verify, never re-date.** Check every mapped guard imports, every preset is live and
  every `test_path` exists; review each mapped module's diff since the last check; re-run
  `python -m benchmarks.blockrate` without `--write` and compare the per-ASI rates; then
  move the dates and regenerate. This procedure dates from commit 9432d06 (2026-08-31),
  after the matrix went stale on ship day.
- **Partials stay Partial** unless the code changes
  ([why](../decisions/2026-12-05-owasp-partials-stay-partial.md)). A row's level follows
  what `@Airlock` actually calls on the call path. ASI08 dropped to Partial because its
  circuit breaker is a helper the host calls
  ([why](../decisions/2026-12-07-owasp-asi08-partial.md)). ASI10 moved from monitor-only to
  Partial at the 2026-12-08 re-verification, citing `airlock quarantine`
  ([why](../decisions/2026-12-08-owasp-asi10-partial.md)). No row in
  either map is Full: ASI02, ASI05 and MCP05 became Partial, since most of their controls are
  opt-in ([why](../decisions/2026-12-29-owasp-full-rows-become-partial.md)). ASI07 to ASI10
  have no measured block rate (`n=0`).
- **A Partial row can say what it leaves out.** Since 1.4.0 an Agentic YAML row may carry
  `not_covered` (`;`-separated items), rendered under the table; ASI03 has one
  ([why](../decisions/2026-12-20-signed-identity-on-the-call-path.md)). Each item names
  something the code does not do; when code starts doing one, drop it in the same change.
- **Labels must be sourceable.** The Agentic list is OWASP's "Version 2026"
  ([why](../decisions/2026-12-05-owasp-agentic-label-version-2026.md)). The LLM matrix once
  held the 2025 list under a 2026 label, which is why it now has the same 30-day test.
- Trap: `COVERAGE_PATH` is the LLM Top-10 YAML; the Agentic page renders from
  `agentic_coverage.yaml`.

**AIUC-1.** AIUC-1 certifies a deployed agent, not a library. The page says "maps to" and
carries a non-affiliation line; tests fail on "AIUC-1 compliant" or "certified". Its test
fails 45 days after the YAML's `next_release` (2027-01-15, so from 2027-03-02). Re-map only
after AIUC publishes; never re-date a source nobody re-read. B009, B008.3 and A004 stay at
Partly until a user asks or AIUC changes them
([why](../decisions/2026-12-12-aiuc1-deferred-items-stay-partly.md)).

**Other frameworks** (`frameworks_coverage/`: MITRE ATLAS, Five Eyes agentic guidance, CSA
AICM, AI-CAIQ answers; plus the NIST SSDF map in `scripts/`). Verified 2026-12-07 (SSDF
2026-12-08). ATLAS fails 92 days after (from 2027-03-10); the others 183 days (from
2027-06-09); SSDF 180 days (from 2027-06-07). Re-fetch the source and re-read each row.

**EU Cyber Resilience Act.** `docs/legal/cra.md` states Sattyam's reading: free, unpaid
open source maintained alone, outside the Act's commercial scope, with no claim of meeting
it ([why](../decisions/2026-12-08-cra-position-page.md)). `tests/test_cra_page.py` fails on
compliance words or a dropped disclaimer. The page says the software and its fixes are free for
everyone and that paid reviews are separate; paying must never decide who gets a version or a
fix ([why](../decisions/2026-12-29-cra-page-names-paid-work.md)).

**Regulator pages** (`docs/compliance/rbi-mrm-*.md`) cite the final RBI text (Id=5240),
not the June draft (Id=5089). They say what the linked test shows and does not show, and
claim nobody meets the guidance. A testing cadence they suggest is labelled as Airlock's
suggestion.

**Platform controls** (`docs/explanation/where-airlock-fits.md`) quote four vendors on
what their controls cover. Each row carries its source link and the day it was read, and
`tests/test_where_airlock_fits_page.py` fails once a row is more than 92 days old (rows read
2026-12-19, so from 2027-03-22). Re-read the source and fix the row before moving its date.

**Watching for new standards** is Sattyam's own process. No watch tooling or scheduler is
built in the repo ([why](../decisions/2026-12-05-no-standards-watch-scheduler.md)).
News that rests on a single source stays out of the docs.

## If you are changing this

- Before adding any sentence about what Airlock does, find the code and the test. If there
  is no test, add one or drop the sentence.
- Before cutting README text, grep the tests for the phrase. Before adding README text,
  find the words to cut; the ceiling does not move.
- Moving a `last_verified` date without re-reading the rows is never allowed; the calendar
  tests are there to force the re-read.
- A Full to Partial change (or back) is a public claim: check the evidence yourself first.
- New outside-facing text (PR bodies, release notes, contributions) is published text in
  Sattyam's voice with no em dashes; posting outside the repo is his
  ([people](../domain/people.md)).
