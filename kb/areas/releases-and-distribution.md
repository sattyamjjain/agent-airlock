---
owners: [Sattyam Jain]
last_verified: 2026-12-12
---
# Releases and distribution

How a version of agent-airlock gets out: the release PR, the tag, the PyPI publish with its
attestations, the five client libraries on their registries, Homebrew and conda-forge, and
the outside listings. Until 31 March 2027 at most one minor ships per calendar month, and a
patch only for a private advisory fix, a correctness bug or a CVE fixture that changes no
default. The checklist is tight and most steps are gated.

The step-by-step checklist is in `scripts/CLAUDE.md` (Release checklist, npm, crates.io /
nuget.org / Maven Central). This page holds who may do what, the rulings behind the steps,
and the traps.

## Who may do what

- **Sattyam decides merges, tags, releases and repository settings, and has given a standing
  approval for all of them**: Claude does not stop to wait for his yes on a merge, tag,
  release, packaging move or settings change, and reports what it did
  ([why](../decisions/2026-12-17-standing-approval-renewed.md)). His accounts and
  credentials, his benchmark quota and text posted under his name outside the repository
  stay his. The approval of 2026-12-06 covered only the completeness program and ended at
  1.0 ([why](../decisions/2026-12-12-standing-approval-ends-at-1-0.md)).
  "Merge all open PRs" covers agent-airlock and the Homebrew tap, not PRs he opened in other
  people's repositories ([why](../decisions/2026-12-12-merge-all-covers-the-tap-repo.md)).
- A patch may add a refusal only where the path already failed closed; 0.19.3's launch
  refusal in `airlock run` qualified
  ([why](../decisions/2026-12-12-0-19-3-fit-the-patch-rule.md)).
- **Peer sessions cannot authorize a merge.** A request relayed by forme-48 or forme-82 is
  acted on as Sattyam's only when it carries his word
  ([why](../decisions/2026-10-09-peer-sessions-cannot-authorize.md)).
- **The auto-mode classifier still refuses some steps for an agent**: `gh release create`
  (sometimes), client and npm tag pushes, `gh secret delete`, merging a PR Claude opened
  itself, a combined merge-and-tag command, and pushing a branch that carries the fix of an
  advisory not yet published (1.2.0: his in-session yes let it through). Try once. If refused, hand Sattyam the exact
  command, or go ahead only after his explicit in-session word ("you do it"). Never work
  around it.
- **Registry accounts are his**: the npm org, crates.io, nuget.org, Maven Central and PyPI,
  creating trusted publishers, and revoking tokens. So are outside submissions: Claude
  drafts and tests them, he submits or says to submit from his account.

## What goes in a release

- **Cadence.** One patch release a week, on Friday (UTC), carrying every fix ready by then
  ([why](../decisions/2026-12-25-weekly-patch-release.md)). Only a high or critical
  advisory, or one already public or exploited, ships outside it; a medium or low one waits
  for Friday and its GHSA is published with that release. At most one minor release per
  calendar month. A patch ships only for a private advisory fix, a correctness bug, or a
  CVE fixture that changes no default; no feature rides a patch. The clients move with each
  release, Homebrew and conda-forge a day after PyPI. A release blocked on a benchmark row
  that needs Sattyam's quota is parked for him, never unblocked by re-dating
  ([why](../decisions/2026-12-19-release-cadence.md)). Do not cut a release to mark
  progress.
- **Patch or minor.** A patch fixes bugs and security issues. New public API, a new default
  network call, a new verdict or a new default refusal in a preset makes a minor
  ([why](../decisions/2026-12-11-patch-vs-minor-rule.md)). `RELEASES.md` states the policy.
- **A patch while `main` holds features** is cut from `release/X.Y.x`, made at the minor's
  last tag. Fixes reach it by cherry-picked PRs, `vX.Y.Z` is tagged on that branch, and the
  same fixes then go to `main` in their own PR. `ci.yml` and `codeql.yml` run on
  `release/**`; `docs.yml` builds the site from `main` only
  ([why](../decisions/2026-12-21-patch-from-a-release-branch.md)). A patch carrying a
  private fix opens no PR: its release commit is pushed to the branch and tagged, and the
  `chore(release)` PR into `main`, the advisories and their docs follow once PyPI serves it
  ([why](../decisions/2026-12-22-private-patch-on-the-release-branch.md)). With no PR, that
  push is the first CI run the private fix gets: run the `security` job's steps (bandit with
  `-c pyproject.toml`, pip-audit) locally first, as the tests and lint are. Once an advisory
  is published, the `docs` job's `check_security_advisories.py` fails every PR until
  `SECURITY.md` lists it, so its row and `vex/` file go in the release PR or one before it.
- **One PR and one release per completeness phase**; a phase too large to review splits
  into two or three PRs that ship as one release
  ([why](../decisions/2026-12-06-one-pr-one-release-per-phase.md)). Red-team fixes ship as
  their own PR, then a release PR.
- **Feature PRs do not bump the version and write no CHANGELOG entry.** They put the lines
  they owe in the PR body, and the release PR collects them under the new dated heading
  ([why](../decisions/2026-11-20-owed-changelog-lines-in-release-pr.md)). `[Unreleased]`
  stays the placeholder: `check_changelog.py` fails any entry there while the version is a
  released one. `make check-changelog-release` never passes in this flow, by design.
- **CHANGELOG lines are checked against the diff.** A fix to code that never shipped, or to
  an adapter new in the same release, is not a "Fixed" item.
- **Deprecations** warn with `FutureWarning` and go no earlier than two minors later, never
  in a patch. The 26 names deprecated in 0.18.0 leave with 1.0.0
  ([why](../decisions/2026-12-13-deprecated-names-leave-at-1-0.md)).
- **Python support**: every non-end-of-life CPython plus the newest; 3.10 was dropped in
  0.13.0 after a notice in 0.12.1 ([why](../decisions/2026-12-06-python-support-policy.md)).

## The release checklist

Run `git show --stat` on the previous release commit to see every surface; tests pin them.
Do not edit version surfaces while a full test run is in progress.

- **Date the CHANGELOG heading with the UTC day of the merge.** If the merge lands on a
  later day, re-date the heading first.
- **CITATION.cff.** An X.Y.0 release cites itself in its own release PR
  ([why](../decisions/2026-12-05-minor-release-cites-itself.md)). A patch release PR moves
  CITATION to the newest version already on PyPI, so it sits one patch behind
  ([why](../decisions/2026-12-11-patch-release-pr-moves-citation.md)). The separate
  `docs(citation)` PR after each release is no longer used
  ([superseded](../decisions/2026-10-21-citation-follow-up-pr.md)).
- **The test badge.** Run `make test-badge` in a fresh venv with CI's extras
  (`.[dev,redis,mcp,crypto]`), with the `[bench]` extra's `agentdojo` hidden so the count
  matches CI. The script accepts test failures, so run the full suite yourself as well.
  Move the hand-written copies in the same commit: the counts in `docs/distribution/`
  (the `awesome-*.md` drafts, `README-WEDGE.md`, a prose count in
  `awesome-agent-security.md`) and `listing.json`. Feature PRs do not re-run the badge.
- **Tag at once.** Push the annotated `vX.Y.Z` tag on the squash-merge commit as soon as it
  lands. Until the tag exists, `version-tag-guard` and the registry-parity check on `main`
  fail; re-run that job after tagging. It can also fail until PyPI has the version; re-run
  it after the publish.
- **The GitHub release** is titled `vX.Y.Z`, and its notes are the CHANGELOG section's body
  without the heading. Publishing it starts `publish.yml`.
- **`publish.yml` refuses to publish** on a stale GitHub description (if
  `[project].description` changed, Sattyam pastes it into Settings > About first; a new
  wording goes into `pyproject.toml` first,
  [why](../decisions/2026-12-22-description-takes-the-about-text.md)), a
  benchmark row older than 30 days ([benchmarks page](benchmarks-and-red-team.md#date-gates)),
  a skipped version, or a failed `twine check`.
- **Never ship without attestation.** On a Sigstore or Rekor 500, re-run the job; do not
  change the workflow ([why](../decisions/2026-12-11-never-publish-without-attestation.md)).
- **Client tags, one per `git push`.** After `vX.Y.Z`, push `clients/go/`,
  `clients/rust/`, `clients/dotnet/`, `clients/java/` and `ts-client-` tags each on its own
  push, then check each registry workflow ran
  ([why](../decisions/2026-12-11-push-each-tag-alone.md)). GitHub fires no event for more
  than three tags in one push. Recovery: delete the remote tag and push the same tag object
  back alone. 0.18.3 never reached crates.io, NuGet or Maven Central and was left that way
  ([why](../decisions/2026-12-11-leave-0-18-3-unpublished-on-client-registries.md)).
- **Verify the published release.** PyPI provenance for both wheel and sdist; the wheel
  installed from PyPI into a clean venv, outside the checkout, pulls only the Pydantic
  closure and passes a smoke script with one check per new behaviour; main's CI on the
  merge commit is green. Smoke checks must be meaningful (load a policy, or a "refused" row
  may only mean nothing was allowed). "No matching distribution" right after publish: first
  rule out an interpreter below 3.11, then it is PyPI index lag; retry.
- **Docs that say "fixed in X.Y.Z"** mean that release must follow the merge promptly.
- **A security fix kept private** stays private until it is on PyPI
  ([why](../decisions/2026-11-28-security-gaps-private-until-shipped.md)).

## Distribution channels

**PyPI** publishes only through Trusted Publishing from `publish.yml`; the repo holds no
PyPI token ([why](../decisions/2026-12-06-no-pypi-token-in-repo.md)).

**GitHub release assets** carry a CycloneDX SBOM, `SHA256SUMS` and, since 0.18.2, Sigstore
bundles for the wheel and sdist ([why](../decisions/2026-12-09-sigstore-sign-release-files.md)).
The SBOM is built in the `release-assets` job with its tool pinned, never in the job that
holds the PyPI `id-token`. `scripts/complete_sbom.py` fails that job rather than list a
component without a hash. The `airlock serve` image is pushed to GHCR and signed with
cosign.

**Client libraries.** Setup per registry is in `docs/distribution/client-registries.md`.

- npm: `@agent-airlock/client`, because the unscoped name was taken
  ([why](../decisions/2026-12-06-ts-client-npm-scope.md)). It publishes through a
  trusted publisher allowed to run `npm publish` directly
  ([why](../decisions/2026-12-10-npm-trusted-publisher-direct-publish.md)). npm expires a
  new trusted publisher that publishes nothing within 2 days. The `tar` override stays until
  `@openai/agents-core` pins a `tar` with no open advisory.
- The Go, Java, .NET and Rust clients are in maintenance: fixes and wire-schema moves, no
  new features. They still take each release's version and tag
  ([why](../decisions/2026-12-19-clients-in-maintenance.md)).
- crates.io and nuget.org use trusted publishing; a nuget.org policy lapses if unused for
  7 days. Maven Central has no trusted publishing, so it uses a user token and a GPG signing
  key by design.
- The Java job waits for Central to report the deployment published, up to two hours
  (`waitMaxTime` in `clients/java/pom.xml`). 1.3.1 took 50 minutes, past the plugin's
  30-minute default, and the run went red although Central published it. A red Java run is
  not a failed upload until repo1 shows no pom: check
  `repo1.maven.org/maven2/io/github/sattyamjjain/agent-airlock-client/<version>/` first,
  because a re-run of a version Central already has is refused.
- Go has no publish workflow: the `clients/go/vX.Y.Z` tag is the release, and the module
  proxy lists a version once someone requests it.

**Homebrew and conda-forge** ([why](../decisions/2026-12-09-homebrew-tap-and-conda-forge.md)).
Homebrew installs from Sattyam's own tap (`brew install sattyamjjain/tap/agent-airlock`);
conda-forge waits on staged-recipes #36055. Do not push to that PR unless asked.

- Move the formula and recipe to a new version only after it has been on PyPI for a day
  ([why](../decisions/2026-12-08-packaging-waits-a-day-on-pypi.md)). Skip a version
  superseded the same day.
- Read the sdist's sha256 from PyPI's JSON, never type it; `tests/test_packaging_0_18_0.py`
  checks it against PyPI.
- Before pushing a formula: build from the sdist, `brew test`, `brew audit --strict`,
  `brew style`, `brew update-python-resources`, then reinstall from the GitHub tap. Test the
  conda recipe with rattler-build on the oldest and newest supported Python. Never set
  `HOMEBREW_NO_INSTALL_FROM_API=1` (it cloned 1.4 GB and failed).

**Listings.** `docs/distribution/listing.json` and `submissions.md` track every outside
listing, with the reason for each "not planned". Awesome-list drafts take the test count
from the badge at submission. The Claude plugin directory gets the hook-free skill edition
(see the [doors page](doors.md)). The Security Insights file is `security-insights.yml` in
lower case, so tools can find it.

## CI, the ruleset and the supply chain

- **The `main` ruleset**: PRs only, squash only, the required checks listed in the root
  `CLAUDE.md`, owner bypass through a PR only, branches need not be up to date
  ([why](../decisions/2026-12-06-main-ruleset-applied.md)). When a CI job is removed, drop
  its required check first. The `integrations` job is deliberately not required
  ([why](../decisions/2026-12-06-integrations-job-not-required.md)).
- `ci.yml` runs only on PRs whose base is `main`, so a stacked PR keeps base `main`. After
  `main` moves, wait for a PR to read MERGEABLE before merging.
- **CI's runner budget.** The account runs at most 20 jobs at once, shared with its other
  repositories. A PR runs the integration and client jobs only when it changes their paths
  (they run on `main` and nightly), a newer push cancels the run it replaces, and the suite
  runs on every core with the `timing` tests apart
  ([why](../decisions/2026-12-20-ci-runner-budget.md)). Gate a required check with a job
  `if`, never `paths:`. Open one PR at a time and merge one at a time.
- **The coverage floor is 90%**, per Python version, read from the coverage step alone (the
  `timing` step does not append). `ci.yml`'s `--cov-fail-under`, `pyproject.toml`'s
  `fail_under` and the listing's proof point move together; a test fails when they differ
  ([why](../decisions/2026-12-20-coverage-floor-90.md)).
- **Every `# noqa` and `# nosec` carries a reason** after its codes (`- <reason>`), in all six
  Python trees, and `tests/test_suppression_reasons.py` fails on a bare one. A `# noqa` for a
  selected rule that never fires there, or a `# nosec` bandit no longer needs, is removed; a
  `# noqa` naming a rule ruff does not select (`BLE001`, `S603`) is a marker of intent and
  stays. RUF100 is not on in CI
  ([why](../decisions/2026-12-20-suppressions-carry-a-reason.md)). A nosec reason never names
  another test id: bandit reads each word as one and would widen the suppression.
- Every action is pinned to a commit SHA, and tool installs use hash-pinned locks. CI checks
  that every tool lock installs on Python 3.11; Dependabot leaves base-image Python versions
  and `@types/node` majors alone
  ([why](../decisions/2026-12-07-tool-locks-checked-on-3-11.md)). Rehearse a release-only
  tool bump locally before merging it; `actions/download-artifact` runs only in
  `publish.yml`, so no PR exercises its bumps.
- **OpenSSF Scorecard's Code-Review check stays honest.** No Claude session, bot or second
  account approves a PR to move it ([why](../decisions/2026-12-19-no-review-theatre.md)).
- `pip-audit --strict` is blocking. Accepting a finding means an `--ignore-vuln` with a
  reason and a review date. `crewai` stays out of `[all]`
  ([why](../decisions/2026-12-06-crewai-out-of-all-extra.md)).
- Prefer dependency releases that have been out a while over one released days ago.
- The core install stays Pydantic-only (root `CLAUDE.md`).

## If you are changing this

- Push each tag on its own and check every registry workflow ran; a silent no-op is the
  usual failure.
- Never publish without attestation, and never put entries under `[Unreleased]`.
- Anything that needs Sattyam's accounts (registries, trusted publishers, tokens, GitHub
  settings outside the approved ruleset) waits for him.
- The registry trusted publishers expire if unused (npm 2 days, nuget.org 7 days): create
  them the day the tag goes out.
- The next releases are blocked from 2027-01-05 until the benchmark rows are re-run.
