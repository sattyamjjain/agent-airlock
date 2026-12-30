# Module: scripts

<!-- AUTO-MANAGED: module-description -->
## Purpose

The repo's claim gates and generators, run through `make` and CI: `check_*` claim gates,
the generators behind `make benchmark` / `test-badge` / `check-cve-catalog` /
`check-crypto-inventory`, `smoke_*`
end-to-end drivers, `cve_watcher.py`, the maintainer-run `refresh_malware_blast.py`, and
`egress_bench.py` / `verify_corpus_manifest.py`
behind `make egress-bench` / `verify-corpus`. Nothing here ships. A gate exists so that a
claim drifting from the code fails CI instead of shipping (root `CLAUDE.md`, Git Insights).

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Module Architecture

Repo-specific claim gates. `make help` lists every target, and
`tests/test_makefile_help.py` fails if a target is missing from it or from `.PHONY`:

```bash
make benchmark               # regenerate BENCHMARK.md (guard-suite block-rate corpus)
make test-badge              # regenerate the TEST-BADGE block in README.md
make egress-bench            # CVE egress walker over tests/cves/fixtures/ (checkout only)
make verify-corpus           # verify wild_payload_corpus MANIFEST.sha256
make check-links             # dead relative links; docs/ pages must link inside docs/
make check-docs-api          # docs and example code use agent_airlock API that exists
make check-cve-catalog       # docs/cves/index.md matches the tests/cves/ suite
make check-crypto-inventory  # docs/security/cryptography.md + cbom.cdx.json match src/'s crypto use
make check-docs              # mkdocs build --strict, built OUTSIDE the tree (see below)
make check-changelog         # drift: [Unreleased] must be empty while the version is released
make check-changelog-release # [Unreleased] must be NON-empty; this repo's flow never turns it green
make check-benchmark-freshness          # dated README rows, each paired by title with its
                                        # docs/benchmarks/index.md twin; every page in nav
make check-benchmark-freshness-release  # pre-tag: no benchmark claim older than 30 days
make check-registry-parity              # declared version must not outrun PyPI
make check-registry-parity-distance     # release-only: refuse to skip a version
```

What CI runs — `ci.yml` jobs, on PRs, pushes to `main` and nightly (21:30 UTC). A newer
push to the same PR or to `main` cancels the run it replaces (`concurrency`; `codeql.yml` too):
the account runs at most 20 jobs at once across all its repositories.

- `changes` — on a PR, the files it changes (`git diff HEAD^1 HEAD` on the merge commit);
  `integrations` and the client jobs (`typescript`, `go`, `rust`, `java`, `dotnet`) run only
  when one matches their list in that job, and always on `main`, nightly and by hand. A job
  skipped by `if` reports success, so a required check (`typescript`) can be gated this way;
  never gate one with `paths:`, which leaves it pending. If `changes` fails, they all run.

- `test` (full Python matrix) — installs `.[dev,redis,mcp,crypto]`, imports the redis,
  FastMCP and cryptography extras, then runs the extra-backed test files and fails
  unless their summary is passes only (a skip, xfail, error or failure fails it); ruff
  check, mypy, pytest on every core (`-n auto`, `-m "not docker and not timing"`) with the
  coverage floor, then the `timing` tests one at a time, under coverage with no floor (their
  ceilings widen under coverage, and CI's are those); on 3.11 only, `generate_benchmark.py
  --check` and a pytest-benchmark smoke run that asserts the suite executes (deliberately
  not a latency threshold). Why those extras: `tests/CLAUDE.md`.
- `lint` — `ruff format --check` only.
- `docs` — `mkdocs build --strict`, `check_links.py`, `gen_cve_catalog.py --check`,
  `gen_crypto_inventory.py --check`, and the **default** modes of
  `check_benchmark_freshness.py` and `check_changelog.py`.
- `bare-install` — `check_core_deps.py` against a no-extras install, an import of the
  package root, `agent_airlock.audit` and `policy_presets.list_active()` through the shim,
  then `check_bare_imports.py`, which imports every module under the package (what that
  enforces: `src/agent_airlock/CLAUDE.md`, Key Dependencies).
- `docker-sandbox` — the docker-marked tests, matched for an exact passed-count
  (`tests/CLAUDE.md`).
- `security` — bandit (`-c pyproject.toml`), a CycloneDX SBOM of the CI environment (a
  workflow artifact), and since 0.12.1 a **blocking** `pip-audit` of the closures users
  install, `.[all]` and `.[crewai]`: each installed in a clean venv, frozen without
  agent-airlock itself, and audited `--strict --no-deps --disable-pip` by a pip-audit in its
  own venv, so nothing is skipped silently (it replaced `safety`, which ran with
  `continue-on-error`). Accepting a finding means an `--ignore-vuln <ID>` there with a
  comment giving the reason and a review date.
  Its step "Every tool lock installs on Python 3.11" dry-run installs every
  `requirements/*.txt` (`pip install --dry-run --ignore-installed --require-hashes`): Dependabot
  recompiles a lock without the header's `--universal --python-version 3.11` and can drop an
  older-Python pin (#610 dropped `typing-extensions` from `sbom.txt`, which only `publish.yml`
  installs). Recompile with the header's command plus `--upgrade-package <name>`.
- `go` (1.22, stable), `rust`, `java` (17, 21) and `dotnet` (net8.0) (0.18.0): one per
  `clients/<lang>/` client: each starts a real `airlock serve` from the checkout and runs the
  door vectors over TCP and a Unix socket. Locally, `clients/dotnet/test-in-docker.sh` runs the
  .NET one (SDK image pinned by digest). `codeql.yml` also scans `java-kotlin` and `csharp`
  (`build-mode: none`).
  The Java client's `AirlockClientTest` gives an answering server a 10 s deadline (`client(url)`)
  and 500 ms only in `shortDeadline(url)` for the deadline tests; `LiveServer.DEADLINE` is 30 s.
- `plugin-validate` (0.14.0) — `claude plugin validate --strict` on `plugins/agent-airlock`,
  (0.18.3) the Claude plugin directory edition `plugins/agent-airlock-skill`, and the
  repository's marketplace, at a pinned stable `@anthropic-ai/claude-code` installed
  with a SHA-pinned `setup-node`. The other hosts' bundles have no validator; their shape is
  `tests/test_plugin_hooks_0_14_0.py`'s.
- `version-tag-guard` (pushes to `main` only) — `check_version_tagged.py`,
  `check_changelog_heading.py`, `check_registry_parity.py`, and (0.12.1)
  `check_security_advisories.py`: every published GHSA must appear in SECURITY.md (GitHub
  API with `GITHUB_TOKEN`; lenient when unreachable). `tests/test_security_docs_1_4_0.py`
  then wants it in one class of the threat model's advisory table, and
  `tests/test_advisory_regressions_1_4_0.py` (1.4.0) wants a row naming the tests that hold
  its fix; each must exist and carry no mark that lets CI skip it.

`publish.yml` (on a published release) adds `check_benchmark_freshness.py --release`,
`check_registry_parity.py --distance-only`, a GitHub-description drift check and
`twine check`, then (0.12.1) hands `dist/` to a separate `release-assets` job, which runs
only after the PyPI upload, holds the only `contents: write`, builds a CycloneDX SBOM of the
wheel installed in a clean venv (`cyclonedx-bom` pinned to an exact version;
`complete_sbom.py` adds the author, each component's supplier and SHA-256, and the scope) plus
`SHA256SUMS`, and attaches both to the GitHub release. The publishing job itself installs
nothing beyond `build` and `twine`: it holds `id-token: write`. A third job, `serve-image`
(0.14.0), builds `deploy/serve/Dockerfile` from that `dist/` artifact for amd64 and arm64,
pushes `ghcr.io/<owner>/agent-airlock-serve:<version>`, signs it keyless with cosign and
attests its provenance; only it holds `packages: write`. The image's base is pinned by
digest and its dependencies by hash (`deploy/serve/requirements.txt`, from
`uv pip compile --universal --generate-hashes --exclude-newer <two weeks back>`): refresh
both together. Every action
in every workflow is pinned to a commit SHA with its tag in a comment (Dependabot updates
both; `.github/dependabot.yml` ignores `python` semver-major/minor in the docker ecosystem, since
the sandbox (3.11), gateway-benchmark (3.12) and serve (3.14) images are deliberate, and
`@types/node` semver-major in npm, since the client declares node >=18), and `ci.yml` sets `permissions: contents: read`. `codeql.yml` (Python, JavaScript,
Actions; `security-extended`) and `scorecard.yml` (OpenSSF Scorecard, results published)
run on pushes to `main` and weekly; CodeQL also runs on pull requests. `cflite.yml` (0.17.0, ClusterFuzzLite, config in `.clusterfuzzlite/`) fuzzes the harnesses in `fuzz/`. The freshness gate age-checks every marker, `last verified` included, and its
failure message says so (until 0.10.33 it offered that marker as a way out): plan a release
around a fresh run, or take a row that cannot be re-run out of the README. The upload authenticates through PyPI Trusted Publishing (OIDC), so the job
needs `id-token: write` and there is no PyPI token to add back. Its gate steps run before
it installs anything (it later installs only `build` and `twine`), so any script it runs
must stay stdlib-only. `cve-watcher.yml` polls NVD on a schedule, diffs against the ledger
and files triage issues; it is not a merge gate.

**Docs site.** The site is served from the `gh-pages` branch, which `docs.yml` rebuilds with
`mkdocs gh-deploy --force` on pushes to `main` that touch `docs/`, `mkdocs.yml`,
`src/agent_airlock/` or the workflow itself (or on `workflow_dispatch`). No
snippet-included file is a trigger path (no `benchmarks/**` path is), so a push that changes
only them redeploys nothing. The committed `site/` was a stale duplicate of the gh-pages
build (#151). `make check-docs` builds to `$TMPDIR/agent-airlock-mkdocs-check`, not
`./site/`, because even gitignored HTML in the working tree made project-classifying tooling
read this library as a web app. Generated files stay where their generator writes them:
`BENCHMARK.md` and the `RESULTS.md` files of `blockrate`,
`mcptox`, `fix_hints` and `adaptive_redteam` reach the site through `pymdownx.snippets`
includes under `docs/benchmarks/` (`grep -rn -- '--8<--' docs/` lists them; `check_paths` is
on, so a moved file fails the strict build); keep cross-tree links inside them absolute.
All are generated except `adaptive_redteam/RESULTS.md`, which is hand-written, so there the
absolute-link rule is an authoring rule.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Module-Specific Conventions

- **`make check-changelog-release` runs in no workflow, and this repo's release flow never
  turns it green**: release PRs write notes straight under the new `## [X.Y.Z]` heading, so
  `[Unreleased]` is already empty at the tagged commit. Do not satisfy it by leaving entries
  under `[Unreleased]`: once the version is bumped, the `docs` job's default-mode
  `check_changelog.py` fails on them.
- **`scripts/check_docs_api.py`** imports the package and skips a module whose extra is missing, so
  it runs in `test` as `tests/test_docs_api_gate.py`, where `[dev,redis,mcp,crypto]` are
  installed, rather than in `docs`, which installs the package with only `[docs]`. It checks
  names imported from `agent_airlock` in each Python fence of every authored markdown file
  (README included; `CHANGELOG.md` and `.github/` excepted) and in each `examples/` script:
  the import resolves, keywords match the signature, attributes exist. A fence that names
  `agent_airlock` but does not parse is a failure, not a skip.
- **Release checklist (version bumps).** Move every surface a test pins —
  `pyproject.toml` + `__version__`, `plugins/agent-airlock/.claude-plugin/plugin.json`,
  (0.18.3) `plugins/agent-airlock-skill/.claude-plugin/plugin.json`
  and (0.14.0) `plugins/agent-airlock-codex/plugin.json`,
  `plugins/agent-airlock-copilot/plugin.json` (and its `README.md` install pin) and
  `plugins/agent-airlock-gemini/gemini-extension.json`, (0.16.0) `clients/typescript/package.json`
  and its `package-lock.json` (`npm install --package-lock-only`), (0.18.0)
  `clients/java/pom.xml` `<version>`, `clients/dotnet/src/AgentAirlock.Client/AgentAirlock.Client.csproj`
  `<Version>`, `clients/rust/Cargo.toml` and `Cargo.lock` (`cargo update --workspace`; `cargo
  test --locked` fails on a stale lock), with the Go module tag `clients/go/vX.Y.Z` pushed beside
  `vX.Y.Z` and the three registry tags below (all set up since 0.18.2)
  (`tests/test_jvm_dotnet_clients_0_18_0.py`, `tests/test_go_rust_clients_0_18_0.py`),
  `CITATION.cff` (the newest
  *published* version and its CHANGELOG date: a patch bump leaves it one behind, the most
  `test_version_consistency.py` allows, and an X.Y.0 bump must cite X.Y.0), the supported
  minor line in `SECURITY.md`, the README badge (`make test-badge`) — and add a dated
  `## [X.Y.Z] - YYYY-MM-DD` CHANGELOG heading (`test_changelog_headings.py`, and
  `check_changelog_heading.py` in `version-tag-guard`), its notes written from the CHANGELOG
  lines in the bodies of the PRs merged since the last tag. Tag `vX.Y.Z` within one commit of the
  bump, or `version-tag-guard` turns `main` red. Push the tag as soon as the squash merge lands:
  the merge's own push run also runs `check_registry_parity.py`, which fails on a dated CHANGELOG
  section with no tag yet (re-run that job once the tag exists).
- **npm (`@agent-airlock/client`, `publish-npm.yml`).** A `ts-client-vX.Y.Z` tag on a `main`
  commit publishes it with provenance; 0.18.0 was the first version (2026-12-08), published
  with a one-day granular token that was then deleted. Later versions publish through an npm
  trusted publisher (package settings on npmjs.com: user `sattyamjjain`, repository
  `agent-airlock`, workflow `publish-npm.yml`, allow `npm publish`). npm expires a trusted
  publisher that has not published within 2 days of being created, so the maintainer creates it
  the day the tag is pushed, not ahead of time. Creating the publisher is his. The auto-mode
  classifier refuses an agent's tag push unless he says so in the session; on his word ("you
  do it") Claude pushed the 0.19.x client tags itself, one per push.
  `clients/typescript/package.json` carries an npm `overrides` entry for `tar` (`^8.2.3`)
  because the `@openai/agents-core` dev dependency (0.25.0) pins `tar` 8.1.1, which has open
  advisories; drop it once agents-core pins a `tar` with none.
- **crates.io, nuget.org, Maven Central (`publish-crates.yml`, `publish-nuget.yml`,
  `publish-maven.yml`).** A `clients/rust/vX.Y.Z`, `clients/dotnet/vX.Y.Z` or
  `clients/java/vX.Y.Z` tag on a `main` commit publishes that client, after its tests pass
  against the checkout's `airlock serve`; the tag must name the manifest's version. All three
  were first published as 0.18.2 on 2026-12-10. The maintainer's one-time setup per registry (the accounts, the
  crates.io first-publish token `CRATES_IO_FIRST_PUBLISH_TOKEN` and then its trusted publisher,
  the nuget.org policy and `NUGET_USER`, the Central token and GPG secrets) is in
  `docs/distribution/client-registries.md`. Every release pushes the three
  client tags on the release commit right after `vX.Y.Z`, as with `clients/go/vX.Y.Z`; a
  registry refuses a version it already has. Push each tag in its own `git push`: GitHub
  creates no push event when more than three tags arrive in one push, so 0.18.3's five tags in
  one push ran none of the three workflows and that version never reached the registries
  (0.19.0's were deleted on the remote and pushed back one at a time, same tag objects). After
  the pushes, check that each workflow has a run for the new tag. The first tag must be on a commit that contains
  the workflow. `tests/test_client_registries.py` holds the workflows' shape, and `ci.yml`'s
  `rust`, `java` and `dotnet` jobs build the same package on every pull request.
- **`make test-badge`** rewrites only the README badge (test count, coverage, version). The
  hand-written copies must match it in the same commit: every count and `(vX.Y.Z = N)` pair
  under `docs/distribution/` (`test_numeric_claim_parity.py`) and the `N tests` proof point
  in `docs/distribution/listing.json` (`test_marketplace_metadata.py`).
- **Benchmark pages.** A new page under `docs/benchmarks/` must be added to the `mkdocs.yml`
  nav, and each README benchmark row's date must match its own row in
  `docs/benchmarks/index.md`, paired by title, so a row retitled on one page only fails too.
  `check_benchmark_freshness.py` fails on either gap in both modes; only the 30-day age
  check is `--release`-only.
- **README gates.** The README was cut by roughly nine-tenths and its size gated
  (`tests/test_readme_shape.py`, #180: line and word ceilings, code in the first screenful,
  no table of contents), and its framework and version-pin claims are gated too; long-form
  material belongs in `docs/`.
- **`gen_crypto_inventory.py`** (0.11.0) AST-walks `src/agent_airlock` for `hashlib` / `hmac` /
  `secrets` / `cryptography` use, and ML-DSA through the `_pq` key helpers, and writes
  `docs/security/cryptography.md` and `docs/security/cbom.cdx.json` (CycloneDX 1.6, no
  timestamp, serial or version, so `--check` is byte-stable). A module that starts using one
  needs a one-line `PURPOSE` entry, and a stale entry fails too; a primitive outside its tables
  (a new `cryptography` module, an `hmac` digest it cannot read from the source) fails until the
  tables learn it. Run `--write` in the same PR. The gate checks that each line exists, not that
  its wording is still true, so reword a purpose when a module's crypto changes. A new crypto
  module gets its `PURPOSE` line the same way (`attest.keyring` and `cli.attest` did in 0.17.0).
- **`gen_vex.py`** (0.18.0, stdlib only) writes `vex/<GHSA id>.openvex.json` (OpenVEX v0.2.0, one
  fixed statement) for each GHSA row of SECURITY.md's "Fixed security issues" table. `--check` /
  `--write`; it keeps a file's timestamp and version while its content is unchanged, and reports
  an orphan file without deleting it. A new advisory row needs `--write` in the same PR
  (`tests/test_trust_files_0_18_0.py`).
- **`gen_ssdf_map.py`** (0.18.0) renders `docs/compliance/ssdf.md` from `scripts/ssdf_coverage.yaml`
  (NIST SSDF 1.1: every task, Covered / Partly / Not covered; each evidence path must exist). It
  imports the package's restricted YAML parser, so it needs the editable install, and it does not
  ship. Say "maps to", never "compliant". `--check` / `--write`.
- **`gen_frameworks_coverage.py`** (0.18.0) renders `docs/compliance/{mitre-atlas,
  five-eyes-agentic,csa-aicm,ai-caiq-answers}.md` from
  `src/agent_airlock/frameworks_coverage/frameworks_coverage.yaml`; `--check` / `--write`. Say
  "maps to", never "compliant".
- **`gen_public_api.py`** (0.18.0) renders `docs/reference/public-api.md` from
  `agent_airlock/_api_status.py`; `--write` / `--check`
  (`tests/test_public_api_status_0_18_0.py`).
- **Distribution surfaces (0.18.0).** `actions/scan/` (a composite GitHub Action),
  `.pre-commit-hooks.yaml`, `packaging/homebrew` and `packaging/conda-forge`. The two packaging
  recipes stay on the previous release until the new one has been on PyPI for a day;
  `tests/test_packaging_0_18_0.py` checks their sha256 against PyPI and skips offline.
- **`export_door_vectors.py`** (0.14.0) writes `conformance/door_vectors/v1/` from the
  ToolArgSinkGuard CVE fixtures: each fixture's guard configuration is hand-written in its
  `Spec`, copied from that fixture's `tests/cves/` test, and each fixture group maps to the
  outcome that test asserts. No flag prints what is stale; `--write` and `--check` as the
  other generators. Its test is `tests/doors/test_door_vectors_0_14_0.py`.
- **`gen_preset_surfaces.py`** (0.13.0) renders `docs/presets/attach.md` from the `@preset`
  registry (every preset's surface, whether it attaches, and where it plugs in);
  `tests/presets/test_preset_surfaces_0_13_0.py` byte-diffs the page, so a preset added or
  reclassified needs `--write` in the same PR. The page's code-like text is set in code spans
  (`_cell`), or the link gate reads `bundle['check'](x)` as a dead link.
- **`refresh_malware_blast.py`** is maintainer-run and uses the network (GitHub's
  `/advisories?type=malware` for npm and pip, `GITHUB_TOKEN` for the authenticated rate
  limit). No workflow runs it and no test fetches with it, but
  `tests/mcp_spec/test_malware_advisory_feed.py` imports its `_render`, `_first_page` and
  `_get_once` offline: renaming them fails the suite. The full feed is over 100,000
  advisories, so the shipped snapshot is a window by publish date (`--since`); its
  `published_since` field says which. Not by update date: GitHub re-touches old malware advisories
  in bulk. Keep `--since` at the current snapshot's `published_since`: `TestTheShippedSnapshot`
  asserts advisories by name in the newest file. A snapshot a test loads by name
  (`grep -rnE 'malware_blast_[0-9_]+\.json' tests`) cannot be deleted as superseded.
- **`smoke_*.py`** build the wheel, install it into a throwaway `.smoke-<name>-venv/`
  (network needed) and drive one guard or preset through the installed package (in
  `smoke_explain.py`, the `airlock-explain` console script), which an editable-tree unit
  test cannot show. A child compares `__version__` with the built wheel's, never with a release
  number (three did until 0.10.36 and failed on every later one). No workflow runs them; a failed
  run leaves its `.smoke-*` directory behind (gitignored). Add one only when a unit test is not
  enough. `smoke_frameworks.py` is different: a framework matrix with one venv per framework
  under `.smoke-frameworks-venv/<key>/`, whose `--run --budget-usd N` makes paid Claude calls
  with `ANTHROPIC_API_KEY` (ask first) and whose `--write` rewrites the SMOKE-MATRIX block in
  `docs/COMPATIBILITY.md`.

- When a Python version leaves CI (`RELEASES.md`), also remove its job from the `main` ruleset's
  required checks, or no PR can merge: `test (3.10)` had to be removed by hand before 0.13.0.
- Never take a gate's exit code from a pipe (`| tail`, `| tr`): run the gate on its own. A commit
  once went in with 16 mypy errors this way.
- `make lint` covers only `src/` and `tests/`; lint hits in `benchmarks/` are outside CI. An
  explicit `ruff --select` bypasses the project's ignores.
- Bandit B105 fires on names containing `token`, a dict key `"pass"` and keys like `"known_secret":
  True`. Rename a falsely flagged variable (`token` became `lexeme`); otherwise use a scoped `#
  nosec B105 - <reason>`. Re-run bandit after any agent rewrite and on stacked PRs.
- Third-party code (another project's tool, an outside contributor's fork) runs only when the
  maintainer asks, in a throwaway venv outside the repo with no API keys. Read the whole diff of an
  outside PR before approving its CI run; a first-time contributor's fork needs that approval on
  every push.
- Never paste a token into chat. Secrets are set with `gh secret set` prompts in the maintainer's
  own terminal; a screenshot showing a token counts as exposed.
- Each commit of a multi-commit PR stands alone (lint, mypy, its tests). The PR body carries
  Summary, a before and after probe table (measured on `main` in a throwaway worktree, re-run on the
  published wheel after release), Test Plan, the owed CHANGELOG lines and any deviation from the
  work order.
- CI runs only on PRs into `main`: open a stacked PR as a draft against `main` carrying its parent's
  commit, then `git rebase --onto origin/main <base> <branch>` once the parent merges.
- The free plan's concurrent-job cap is per account and shared with the maintainer's other repos. A
  push to a PR whose checks have started sends it to the back of the queue, so unrelated follow-ups
  go on their own branch after it merges; cancel superseded runs.
- CodeQL traps: a test assertion `"github.com" in x` reads as URL sanitising (match the whole
  phrase); group-readable `chmod` in tests is flagged (write under a umask); fix log injection by
  escaping the whole line; Analyze can fail on the Actions API rate limit (re-run the failed job
  after the hour). Dismissing an alert is the maintainer's; each by-design alert is listed in
  `docs/security/code-scanning.md`.
- Dependabot PRs that touch only files `publish.yml` uses (the SBOM lock, the serve image,
  `download-artifact`) get no PR CI signal; check them by hand.
- `check_core_deps.py` reads the installed environment: it fails in a full dev venv and means
  something only in a venv holding agent-airlock alone (a hand-installed `wheel` pulls `packaging`
  in).
- After a publish, PyPI's simple index lags its JSON API (pip says "No matching distribution" for a
  short while), npm lookups 404 for a while, and CI on `main` can queue behind the job cap. When
  Rekor returns a 500, re-run the job; never publish without attestation.
- A script that loops over GitHub API calls keeps going past per-item errors and reports counts; the
  advisory gate fails on 4xx and API shape changes instead of passing.
- Check that `mkdocs build --strict` actually ran: mkdocs is in the `[docs]` extra, not every venv,
  and Phase 1's "strict build passes" checks were silently empty.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: dependencies -->
## Key Dependencies

The scripts `publish.yml` runs before it installs anything must stay stdlib-only (see
above). `check_docs_api.py` imports the package, so it needs the extras the `test` job
installs. `generate_benchmark.py` imports the package and, inside a function,
`benchmarks.blockrate`.

<!-- END AUTO-MANAGED -->

<!-- MANUAL -->
## Notes

Add module-specific notes here — this section is never auto-modified.

<!-- END MANUAL -->
