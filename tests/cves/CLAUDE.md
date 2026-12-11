# Module: tests/cves

<!-- AUTO-MANAGED: module-description -->
## Purpose

Regression tests that replay a disclosed CVE's or advisory's tool-call shape and assert an
airlock primitive refuses it — a **second defence** at the argument seam, not the upstream
fix. The commit-message and catalog rules for this directory are in the root `CLAUDE.md`;
what counts as in scope is in `docs/cve-triage.md`.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Module Architecture

- **The filename decides catalog membership.** `scripts/gen_cve_catalog.py` globs
  `test_cve_*.py` only, so a CVE module named any other way gets no row in
  `docs/cves/index.md`. Name them `test_cve_<yyyy>_<n>_<slug>.py` (`<n>` unpadded);
  advisories with no CVE id of their own take a descriptive `test_<slug>.py`. A CVE that
  only an umbrella module names in its docstring (the shorthand `CVE-YYYY-NNNNN/NNNNN`
  included) is listed in the catalog's umbrella section instead (`collect_umbrella`),
  linked to NVD only where the docstring or a fixture carries that URL.
- **A module of shell tool calls that is not a `ToolArgSinkGuard` fixture stays out of
  `conformance/door_vectors`.** `scripts/export_door_vectors.py` only builds `ToolArgSinkGuard`
  configurations, so such a module (`test_unit42_index_md_git_backup.py`) replays the Claude Code
  hook in-process through `decide_hook` instead.
- **A `test_cve_*.py` module is one CVE.** Its header carries a single id, and
  `collect_umbrella` skips every `test_cve_*.py` module, so a second id named only inside
  one gets no row and no umbrella entry, while `scripts/cve_watcher.py` counts it tracked
  and never files it. Give a sibling CVE its own module, as the Langflow stdio pair does
  (`test_cve_2026_105697_langflow_stdio_spawn.py` and
  `test_cve_2026_105740_langflow_stdio_env.py`). A module that replays several CVEs at once
  is a `test_<slug>.py`, the only kind `collect_umbrella` reads.
- **`fixtures/*.json`** hold per-advisory payloads. Shapes vary, but every file needs an ISO
  `disclosed_at` or `scripts/egress_bench.py` exits 2; the walker grades only fixtures in its
  `_DISPATCH` table and prints `# SKIP` for the rest. **`corpora/*.json`** are block-rate
  corpora, one of which feeds `BENCHMARK.md`.
  `grep -rlE 'cves.{0,6}(fixtures|corpora)' tests scripts src` finds every outside reader.
- **Nothing here ships** — the sdist and wheel take `src/` only — so no preset may load data
  from `fixtures/`. One did, and failed open for every `pip install` user; its block-list
  now lives inline in `policy_presets.py`.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Module-Specific Conventions

- **Docstring header.** The canonical format is the module docstring of
  `scripts/gen_cve_catalog.py`. The opening `"""` line must be the CVE id then a title;
  labelled fields (`Advisory:`, `NVD:`, `CVSS:`, `Airlock fit:`) must start at column 0 —
  an indented one is not read as a field: `CVSS:` and `Airlock fit:` are lost, and the URL
  fields fall back to bare URLs elsewhere in the docstring. `--write` only warns about an
  unparseable module; `--check`, the CI gate, fails on it. If no upstream fix existed when
  a row was added, say so in the Vulnerability paragraph
  (`test_cve_2026_79538_metamcp_stdio_proxy.py`):
  the generated catalog intro relies on that paragraph rather than claiming every row was
  patched upstream.
- **In-scope-and-deferred CVEs take `Airlock fit: none` plus a strict `xfail`**, never a
  generous `partial`. Assert the refusal you want under `pytest.mark.xfail(strict=True,
  raises=AssertionError, reason="in-scope-and-deferred-until-<date> (#<issue>): <why>")`,
  so an unexpected pass and an unrelated crash both fail, and pin the missing primitive in
  a `TestWhereTheGapIs` class. When the gap closes, make the assertions plain and update
  the fit and the triage disposition. `test_cve_2026_102911_pi_llm_wiki_url.py` was held
  this way until 0.10.22 closed its gap (its history shows both states).
- **Presets.** A module that adds a preset pins that preset's `cves` tuple and its
  `list_active()` entry. A second-defence module that reuses an existing guard asserts the
  reverse — the preset does *not* claim the CVE — plus the watcher signal that admitted it;
  copy `TestScopeBoundary` and `TestWatcherAdmittedThisOn*` from
  `test_cve_2026_77521_maxkb_sandbox_shell.py`.
- **Strict typing alone can be the second defence: no guard, no preset.** When the defect
  is an argument with a narrow legal shape (a git ref, a keycode, a package name), wrap a
  placeholder `@Airlock(return_dict=True)` tool that declares the shape with `Annotated`
  constraints, and assert the payload comes back `block_reason == "validation_error"`
  while a benign value passes; `grep -l validation_error tests/cves/test_*.py` finds the
  modules that do. Pin the half it cannot reach with a passing control: the same parameter
  declared as a bare `str` admits the payload (`TestTheReparsingShellIsOutOfReach` in
  `test_cve_2026_105793_ufo_press_key.py`). Free text has no narrower shape to declare, so
  that is a boundary, not a gap (`TestFreeTextIsTheCalleesQuotingNotTheContracts` in
  `test_cve_2026_105788_ufo_type_text.py`): it takes the passing control and no `xfail`,
  because the `xfail` rule above is for an in-scope CVE whose primitive is missing.
- **When the vulnerable code decodes its request before spawning** (shell-quote split,
  `JSON.parse`, etc.), feed the guard that decoded shape through a small helper that
  repeats and quotes the decoding lines, so the verdict is about what actually reaches
  the spawn. See `_spawn_config` in `test_cve_2026_79538_metamcp_stdio_proxy.py`.
- **No mocks.** The only `unittest.mock.patch` fakes `socket.getaddrinfo`
  (`test_ox_supply_chain_2026_04.py`); SSRF and DNS-rebinding modules inject a stub through
  the guard's own `resolver=` parameter instead
  (`grep -rl 'resolver=' tests/cves --include='*.py'`), the pattern a new one copies. Everything
  else runs against real fixtures; a few allow-path tests resolve real public hosts and fail
  offline.
- **Triage workflow.** `cve-watcher.yml` files triage issues for argument-shaped CVEs;
  each gets a disposition from the vocabulary in `docs/cve-triage.md`
  (`in-scope-and-scheduled`, `in-scope-and-deferred-until-<DATE>`,
  `out-of-scope-because-<clause>`), and the queue closes with a fixture or a public,
  reasoned refusal (#177). An in-scope CVE that an existing guard already refuses lands as
  a second-defence fixture, not a new guard (#226); a new guard is the recurring guard
  commit, `feat:` or `fix(...)` alike: one guard for one named advisory
  (`mcp_spec/*_guard.py`), its preset defaults, and a regression test, usually beside the
  guard (`tests/mcp_spec/`). There it reaches neither the catalog nor
  `scripts/cve_watcher.py`'s `already_tracked()`, so the CVE has no row and is not counted
  tracked until a `test_cve_*.py` module here replays it. A fixture PR is
  titled `test(cves): ...`; a refusal is `docs(triage): ...` and adds only a row to the
  out-of-scope table in `tests/cves/README.md` (#312). A CVE can be both, an out-of-scope
  half whose primitive an existing guard already refuses (`docs/cve-triage.md`): that one
  still gets a fixture (#289, #301). AGENTS.md asks for the primary-source URL in the
  commit message, but history is uneven: the test module's docstring header is where to
  look (an `Advisory:` / `NVD:` line in the canonical shape, a bare URL in older modules).
- **A refusal needs no module**: one `docs/cve-triage.md` disposition on the triage issue
  and one row in the out-of-scope table in `tests/cves/README.md`.
- **No CHANGELOG line in a triage or fixture PR.** Between releases `[Unreleased]` must stay
  the placeholder (`check_changelog.py`'s default mode fails on an entry there), so the next
  release PR writes the line under `### CVE triage` in its dated section.
- **Any real CVE id written in a `.py` or `.md` here — this file included — or carried in
  a filename under this directory marks that CVE as tracked** for `scripts/cve_watcher.py`,
  which then never files it. Use placeholders such as `CVE-YYYY-NNNNN` in examples. The
  watcher does not expand the `CVE-YYYY-N/M` shorthand the catalog reads, so a shorthand
  second id counts as tracked only once the regenerated `docs/cves/index.md` lists it.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: dependencies -->
## Key Dependencies

- **Nothing optional.** No module imports an extra or carries `importorskip`, a skip mark
  or a `docker` mark, so every test here runs in CI's `test` job.
- **Count gates.** `tests/test_cve_catalog_gate.py` pins literal module and distinct-CVE
  totals, and the README's ASI04 row and `docs/distribution/listing.json` repeat them.
  Adding or removing a module means editing all three. `_NON_DISCLOSURE_CVE_MODULES`
  (`tests/test_marketplace_metadata.py`) exempts a module from the module total only:
  `collect_umbrella` still reads it, so a CVE its docstring names still moves the umbrella
  count (the Metis corpus module's anchor CVE reaches the catalog that way). The marketplace's
  "the other N" (total minus CVE-numbered) and the README's split of distinct CVEs into
  rows and umbrella entries are pinned by the same gate, the umbrella count as a literal.
  The marketplace
  proof point says "N tests", not "N tests passing", because a strict `xfail` would be
  collected and counted but never pass (none exists today:
  `grep -rnE 'mark\.xfail|pytest\.xfail\(' tests --include='*.py'` checks).
  `test_proof_point_test_count_matches_the_badge`
  pins only the number, so that wording is on whoever edits the proof point.
- **Fixture gates.** CI runs the egress walker over the fixtures through
  `tests/cli/test_egress_bench_since.py`, `tests/test_numeric_claim_parity.py` and, via the
  `airlock egress-bench` CLI function, `tests/test_tooling_honesty_0_10_24.py`, and a few
  tests load single fixtures (the outside-reader grep lists them); no workflow runs
  `make egress-bench`. Fixtures are not hash-pinned; per `AGENTS.md`, removing one cites its
  advisory and adds a successor.

<!-- END AUTO-MANAGED -->

<!-- MANUAL -->
## Notes

Add module-specific notes here — this section is never auto-modified.

<!-- END MANUAL -->
