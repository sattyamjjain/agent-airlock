# Module: tests

<!-- AUTO-MANAGED: module-description -->
## Purpose

The pytest suite. It mostly mirrors the package's subpackages; `tests/cves/` is the signed
CVE regression suite and has its own `CLAUDE.md`. Default `addopts` leave out three buckets,
which `make test-badge` also counts as excluded: the docker-marked tests, `tests/live/` and
`tests/benchmarks/` (the pytest-benchmark latency suite, `make bench`).

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Module Architecture

- **`tests/fuzz/`** holds the Hypothesis property and differential suites;
  `HYPOTHESIS_PROFILE` (`tests/fuzz/conftest.py`) picks `ci`, the derandomized default that
  CI runs, or `deep` (5,000 examples, no deadline) for a manual run; nothing in the repo
  invokes `deep`.
- **`tests/test_supply_chain_pins.py`** (0.17.0) holds the hash-pinned lock files under
  `requirements/` to their `.in` sources; a new tool pin edits the `.in` and regenerates the
  `.txt` (`requirements/README.md` has the command). CI's `security` job also
  dry-run installs every lock on 3.11 (`scripts/CLAUDE.md`). The coverage-guided harnesses are in
  `fuzz/` (repo root, run by ClusterFuzzLite from `.clusterfuzzlite/`), not `tests/fuzz/`.
  Both compare the five parsers with the references in `fuzz/_references.py` (1.4.0);
  `tests/fuzz/test_fuzz_targets.py` weakens each guard and expects its target to fail.
- **`tests/live/`** calls the Anthropic API and spends credit, so default `addopts` ignores
  it and each test also skips without `AIRLOCK_LIVE=1` and `ANTHROPIC_API_KEY`: no workflow
  runs it, `make test-live` does (recipe in `tests/live/README.md`).
- **Docker-marked tests** are opt-in (`-m 'not docker'` in default `addopts`; run them with
  `pytest -m docker`). CI's `docker-sandbox` job builds the repo `Dockerfile` and
  `tests/shell_reference/Dockerfile` (the shells `test_shell_policy_real_shells.py` compares
  `ShellCommandPolicy` with), runs
  `pytest -m docker` over only the files that hold docker-marked tests (collecting all of
  `tests/` adds collection-time skips of modules whose extras the job lacks), and matches
  the log's pytest summary line, anchored, for an exact passed-count: adding or removing a
  docker-marked test means editing that count and the cases in
  `tests/test_tooling_honesty_0_10_24.py` that run it against real pytest output, and a
  skipped one turns the job red.
- **Release regression modules.** `fix(security):` and `fix(<area>):` commits close a path
  where a check was skipped or a refusal failed open; since 0.10.16 many releases' fixes
  land in regression modules named for the release, some under a subdirectory such as
  `tests/integrations/` (`find tests -name '*_0_[0-9]*_[0-9]*.py'` lists them). A release
  whose fixes extend the touched area's own modules has none (0.10.27's are in
  `tests/mcp_spec/test_oauth.py` and `tests/test_token_audience_call_path.py`, and most
  later releases work this way): read its PR's diff rather than look for one.
- **Default-suite tests fail on the calendar.** The `test_not_stale_on_ship_day` tests in
  `tests/owasp_agentic_coverage/` fail once any `last_verified` in `agentic_coverage.yaml`,
  `mcp_top10_coverage.yaml` or (since 0.12.0) the LLM matrix `coverage.yaml`
  (`src/agent_airlock/owasp_agentic_coverage/`) is over 30 days old (UTC), so CI's `test`
  job goes red on every PR with no code change. Re-verify each row against the code and the
  source list before moving its date, then regenerate `docs/owasp-agentic-2026-coverage.md`,
  `docs/owasp-mcp-top-10-coverage.md` and `docs/owasp-llm-top-10-coverage.md`, which are
  byte-diffed against their render (each module's byte-diff test shows how). The AIUC-1
  matrix (`src/agent_airlock/aiuc1_coverage/`, `tests/aiuc1_coverage/`) follows AIUC's
  quarterly calendar instead: its test fails once today is more than 45 days past the
  YAML's `next_release` while `spec_version` still names the older quarter; move it to the
  new release (re-read each requirement) and regenerate `docs/compliance/aiuc-1.md`.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Module-Specific Conventions

- **Keep audit logs out of the checkout.** `tests/conftest.py` redirects the default
  `airlock_audit.json` path to a temp file, but only inside that pytest process — a test that
  runs an example or script in a subprocess must pass `cwd=tmp_path` (or set
  `AIRLOCK_AUDIT_LOG_PATH` for the child) itself, or the child writes its audit log into the
  checkout. The same variable keeps an ad-hoc snippet's log out of the checkout.
- **A passed test's `tmp_path` is removed at its teardown** (`tmp_path_retention_policy =
  "failed"`); a failed test keeps its folder, and `conftest.py`'s `pytest_sessionfinish` runs
  the base folder through `tests/_leftovers.py` (`tests/test_leftovers.py`), which unlinks
  FIFOs, sockets and devices, gives locked folders back to their owner, renames a name past
  the Finder's 255 decomposed units and removes paths near `PATH_MAX`, so a kept folder can
  go to the Trash. An autouse fixture sets `monkeypatch` up before `tmp_path`, so a patch
  stays in place while that removal runs: a test that replaces an `os` function the removal
  calls (`lstat`, `open`, `rmdir`, `unlink`, `scandir`) with a stub that takes no `dir_fd`
  scopes it with `monkeypatch.context()`, or CI reports a teardown error. A fixture that
  builds a tree past the limits removes it itself (`TestALinkPastTheLimit.deep`), and a
  socket folder made outside `tmp_path` (`tempfile.mkdtemp(dir="/tmp")`, for macOS's
  socket-path cap) is removed in the test's `finally`.
- **structlog's global config is restored after every test.** The autouse
  `_structlog_config_does_not_leak` fixture in `tests/conftest.py` snapshots
  `structlog.get_config()` and restores it, because the scan-tools, trace, corpus-bench and
  negotiation-bench CLIs call `structlog.configure(...)` with a stderr logger factory that,
  under `capsys`, binds a stream closed after the test (a later ERROR log then fails with
  "I/O operation on closed file", order-dependent). It is a no-op without structlog.
- **The startup-hook walk skips the host interpreter's own hooks.** Since 0.10.36 a process's
  first guarded call walks startup hooks by default (once, kept in
  `startup_hooks._process_walk`; a test that plants hooks calls
  `testing.reset_startup_hook_check()`), so `conftest.py`'s `pytest_configure` replaces
  `startup_hooks._directories` and `_customize_hook` for the whole run with versions that
  ignore the directories the interpreter started with (`_HOST_DIRECTORIES`,
  e.g. coverage's `a1_coverage.pth` in CI), and since 1.1.0 `_import_path`, so the
  shadowed-import check never resolves the host's own `anthropic` / `openai` / `mcp`. Hooks planted in tmp or
  `tests/fixtures/startup_hooks/` dirs on `sys.path` are still walked; that directory's
  `README.md` says what each case is. A guarded call in a subprocess still walks the host and
  issues the `RuntimeWarning`.
- **`tests/test_trust_files_0_18_0.py` fails on the calendar** (0.18.0): `docs/.well-known/
  security.txt` `Expires` must be more than 30 days ahead and under a year out (the renewal steps
  are in that file's comments), and the SSDF map fails 180 days after `last_verified` in
  `scripts/ssdf_coverage.yaml`.
- **`tests/test_cra_page.py`** holds `docs/legal/cra.md`, the maintainer's EU Cyber Resilience Act
  position page: it fails on "compliant", "compliance", "certified" or "certification" in the page,
  a dropped disclaimer ("It is not legal advice.", "It does not say agent-airlock meets the Cyber
  Resilience Act."), a missing nav entry, or a file the page names that is gone.
- **`tests/frameworks_coverage/` fails on the calendar** (0.18.0): the ATLAS source 92 days and
  the Five Eyes, AICM and AI-CAIQ sources 183 days after their `last_verified`. Re-fetch the
  source, re-read its rows, move `version` / `released` / `source_sha256` / `last_verified`, then
  `python3 scripts/gen_frameworks_coverage.py --write`.
- **The Go and Rust clients test themselves in CI** (`go` and `rust` jobs; the Java and .NET ones
  likewise). `tests/test_go_rust_clients_0_18_0.py` and `tests/test_jvm_dotnet_clients_0_18_0.py`
  only pin versions to `__version__` and dependency shape (serde-only for Rust, no `require` in
  `go.mod`). `tests/test_client_registries.py` holds the Rust, .NET and Java publish workflows'
  shape: each one's `test` job must run exactly the commands of the client's `ci.yml` job, so a
  command changed in one is changed in the other.
- **`tests/doors/test_hook_hosts_0_18_0.py`** (0.18.0) runs the OpenCode / Kilo and Amp plugins
  under Node (skipped without `node` on PATH) against shims that run this interpreter's
  `agent_airlock.cli` and `airlock_hook_client`, and replays the door vectors through the
  0.18.0 hosts' routes with each host's MCP tool naming. The plugins run `--self-test` at load,
  so `_recording_stub` answers it separately (`<name>.selftest`, `self_test_exit`); `_Trickler`
  is a real local server that answers a byte at a time.
  `tests/doors/test_standards_0_16_0.py` counts only its own audit records, since
  `AIRLOCK_AUDIT_LOG_PATH` can point every test at one log.
- **`tests/doors/`** (0.14.0) drives the doors in-process: real `DoorServer`s on port 0 or
  a Unix socket under `/tmp` (macOS caps a socket path near 104 bytes, so not `tmp_path`),
  every `DecisionEngine` given a `tmp_path` state dir. Its `conftest.py` puts back the
  `agent-airlock` / `py.warnings` logger handlers and `logging.captureWarnings` that
  `logs_to_file` / `logs_to_stderr` set; the door CLIs configure structlog with
  `cache_logger_on_first_use=False`, since a logger cached under `capsys` keeps a closed
  stream. `test_door_vectors_0_14_0.py` byte-diffs `conformance/door_vectors/v1` against
  `scripts/export_door_vectors.py` and replays every vector through a running server on
  `/v1/check` and each host's hook route; a new CVE fixture of tool calls joins the vectors
  only through a `Spec` there (the configuration its own test builds) and `--write`.
  `test_review_0_14_0.py` holds the regression tests for two independent reviews of the doors
  (shared policy state, `[airlock]` reloads, path anchoring, `ArgumentValue.argument` roles).
  `test_engine_warm_0_18_1.py` covers `DecisionEngine.warm()` (the startup-hook walk, skipped
  when `startup_hook_check` is `off`).
  `test_suspension_drill.py` is the drill `docs/compliance/rbi-mrm-suspension.md` links (allow,
  quarantine, refuse, release; the kill switch): that page's "What the test shows" and "What it
  does not show" lists describe the test, so a change to either moves the other.
- **OpenTelemetry's global providers can be set once per process.**
  `tests/test_telemetry_0_15_0.py` sets an SDK tracer and meter provider (in-memory
  exporter and reader) on first use and clears the exporter per test; a test that needs
  spans of its own builds a local `TracerProvider` and starts a span on it, as
  `tests/test_sequence_guard.py` does, rather than setting the global one again.
- **`tests/fixtures/<area>/`** holds payloads for guard tests outside `tests/cves/`. The CVE
  watcher's ledger reads none of it, a CVE id in a file name included.
- **An `importorskip` needs a CI job that installs its dependency**, added in the same PR,
  and an extra-backed file joins the `test` job's step that runs those files and fails on
  any skip: a skipped module reads like a passing one in the summary line. The list is
  `EXTRA_BACKED_FILES` in `tests/test_tooling_honesty_0_10_28.py` and the `ci.yml` step
  "Assert the extra-backed tests are not silently skipped": a file that `importorskip`s an
  extra's module (`mcp.types` in `tests/test_output_policy_0_17_0.py`) belongs in both.
- **Test framework verification against a fake distribution, not an SDK.** The `framework`
  fixture in `tests/test_review_runtime_0_10_28.py` lays out a `smolagents` distribution,
  RECORD included, under `tmp_path` in a `file-symlink`, `package-symlink` or `copy` layout:
  `framework(layout)` returns its `tools` module, so `_arg_walk.is_framework_object` and
  run-wrapper identity need no SDK. It is local to that module and resets
  `_arg_walk._distribution_files` (a `@cache`) on each install and at teardown: copy that too.
- **The ML-DSA probe is cached** (`_pq.mldsa_available`, a `functools.cache`). Callers read
  it as a module attribute, so a test that needs "no ML-DSA" monkeypatches
  `agent_airlock._pq.mldsa_available` to return False. To make the real probe fail, set
  `sys.modules["cryptography.hazmat.primitives.asymmetric.mldsa"]` to None and delete the
  `mldsa` attribute from its package (`from pkg import sub` reads the attribute first), then
  `cache_clear()` the real function, kept in the fixture, before and after. ML-DSA tests sit in
  the CI no-skip step, so a backend without ML-DSA fails CI instead of skipping.
- **`agent_airlock.cli` re-exports the `doctor` function under its submodule's name**, so
  `from agent_airlock.cli import doctor` and `import agent_airlock.cli.doctor as m` both give
  the function: a test that monkeypatches the module gets it with
  `importlib.import_module("agent_airlock.cli.doctor")`.
- **Count Airlock layers by what they do**: a one-call-per-hour rate limit (a second layer
  spends the only token) or audit records per call. Never walk `__wrapped__`:
  `named_tool_proxy` sets none, so a helper that did reported one layer on a tool wrapped
  twice (`tests/test_crewai_double_wrap_0_10_25.py` until the 0.10.28 review).
- **A wall-clock p99 assertion is the best of five 100-sample batches** (the `min` across
  batches of each sorted batch's 99th value), not one batch's p99 and not the median of
  them: one batch's p99 is its second-worst sample, so a single scheduler hiccup set it, and
  a median tracked the host's load rather than the code. The ceiling widens under
  coverage (`tests._coverage_state.coverage_active()`, which also sees coverage.py's
  `sys.monitoring` core, the default from Python 3.14, where `sys.gettrace()` is None),
  since coverage inflates per-call cost several-fold in CI.
  `grep -rln batch_p99s tests --include='*.py'` lists the tests that do this; copy one.

- Run the CLAUDE.md sync after the test suite and after every parallel workstream has finished: some
  tests read these files, and an early sync records unfinished work.
- A new top-level directory can shadow an import in tests: a `docker/` directory shadowed the
  `docker` package, which is why the serve image lives in `deploy/serve/`.
- A pytest run with an unknown flag, or `-n auto` without pytest-xdist, runs nothing; check the
  summary line.
- Before blaming a branch for local failures, run the same tests on a clean `origin/main` worktree.
  A local full suite shows environment failures (path headers, missing cedar and cel extras, litellm
  and mcp versions, no ML-DSA); CI is the real check.
- In a worktree the editable install may still point at the main checkout's `src/`: set `PYTHONPATH`
  to the worktree's `src` for tests and the badge script. `python -I` ignores `PYTHONPATH` and
  imports whatever the editable install points at, which may be another checkout.
- Timing tests fail under `-n 8` or high load; re-run serially before suspecting the code.
  A test that reads a clock and asserts `<` or `<=`, itself or through helpers however deep
  (`_grows_linearly` reads it through `_best`), carries `@pytest.mark.timing`: CI's `test`
  job runs the rest with `-n auto` and these one at a time, still under coverage (a ceiling
  that widens under coverage is tight only for a local run), and
  `tests/test_timing_tests_marked.py` fails on one left unmarked (it reads the source).
- `tests/test_suppression_reasons.py` reads the comment tokens of every `.py` under `src/`,
  `tests/`, `scripts/`, `benchmarks/`, `examples/` and `fuzz/` and fails on a `# noqa` or
  `# nosec` with no reason after its codes (`# noqa: E402 - after the importorskip`); a
  `# noqa` followed by its `# nosec` twin shares that reason. A nosec reason must not name a
  test id its codes do not: bandit reads every word up to the next `#` as one.
- The coverage floor is 90% per Python version, read from the `-n auto` step alone: the
  `timing` step runs with `--cov-fail-under=0` and does not append. `ci.yml`, `pyproject.toml`
  and `docs/distribution/listing.json` state it together (`test_coverage_floor_is_consistent`).
- A job pending for hours while the rest finished: read its `started_at` with `gh api` before
  calling it a stalled runner. #467's five-hour hang was the `_patch_lock` deadlock fixed in #536.
  The `test` job has `timeout-minutes: 40` and `faulthandler_timeout` is 300.
- `caplog` does not see Airlock's log messages; record the module logger. macOS `/var` and `/tmp`
  are symlinks into `/private`: resolve temp paths in path tests. `filterwarnings` splits on `:`
  (use `.` in the regex). Compare ISO times parsed, not as strings.
- A test that passes whatever the outcome is replaced with one that asserts; a mutation check shows
  a new test catches its regression. Some guard inputs parse only on 3.12+ (PEP 701), so parity
  checks skip them below 3.12.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: dependencies -->
## Key Dependencies

CI's `test` job installs `.[dev,redis,mcp,crypto]`, plus `duckdb` (no extra; 0.10.38, for
`tests/mcp_spec/test_readonly_sql_guard.py`'s two DuckDB tests) and `numpy` (no extra; 1.3.14,
for `tests/test_approval_value_binding_1_3_14.py`). `[dev]` carries
`jsonschema` since 0.13.0: `tests/presets/test_preset_schema_0_13_0.py` and
`tests/test_policy_file_0_13_0.py` hold the hand-written loaders to the shipped schemas
(`agent_airlock/schemas/`) with it, and the core never imports it. That install is needed
because the redis-backed,
FastMCP-backed, Ed25519-identity and attested-admission modules skip without them
(`pytest.importorskip`), and some fail outright without `[mcp]`: the `airlock run`
end-to-end tests (`tests/fixtures/mcp_run/stdio_server.py` imports `fastmcp`) and three in
`tests/test_argument_role_path_segment_1_3_0.py`. `tests/test_contributor_install.py` holds
every contributor install line (README, AGENTS, CONTRIBUTING, root CLAUDE.md, the
installation page) to the extras this job installs. `[crypto]` joined in 0.10.26: `cryptography` had arrived only
transitively, through `mcp`'s `pyjwt[crypto]` and FastMCP's `authlib`. `[mcp]` resolves to
the newest FastMCP the pin allows (`<5.0`), so a FastMCP release inside the pin that breaks
the integration fails CI rather than a user; one past the pin, installed directly, is outside
that net. It resolves the newest `mcp` too, which a long-lived local environment may not
have: `mcp` 2.x moved `mcp.types` into a separate `mcp-types` distribution
(`mcp_types._types`), and framework verification broke in CI only. Check behaviour that
depends on an SDK's module layout in a fresh venv.

Since 0.15.0 CI's `integrations` job (one matrix entry per SDK, Python 3.12, newest
release the pin allows) installs each agent SDK and runs its real-SDK tests with the same
passes-only summary check: `tests/integrations/real_sdk/` (PydanticAI, Strands Agents,
Microsoft Agent Framework, Claude Agent SDK, CrewAI, since 0.18.0 Haystack
(`haystack-ai`) and Semantic Kernel (its entry installs a pre-release `azure-ai-agents`), since 0.18.3
LangChain (`langchain`, with LangGraph: `create_agent` and `ToolSearchMiddleware`; the entry
also runs `tests/integrations/test_langgraph_0_10_29.py` against the real packages, and since 0.19.0
`real_sdk/test_langchain.py`: `wrap_langchain_tool`, a `ToolNode` in a compiled `StateGraph` and the
`create_agent` agent of `examples/langchain_integration.py`), and since 0.16.0 LiteLLM
(`litellm[proxy]`) and IBM ContextForge's cpex (`contextforge`): each drives the adapter through the
SDK's own call path, with a scripted model or chat client where a run needs one),
`tests/integrations/test_google_adk_adapter.py` (since 0.20.0 with
`real_sdk/test_google_adk_plugin.py`: the plugin on ADK's own `Runner`), and the SDK classes of
`tests/test_framework_integrations_extended.py` and `TestTheOpenAIAgentsSDK` in
`tests/test_call_path_0_10_28.py`, by node id (since 1.3.14 also the classes named for an SDK in
`tests/test_framework_context_1_3_14.py` and `tests/test_bound_state_1_3_14.py`). A new real-SDK test joins that matrix in the
same PR. It is not a required check: an upstream release can turn an entry red with no
change here. A PR runs it only when it changes the adapters, `mcp/`, `doors/`, the call-path
modules, those tests or `pyproject.toml` (the `changes` job's list); `main` and the nightly run
always do. What still skips in every run: the agentdojo tests, the E2B tests in
`tests/test_remaining_coverage.py` (an inline `pytest.skip`) and all of
`tests/test_sandbox_integration.py` (a module `skipif`; no job installs `[sandbox]`), and
`TestDockerBackendRootless` in `tests/test_sandbox_backend.py` (only `docker-sandbox`
installs the `docker` SDK, and it collects only the files that hold docker-marked tests).

## Notes

Add module-specific notes here — this section is never auto-modified.

<!-- END MANUAL -->
