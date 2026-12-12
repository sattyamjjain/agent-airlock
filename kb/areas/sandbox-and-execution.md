---
owners: [Sattyam Jain]
last_verified: 2026-12-12
---
# Sandbox and execution

How an admitted tool actually runs, and the controls that judge the process rather than the
call. That covers the sandbox backends (E2B, Docker, Modal, local, Managed Agents), the
fleet kill switch (step 0), the startup-hook self-check (step 0.5), and results that keep
running after the call returns (generators and other deferred results). The circuit breaker
and retry helpers sit here too, but they are not on the call path.

Code: `src/agent_airlock/{sandbox,sandbox_backend,_sandbox_errors,streaming,circuit_breaker,retry}.py`,
`src/agent_airlock/runtime/`, `src/agent_airlock/kill_switch/`, and the root `Dockerfile`.
Step-level detail (what step 0.5 walks, what step 7 runs) is in `src/agent_airlock/CLAUDE.md`
under "Call flow through `@Airlock`" and the `SandboxPool` line of "Also by name". The gate
order itself is on [call path](call-path.md).

## What `sandbox=True` does, and what it does not

- `@Airlock(sandbox=True)` dispatches only to E2B Firecracker micro-VMs. The Docker, Modal and
  local backends in `sandbox_backend.py` are for host code to call directly. Until 6 Dec
  2026, `SECURITY.md` and the plugin's `marketplace.json` claimed E2B, Modal or Docker; both
  were corrected, and the README's "Isolate" row now says the same.
- When E2B is missing or the sandbox fails, the call is refused as `sandbox_error`. It is
  never run here instead ([why](../decisions/2026-09-27-sandbox-never-falls-back-silently.md)).
  The one local fallback is `agent_airlock.sandbox` failing to import, and
  `sandbox_required=True` refuses even that. The project's default posture is
  `@Airlock(policy=STRICT_POLICY, sandbox=True, sandbox_required=True)` (`AGENTS.md`).
- `get_default_backend()` picks E2B (with a key), then Docker (with a daemon), and otherwise
  raises `SandboxNotAvailableError`. It returns the unisolated `LocalBackend` only with
  `allow_unsafe_local=True`. Until 0.10.20 it returned that backend unasked, with only a log
  line. It never picks Modal or Managed Agents.
- `ManagedSandboxBackend` (Anthropic Managed Agents, beta, opt-in) runs nothing: `execute()`
  returns a failed result by design.
- Arguments are validated in the parent before dispatch (since 0.10.6), so the sandbox path
  and the local path fail the same way. A tool that raises in the sandbox gets the answer it
  would get locally; only a failure of the sandbox itself is `sandbox_error`.
- Out of process (the doors) there is no per-call sandbox at all. See [doors](doors.md).
- Sandboxing is Airlock's own layer for a tool the user decorates. It cannot be retrofitted
  onto someone else's container, which is one reason a CVE can be out of scope
  ([CVE triage and fixtures](cve-triage-and-fixtures.md)).

## Results come back as JSON, never as a pickle

- The function goes into the sandbox as a cloudpickle payload, unpickled inside the sandbox.
  The outcome comes back as one JSON line between two markers. Nothing a sandbox prints is
  ever unpickled on the host ([why](../decisions/2026-09-26-sandbox-results-come-back-as-json.md)).
- The direction is the whole point. Code running in the sandbox controls its own output, so
  unpickling it would let that code run on the host. Until 0.10.17 `ModalBackend` did exactly
  that, a real escape confirmed with a tripwire.
- Consequence: a Modal (or E2B, or Docker) result arrives as JSON types. Tuples come back as
  lists, and anything JSON cannot encode comes back as its `str()`.

## The E2B pool

- One pool per E2B API key, timeout and pool size. Until 0.10.17 one process-wide pool took
  its key from the first config that reached it, so a tool configured with another key ran
  in sandboxes created with the first one's.
- Each sandbox runs one call and is killed after it. Until 0.10.17 a sandbox went back into
  the pool, so the next call, possibly another user's, ran beside whatever the last one left.
  `warm_up()` still hides the cold start, but only for the sandboxes it pre-creates.
- Backend isolation defaults: Docker runs with `network_mode="none"`, `cap_drop=["ALL"]` and
  no new privileges. Modal defaults to `block_network=True` and opens the network only when a
  `NetworkPolicy` says `allow_egress=True`. An E2B sandbox has outbound internet unless its
  template removes it.

## What CI does and does not prove

- The E2B leg never runs in CI: no job installs `[sandbox]` or holds an E2B key, so
  `tests/test_sandbox_integration.py` skips. Modal is tested only against a mock. Both are
  stated as known limits in `docs/security/limits.md`
  ([why](../decisions/2026-12-12-unverified-hosts-and-e2b-are-known-limits.md)).
- Docker runs for real in the required `docker-sandbox` job, against an image built from the
  root `Dockerfile`. That image exists only for this job: cloudpickle sends the test helpers
  by reference, so the image needs the package, `pytest` and the `tests` package baked in,
  and `cloudpickle` too, since the container has no network.
- The job requires an exact number of docker-marked tests to pass, and none to skip; a skip
  is not a pass. Adding or removing a docker-marked test means changing that count in
  `ci.yml` in the same PR (`tests/CLAUDE.md`), and the count in the `Dockerfile` header with
  it (five today).
- The handle ledger does not travel into the sandbox: validation happens in the parent, so
  nothing inside the sandbox can consult it (`SECURITY.md`).

## Startup-hook self-check (step 0.5)

CPython runs every `import` line of a `*.pth` file in a site directory, and any
`sitecustomize` or `usercustomize` module, before the program's first line. A malicious
package that drops one persists in every process that interpreter starts. The check walks
the site directories once per process, on the first guarded call with it on.

- **Default `warn` since 0.10.36; `deny` is opt-in**
  ([why](../decisions/2026-11-18-startup-hook-check-warns-by-default.md)). It was `off` from
  0.10.27 because `warn` was noisy
  ([superseded](../decisions/2026-10-28-startup-hook-check-off-by-default.md)). Sattyam
  turned it on after the agent-framework 1.26.1 and 1.26.2 stealer (GHSA-764m-3ppc-5m73)
  shipped a `.pth` hook: with `off`, nobody was told. A malware list helps only once an
  advisory exists; the hook is on disk from the first install.
- **It cannot stop a hook.** The hooks ran before `agent_airlock` was imported. The check
  reports them and, under `deny`, keeps the tools that config guards from running beside
  them. Never describe it as blocking a hook.
- `warn` logs each finding once and issues one `RuntimeWarning` per process, so a plain
  script sees it. Under `-W error` the first guarded call raises that warning.
- `deny` refuses only the tools guarded by a config that sets it. A tool under another config
  still runs in the same process, so set it on every config whose tools must not run beside
  an unknown hook.
- **Benign hooks are recognised by content and place, never by file name.** Sattyam's words:
  anyone can name a file `distutils-precedence.pth`. Seven kinds pass: setuptools'
  `distutils-precedence.pth` holding a line setuptools shipped, virtualenv's
  `_virtualenv.pth`, a setuptools editable install's finder, a customize module in the
  interpreter's own standard-library directory, and since 0.20.0 coverage's
  `a1_coverage.pth`, coloredlogs' `coloredlogs.pth` and a legacy namespace package's
  `*-nspkg.pth` ([why](../decisions/2026-12-12-startup-hook-recognizers-coverage-nspkg-coloredlogs.md)).
  Benign hooks do not affect a clean verdict and log at debug level, once per process.
- **The recognizer is stricter than ordered**
  ([why](../decisions/2026-11-18-startup-hook-recognizer-checks-ownership.md)): the module the
  line imports must resolve to the file beside the hook, and no other installed package's
  `RECORD` may claim those files. Otherwise a wheel could ship `_virtualenv.pth` plus its own
  `_virtualenv.py`. An unreadable `RECORD` fails closed. `sitecustomize` is judged by the
  directory it was found in, because Debian symlinks it to `/etc`.
- setuptools has shipped four distinct `distutils-precedence.pth` lines (49.3.0 to 84.2.1,
  read from source tags and 233 wheels; 49.0.0 to 49.2.1 shipped none). A future setuptools
  line is a finding until it joins `SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES`.
- A file named in `KNOWN_INCIDENT_HOOKS` carries its advisory and logs at error level.
- An allowlist entry pins a hook file's bytes, not the modules its `import` lines load.
  Allowlist a `.pth` only when you also trust what it imports.
- **The 0.20.0 kinds must also be claimed.** coverage's and coloredlogs' hooks must be
  listed in that package's own `RECORD`, with the package beside the hook; a `*-nspkg.pth`
  in exactly one distribution's. Each line must be exactly one the package (or setuptools)
  shipped: the coverage and coloredlogs lines were read from every release wheel, the
  five nspkg shapes from setuptools 5.4 to 84.2.1. A namespace line is also refused for a
  standard-library name, a package another `sys.path` directory provides first, and a name
  that finds an extension module, since `module_from_spec` loads one and each line puts
  the package in `sys.modules` before any import. A look-alike with any extra code stays a
  finding.
- The review of these kinds tightened the shared reading: a `RECORD` names a file whatever
  its case and with `./` resolved, and a missing or unopenable `RECORD` (mode 000, a dangling
  link) now fails closed for every kind, as an unparsable one did. A namespace line is a
  finding when another directory holds a portion of that package at any level, when another
  distribution owns its `__init__.py` there, for `distutils`, `site` and the customize
  names, and when a line break `site` does not split at (form feed, NEL) joins two lines.
  coloredlogs is recognised only with the `humanfriendly` it imports owned by humanfriendly.
  The second round: a `RECORD` is parsed whole as CSV (a quoted name holding a line break
  hid the claim on the next row), and a `.dist-info` owns a file only when its name is
  `NAME-VERSION` exactly and its `METADATA` states that name (a wheel named `cov` could ship
  `coverage-9.9.dist-info`). The third: file lists and `METADATA` are read only as regular
  files opened without blocking (a FIFO `METADATA` hung the walk), a dist-info with no
  `METADATA` owns nothing, every `__init__` suffix counts beside a namespace line (a
  sourceless `.pyc`), and two files differing only by case both take a claim.
  Trap: conda's `zope` package ships `zope/__init__.py` with no `RECORD`, so an unclaimed
  `__init__.py` must stay acceptable.
- Cost, once per process: about 5 ms in a fresh venv; 86 ms warm and 255 ms cold in an
  Anaconda base with 1,072 packages. `airlock serve` runs the walk before it prints
  "listening" (`DecisionEngine.warm()`, 0.18.1), so no call pays it.
- Tests: `tests/conftest.py` keeps the host interpreter's own hook directories out of the
  walk, so no result depends on the machine. On 25 Nov its fixture was found function-scoped
  (46 errors under `-W error::RuntimeWarning`) and not hiding a package-form
  `sitecustomize`; both were fixed. A test that plants hooks calls
  `testing.reset_startup_hook_check()`. Limits are in `tests/CLAUDE.md`.

## Kill switch (step 0)

One signed `trigger` broadcast freezes every listener that holds the key; every guarded call
is then refused before any gate reads its arguments. Releasing the freeze takes a `reset`
quorum of distinct signer keys (two of three by default). It is a no-op until a listener is
installed (`kill_switch.registry.install()`).

- **Reset rules** ([why](../decisions/2026-10-10-kill-switch-reset-rules.md)): a reset vote
  counts under the key that verified it, never the keyid the envelope claims; it counts only
  while frozen and only when ordered after the active freeze. Replays are recognised by
  signature, not by age. A stamp is ordered no later than the listener's own clock plus
  `max_clock_skew_seconds` (300). A trigger always freezes, whatever its stamp, because
  refusing a freeze fails open. A malformed frame is refused before verification and does not
  drop the frames queued behind it.
- The bugs those rules close, all found before 0.10.24: one key plus a forged keyid met the
  quorum; resets replayed from one incident released the next freeze; a malformed frame
  dropped the batch; and a far-future trigger made the freeze impossible to reset.
- A listener holding fewer signers than the reset threshold can be frozen but never reset.
- The refusal tells the model that retrying will not help. Shadow mode never waives it.
- **The doors do not listen.** `airlock serve` and the coding-agent hook installs have no
  kill-switch listener; it was left out on purpose on 11 Dec
  ([why](../decisions/2026-12-11-no-kill-switch-listener-in-doors.md)). For hook users,
  quarantine is the way to suspend an agent ([policies and presets](policies-and-presets.md)).
- The RBI model-risk suspension drill (`docs/compliance/rbi-mrm-suspension.md`, #648) is
  tests and docs only. Quarantine and the kill switch already do the job.
- Rules and residuals for operators are in `docs/cli/kill-switch.md`.

## Deferred results and streams

- A generator, async generator, coroutine a sync tool returns, or lazy iterator (a database
  cursor included) is wrapped, not consumed, also when it sits inside a returned container.
  Each step re-enters the call's network airgap and context, and each value is sanitized as
  it is produced. Until 0.10.20 a generator tool ran outside the airgap and streamed
  unmasked output. The call's audit record is written at return and counts none of the items.
- `streaming.py` adds one thing: `create_streaming_wrapper` caps `max_output_chars` across all
  chunks. There is no `@Airlock(streaming=True)`; the docstring showed one until 0.10.19.
- **Trap, fixed in #536 (25 Nov):** when the garbage collector closed an abandoned,
  half-read guarded stream while the same thread held the airgap's `network._patch_lock`,
  the thread waited on itself forever. It reproduced on Python 3.10 to 3.13 (at gc threshold
  69, not the default) and was very likely, not proven, the cause of the `test (3.13)` CI
  hangs on #467 (11 Nov) and #519 (21 Nov). Claude had first blamed a runner stall and the
  6-hour limit, and corrected that. The fix has three parts, and mutation checks showed each
  is load-bearing: `_patch_lock` is an `RLock`, the section it guards can be re-entered
  part-way, and nothing on that path logs (structlog's `PrintLogger` writes under a plain
  `Lock`). An `RLock` alone was not enough. `tests/test_network_patch_reentry.py` pins it.
  The airgap itself is on [argument value gates](argument-value-gates.md).
- **Known residual, left alone** ([why](../decisions/2026-11-25-leave-cpython-gc-stream-crash.md)):
  on CPython 3.11 and older, garbage collection can run inside `ContextVar.set`, and a
  finalizer that sets a context variable there can corrupt the interpreter or segfault, with
  or without Airlock. The stream cleanup is such a finalizer. Python 3.11 is still supported
  (3.11 to 3.15 since 0.13.0), so this stays live until 3.11 leaves.

## Circuit breaker and retry

`circuit_breaker.py` and `retry.py` are exported helpers that a host calls. `@Airlock` never
runs them. That is why the OWASP Agentic map rates ASI08 (cascading failures) Partial, not
Full: it had cited the circuit breaker as a call-path control
([claims, docs and standards](claims-docs-and-standards.md)). Do not cite either as one.

## If you are changing this

- **Never unpickle anything that came out of a sandbox.** A new backend returns JSON through
  the same payload (`generate_execution_code`).
- **Never let `sandbox=True` run a tool locally when the sandbox fails.** Local execution is
  an explicit opt-in (`allow_unsafe_local=True`, or `sandbox_required=False` when the module
  will not import).
- **Adding a backend to the `sandbox=True` dispatch is a public claim.** Update the README
  "Isolate" row, `SECURITY.md` and `src/agent_airlock/CLAUDE.md`, and add a test that runs in
  CI; an E2B-style skip does not count.
- **Startup hooks:** never key a benign verdict on a file name. Changing the default mode,
  needs Sattyam's say-so. A new benign kind needs its exact shipped lines, read from the
  release wheels, and a `RECORD` owner.
- **Kill switch:** any loosening of the reset rules is a fail-open. Re-run
  `tests/test_kill_switch_reset_quorum_0_10_24.py`. Adding a listener to the doors reverses
  an 11 Dec decision; ask first.
- Keep `network._patch_lock` an `RLock`, its section re-entrant and that path silent.
