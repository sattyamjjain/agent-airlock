# Code scanning: what is fixed and what stays open

CodeQL and OpenSSF Scorecard run on every push to `main` and report into the repository's
code-scanning page. In December 2026 that page held 121 open alerts; on 8 December, after 0.18.0, 81 were open, and the four fixed below bring that to 77, every one listed under "Open on purpose" with its reason. This page records what
was fixed and which alerts stay open on purpose, with the reason, so a reviewer can dismiss
them with that reason instead of re-investigating.

## Fixed

| Finding | What it was | Fix |
|---|---|---|
| CodeQL clear-text logging, "trusted" source | CodeQL reads any name containing "trusted" as a secret. `core._trusted()` returns every tool result, so each `print` of a guarded call's result in the examples and the demo was reported. | The private function is `_output_checked`; the WebSocket-origin test's constant is `ALLOWED_ORIGIN`. The same `print` lines are still reported, now with "password" or "secret" as the source: see the open table. |
| Scorecard vulnerabilities (23, 8 Dec 2026) | Every one was npm `tar` below 8.0.2, pinned at 7.5.22 by `@openai/agents-core` 0.23.1, a dev dependency the TypeScript client's adapter tests use. No published package carried it. | `clients/typescript/package.json` overrides `tar` to `^8.0.2` (8.1.5 resolved); the client's 41 tests pass with it, and `npm audit` finds nothing in either npm tree. Drop the override once agents-core moves to `tar` 8. |
| CodeQL ReDoS (1) | A test read the Java client's version with `(?:<!--.*?-->\s*)*`, nested quantifiers that can backtrack exponentially. | It removes comments first, then matches a plain pattern. |
| CodeQL log injection (1) | The stdlib logging shim (`_log.py`, used when structlog is not installed) wrote the event text as given, so a line break in it could start a forged log line. | The shim escapes CR and LF in the event; context values were already escaped by `repr()`. |
| CodeQL incomplete URL substring check (22) | Tests asserted `"host" in url`, which also passes for the host anywhere in the path. `scripts/gen_cve_catalog.py` picked NVD links the same way. | They parse the host (`tests/_hosts.py`, `urlsplit`). |
| CodeQL overly permissive file (2) | A test made its audit log world-readable to force a write error. | It uses `0o400`. |
| Scorecard pinned dependencies | Tools CI runs, and the release's build and SBOM tools, installed unpinned; the plugin check used `npm install --global`; two base images had no digest. | Hash-pinned locks in `requirements/` (the build backend too: the release builds with `--no-isolation` and the docs jobs install with `--no-build-isolation`), `npm ci` from lockfiles, digests on every base image, all kept current by Dependabot and held by `tests/test_supply_chain_pins.py`. |
| Scorecard token permissions | `docs.yml`, `publish.yml` and `cve-watcher.yml` let the default token write. | Read-only by default; the jobs that write get it per job. |
| Scorecard fuzzing | No fuzzer. | ClusterFuzzLite runs Atheris targets for the doors' JSON reader, the ext-mcp protobuf decoder, the policy-file loader, output masking and, since the five parser suites ([review wanted](review-wanted.md)), URL and endpoint parsing, the shell command policy, `CodeSandboxBridgeGuard`, `ReadOnlySQLGuard` and path validation. Hypothesis found four inputs, and review a fifth (a deeply nested body), that escaped `ext_mcp.decode_result` with the wrong exception; it now reads the body with the doors' strict JSON reader and raises only `ProtobufError`. |
| Scorecard Best Practices badge (1) | The project was not registered at bestpractices.dev. | Registered on 2026-12-08 and passing the same day ([project 17732](https://www.bestpractices.dev/projects/17732)); the alert closes when Scorecard next runs. |
| Scorecard signed releases | Scored 0 on 9 December 2026: each GitHub release carried the SBOM and `SHA256SUMS`, and PyPI held a PEP 740 attestation per file, but the release had no signature file of its own. | From 0.18.2 the `sign` job in `publish.yml` signs the wheel and the sdist keyless with Sigstore and `release-assets` attaches each `.sigstore.json` bundle to the release ([verifying a release](https://github.com/sattyamjjain/agent-airlock/blob/main/RELEASES.md#verifying-a-release)). Scorecard reads the last five releases, so the score rises as releases ship. |

## Open on purpose

| Finding | Where | Why it stays |
|---|---|---|
| CodeQL file data in an outbound request | `clients/typescript/src/client.ts` | The client reads its bearer token from a file and sends it to `airlock serve`. That is the feature. |
| CodeQL clear-text logging | `examples/` (46), `demo/` (8) | Each one prints the result of a guarded call, which the output sanitizer has already masked. CodeQL follows that result through the sanitizer, whose names mention passwords and secrets, and reports the `print`. |
| CodeQL clear-text logging | `cli/scan_tools.py` | The JSON report names the servers the user marked trusted (`trusted_servers`); the name, not a secret, triggers the heuristic. |
| CodeQL clear-text logging | `_log.py`, the stdlib logging shim | It is where every log call ends up when structlog is absent. Airlock logs the kind of secret a guard found and the argument it was in, never the value. |
| CodeQL weak hashing of sensitive data | `sanitizer.py`, the fix-hints benchmark payloads | The HASH masking strategy writes an HMAC-SHA256 tag so a masked value can be correlated without being kept. It is not password storage; a slow key-derivation function would add its cost to every masked value. |
| Scorecard pinned dependencies | `pip install -e .` and `pip install -e ".[...]"` in the test, integration, bare-install, docker-sandbox, TypeScript, Go, Rust, Java and .NET jobs and in `publish-npm.yml` (each starts the `airlock serve` its client is tested against), the security job's SBOM step, and `duckdb` in the test job; the sandbox image's `pip install .`; the ClusterFuzzLite build (`.clusterfuzzlite/build.sh`); `clients/dotnet/test-in-docker.sh` | These jobs install the package from the checkout and resolve the newest releases its dependencies allow, which is what a user gets. Pinning them would test something no user runs. |
| Scorecard token permissions | the release-assets job in `publish.yml`, the deploy job in `docs.yml` | They write on purpose: one attaches the SBOM and checksums to the release, the other pushes the site to `gh-pages`. Each holds the permission only for its own job. |
| Scorecard code review, branch protection | repository settings | One maintainer. Requiring an approving review would block every merge until there is a second (`GOVERNANCE.md`). Every change still goes through a pull request and 15 required checks. |
| Scorecard SAST | repository history | It counts the last 30 commits, and CodeQL started with 0.12.1. It rises on its own. |
