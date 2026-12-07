# Code scanning: what is fixed and what stays open

CodeQL and OpenSSF Scorecard run on every push to `main` and report into the repository's
code-scanning page. In December 2026 that page held 121 open alerts. This page records what
was fixed and which alerts stay open on purpose, with the reason, so a reviewer can dismiss
them with that reason instead of re-investigating.

## Fixed

| Finding | What it was | Fix |
|---|---|---|
| CodeQL clear-text logging (56) | CodeQL reads any name containing "trusted" as a secret. `core._trusted()` returns every tool result, so each `print` of a guarded call's result in the examples, the demo and the stdlib log shim was reported. | The private function is `_output_checked`; the WebSocket-origin test's constant is `ALLOWED_ORIGIN`. |
| CodeQL incomplete URL substring check (22) | Tests asserted `"host" in url`, which also passes for the host anywhere in the path. `scripts/gen_cve_catalog.py` picked NVD links the same way. | They parse the host (`tests/_hosts.py`, `urlsplit`). |
| CodeQL overly permissive file (2) | A test made its audit log world-readable to force a write error. | It uses `0o400`. |
| Scorecard pinned dependencies | Tools CI runs, and the release's build and SBOM tools, installed unpinned; the plugin check used `npm install --global`; two base images had no digest. | Hash-pinned locks in `requirements/` (the build backend too: the release builds with `--no-isolation` and the docs jobs install with `--no-build-isolation`), `npm ci` from lockfiles, digests on every base image, all kept current by Dependabot and held by `tests/test_supply_chain_pins.py`. |
| Scorecard token permissions | `docs.yml`, `publish.yml` and `cve-watcher.yml` let the default token write. | Read-only by default; the jobs that write get it per job. |
| Scorecard fuzzing | No fuzzer. | ClusterFuzzLite runs Atheris targets for the doors' JSON reader, the ext-mcp protobuf decoder, the policy-file loader and output masking. Hypothesis found four inputs, and review a fifth (a deeply nested body), that escaped `ext_mcp.decode_result` with the wrong exception; it now reads the body with the doors' strict JSON reader and raises only `ProtobufError`. |

## Open on purpose

| Finding | Where | Why it stays |
|---|---|---|
| CodeQL file data in an outbound request | `clients/typescript/src/client.ts` | The client reads its bearer token from a file and sends it to `airlock serve`. That is the feature. |
| CodeQL clear-text logging | `cli/scan_tools.py` | The JSON report names the servers the user marked trusted (`trusted_servers`); the name, not a secret, triggers the heuristic. |
| CodeQL weak hashing of sensitive data | `sanitizer.py`, the fix-hints benchmark payloads | The HASH masking strategy writes an HMAC-SHA256 tag so a masked value can be correlated without being kept. It is not password storage; a slow key-derivation function would add its cost to every masked value. |
| Scorecard pinned dependencies | `pip install -e .` and `pip install -e ".[...]"` in the test, integration, bare-install, docker-sandbox and TypeScript jobs; the sandbox image's `pip install .` | These jobs install the package from the checkout and resolve the newest releases its dependencies allow, which is what a user gets. Pinning them would test something no user runs. |
| Scorecard token permissions | the release-assets job in `publish.yml`, the deploy job in `docs.yml` | They write on purpose: one attaches the SBOM and checksums to the release, the other pushes the site to `gh-pages`. Each holds the permission only for its own job. |
| Scorecard code review, branch protection | repository settings | One maintainer. Requiring an approving review would block every merge until there is a second (`GOVERNANCE.md`). Every change still goes through a pull request and 15 required checks. |
| Scorecard SAST | repository history | It counts the last 30 commits, and CodeQL started with 0.12.1. It rises on its own. |
| Scorecard Best Practices badge | bestpractices.dev | Registration is the maintainer's step; the answers are ready. |
