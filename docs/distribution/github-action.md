# GitHub Action: `actions/scan`

A composite action that installs agent-airlock from PyPI and runs, in one step:

- [`airlock scan-tools`](../scan-tools.md) on MCP tool declarations,
- [`airlock policy check`](../cli/policy-check.md) on Airlock policy files,
- [`airlock scan-skills`](../cli/scan-skills.md) on Agent Skills, when you name some,

then writes one SARIF file of the scan results and uploads it to code scanning. The action
is new in 0.18.0: a ref before that release has no `actions/scan` folder.

```yaml
name: airlock
on: [pull_request, push]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # for the SARIF upload
    steps:
      - uses: actions/checkout@<commit SHA> # pin it, as the action pins its own
      - uses: sattyamjjain/agent-airlock/actions/scan@<release tag or commit SHA>
        with:
          paths: |
            .mcp.json
            tools/
          policy-file: airlock-policy.toml
          skills-paths: .claude/skills
          fail-on: fail
```

The action lives in the `actions/scan` folder because the repository root is the Python
project. GitHub runs an action from a subfolder by path
(`owner/repo/path@ref`), but Marketplace lists only an `action.yml` at a repository's root
([GitHub's publishing requirements](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace)),
so this one is not listed there.

## Inputs

| Input | Default | |
| --- | --- | --- |
| `version` | empty | the exact agent-airlock version to install (`0.17.0`). Empty installs the version in the action's own `pyproject.toml`: at a release tag, that release. A range, a URL or anything but one release is refused. |
| `paths` | empty | scan-tools paths, one per line: a tool-definition JSON file, a directory of them (not searched recursively), or an `mcp.json`-style config with tool schemas |
| `scan-policy` | `strict` | the least-privilege policy scan-tools checks against: one of the names `airlock scan-tools --policy` takes |
| `trust-servers` | empty | `mcpServers` entries whose tools' MCP annotations scan-tools may use, one per line (`--trust-server`). Without one, every tool is read at the MCP defaults (destructive, open-world), which `strict` refuses. |
| `policy-file` | empty | policy files for `airlock policy check`, one per line |
| `skills-paths` | empty | scan-skills paths, one per line |
| `fail-on` | `fail` | `fail`: the action fails when a check fails. `warn`: it fails on a warning too. |
| `sarif-file` | `airlock-results.sarif` | where the SARIF file is written |
| `upload-sarif` | `true` | upload it with `github/codeql-action/upload-sarif` (needs `security-events: write`) |
| `category` | `agent-airlock` | the code scanning category of the upload |
| `python-version` | `3.12` | the Python that installs agent-airlock (3.11 or later) |

At least one of `paths`, `policy-file` and `skills-paths` must be set: an action asked to
check nothing fails rather than pass.

## Outputs

| Output | |
| --- | --- |
| `outcome` | `pass`, `warn` or `fail`: the worst result of every check |
| `sarif-file` | the SARIF file written, empty when only policy files were checked |
| `version` | the agent-airlock version installed |

## What each check counts as

| Check | pass | warn | fail |
| --- | --- | --- | --- |
| scan-tools, scan-skills | exit 0 | exit 1 (warnings only) | exit 2: a failed check, a path that cannot be read, a file that cannot be read or parsed, or a path with no tool declaration (scan-tools) or no skill (scan-skills). Whatever the exit code, also any scan that printed no SARIF log (a crash), whose SARIF says the run did not complete (`executionSuccessful` false) or that scanned nothing (see below) |
| policy check | exit 0 | | any other exit; each error is printed as an annotation on the file |

"Scanned nothing" means a SARIF run with no result and `properties.toolsScanned` of 0, or,
from a release before 0.18.0, which writes no `toolsScanned`, a run with no result and no
artifact (scan-tools lists each file it loaded a tool from as an artifact). That check is
what holds when the `version` input installs an older release, whose scan-tools exited 0 on
a path with no tool declaration. A scan-tools path holding only server commands (an
`mcp.json` with no inlined tool schema) therefore fails the action: name the files that
carry tool schemas in `paths`. The action has no `--allow-empty` input.

Each SARIF `toolExecutionNotifications` entry a scan prints (since 0.18.0 scan-tools writes
its loader notes there: a file it could not parse, a file with no tool declaration, a
`--trust-server` name no entry has) is printed as a workflow annotation on its file:
`::error` for an `error` notification, `::warning` for a `warning`, `::notice` otherwise.

The SARIF upload runs before the `fail-on` gate, so the findings reach code scanning even
when the job then fails. scan-tools and scan-skills share one SARIF rule catalogue; their
runs are merged into one run named `agent-airlock`. A policy file's errors are not in the
SARIF file; they appear as `::error file=...::` annotations on the job. The merged run
carries one `invocations` entry holding every scan's notifications, with
`executionSuccessful` true only when every scan's was.

## How it installs

- `actions/setup-python` with `update-environment: false`, so the job's own Python is left
  as it was.
- A new virtualenv under `$RUNNER_TEMP`, and `pip install --only-binary=:all:
  agent-airlock==VERSION`: wheels only, so no package's build code runs. The action then
  checks the version it imported.
- Every action it uses is pinned to a commit SHA with its release tag in a comment
  (`actions/setup-python` v7.1.0, `github/codeql-action/upload-sarif` v4.39.5), and every
  input reaches its scripts through environment variables, never spliced into a script.
- The dependency closure is pinned by version, not by hash: pip resolves pydantic and its
  dependencies at run time.

The steps are `actions/scan/airlock_action.py` (standard library only).
`tests/test_github_action_0_18_0.py` holds the action to the CLI: every `uses:` must be
SHA-pinned, every subcommand and flag it runs must exist in that subcommand's own
`--help`, and the scan step is run end to end against the checkout.
