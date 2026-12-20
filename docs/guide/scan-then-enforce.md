# Scan, then enforce

[agent-audit-kit](https://github.com/sattyamjjain/agent-audit-kit) and Airlock have the same
author and work at different times. agent-audit-kit reads an agent's configuration, manifests
and code before anything runs. Airlock decides each tool call while the agent runs. This page
joins them: scan in CI, run Airlock in [shadow mode](shadow-mode.md) with a policy built from
what the scan found, read what it would have refused, then enforce.

## 1. Scan in CI

agent-audit-kit's README (v0.7.12, read 2026-12-19) gives this GitHub Actions step. A HIGH or
CRITICAL finding fails it, and the SARIF goes to the repository's Security tab:

```yaml
# .github/workflows/agent-security.yml (job needs permissions: security-events: write)
- uses: sattyamjjain/agent-audit-kit@v0.7.12
  id: scan
  with:
    severity: medium
    fail-on: high
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: ${{ steps.scan.outputs.sarif-file }}
```

Locally, `uvx agent-audit-kit scan .` runs the same scan once. Its
[GitHub Action reference](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/github-action.md)
lists every input.

## 2. Write a starter policy from the findings

agent-audit-kit's [roadmap](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/roadmap.md)
plans an exporter that turns a scan's findings into a starter policy file for Airlock. The
file only refuses or tightens: deny and restrict entries for what the scan flagged, and an
empty allowlist for you to fill. The exporter is on agent-audit-kit's `main` branch as
`aak scan . --airlock-policy-out FILE` (commit ff1def80; not in a release yet, checked
2026-12-20, when v0.7.13 was the latest); its
[how-to page](https://github.com/sattyamjjain/agent-audit-kit/blob/main/docs/how-to/airlock-starter-policy.md)
shows an example. That example is held in this repository's tests, which run
`airlock policy check` on it and check that it refuses the flagged tool and every tool not
allowed yet. Until a release carries the exporter, write the file by hand in the same shape. It is a [policy file](policy-file.md), so it validates against
the `policy_v1` schema that `airlock policy check --schema` prints:

```toml
# policy.toml: a starter policy, run in shadow mode first
schema_version = 1
enforcement = "shadow"

# Empty on purpose. Every call is recorded as a refusal, so the shadow
# records list the tools this agent really calls.
allowed_tools = []

# The scan flagged a tool that runs shell commands built from model text.
denied_tools = ["run_shell"]

# The scan flagged a tool that fetches whatever URL it is given.
[[guards]]
preset = "ssrf_egress_guard_defaults"
tools = ["fetch_url"]

[airlock]
audit_log_path = "airlock_audit.json"
```

Write an entry only for a finding about a tool the agent calls. A finding about the repository
itself, such as an auto-approve setting or a hook that runs without checks, is fixed in that
file: a runtime policy does not reach it. [Attaching presets](../presets/attach.md) lists the
presets a `[[guards]]` entry can name.

## 3. Check the file

```console
$ airlock policy check policy.toml
```

It exits 1 and names each problem when the file is not valid. Run it in CI next to the scan.

## 4. Run in shadow mode and read the refusals

Load the file in the agent's process:

```python
from agent_airlock import Airlock, PolicyFile

policy = PolicyFile("policy.toml")


@Airlock(policy=policy, config=policy.config)
def fetch_url(url: str) -> str: ...
```

Every call runs, and each refusal the policy would have made is recorded instead
([what is never shadowed](shadow-mode.md#what-is-never-shadowed)). Count them:

```console
$ airlock audit summarize --log airlock_audit.json --format table
```

The "Shadow refusals by reason" rows count the refusals. While `allowed_tools` is empty each
call's refusal has the rule `empty_allowlist`; once it names tools, a tool left out has
`tool_not_allowed`. The audit log is JSON Lines under a few `#` header lines, so the tools
behind the refusals are one `jq` away:

```console
$ grep -v '^#' airlock_audit.json | jq -r 'select(.shadow_refusals) | .tool_name' | sort | uniq -c
```

Add each tool the agent should call to `allowed_tools`. A refusal you did not expect is
either a tool to add or a call the policy is right to stop: read the record before you decide.

## 5. Enforce

When a run records only the refusals you mean to keep, delete the `enforcement` line (or set
it to `"enforce"`). A running `PolicyFile` picks up the change without a restart. Keep both
checks in CI: the scan for what the repository holds, `airlock policy check` for the policy.

## What each side does not cover

- The scan reads files. It does not see the arguments a model chooses at run time.
- Airlock decides only the calls that pass through it: a tool wrapped with `@Airlock`, an
  adapter, a gateway plug-in or a coding-agent hook ([limits](../security/limits.md)).
- The policy file starts from what one scan found. A tool or argument the scan did not flag
  gets no entry until you write one.
