# Review wanted: the parsers

Five parts of Airlock read untrusted text and decide from what they read. A reading that
differs from what the real consumer reads is how most of the published advisories began
(the table in [SECURITY.md](https://github.com/sattyamjjain/agent-airlock/blob/main/SECURITY.md)).
Outside review of these five is the most useful review the project can get.

| Area | What it reads | Read against |
| --- | --- | --- |
| URL and endpoint parsing | `SafeURL`, `EndpointPolicy` (`network.validate_endpoint`) and `SSRFEgressGuard`: the host a URL connects to, in every spelling | what the standard library's resolver and `ipaddress` say the URL connects to |
| The shell command policy and its host check | `ShellCommandPolicy`: the commands a line runs, the files it writes and reads, and the hosts it names ([guide](../guide/shell-commands.md)) | what bash, zsh and the programs on the line run |
| `CodeSandboxBridgeGuard` | code a tool runs in a sandbox, for the host modules it loads ([page](../policies/code-sandbox-bridge-guard.md)) | what Python and Node load from that code |
| `ReadOnlySQLGuard` | SQL a tool runs, for writes and server-side side effects ([page](../policies/readonly-sql-tool-args.md)) | SQLite's planner under an authorizer, and the database's own documentation |
| Path validation | `SafePath` / `SafePathValidator`, `FilesystemPolicy` and `validate_path`: the file a path names | the real path the file system resolves |

Each area has a Hypothesis property suite under
[`tests/fuzz/`](https://github.com/sattyamjjain/agent-airlock/tree/main/tests/fuzz) and an
Atheris harness under [`fuzz/`](https://github.com/sattyamjjain/agent-airlock/tree/main/fuzz),
which ClusterFuzzLite runs on pull requests and weekly
([code scanning](code-scanning.md)). They state what each reader must never do; a run of
them with `HYPOTHESIS_PROFILE=deep` is a good place to start.

The shell command policy is also compared with the shells themselves.
[`tests/test_shell_policy_real_shells.py`](https://github.com/sattyamjjain/agent-airlock/blob/main/tests/test_shell_policy_real_shells.py)
generates lines that reach a denied program or file in many spellings, then runs each line the
policy allows in bash, zsh and dash under `strace`, inside a container with no network. CI runs
4,000 generated lines from a fixed seed; `AIRLOCK_SHELL_REFERENCE_SEED` and
`AIRLOCK_SHELL_REFERENCE_LINES` try others. It covers the spellings its generator writes, not
every line a shell accepts.

## What a useful finding looks like

- **An admitted input the reference reads differently.** A URL the guard admits that
  connects to a private or metadata address; a shell line the policy allows that runs a
  command or touches a file its rules refuse; code the bridge guard admits that loads a
  listed host module; SQL the read-only guard admits that writes; a path the validator
  admits that resolves to a denied file. Name the Airlock version, the configuration (a
  preset or the policy), the exact input, and what the reference does with it.
- **An exception other than the guard's own refusal.** Every reader turns input it cannot
  read into a refusal; anything else escaping is a bug.
- **Time that grows faster than the input.** Every guard rule is meant to run in linear
  time in its input; an input whose cost more than doubles when it doubles is a finding.
- **A documented claim the code does not keep.** The guide pages above say what each
  reader reads; a case where the code reads otherwise counts.

Not findings: limits the documentation already states
([what Airlock does not stop](limits.md) and each guide's own limits), and a guard that is
off by default and was not turned on.

## How to report

Report privately, never in a public issue: use GitHub's
[Report a vulnerability](https://github.com/sattyamjjain/agent-airlock/security/advisories/new)
form or the address in [SECURITY.md](https://github.com/sattyamjjain/agent-airlock/blob/main/SECURITY.md#reporting-a-vulnerability),
which also gives the response targets. A finding that admits what a stated check refuses
stays private until the fixed release is on PyPI; the GitHub Security Advisory is published
after that.

## Credit

The published advisory credits the reporter's GitHub account, and the release notes name
the reporter beside the fix, unless the reporter asks to stay unnamed.

There is no bug bounty: findings are not paid for.
