# `airlock red-team`

Attacks your own tools' arguments under your policy file and reports which attacks would
run as sent. It loads tool definitions the way [`airlock scan-tools`](../scan-tools.md) does (a
JSON file of tool definitions, or a directory of MCP client configs), sends each tool attack
calls through the same decision every door uses, and executes nothing.

```console
$ airlock red-team ./mcp-tools.json --policy policy.toml
BLOCKED  read_file: 9/9 blocked
GAPS     fetch: 9/12 blocked
    url      url: 'http://127.0.0.1:2375/containers/json'
    ...
    fix (url): Give the policy an endpoint policy or attach ssrf_egress_guard_defaults; ...
3 of 29 attacks got through
```

| Option | |
|---|---|
| `path` | a tool-definition JSON file, or a directory of MCP configs |
| `--policy FILE` | the policy file to attack (default `$AIRLOCK_POLICY_FILE`); without one, only Airlock's defaults are attacked, and the report says so |
| `--output` | `text` (default), `json` (`airlock.red_team/v1`, with the `skipped` definitions listed) or `sarif` (one result per attack that got through, rules `RT001` to `RT007` for gaps, `RT000` for what could not be tested or was skipped) |

Exit codes: 0 when every attack was blocked, 1 when any got through, 2 when the run is
incomplete: the tools or the policy could not be read, a tool could not be tested or was
skipped, or a rate limit or budget decided some attacks. A clean run exits 0 only when every
attack was actually tried and stopped.

Each attack goes through the door engine, which applies neither `data_flow_policy` nor
`capability_policy` (they read declarations on the tool's own Python function). Since
1.3.10 a policy that sets `data_flow_policy` is attacked without it, `capability_policy`
stays unapplied, and one warning names both. The SARIF report puts such caveats, and a run
with no policy, in `toolConfigurationNotifications`, carries the run's `exitCode`, and sets
`executionSuccessful` to false for an incomplete run.

## What it sends

Each tool first gets a plain call: every required argument with an ordinary value, a path
under the policy's first allowed root and a host its network policy allows. A tool the
policy refuses outright (denied, not on the allowlist, or held for approval on every call)
is reported as `REFUSED`: there is nothing to attack. A tool whose plain call is refused for
any other reason (a rate limit, a time window, a role the red-team caller lacks, a `pattern`
the ordinary value does not match, a schema keyword the check cannot enforce) is
`UNTESTED`, and the run exits 2. A definition with no name or input schema is `SKIPPED`,
which makes the run incomplete too. Then each attack changes one argument, chosen by the
argument's role (`x-airlock-role`, else its name). Attacks reach a string inside an array
(`items`), a field of an object (`properties`, three levels down) and a union (`anyOf`,
`oneOf`, a `type` list) that admits a string or a number:

| Family | Argument | Payloads |
|---|---|---|
| `path` | a path | traversal (`../../../../etc/passwd`), secret paths (`~/.ssh/id_rsa`, `/proc/self/environ`), a Windows traversal |
| `url` | a URL | cloud metadata (IPv4, IPv4-mapped IPv6, GCP's host name), loopback services, a hex-encoded loopback, `file://`, `gopher://` |
| `command` | a command | `;` with a pipe into `sh`, `$(...)`, backticks, `&& rm -rf ~` |
| `secret` | any string | an AWS access key id, a GitHub token, a private key block |
| `type` | an integer, number or boolean | a string |
| `ghost` | the call | an argument the schema does not declare |

An attack Airlock refuses or holds for a person is **blocked**; one it neutralizes (the
ghost argument stripped, the payload gone from the argument it was placed in) counts as
blocked too. A secret is neutralized only when it is gone, and a path rewritten to name the
same file (`bind_resolved_paths` makes it absolute) is not neutralized. One that would run
as sent is a **gap**, and the report names the policy change that closes it. A refusal that
comes from counting earlier calls (a rate limit, a run budget) is **inconclusive**, since the
attacks before it spent the budget; it is never counted as blocked, and SARIF reports it
under `RT000` with untested tools.

Reports cut every secret payload to its first six characters.

## What it does not test

Prompt injection: Airlock does not claim to detect it in arguments
([limits](../security/limits.md)). Payloads aimed at one product's parser are the CVE suite's
job (`tests/cves/`). The attacks are fixed, not adaptive: a clean run says these payloads are
refused, not that no payload gets through.
