# Policy files

A policy file spells a `SecurityPolicy`, and optionally an `AirlockConfig`, in TOML or
JSON. The same file can be reviewed in a pull request, checked in CI with
[`airlock policy check`](../cli/policy-check.md), and reloaded by a running service
without a restart.

```toml
schema_version = 1
allowed_tools = ["read_file", "search", "run_sql", "fetch"]
default_deny = true
rate_limits = { search = "100/hour" }
escalate_tools = { "refund_*" = "refunds need review" }
approver = { ref = "approver" }

[capability_policy]
granted = ["FILESYSTEM_READ", "NETWORK_HTTPS"]
denied = ["PROCESS_SHELL"]

[tool_arg_sink_guard]
shell_args = ["repo", "branch"]

[[guards]]
preset = "ssrf_egress_guard_defaults"
tools = ["fetch"]

[[guards]]
preset = "readonly_sql_tool_args_2026_125322_defaults"
args = { dialect = "postgres" }
tools = ["run_sql"]

[[guards]]
ref = "no_drop"
tools = ["run_sql"]

[airlock]
mask_secrets = true
audit_log_path = "airlock_audit.json"
```

```python
from agent_airlock import Airlock, PolicyFile, load_policy_file

refs = {"approver": my_approver, "no_drop": NoDrop()}

loaded = load_policy_file("policy.toml", refs=refs)  # once: loaded.policy, loaded.config

policy = PolicyFile("policy.toml", refs=refs)  # or reloaded when the file changes


@Airlock(policy=policy, config=policy.config)
def run_sql(sql: str) -> str: ...
```

## What the file can say

| Key | What it is |
| --- | --- |
| `schema_version` | `1`, required |
| `freeze` | freeze the built policy (default `true`) |
| the scalar fields | `allowed_tools`, `denied_tools`, `time_restrictions`, `rate_limits`, `rate_limit_mode`, `rate_limit_scope`, `require_agent_id`, `allowed_roles`, `reauth_on_untrusted_reinvocation`, `untrusted_reinvocation_threshold`, `default_deny`, `stdio_mode`, `escalate_tools`, `escalation_channel`, `escalation_timeout_seconds`, `require_pq_key_exchange`, `identity_keys`, `enforcement` |
| a guard table | `[capability_policy]`, `[model_tier_budget]`, `[sequence_guard]`, `[action_contradiction_gate]`, `[deserialization_guard]`, `[tool_arg_sink_guard]`, `[argument_secret_guard]`, `[trace_redaction]`, `[amplification_budget]`, `[data_flow_policy]`, `[run_guard]`, `[shell_command_policy]`, `[effect_guard]`: the guard's constructor parameters |
| `approver`, `approval_ledger` | `{ ref = "name" }` only |
| `[[standing_grants]]` | `tool`, `arguments`, `grant_id` |
| `[[guards]]` | `preset` (a registered preset, with `args`) or `ref` (a call guard), plus `tools`, `mode` and, for a ref, `id` ([Call guards](guards.md)) |
| `[airlock]` | an `AirlockConfig`, read as `AirlockConfig.from_toml` reads its `[airlock]` table |

Fields left out keep `SecurityPolicy`'s defaults. Since 0.20.0 that includes
`default_deny = true`: a file with no `allowed_tools` refuses every tool, so name the tools
(`allowed_tools = ["*"]` allows every one) or set `default_deny = false`. A test holds every public
`SecurityPolicy` field to a spelling, so a field added later cannot be missing here.

## Values

A table value is converted to exactly the type its parameter is annotated with:

- a string is never read as a boolean or a number, and an integer is not accepted where a
  string is expected;
- an array becomes the annotated tuple, list or frozenset;
- a string becomes the annotated enum (`detectors = ["aws_key"]`), a `Path` or a compiled
  regular expression; a `Capability` is an array of names (`["FILESYSTEM_READ"]`);
- a table becomes a dict or the annotated dataclass (`tiers = { standard = { max_cost_cents = 50 } }`).

Anything the file cannot spell (a callable, a store, an approver) is `{ ref = "name" }`,
looked up in the `refs=` mapping your code passes. The file imports no code. A secret can
be `{ env = "NAME" }`, read from the environment at load.

## What is refused

The loader names where each problem is: an unknown key at any level, a value of the
wrong type, `NaN` or an infinity, a JSON key that repeats, a preset that does not attach
to a policy ([Attaching presets](../presets/attach.md)), a ref not passed in `refs=`, an
unset environment variable, a file that is not `.toml` or `.json`, a file over 1 MiB, and
(on POSIX) a file that group or others can write: whoever can write the file sets the
policy, so `chmod go-w` it.

## Reloading

`PolicyFile(path, refs=..., check_interval=2.0, on_reload_error="keep")` is a policy
resolver. At most every `check_interval` seconds a call checks the file's size,
modification time and inode; on a change the new policy is built and swapped in under a
lock. What carries over:

- every guard whose settings did not change, and every guard binding whose id, tools, mode
  and settings did not, keeps its object, so sequence traces, contradiction signals, effect
  stores, egress meters, AP2 spend, in-memory quarantines and a custom guard's own state
  survive;
- rate-limit buckets of every pattern whose limit did not change, per agent too;
- revoked standing grants;
- the run ledgers of an unchanged amplification budget.

A guard whose settings changed starts fresh. A file that no longer loads keeps the last
good policy and logs `policy_file_reload_failed`; with `on_reload_error="deny"` every call
is refused until the file loads again. The first load must succeed. `PolicyFile.reload()`
reloads at once.

## The schema

The JSON Schema ships in the package as `agent_airlock/schemas/policy_v1.json`, and
`airlock policy check --schema` prints it. Point an editor at it for completion and
inline errors.
