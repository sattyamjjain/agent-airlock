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
modification time and inode (since 1.3.10 also its device, mode and change time, and the
SHA-256 of its bytes, hashed again unless its stat is unchanged and the last hash was taken
three seconds or more after its last change); on a change the new policy is built and swapped in under a lock. What
carries over:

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

Since 1.3.10:

- a call that resolved the policy before a reload and takes a rate-limit token or revokes
  a standing grant after it does so on the policy that replaced it too, and a grant
  revoked on the policy that replaced it is not granted to that call either;
- a changed file is loaded once it has settled: when a check finds the same bytes and mode
  as the check before (whatever its modification time or inode), or it was last modified
  two seconds ago or more. A change made a moment ago takes effect up to one
  `check_interval` later (with `check_interval=0`, one call later); a check that waits logs
  `policy_file_change_pending` once per change. A change still not settled after ten
  seconds (a file rewritten before every check) is loaded as it then is, and logged as
  `policy_file_loading_unsettled`. The first load and `PolicyFile.reload()` are not
  delayed. A file rewritten, touched or copied over with the bytes it was loaded from is
  not loaded again;
- a reload loads only the bytes the check that found the change settled saw, and records
  them as loaded; the file is read twice and its stat checked again, and a file that
  changed in between is not loaded and is read again at the next check;
- a save written in place (truncated, then written) is less likely to load part-written,
  but it still can when two checks land in the same pause of the writer, and once a cut
  file has loaded, the complete one waits one more settle, so the cut policy is served up
  to one `check_interval` longer than in 1.3.9. The safe way to change the file is to
  write the new policy to another file and rename it over this one. A reload after an
  in-place change of size logs `policy_file_rewritten_in_place`;
- a check that finds no readable file loads nothing until a later check sees the file
  settle, so a file removed and written again is not loaded half-written;
- a policy file that is not a regular file (a FIFO or a device put in its place) does not
  load, as a broken file does: the last good policy stays, or with
  `on_reload_error="deny"` calls are refused;
- a reload that fails is tried again at every check, so a passing read error does not
  keep the old policy until the file changes again; with `on_reload_error="deny"` calls
  are refused only until a check loads it. `policy_file_reload_failed` is logged once per
  error and file, not at every check, and the next change waits to settle afresh;
- the file is stamped before its first load, so a change made during that load is loaded
  at the next check;
- the doors check each call under one load of the file: the policy and the `[airlock]`
  config a check runs under come from the same version, however often the file changes
  while it runs. A `PolicyFile` subclass that overrides `__call__` or `config` is asked
  through them, as in 1.3.9.

## The schema

The JSON Schema ships in the package as `agent_airlock/schemas/policy_v1.json`, and
`airlock policy check --schema` prints it. Point an editor at it for completion and
inline errors.
