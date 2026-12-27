# Call guards

A call guard reads one tool call's arguments and allows it or refuses it. Since 0.13.0 any
guard can be attached to a policy, and `@Airlock` runs it at step 2.78 of the call path,
after the shell-command rules (2.77) and before the per-run amplification budget (2.8).

```python
from agent_airlock import Airlock, GuardBinding, GuardCall, GuardResult, SecurityPolicy
from agent_airlock.mcp_spec.eval_rce_guard import EvalRCEGuard


class NoDrop:
    """A guard of your own: anything with check_call(call) -> GuardResult."""

    def check_call(self, call: GuardCall) -> GuardResult:
        if "drop" in str(call.arguments.get("sql", "")).lower():
            return GuardResult.deny(
                "no_drop",
                "This tool may not drop tables.",
                detail="DROP in the sql argument",
            )
        return GuardResult.allow()


policy = SecurityPolicy(
    allowed_tools=["*"],
    guards=(
        GuardBinding(NoDrop(), id="no_drop", tools=("run_sql",)),
        EvalRCEGuard(),  # a shipped guard, adapted; bound to every tool
    )
)


@Airlock(policy=policy)
def run_sql(sql: str) -> str: ...
```

## What a guard sees and returns

`GuardCall` carries the tool's name, every argument by parameter name (positional ones
included), the caller's agent and session ids, and the host's metadata for the call (the
call's own context metadata over the context set around it). Never mutate the arguments:
the tool receives the same objects.

`GuardResult` has two texts. `message` is what the model reads after `AIRLOCK_BLOCK`, so it
says what to change and never which pattern matched. `detail` goes to the log and the
`on_blocked` callback only. `rule` names which of the guard's rules refused; it joins the
audit and decision records as `rule_id` = `<binding id>:<rule>`.

A refusal can also carry `note` (since 0.18.3): string keys and values, given as a mapping,
that the refusal's audit record and decision entry keep as `guard_note`, each cut to 200
characters. The model never reads it. Keep argument values out of it, since the record
stores it as given. The quarantine guard uses it to record which entry refused the call,
with the operator's reason and name.

An allow can carry `pins` (since 1.4.0): host names and the addresses the guard checked for
each, given as pairs or a mapping. A host is a bare name or IP address and each address an
IP literal; anything else raises `TypeError`, which step 2.78 refuses as the guard's error.
While the tool runs, its lookups of a pinned name return only those addresses
(`socket.getaddrinfo`, `gethostbyname` and `gethostbyname_ex`, asyncio's
`loop.getaddrinfo`, and a socket connected or sent to by name, in every spelling the name
folds to), so DNS cannot answer differently between the check and the connect. An empty
list pins a name to nothing. `SSRFEgressGuard` sets them for each URL it admitted. A name
one guard lists twice keeps every address it gave; when two guards pin one name, or a
guarded tool runs inside another, only the addresses both checked are kept, and a name left
with none fails its lookup. A shadow binding, or a policy in shadow mode, pins nothing. The
pin reaches only a tool `@Airlock` runs: a door or an engine adapter answers before the host
calls the tool, and the host resolves the name itself.

## Bindings

`GuardBinding(guard, id=..., tools=..., mode=...)` attaches a guard:

| Field | Default | |
| --- | --- | --- |
| `id` | the guard's class name | names it in refusals, logs and `rule_id`; letters, digits, `_`, `.`, `-` |
| `tools` | `("*",)` | fnmatch patterns, matched as `allowed_tools` matches |
| `mode` | `"enforce"` | `"shadow"` records what it would refuse and lets the call run ([Shadow mode](shadow-mode.md)) |

A bare guard in `guards=` is bound with the defaults. Two bindings may not share an id.
Bindings run in order and the first refusal wins (block reason `guard_denied`). A guard
with its own tool filter (an `applies_to` method, as `MemoryWriteGate` and `AP2MandateGuard`
have) bound to a tool name, not a glob, that its filter misses raises `ValueError` when the
binding is built: it would check nothing there.

## A guard that cannot decide

A guard that raises, or returns anything but a `GuardResult` (an `async def check_call`
included), refuses the call as `policy_indeterminate` with `rule_id` `guard_error:<id>`
when its binding enforces. A guard that cannot decide never allows. A shadow binding
records the failure and lets the call run.

## Guards written before the protocol

`as_call_guard` adapts the shipped guards that read call arguments:

| Guard | Adapter |
| --- | --- |
| `EvalRCEGuard`, `FilterEvalRCEGuard`, `ReadOnlySQLGuard`, `StdioCommandInjectionGuard`, `CodeSandboxBridgeGuard`, `CodegenDelimiterInjectionGuard`, `OIDCPublishWindowGuard`, `ToolArgSinkGuard` | `DecisionAdapter` (their `evaluate(args)`) |
| `UnsafeDeserializationGuard` | `DeserializationAdapter` (the transport comes from the call's metadata, never an argument) |
| `SSRFEgressGuard` | `SSRFCheckAdapter` |
| `SafeURLValidator` | `URLValidatorAdapter` (every URL-shaped string) |

A guard configured `mode="warn"` (`ToolArgSinkGuard`) records instead of refusing. Register
your own with `register_guard_adapter(GuardClass, adapter)`.

A guard that checks something other than a call's arguments raises `TypeError` naming
where it plugs in instead: `ToolOutputTrustGuard` goes to
`AirlockConfig(output_trust_guard=...)`, `SequenceGuard` to
`SecurityPolicy(sequence_guard=...)`, and so on.

### A new tool under `SequenceGuard(mode="baseline")`

A baseline flags a step (this tool after that one) seen in fewer than
`low_probability_threshold` of the calls that followed that tool, once
`min_baseline_samples` of them were seen. Since 1.3.14 it does not learn a step it refused, so
under `action="block"` a tool you add later stays refused after such a tool, however often the
agent calls it and after a restart too. Teach the baseline in one of these ways:

- Run the same `baseline_path` with `action="warn"`, or the policy with
  `enforcement="shadow"`, until the step is common enough. Both let the call run and learn it.
- Stop the process and edit the JSON file, `{session key: {previous tool: {tool: count}}}`
  (the previous tool of a first call is `__none__`). Add a count for the new tool, or delete
  the previous tool's row, which lets every tool follow it until the samples are in again.
- Start with a new `baseline_path`: the same, for every row.

`reset()` is none of them: it forgets each session's last step, not the baseline. A running
guard keeps the file in memory, so an edit counts from the next start. To name the permitted
steps yourself, use `mode="declared"`.

## Presets

Nineteen presets return a `PresetBundle` whose `attach(policy)` binds their guards for you;
[Attaching presets](../presets/attach.md) lists every preset and where it plugs in. A
[policy file](policy-file.md) attaches them by name in `[[guards]]`.

## The policy digest

`guards` joins the frozen policy digest when it is not empty, so a guard removed or swapped
for a differently configured one after `freeze()` fails `verify_frozen()`. A guard is
described by its `canonical()` method when it has one, a dataclass by its public fields,
and a guard that keeps its settings in private attributes (most shipped guards) by one
SHA-256 of them, worked out once. A guard with no attributes at all is recorded as opaque:
give it a `canonical()` method so the digest can see its settings. A delegated policy
keeps its parent's guards.
