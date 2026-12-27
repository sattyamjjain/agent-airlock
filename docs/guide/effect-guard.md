# At-most-once dispatch

A tool call whose response is lost after the tool took effect looks, to the caller, like a
call that failed: it times out, and the retry runs the tool again. With
`SecurityPolicy(effect_guard=EffectGuard())` (0.10.29) each side-effecting call runs at
most once.

```python
from agent_airlock import Airlock, AirlockContext, SecurityPolicy
from agent_airlock.effect_guard import EffectGuard, reversibility

policy = SecurityPolicy(allowed_tools=["charge", "read_balance"], effect_guard=EffectGuard())


@Airlock(policy=policy)
def charge(account: str, cents: int) -> dict:
    ...


@reversibility("reversible")
@Airlock(policy=policy)
def read_balance(account: str) -> int:
    ...


# The host or adapter carries the model's tool call id onto the call's context.
with AirlockContext(agent_id="agent-1", metadata={"tool_call_id": tool_call.id}):
    charge(account="acct_1", cents=500)
```

## How a call is recorded

The guard keys each call on the `tool_call_id` in the call's context metadata. Only the
host or an adapter sets it: an argument of that name is the model's, and is never read.
Since 0.17.0 the framework's own id is the fallback when the host set none: the Anthropic
adapter's `tool_use.id` (through `agent_airlock.context.tool_call_scope`, which any adapter
can use), or the `tool_call_id` / `function_call_id` of a framework call-context object the
tool receives (PydanticAI's `RunContext`, the OpenAI Agents SDK's and Google ADK's
`ToolContext`; only an object whose class the framework's installed distribution defines).
A pydantic model among the arguments never names the call, since pydantic builds models
from the model's JSON: only the run wrapper can. A guarded call takes the scope's id for
itself, so a guarded call the tool makes inside it does not inherit that id (an effect
guard would read it as reused).

1. Before the tool runs, the call is recorded `pending`. This is the last step before
   execution, after every other gate.
2. When the tool returns, the call is `committed`, with the value it returned.
3. When the tool raises an error that leaves its effect in doubt, the call is `unknown`.
   By default that is `TimeoutError`, `ConnectionResetError`, `ConnectionAbortedError`,
   `BrokenPipeError` and `EffectOutcomeUnknown`, which a tool raises to say it cannot
   tell (`EffectGuard(ambiguous_errors=...)` changes the list). Any other error releases
   the record, so the call may run again.

A tool that returns a generator or another deferred result takes effect as it is consumed,
after the call returns, so its call is recorded `unknown`.

## What a replay gets

A call whose `tool_call_id` the guard has seen:

| Earlier attempt | The replay |
| --- | --- |
| `committed` | returns the stored value without running, audited with `effect: "replayed"` |
| `committed`, an argument holds an object whose value cannot be read, or an attribute the key does not count | refused, saying the call already ran: nothing shows the stored value is this call's |
| `pending` or `unknown`, tool not reversible | refused as `effect_status_unknown`: do not retry, ask the backend about the idempotency key |
| `pending` or `unknown`, tool `@reversibility("reversible")` | runs again |
| any, with other arguments or another tool | refused as a policy violation |

A framework adapter that checks a call before the framework runs it (Strands, Microsoft
Agent Framework, Semantic Kernel, Haystack) keeps its own record of the check, apart from
the tool's. An `@Airlock` tool on the same policy runs once after it, under the function
name the adapter's check saw; another tool under that `tool_call_id` is refused. The
arguments are not compared with the checked ones, since a framework fills in defaults and
builds types between the two: the tool's own policy judges the arguments it gets. A plain
function that calls an `@Airlock` tool of another name hides that name from the check:
decorate it with `functools.wraps`, or register the tool itself. A second check by an
adapter under the same `tool_call_id` is refused, and so is a later one by a door
(`airlock serve`, a hook) sharing the store. A door can come first: an adapter still admits
a call that a door admitted. A check runs no tool, so what it recorded is never returned as
a tool's result, and a `tool_call_id` spelled like the key of a check's record
(`gate:in-process:...`) is refused.

Every gate runs again on a replay, the policy and an escalation included: a policy that
now denies the tool refuses the replay, and the first attempt's approval is never reused.

## Reversibility

`@reversibility("reversible" | "costly" | "irreversible")` is static metadata on the tool,
read through the `__wrapped__` chain like `@requires`, above or below `@Airlock`. The
strictest tag found wins, and an untagged tool is irreversible to the guard. It is separate
from the capability a tool needs: a refusal from either stands.

## The idempotency key

Every guarded call gets `get_current_context().idempotency_key`: the sha256 of the tool's
name and its canonical arguments (`agent_airlock.effect_guard.idempotency_key`). It is the
same for the same business input whatever the `tool_call_id`, so a tool can send it to its
backend, which can then refuse a duplicate the guard never saw.

An object whose value cannot be read (a database session passed as an argument) counts in
the key by its type alone. Two calls that differ only inside such an object carry the same
key, so pass what tells them apart as an argument of its own, or take the object from the
call's context or a closure instead. The same goes for an attribute the key does not count
(one a dataclass sets in `__post_init__`; [which ones](bound-approvals.md)).

Since 1.3.14 URLs, secrets, email addresses, durations, IP addresses, time zones, patterns,
fractions, ranges, deques and numpy scalars count by value, so a call holding one has
another key than under an earlier release. A `SQLiteEffectStore` file from an earlier
release still answers for such a call: a `pending` or `unknown` record as in the table, with
the key the earlier attempt used, and a `committed` one by refusing, since that release did
not record the value. An adapter's check of a call has a record of its own since 1.3.14,
which a process on an earlier release does not read: upgrade every process that shares the
file together. That record's key is `gate:in-process:` and the `tool_call_id`, 16 characters
longer than the bare id the earlier release used. A check an earlier release stored under the
bare id is still found, and refuses a second check and the tool's run, as before. A store of
your own is now asked for the longer key on every guarded call: give it a `get`, and a key
column wide enough, or calls are refused as unreadable.

## Options

| Option | Default | What it does |
| --- | --- | --- |
| `store` | `InMemoryEffectStore()` | Where statuses live. The default holds one process's; pass a shared `EffectStore` to cover replicas. One of your own needs `begin`, `finish` and `release`. Give it `get(tool_call_id)` too if you can: it returns the held `EffectRecord`, or `None`. Without it, or when it raises or returns anything else, an id is looked up by claiming it (`begin`) and giving it back (`release`). A store that can answer neither way refuses the call, and one whose `release` raises keeps a pending `airlock look-up` record under that id |
| `require_tool_call_id` | `True` | Refuse a call to a tool that is not reversible when its context carries no `tool_call_id` (a non-empty string), since it cannot be run at most once |
| `require_approval_for_irreversible` | `False` | Escalate every call to an irreversible tool to the policy's approver, whatever `escalate_tools` says |
| `target_args` | `()` | When set, a call to an irreversible tool must pass at least one of these arguments with a value, the way a destructive command should name its `--project` |
| `ambiguous_errors` | see above | The errors that record a call `unknown` |

## In a door

A door decides a call its host runs, so it never holds a result to return. Since 1.3.10 a
door keeps each call's record under its principal as well as its `tool_call_id` (the key is
`door:` and the SHA-256 of the principal, a colon and the id as sent), so a replay under
another session of the same principal is refused. A retry of a call the door admitted in
that session is refused as `effect_replayed`, any other recorded id as
`door_replay_not_admitted` (both `policy_violation`, with one audit record naming the
session), and so is a record under the bare `tool_call_id` (a 1.3.9 door's in a durable
store, an `@Airlock` call's in a shared one). `door_not_admitted` (`policy_indeterminate`)
is a call the door saw neither admitted nor refused.

A call refused after the gates gives its record back, so its retry is a first attempt, and
so does a call AuthZEN answers `false` or ACS `deny` because the caller cannot apply its
changed arguments. A call answered `ask` keeps its record, since the host runs the tool
after asking. An engine adapter gives an asked call's record back instead, so a Strands
call paused by an interrupt is checked again on resume under the same `toolUseId`, and
recorded once the person approves it.

A door run remembers its last 1,000 admitted calls. When one falls out, or the run is
dropped, the effect guard keeps the record and a retry is `door_replay_not_admitted`: the
default in-memory store grows for as long as the door runs, so give a long-lived door
`[effect_guard] store_path`.

## What it does not do

- `InMemoryEffectStore` (the default) holds one process's calls. `SQLiteEffectStore` (or
  `store_path=` in Python, `[effect_guard] store_path = "..."` in a policy file) keeps them
  in a file: a restart keeps them, and every process on the host that opens the file
  shares them; `begin` takes the write lock before it reads. Airlock creates the file
  owner-only (0600), so a process of another account cannot open it (the store raises):
  create a store several accounts share yourself, with the mode and group you want;
  Airlock keeps an existing file's mode. A result JSON cannot hold
  replays as `{"airlock_effect": "already ran; its result could not be stored"}`, never as
  a rerun. Replicas on different hosts need a shared `EffectStore` of your own.
- The guard cannot tell a lost response from a tool that crashed mid-effect: both are
  `unknown`, and only a reversible tool runs again.
- Other adapters supply no id of their own: the host sets one as above, or
  `require_tool_call_id` refuses a call to a tool that is not reversible.
