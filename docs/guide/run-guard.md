# Halting a run, and catching loops

Since 0.10.29 a `RunGuard` can halt a run after a hard stop, and catch a run that keeps
repeating the same calls. Until then there was no halt latch: after a fleet freeze or an
approval nobody could read, the model's next call was judged as if nothing had happened.
`AmplificationBudget` capped how many calls a run made, but nothing noticed the same calls
coming back.

```python
from agent_airlock import Airlock, AirlockContext, RunGuard, SecurityPolicy

policy = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=("wire_*", "delete_*")))


@Airlock(policy=policy)
def wire_money(account: str, amount: int) -> str:
    ...


with AirlockContext(agent_id="assistant") as run:
    ...
    if run.halted:
        print("stopped:", run.halt_reason)
```

## What a single call can bound, and what needs the run

`@Airlock` judges one call at a time. By itself it bounds that call: its arguments, its
tool's rate limit, its cost, its approval. Some failures only show across a run's calls,
so they need the run's `AirlockContext`, the one a run wrapper carries or the one set
around the calls. `_share_run_state` hands it to every call of the run.

| Bounded per call | Needs the run's context |
| --- | --- |
| argument validation and the value gates | the halt latch (this page) |
| policy: allow, deny, escalate, roles, time windows | loop detection (this page) |
| rate limits (per tool, or per agent) | `reauth_on_untrusted_reinvocation` counts |
| the per-model-tier cost budget | the amplification budget (keyed by session) |
| sandboxing and the network airgap | the source-to-sink taint ([Sources and sinks](data-flow.md)) |

A call under a `RunGuard` that belongs to no run is refused as `run_guard_outside_run`,
since the guard keeps its state on the run. A thread started without the caller's context
(a bare `threading.Thread`) is outside the run; `asyncio.to_thread` and a run wrapper
carry it. A tool called with no run gives the calls made inside it a run that lasts only
for that one call.

## Hard stops

A refusal halts the run when:

- its block reason is in `halt_on`, which is `kill_switch` and `policy_indeterminate` by
  default: a fleet freeze, and an approval answer nobody could read as consent or refusal;
- or the refused call's tool matches one of `irreversible_tools`, whatever the reason, with
  one exception: arguments that fail the tool's strict validation. The model can correct
  those and call again, so they halt the run only when `halt_on` names `validation_error`.

A call refused because its arguments changed while it waited (rule `arguments_changed`) halts
nothing, whatever `halt_on` and `irreversible_tools` say: another task changed them, and the
call can be sent again.

A door or a framework adapter also refuses some arguments itself, before the tool. For an
irreversible tool each of these halts the run without `validation_error` in `halt_on`; for
any other tool it has to be listed:

- the arguments could be read two ways (a number that parsers disagree on);
- the tool's input schema cannot be built or enforced;
- a property the schema does not allow, or one that does not fit what it says of extras;
- a limit in the schema's `x-airlock` block, such as a URL host that is not allowed;
- arguments that are not among the whole objects a root `enum` or `const` lists;
- AuthZEN and ACS: arguments the tool's pinned shape does not cover;
- a hook: an argument the door fills in itself;
- LiteLLM: a call whose every argument would be stripped;
- Agno: arguments the framework would not run as they were admitted.

Refusals made before the policy step count too: a ghost argument, a token meant for another
server, a startup hook, the kill switch. Under `@Airlock` they need a policy given as is: a
`PolicyFile` or another resolver has not been asked yet when they are made, so they halt
nothing there.

Two refusals halt nothing through a door (`airlock serve`, a hook, a framework adapter): the
kill switch, and a policy that no door can apply. Every call is refused while the cause lasts,
and the session goes on once the operator lifts the freeze or fixes the policy. Under
`@Airlock` itself a kill-switch refusal halts the run.

From then on, every call in the run is refused as `run_halted`, whatever the call and
whatever its own policy, even a tool with no `RunGuard` at all. The halt latch is step
0.7, before any gate reads the arguments. It is checked again at the end of the gates, so
a call that was waiting on an approver, or in a `serialize_batch` wait, when the run halted
is refused too. A call already running when the run halts finishes.

The refusal's metadata names the halt reason. `run.halted` and `run.halt_reason` say the
same to the host, and `run.halt(reason)` halts a run from host code. A halted run stays
halted: start a new run to go on.

## Loops

With `detect_loops` (on by default), step 2.3 keeps the run's recent calls as
`(tool, arguments digest)`, the same canonical digest approvals bind to. When a block of 1
to `max_loop_period` calls (5 by default) has just repeated `loop_repeats` times in a row
(5 by default):

- the call that completes it is refused with `violation_type` `loop_detected`, and its
  fix hints tell the model to change approach, since one more repeat ends the run;
- the next call that completes a loop halts the run, and is refused as `run_halted`.

So a single call made five times trips on the fifth, as does a three-call sequence on its
fifteenth call. The same tool called with different arguments never trips. Only calls the
policy admitted at step 2 are counted, and only those whose policy carries the `RunGuard`.

## In a door

A door has no `AirlockContext` around its calls. Since 1.3.10 a long-lived door
(`airlock serve`, `airlock run`, the gateway doors) keeps one run per principal and
`context.session_id`, and every call naming that pair joins it, so the halt latch, loops
and `reauth_on_untrusted_reinvocation` counts apply across the door's calls. The
`/v1/check`, hook and standards routes share the runs, and each `airlock run` process is
one session. A call that names no session belongs to no run: a run guard or a reauth
policy refuses it. The sequence guard, the amplification ledger and the action-contradiction
gate keep one trace per principal and session, and one per principal for calls naming no
session. A one-shot door (`airlock check`, `airlock hook` without `airlock serve`) keeps
nothing between calls and refuses such a policy unless `--stateless-ok`.

A refusal the door makes itself halts the run as a gate's does, by `halt_on` and
`irreversible_tools`: arguments it cannot read, a schema it cannot build, `x-airlock`
limits, a value a `const` or `enum` does not list, a check that failed, a hook's pin
mismatch or path reading, `airlock run`'s unknown or app-only tool. A tool no listing
showed, an app-only tool, an argument the door derives itself and the like reach the run
guard as the reason they stand for (`policy_violation`, `validation_error`), so the
default `halt_on` does not halt on them and `irreversible_tools` does; the audit record
keeps `policy_indeterminate`. An engine adapter's refusals before the tool runs halt the
host's run the same way; a result withheld after the tool ran halts nothing.

The runs are bounded:

| Bound | |
| --- | --- |
| Runs | 1,024 per principal, 4,096 in all; one more drops the least recently used run holding nothing among the principal's 64 oldest, else its oldest |
| Idle | a run unused for an hour is dropped |
| Holds | a dropped run's refusing state is kept by principal and session and comes back on the session's next call: a halt for a day from when it was set, however the session is used; loop trips, a reauth refusal and its counts for the idle hour |
| Held sessions | 4,096 per principal and 65,536 in all, oldest entries holding no halt dropped first; a halt is never dropped |
| Reauth counts | 256 tools per run; one more drops the least recently counted tool below the threshold, and with none below it the new tool needs a grant |

When a principal's own halts fill its bound, its new sessions are refused as
`door_runs_full` (retryable) until its oldest halt expires, and a refusal in such a session
is not held as a halt (logged `door_halt_not_held`). When the whole table holds only halts,
only the principal holding the most is refused: another principal is never refused for one
principal's traffic. An engine adapter's store has no per-principal bound and never refuses
a session: a table full of halts drops its oldest, logged `run_halt_dropped`. A session id
over 256 characters makes no run.

## Settings

| Setting | Default | |
| --- | --- | --- |
| `halt_on` | `{"kill_switch", "policy_indeterminate"}` | block reasons (or `BlockReason` members) whose refusal halts the run |
| `irreversible_tools` | `()` | tool-name globs: a refusal of a matching call halts the run (strict validation excepted, see above) |
| `detect_loops` | `True` | look for repeated blocks of calls |
| `loop_repeats` | `5` | repeats that make a loop, 2 to 100 |
| `max_loop_period` | `5` | the longest block looked for, 1 to 10 |

The policy digest covers the guard, so dropping it after `freeze()` is detected.

The decision record names the steps: `0.7:run_halted` for a halted run and
`2.3:run_loop` for a loop refusal.
