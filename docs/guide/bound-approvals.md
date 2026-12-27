# Approvals bound to the call

Since 0.10.29 an approval binds to the exact call it approves: the arguments, once, and
for a limited time. Until then an approver saw only the escalation's reason and rule, and
an `authorize_once` grant admitted the next call of its tool whatever its arguments.

## What the approver sees

An escalated call (`SecurityPolicy.escalate_tools`) asks `policy.approver` with an
`OversightRequest` that now carries:

| Field | What it is |
| --- | --- |
| `args_digest` | sha256 of the call's bound arguments in canonical JSON (`agent_airlock.approvals.args_digest`), or since 1.3.14 `binding_digest`, which covers attributes that one leaves out |
| `args_preview` | the arguments by name, masked like an audit preview: a value under a secret-sounding name is `[REDACTED]`, personal data and keys are masked |
| `agent_id`, `session_id` | the call's identity, when it carries one |
| `policy_digest` | the digest of the policy that escalated, frozen or not, so a stored decision can be checked against the policy in force on resume |
| `expires_at` | `requested_at` plus `escalation_timeout_seconds`, or the last time a datetime holds when the timeout reaches past it (an infinite one included; 1.4.0) |
| `args_preview_partial` | the `args_preview` names whose preview is not the value's own text, whole: replaced because of the name, cut to length, masked, the `repr` of anything but plain data (a model or dataclass `repr` can leave a field out, a subclass can write any `repr`), a string holding a character a terminal draws as nothing, or a type name standing in for a `repr` that raised; and a name the preview masks, numbers or writes beside a name it shadows, or one a terminal would not draw as written (1.4.0). Show them to the person deciding: they have not seen those values, though the call stays bound to `args_digest` |

The fields have defaults, so an approver written for 0.10.28 keeps working. Until 1.4.0 an
infinite or very large `escalation_timeout_seconds` raised `OverflowError` out of the
guarded call while the request was built; now such a timeout is no deadline. A timeout
of 0, or a negative or NaN one set on the policy after it was built, is no time at all:
the call is refused as `escalation_timeout` whatever the approver answers.

To bind its decision, the approver echoes the digest:

```python
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict


def approver(request: OversightRequest) -> OversightResponse:
    ok = ask_a_human(request.tool_name, request.args_preview)
    return OversightResponse(
        request_id=request.request_id,
        verdict=OversightVerdict.GRANT if ok else OversightVerdict.DENY,
        args_digest=request.args_digest,
    )
```

A response that echoes another digest is refused as `policy_indeterminate`. A response
with no `args_digest` is read as before.

Airlock ships no approval channel: the approver is yours.
[`examples/webhook_approver.py`](https://github.com/sattyamjjain/agent-airlock/blob/main/examples/webhook_approver.py)
is one to copy and adapt, an approver that posts the request to an HTTPS approval service
and checks its HMAC-signed answer, with a loopback service that asks at the terminal.

More refusals cover the time between the decision and the call:

- If the call's arguments change while the approver decides (a shared dict another task
  edits), the call is refused as `policy_indeterminate`: the digest is worked out again
  just before the tool runs.
- The same check runs for a call that a ledger approval, a standing grant or a one-shot
  grant that names its arguments admitted. One nothing was matched on that waited for its
  batch (`DataFlowPolicy(serialize_batch=True)`) is compared by its JSON alone. What the host fills is not compared: a
  method's own object may change while the call waits, since a sibling call of the same
  batch may move it.
- If the arguments cannot be read (nested deeper than 32 levels, or containing
  themselves), the call is refused as `policy_indeterminate` without asking anyone,
  since no approval can be bound to them.
- If an argument holds an object whose value the digest cannot read (a database session, a
  numpy array, a dataframe, a class of your own that is no pydantic model or dataclass),
  the call is refused the same
  way since 1.3.14. The digest marks such a value by its type alone, so an approval of one
  would admit another. URLs, secrets, email addresses, durations, IP addresses, dates,
  time zones, decimals, fractions, UUIDs, paths, patterns, ranges, enums and numpy scalars
  (`longdouble` apart) are read by value, a secret by its hash. The type counts too:
  `np.int64(1)`, `1` and `True` are three values. A numpy scalar that is also a Python
  `float`, `str`, `bytes` or `complex` (`np.float64`) reads as that. The refusal names the
  argument: take the object from the run's context or a closure instead, or accept plain
  values and build it in the tool.
- Also refused, since the digest reads none of them by value: a `pydantic.v1` model, an
  `attrs` class, an ORM object or result row (SQLAlchemy, one mapped as a dataclass included),
  `UserString`, `UserList`, `SimpleNamespace`, `array.array`, a dict's `keys()` or
  `values()`, an iterator or a generator, an exception, a class or a function as a value, and
  a duration that is a `timedelta` subclass (`pandas.Timedelta`, `pendulum.Duration`). Pass
  its plain form: `model.dict()`, `attrs.asdict(...)`, the row's columns or id, `str(...)`,
  `list(...)`, the duration's seconds. A pydantic 2 model, a dataclass, `UserDict`,
  `pandas.Timestamp` and a pendulum date or time are read.
- A value may hold more than the digest writes of it: an attribute a dataclass sets in
  `__post_init__`, one set on an instance of your own `Decimal`, `str` or `list` subclass, a
  private attribute of a model that no longer holds its default. The tool can read those, so
  since 1.3.14 the approval binds to them too, and the approver sees each by where it stands
  (`line.total`) in `args_preview`, masked and shortened as an argument is. The first 50 are
  shown and the rest counted by name under `and N more`; the digest covers all of them. An
  argument whose own name reads so (a `**kwargs` key `line.total`) is shown as
  `'line.total' (argument)`. A value it cannot
  read there (a connection), or one that contains itself, refuses the call as above. So do
  the extra keys of a pydantic dataclass that takes them (`extra="allow"`), and of a
  standard-library dataclass inside a model or dataclass that does: declare the keys as
  fields, or take a `dict`.
- The value a `cached_property` keeps counts on a dataclass that names no configuration of
  its own, since a key of the JSON can stand under its name where the tool's schema allows
  undeclared keys. The approver sees it, and a call whose property was read is asked about
  again if the approval was recorded before. Reading one for the first time while the call
  waits is no change; a value that was there and differs is. On a model, and on a class that
  refuses or ignores undeclared keys itself, it does not count.
- An attribute of your own that caches a value does count: one set while the approver decides
  reads as a change, so set it in `__post_init__`.
- A method's own object is told by its parameter: the first one, named `self` or `cls`, of a
  function defined in a class body. Under another name, or on a function put on the class
  afterwards, it is an ordinary argument, and an object there that cannot be read refuses the
  approval. Name it `self`, or register the bound method (`toolkit.pay`).
- What the host or its framework fills stops no approval: a method's own `self`, a run
  context the framework injects (a parameter annotated with the framework's own class, such
  as FastMCP's `Context`), the parameter LangChain passes its `RunnableConfig` as
  (annotated with that class; under `RunnableConfig | None` LangChain leaves it to the
  model), and an object FastMCP resolved from `Depends(...)` for this call. If a dependency
  reads an argument that the tool itself does not take (`CallArgument`), the call is
  refused: the approver would not see what picked the object.
- The `AirlockContext` a run wrapper carries (a dataclass, model or named tuple passed as the
  tool's first positional argument) stops no approval either, though the grants and the halt
  latch it keeps for the run cannot be read. The approval binds to its ids, roles and metadata
  and to the wrapper's other fields, so a change to any of them while the approver decides is
  refused. Another object there that cannot be read, a second `AirlockContext` included,
  refuses the approval.
- Strands' `ToolContext` and Google ADK's `ToolContext` (its `Context`) count as filled by
  the framework in a parameter annotated `Any`, or not at all, as well. Each is made for one
  call, and pydantic builds neither from JSON there. Annotate it so when `@Airlock` guards
  the function itself, since pydantic has no schema for either class. Another object there
  refuses the approval: for a Strands tool that takes `agent`, guard the agent with
  `AirlockStrandsHooks` instead, which checks the model's arguments alone.

`@requires_human_oversight` fills the same fields, and raises `ValueError` on a decision
about other arguments or arguments changed after the approval was asked. Since 1.3.14
it also raises, without asking, when no approval can be bound to the arguments. It reads a
run wrapper passed first as `@Airlock` does.

## One-shot grants

`AirlockContext.authorize_once`, which re-opens the reauthorization guard and a tripped
action-contradiction gate, can name the call it admits and a time to live:

```python
from agent_airlock.approvals import binding_digest

run.authorize_once("pay", args_digest=binding_digest({"to": "bob", "amount": 10}))
run.authorize_once("pay", ttl_seconds=60)
```

A bound grant admits only a call whose arguments hash to it, positional or keyword. A
grant is spent under a lock, so two concurrent calls never both spend it, and a grant is
expired at `now >= expires_at`. `with_metadata()` clones share the run's grants, so a
grant spent through a clone is spent. A grant naming no digest admits one call of its
tool, as before.

## Approvals recorded ahead of the call

`SecurityPolicy(approval_ledger=...)` takes approvals recorded before the call, for
example by a human approving in a dashboard, and lets exactly one call spend each one:

```python
import time

from agent_airlock import SecurityPolicy
from agent_airlock.approvals import SQLiteApprovalLedger, binding_digest

ledger = SQLiteApprovalLedger("approvals.db")
digest = binding_digest({"to": "bob", "amount": 10})
ledger.grant("pay", digest, expires_at=time.time() + 300)

policy = SecurityPolicy(
    allowed_tools=["*"],
    escalate_tools={"pay": "moves money"},
    approver=approver,
    approval_ledger=ledger,
)
```

An escalated call claims a matching approval before asking the approver. The claim is
atomic: `SQLiteApprovalLedger` runs it in a `BEGIN IMMEDIATE` transaction, so replicas
sharing the file never both run one approval. Airlock creates the file owner-only (0600), so
a replica that runs as another account cannot open it (the ledger raises): create a ledger
several accounts share yourself, with the mode and group you want; Airlock keeps an
existing file's mode. `InMemoryApprovalLedger` does the same
within one process. An approval is expired at `now >= expires_at`, and a ledger that
raises claims nothing, so the approver is asked.

Record `binding_digest(arguments)` or the `args_digest` of the request the person answered.
`args_digest(arguments)` is the same for plain values, but leaves out the attributes named
above, so an approval recorded under it admits no call that holds one. An attribute that
differs each time the object is built (a time stamp, a fresh id, a cached `hash()` of a
string in another process) matches no approval recorded for an earlier object: pass it as a
field the caller fills, or make it in the tool.

PydanticAI's deferred calls (`defer_escalations=True`) name such attributes under
`metadata["airlock"]["state"]`, beside the call's JSON, for information: a resumed call is
built again from its JSON, so an attribute that depends on more than the JSON may differ from
the one shown, and the approval binds to the resumed call's. An OpenAI Agents interruption shows
the call's JSON alone: `shown_state(arguments)` in `agent_airlock.approvals` lists them for
arguments you build yourself.

[`examples/hr_dismissal_escalation.py`](https://github.com/sattyamjjain/agent-airlock/blob/main/examples/hr_dismissal_escalation.py)
uses a ledger so that an HR agent's dismissal and warning calls run only after a person
approves that exact call, once. Its policy gives the European Commission's Quality Jobs Act
proposal as the reason, an EU proposal that is not yet law
([what it says](../compliance/eu-quality-jobs-act.md)).

## Standing grants

An operator can approve one tool called with exact target arguments for good:

```python
from agent_airlock import SecurityPolicy
from agent_airlock.approvals import StandingGrant

payroll = StandingGrant(tool="pay", arguments={"to": "payroll"})
policy = SecurityPolicy(
    allowed_tools=["*"],
    escalate_tools={"pay": "moves money"},
    approver=approver,
    standing_grants=[payroll],
)
```

- The tool name is exact (a glob is refused) and at least one target argument is named.
  Values compare as the digest encodes them, so `1` is not `True` or `1.0`.
- A value the digest cannot read (a database session, an array) raises `ValueError` when
  the grant is built. Name the target by a plain value, such as the account's id.
- Only host code makes one. An approver's `GRANT` or an `authorize_once` never turns into
  a standing grant.
- The call's audit record names the grant (`standing_grant`).
- `policy.revoke_standing_grant(payroll.grant_id)` stops it from the next call on.
- Adding a grant after `freeze()` moves the digest, so a frozen policy refuses every call.
  A revocation only narrows the policy, so it does not, and `freeze()` keeps it.
- A denied tool stays denied: escalation, and so a standing grant, is checked last.

## After an upgrade to 1.3.14

- Approvals of plain JSON arguments, dates, decimals, UUIDs, paths and enums still match.
- An approval recorded under an earlier release for a call holding a URL, a secret, an email
  address, a duration, an IP address, a time zone, a pattern, a fraction, a range, a deque or
  a numpy scalar no longer matches the call: record it again. A standing grant with such a
  target gets another default `grant_id`, so revoke it by the new one.
- An approval of a call whose argument holds an attribute `args_digest` leaves out matches
  only when it was recorded with `binding_digest`. The call is asked about again otherwise.
- An approver that works the digest out itself and answers with `args_digest(arguments)` is
  refused for such a call, as an answer about other arguments. Echo `request.args_digest`,
  or compute `binding_digest(arguments)`.

## What this does not do

- A ledger approval binds to the tool and the digest, not to an agent: any agent making
  that exact call can claim it.
- There is no reviewer step that auto-approves below a threshold.
- The digest reads what the host fills (a method's `self`, a framework's context) as its
  type alone, so two such objects of one type share a digest.
- It does not tell a model field that was left out from one sent as null when null is the
  field's default: both count as the same value.
