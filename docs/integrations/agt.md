# Microsoft Agent Governance Toolkit

Since 1.4.0, `agent_airlock.integrations.agt.AirlockPolicyBackend` is a policy backend for
Microsoft's [Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit).
The toolkit's `agent_os.policies.PolicyEvaluator` takes extra backends through
`add_backend()`
([tutorial 08 at v5.0.0](https://github.com/microsoft/agent-governance-toolkit/blob/v5.0.0/docs/tutorials/08-opa-rego-cedar-policies.md),
"The ExternalPolicyBackend Protocol"). This one decides each tool call the evaluator asks
it about with Airlock's argument contract and policy. It wraps no tool and runs none: it
says allow or deny, and the host acts on that.

## Install

```bash
pip install "agent-airlock[agt]"
```

The extra installs `agent-governance-toolkit-core` (5.0.0 or later, below 6.0). Verified on
5.0.0 in CI through the toolkit's own `PolicyEvaluator` and `AsyncPolicyEvaluator`, and its
LangGraph kernel with `langgraph` installed (`tests/integrations/real_sdk/test_agt.py`);
another version gets a one-time `UserWarning`. Importing `agent_os` from toolkit core
5.0.0 issues the toolkit's own `DeprecationWarning` about the old `agent-os-kernel` package
name; tutorial 08 at v5.0.0 still imports from `agent_os.policies`.

## Register it

```python
from agent_os.policies import PolicyEvaluator

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.agt import AirlockPolicyBackend

# Each contract is the tool's input JSON Schema, as an MCP server lists it.
TRANSFER = {
    "type": "object",
    "properties": {
        "account": {"type": "string"},
        "amount": {"type": "integer", "exclusiveMinimum": 0},
    },
    "required": ["account", "amount"],
}

backend = AirlockPolicyBackend(
    SecurityPolicy(allowed_tools=["transfer"]),
    {"transfer": TRANSFER},
)

evaluator = PolicyEvaluator()
evaluator.add_backend(backend)  # first, or alone: see "When it is asked"

decision = evaluator.evaluate(
    {"tool_name": "transfer", "tool_args": {"account": "acct-1", "amount": 100}}
)
assert decision.allowed
```

[`examples/agt_policy_backend.py`](https://github.com/sattyamjjain/agent-airlock/blob/main/examples/agt_policy_backend.py)
runs six calls through an evaluator.

## Who asks it about a tool call

The host does. Before it runs a tool, it calls `evaluator.evaluate(...)` with the tool's
name and arguments, as above, or one of two kernel methods that build that context and ask
the evaluator:

- a kernel's `pre_execute(ctx, {"tool_name": ..., "tool_args": ...})`, which hands on
  only the `tool_args` key of its input (see Limits);
- `LangGraphKernel.before_tool_call(tool_name, tool_input, ctx)`, which hands on
  `tool_input` and raises the toolkit's `PolicyViolationError` when the backend refuses.
  The kernel needs `langgraph` installed.

The real-SDK tests call both on 5.0.0. Nothing in the toolkit calls `before_tool_call` for
a tool call (read from `agent_os/integrations/langgraph_adapter.py` in
agent-governance-toolkit-core 5.0.0); the host does.

The toolkit's own integrations do not hand the backend a tool call's arguments, measured on
5.0.0, each with a stand-in for its framework's object where one is needed:

- A graph wrapped with `LangGraphKernel.wrap_graph` asks about each node (`action_type`
  `node_execution`), which this backend refuses, so the graph does not run. With its nodes
  admitted by a YAML rule the graph runs, and its `ToolNode` runs each tool call without
  the evaluator being asked, a call the contract refuses included.
- `CrewAIKernel.wrap(crew)` asks at kickoff with an empty tool name, which this backend
  refuses, so the crew never starts; its tool calls never reach the evaluator.
- The Agent Framework middleware, `GovernancePolicyMiddleware(evaluator=...)`, asks once
  per agent run with the agent's name and last message (`agent`, `message`, `timestamp`,
  `stream`, `message_count`) and no tool name, so this backend refuses every run behind
  it.
- The OpenAI Agents kernel's `GovernanceRunHooks.on_tool_start` passes the tool object's
  `args` attribute, not the call's arguments: the backend sees `{}`, refuses a tool with a
  required argument and admits one whose arguments are all optional, whatever was sent.

Other paths, `CrewAIKernel.as_hooks()` among them, were not measured: check what yours
hands the evaluator before you rely on it. Airlock's own adapters check each tool call in
these frameworks: [CrewAI](crewai.md),
[Microsoft Agent Framework](microsoft-agent-framework.md),
[OpenAI Agents SDK](openai-agents.md), [LangGraph](langgraph.md).

## What it reads and checks

From the evaluator's context it reads three keys:

- `tool_name`, a string of 1 to 256 characters;
- the arguments, under `tool_args` (the key the toolkit's own integrations write) or
  `arguments`; when both are present they must be the same JSON value, types included
  (`1`, `1.0` and `true` differ, and so do `0.0` and `-0.0`; a set or bytes is never the
  same);
- `action_type`, which, when present, must be `tool_call`.

The call is decided by the same `DecisionEngine` the doors and the
[Strands](strands-agents.md) and [Agent Framework](microsoft-agent-framework.md) adapters
run. The contract is the tool's input JSON Schema, checked strictly (types, bounds,
required keys), and `x-airlock-role` and `x-airlock` work as at the
[doors](../doors/decision-api.md). Two readings differ from JSON Schema's: `oneOf` is read
as `anyOf`, so a value that matches two members is admitted, and an `integer` refuses
`5.0`, which JSON Schema admits. As JSON Schema reads it by default, `format` is an
annotation and is not checked. A `pattern` is read as at the doors: as ECMA-262 reads it
without the `u` flag and as pydantic does, and a value must match both, so `^\w+$` refuses
`Müller` ([the tool contract](../doors/decision-api.md#the-tool-contract) lists what each
reading changes). The Strands and Agent Framework adapters read a pattern as pydantic does
only, since their schema is the one pydantic made from a Python tool.

The policy runs as it does for those adapters, with one difference: the backend holds a
schema, never the tool's function, so the two settings that read the function's own
declarations work as at a [door](../doors/index.md). A policy that sets `data_flow_policy`
(`@source` / `@sink`) raises `DoorPolicyError` when the backend is built, and a resolver's
policy that sets it refuses each call (`door_policy_unapplied`); one that sets
`capability_policy` (`@requires`) is built and runs without it, and the backend logs once
that it is not applied. The real-SDK tests cover the allowlist, an argument secret guard,
an escalation, a required caller identity and the run state below.

A key the contract does not declare is a ghost argument at the top level and in a nested
object that declares `properties`, unless that object sets `additionalProperties: true`.
A nested object with no `properties` (or `properties: {}`) takes any key, unless it sets
`additionalProperties: false`.

A contract must be the tool's input JSON Schema. A typed Python function, a class (a
Pydantic model, a dataclass, a `TypedDict`) or any other callable raises `AirlockError`
when the backend is built, and the error names what was passed. A schema made from one
drops its validators, its format types (`SafePath`, `SafeURL`, `HttpUrl`), its argument
roles and its `@requires`, and would admit calls the function itself refuses. A schema you
generate from one yourself (`model_json_schema()`) drops the same things: write the bounds you
need into it (`pattern`, `maxLength`, `enum`), and give a path or URL argument its role
(`x-airlock-role: path` or `url`).

Each contract is read and built when the backend is built, as the check builds it for a
call. A keyword the check cannot enforce (`uniqueItems`, `not`, ...) raises unless
`strict_contracts=False`. A `pattern` the check cannot compile (a lookahead, say) raises
`AirlockError` too, and so does a key that is not a string anywhere in the contract: its
JSON copy would rename it, or drop it beside a string key of the same text.

The answer is the toolkit's `BackendDecision`: `allowed`, `action` (`allow` or `deny`),
`reason` (for a refusal, Airlock's refusal text with its fix hints; under
`enforcement="shadow"`, an admitted call's reason counts the checks that would have
refused it), `backend` (the name, `airlock` by default), `evaluation_ms`, and `raw_result`,
Airlock's verdict without any changed arguments. The evaluator copies the first five into
its `PolicyDecision` and drops `raw_result`.

## The run

A call is decided inside the run of the `AirlockContext` around the evaluation, as
`@Airlock` decides one there and as the [Strands](strands-agents.md) adapter does. That
run's state is shared with the `@Airlock` tools the host calls in it:

- a `RunGuard`'s halt latch: a halted run refuses every call through the backend as
  `run_halted`, and a refusal through the backend halts the run when the policy's
  `RunGuard` says so (`halt_on`, `irreversible_tools`), whatever step made it, the
  backend's own refusals below included. A context the backend cannot read and a check that failed halt as
  `policy_indeterminate`; an action that is not a tool call halts as `policy_violation`, so
  the default `halt_on` does not halt on it. A honeypot's answer halts the run as the
  refusal it answered did when that refusal came at or after the policy check, and
  otherwise only when the tool is in `irreversible_tools`: a refusal before it (the kill
  switch, the startup-hook check, a token audience, a ghost argument) is answered without
  its reason;
- a `RunGuard`'s loop history: the call that completes a repeated block is refused and the
  next one halts the run, counting calls made through the backend and under `@Airlock`;
- a sequence guard's trace and an amplification budget's ledger, kept for the context's
  agent and session as under `@Airlock`.

The run counts a call as `@Airlock` counts it: a call refused at the filesystem check or
at validation (a path outside the roots, a wrong type) has already been counted on an
amplification budget's ledger, under `@Airlock` too. A
call the kernel refuses after the backend admitted it (its own `blocked_patterns`, say)
still counts in the run, as a step of a sequence guard's trace and a call on an
amplification budget's ledger (see Limits). A call whose arguments the checks would change
is refused before the run counts it (see "What it denies").

### When no run is visible

The toolkit's context names no session, so the run is the `AirlockContext` set around the
evaluation on the thread that evaluates, naming the backend's `agent_id` or no agent. When
none is visible, the call is decided in no run:

- in an executor thread: `AsyncPolicyEvaluator.evaluate` runs the backend in one, and it
  does not carry context variables;
- in a thread the host starts without copying its context;
- under a context naming another agent than the backend's `agent_id`, as an `@Airlock` call
  whose context names another agent.

There the run's halt latch, its loop history and a delegation ceiling do not apply, and a
call can be admitted: a call in a halted run, or one the run's delegation ceiling refuses.
With no `AirlockContext` at all, a policy with a `RunGuard` still refuses the call, as an
`@Airlock` call with none. From async code, call
`await asyncio.to_thread(evaluator.evaluate_sync, context)`, which copies the caller's
context, and its run, into the thread. A policy that relies on run state or delegation
should set `require_run=True` on the backend: a call with no such run visible is then
refused (`agt_no_run`).

```python
backend = AirlockPolicyBackend(policy, contracts, require_run=True)
```

## What it denies

Each of these is a deny, never an allow, and each has an Airlock audit record:

- a context the backend cannot read: no tool name, no arguments, arguments that are not an
  object, two argument sets that are not the same JSON value;
- an evaluation whose `action_type` is not `tool_call`, such as a LangGraph node execution.
  A YAML rule decides those, since the evaluator reads its rules first; a rule that admits
  a graph's nodes leaves the tool calls inside them unchecked unless the host asks about
  each one;
- a tool the backend holds no contract for;
- a call the contract or the policy refuses, and a call the engine did not admit for
  another reason (`door_not_admitted`), such as one a configured honeypot answered;
- a call whose policy sets an `effect_guard` (`agt_effect_guard`): a resolver's, or a
  policy given as is that gained one after the backend was built. A `SecurityPolicy` with
  one raises `AirlockError` when the backend is built (see Limits);
- a call whose policy, from a resolver, sets `data_flow_policy` (`door_policy_unapplied`);
- a call whose arguments the checks would change: the evaluator hands a backend's decision
  on without arguments, so the host would run the call as it was sent. Each is refused
  before the run counts it (a step, a call on a budget, a loop, a rate-limited use): a
  ghost argument at step 1, by name (`ghost_arguments`), whatever `unknown_args` says (the
  backend reads ghost arguments as `BLOCK`, on its own copy of the config); a value an
  `argument_secret_guard` in `mask` mode would mask, at the policy check
  (`agt_arguments_changed`). A filesystem policy that sets `bind_resolved_paths` raises
  `AirlockError` when the backend is built, and one a policy file's `[airlock]` table sets
  later refuses each call (`agt_bound_paths`). Arguments that are not a JSON value (bytes,
  a set, a non-finite number, a key that is not a string) are refused before the check
  (`agt_context_unreadable`);
- a call with no run visible, when the backend sets `require_run=True` (`agt_no_run`);
- an escalation with no approver. Give the policy an `approver` to ask a person inside the
  check; its grant admits the call;
- any exception inside the check. The deny is `allowed=False` itself, and
  `BackendDecision.error` stays empty, so it does not depend on how an evaluator reads that
  field; `raw_result["error"]` names the exception's type.

Some of these leave a record of the engine's before the backend's own, which is blocked,
with `policy_layer` `agt` and the rule above; read the backend's record as the decision:

- a call a honeypot answered: the honeypot's own record, blocked;
- a call whose policy sets an `effect_guard`, a value the secret guard would mask, and a
  config that binds paths: the engine's refusal at its policy check
  (`policy_resolver_error`), blocked.

## When it is asked

Read from `PolicyEvaluator._evaluate_flat` in toolkit core 5.0.0, and pinned by the
real-SDK tests:

- **Only when no YAML rule matches.** A matching rule whose action is `allow` or `audit`
  admits the call, and Airlock never sees it. A YAML rule that allows a tool by name
  therefore switches its argument checks off. Use YAML rules for what this backend should
  not decide, not to allow tools.
- **The first registered backend's decision is final.** Tutorial 08 describes backends
  consulted in turn, but in 5.0.0 the evaluator returns the first backend's decision,
  whatever it says. Register Airlock first or alone: a backend registered after it is never
  asked, and Airlock registered after another is never asked.
- **The YAML document's default action no longer applies** to a call that reaches a
  backend: Airlock's decision replaces it. The default then is Airlock's own: a tool with no
  contract, or one the policy's allowlist does not name, is denied.

## Limits

- **The caller's identity is not read from the context.** The context's `agent_id` is
  whatever the host wrote there, and Airlock does not take an identity from a request. The
  identity is the backend's `agent_id`, else the `AirlockContext` around the evaluation;
  a policy that needs one (`require_agent_id=True`) refuses without it.
- **No run is visible from another thread.** The toolkit's `AsyncPolicyEvaluator.evaluate`
  runs the backend in an executor thread, which does not carry context variables, so an
  `AirlockContext` set around the `await` is not seen, and the call is decided in no run:
  the halt latch, loop history and delegation ceiling do not apply, and the call can be
  admitted. A backend's own `agent_id` gives such a call an identity, not a run. Call
  `await asyncio.to_thread(async_evaluator.evaluate_sync, context)`, which copies the
  caller's context, and its run, into the thread, and set `require_run=True` for a policy
  that relies on run state or delegation ([When no run is visible](#when-no-run-is-visible)).
- **A kernel's `pre_execute` hands on only `tool_args`.** Called by the host with
  `{"tool_name": ..., "tool_args": ...}`, it asks the evaluator with those arguments; input
  under any other key reaches the evaluator as `tool_args: {}`, and Airlock checks that
  empty call. A tool with a required
  argument is refused; a tool whose arguments are all optional is admitted whatever was
  sent. Give a kernel its input under `tool_args`.
- **No at-most-once dispatch.** An `effect_guard` stores a call's result under its call
  id and answers a repeat of the id with it. This backend never runs the tool, so it has no
  result to store: a policy with an `effect_guard` raises `AirlockError` when the backend
  is built, and a resolver's policy with one refuses the call. The refusal stores nothing,
  so a tool the host guards with `@Airlock` on the same policy still runs once under the
  call id and answers a repeat from its own record.
- **It decides before the tool runs and never sees a result,** so output masking does not
  apply: output sanitising, on by default, never runs. Each `AirlockConfig` setting that
  acts on a result warns when the backend is built, naming itself, if it is set away from
  its default: `sanitize_output`, `mask_pii`, `mask_secrets`, `max_output_chars`,
  `pii_locales`, `strip_hidden_html`, `withhold_unmaskable_output`, `output_policy`,
  `output_trust_guard`, and `known_secrets` and `known_secret_env`, which still mask
  Airlock's audit previews and log lines. So do `network_policy`, `sandbox_timeout`,
  `sandbox_pool_size` and an `e2b_api_key` not read from `E2B_API_KEY`: they apply to the
  tool's execution, which the backend never runs. Every `SecurityPolicy` and
  `AirlockConfig` field is applied, warned of or refused, and a test holds each to one. The toolkit's own `PolicyDecision.audit_entry`
  keeps a deep copy of the whole context (`context_snapshot`), arguments included,
  unmasked: that is the toolkit's record, not Airlock's.
- **`govern()` does not consult it.** The toolkit's quick-start API runs its own
  `agentmesh` `PolicyEngine`, which has no `add_backend()`. Its `advisory=` parameter is a
  different thing: an `AdvisoryCheck` that runs only after `govern()`'s own rules allow, can
  only add a block, and lets the call run when the check fails
  ([tutorial 36](https://github.com/microsoft/agent-governance-toolkit/blob/v5.0.0/docs/tutorials/36-govern-quickstart.md)
  calls it non-deterministic defense in depth). This backend is a deterministic decision
  that denies when it cannot decide.
- **The toolkit's own checks still run in a kernel.** In `pre_execute_check` (5.0.0) the
  evaluator goes first, then the kernel's call count, timeout, blocked patterns, rate
  limit and prompt-injection checks, any of which can refuse a call Airlock admitted.
  Airlock's sequence trace counts a call it admitted even if the kernel later refuses it,
  and so does an amplification budget's ledger.

How the two projects compare on the same calls is on
[Airlock beside Agent Governance Toolkit](../explanation/vs-agent-governance-toolkit.md).
