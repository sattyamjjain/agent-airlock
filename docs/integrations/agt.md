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
5.0.0 in CI through the toolkit's own `PolicyEvaluator`, `AsyncPolicyEvaluator` and a
kernel's `pre_execute` (`tests/integrations/real_sdk/test_agt.py`); another version gets a
one-time `UserWarning`. Importing `agent_os` from toolkit core 5.0.0 issues the toolkit's
own `DeprecationWarning` about the old `agent-os-kernel` package name; tutorial 08 at
v5.0.0 still imports from `agent_os.policies`.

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
name and arguments, or a toolkit kernel's `pre_execute(ctx, {"tool_name": ..., "tool_args":
...})`, which builds that context and asks the evaluator first.

The toolkit's own framework kernels do not hand it a tool call's arguments in 5.0.0, so do
not count on registering it in one of them:

- `CrewAIKernel`'s wrapped crew asks its evaluator at kickoff with an empty tool name,
  which this backend refuses, so the crew never starts; its tool calls never reach the
  evaluator.
- The OpenAI Agents kernel's `GovernanceRunHooks.on_tool_start` passes the tool object's
  `args` attribute, not the call's arguments: the backend sees `{}`, refuses a tool with a
  required argument and admits one whose arguments are all optional, whatever was sent.
- The LangGraph kernel's graph wrapping asks about each node (`action_type`
  `node_execution`), which this backend refuses (read from its source; not run here).

For those frameworks use Airlock's own adapters: [CrewAI](crewai.md),
[OpenAI Agents SDK](openai-agents.md), [LangGraph](langgraph.md).

## What it reads and checks

From the evaluator's context it reads three keys:

- `tool_name`, a string of 1 to 256 characters;
- the arguments, under `tool_args` (the key the toolkit's own integrations write) or
  `arguments`; when both are present they must be the same, types included (`1`, `1.0`
  and `true` differ);
- `action_type`, which, when present, must be `tool_call`.

The call is decided by the same `DecisionEngine` the doors and the
[Strands](strands-agents.md) and [Agent Framework](microsoft-agent-framework.md) adapters
run. The contract is the tool's input JSON Schema, checked strictly (types, bounds,
required keys); a key it does not declare is a ghost argument, and `x-airlock-role` and
`x-airlock` work as at the [doors](../doors/decision-api.md). As JSON Schema reads it by
default, `format` is an annotation and is not checked. The policy runs as it does for
those adapters; the real-SDK tests cover its allowlist, an argument secret guard, an
escalation and a required caller identity.

A typed Python function is not taken as a contract. A schema made from one drops its
validators, its format types (`SafePath`, `SafeURL`, `HttpUrl`), its argument roles and its
`@requires`, and would admit calls the function itself refuses; the backend raises
`AirlockError` instead. Each contract is read when the backend is built: a keyword the
check cannot enforce (`uniqueItems`, `not`, ...) raises unless `strict_contracts=False`. A
`pattern` that cannot be compiled is found at the tool's first call, and every call to that
tool is refused.

The answer is the toolkit's `BackendDecision`: `allowed`, `action` (`allow` or `deny`),
`reason` (for a refusal, Airlock's refusal text with its fix hints; under
`enforcement="shadow"`, an admitted call's reason counts the checks that would have
refused it), `backend` (the name, `airlock` by default), `evaluation_ms`, and `raw_result`,
Airlock's verdict without any changed arguments. The evaluator copies the first five into
its `PolicyDecision` and drops `raw_result`.

## What it denies

Each of these is a deny, never an allow, and each has an Airlock audit record:

- a context the backend cannot read: no tool name, no arguments, arguments that are not an
  object, two different argument sets;
- an evaluation whose `action_type` is not `tool_call`. The toolkit also asks its evaluator
  about LangGraph node executions and Bedrock agent invocations; decide those with a YAML
  rule, which the evaluator reads first;
- a tool the backend holds no contract for;
- a call the contract or the policy refuses, and a call the engine did not admit for
  another reason (an effect guard replaying a call id it has seen);
- a call whose arguments the checks would change (a stripped ghost argument, a masked
  secret, a rebound path): the evaluator hands a backend's decision on without arguments,
  so the host would run the call as it was sent. Under `unknown_args=UnknownArgsMode.BLOCK`
  a ghost argument is refused by name instead. Such a call has two records: the engine's
  check (not blocked) and the backend's refusal (`agt_arguments_changed`);
- an escalation with no approver. Give the policy an `approver` to ask a person inside the
  check; its grant admits the call;
- any exception inside the check. The deny is `allowed=False` itself, and
  `BackendDecision.error` stays empty, so it does not depend on how an evaluator reads that
  field; `raw_result["error"]` names the exception's type.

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
  a policy that needs one (`require_agent_id=True`) refuses without it. The toolkit's
  `AsyncPolicyEvaluator` runs the backend in an executor thread, where an `AirlockContext`
  set around the `await` is not seen: give the backend its `agent_id` there.
- **A kernel hands on only `tool_args`.** A kernel's `pre_execute` reads the call's
  arguments from the `tool_args` key of its input; input under any other key reaches the
  evaluator as `tool_args: {}`, and Airlock checks that empty call. A tool with a required
  argument is refused; a tool whose arguments are all optional is admitted whatever was
  sent. Give a kernel its input under `tool_args`.
- **It decides before the tool runs and never sees a result,** so output masking does not
  apply. The toolkit's own `PolicyDecision.audit_entry` keeps a deep copy of the whole
  context (`context_snapshot`), arguments included, unmasked: that is the toolkit's record,
  not Airlock's.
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

How the two projects compare on the same calls is on
[Airlock beside Agent Governance Toolkit](../explanation/vs-agent-governance-toolkit.md).
