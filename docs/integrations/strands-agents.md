# Strands Agents

`agent_airlock.integrations.strands_agents.AirlockStrandsHooks` is a Strands hook provider
(0.15.0). It wraps no tool: every tool call the agent makes is decided before it runs,
the agent's `@tool` functions, MCP tools and community tools alike.

## Install

```bash
pip install "agent-airlock[strands]"
```

Verified on strands-agents 1.65.0 and 1.71.0 by real agent runs in CI
(`tests/integrations/real_sdk/test_strands_agents.py`); another version gets a one-time
`UserWarning`.

## Quickstart

```python
from strands import Agent, tool

from agent_airlock import AirlockConfig, FilesystemPolicy, SecurityPolicy
from agent_airlock.integrations.strands_agents import AirlockStrandsHooks


@tool
def read_file(path: str) -> str:
    """Read a file.

    Args:
        path: The file to read.
    """
    with open(path) as handle:
        return handle.read()


hooks = AirlockStrandsHooks(
    SecurityPolicy(allowed_tools=["read_file"], default_deny=True),
    config=AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=["./workspace"])),
)
agent = Agent(tools=[read_file], hooks=[hooks])
```

## What happens to a call

| Hook event | What the provider does |
|---|---|
| `BeforeToolCallEvent` | Decides the call against the tool's own input schema (`tool_spec["inputSchema"]["json"]`): the policy and every gate, as under `@Airlock`. A refusal sets `cancel_tool` to its error and fix hints, which the model reads as an error result; the tool does not run. Arguments the gates changed (a masked secret, a resolved path) replace the call's `input`. |
| `AfterToolCallEvent` | Masks what the result carries (its `content` and, from an MCP tool, `structuredContent` and `metadata`) as `@Airlock` masks a tool's result, when the config sanitises output. A result withheld as unmaskable keeps none of them. |
| `BeforeInvocationEvent` / `AfterInvocationEvent` | Each invocation is one Airlock run (`strands-invocation:<id>`) unless the `AirlockContext` around it names a session; the run's per-run state is dropped when it ends. An invocation an interrupt or a hook's `resume` paused is the same run when it goes on. |

The schema is the contract: a key it does not name is a ghost argument, handled by
`AirlockConfig.unknown_args` (stripped by default, refused under `BLOCK`), and a value of
the wrong type is refused. A schema the hooks cannot read refuses the call.

Register `AirlockStrandsHooks` after any other hook that changes a call's input: Strands
runs before-tool callbacks in registration order, so a hook registered later could change
a call Airlock already admitted.

## Identity

Pass `agent_id=` (and `agent_roles=`), or set an `AirlockContext` around the run; a
policy with `require_agent_id=True` refuses a call with neither.

Since 1.3.10 the call is decided inside that context, as `@Airlock` decides one: its
identity, metadata and run state (the halt latch, loops, data-flow taint, reauth counts,
`authorize_once` grants, delegation chain) apply, and so do the declarations on the tool's
own function (`@requires`, `@source` / `@sink`, `@lease_scoped`, `@reversibility`,
`@argument_roles`). A context that names another agent lends only its metadata and
delegation ceiling. A tool whose declarations cannot be read is refused, with an audit
record.

## Approvals

An escalation (`SecurityPolicy(escalate_tools={...})`) needs an approver. With the
policy's own `approver`, Airlock asks it. Without one, the call is refused, unless you
build the provider with `on_ask="interrupt"`: the call then raises a Strands interrupt
named `airlock-approval`, and the run stops for a person.

```python
result = agent("Delete the old reports")
while result.stop_reason == "interrupt":
    responses = [
        {"interruptResponse": {"interruptId": i.id, "response": input(f"{i.reason}? ")}}
        for i in result.interrupts
    ]
    result = agent(responses)
```

On resume the call is decided again, then runs only if the answer approves it (`True`,
"y", "yes", "approve", "approved", "allow" or `{"approved": True}`) and its input is the
one the person was asked about. The answer is audited, approver `strands-interrupt`. The
interrupt does not end the run: its sequence and budget carry on into the resumed
invocation. Under an effect guard the paused call's record is given back, so the resumed
check is not refused as a replay of its `toolUseId`; once the person approves, the call is
recorded and a later replay of that `toolUseId` is refused (1.3.10).

## Audit

The audit log goes where `AirlockConfig.audit_log_path` says, one record per decision.
A refusal the decision never saw (a schema or arguments the hooks could not read, a result
withheld after the tool ran) and a person's answer each get a record of their own. A
record is the decision, not the tool's run.
