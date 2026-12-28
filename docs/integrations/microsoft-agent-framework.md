# Microsoft Agent Framework

`agent_airlock.integrations.microsoft_agent_framework.AirlockFunctionMiddleware` is
Agent Framework function middleware (0.15.0). The framework runs it around every function
(tool) invocation, so it decides local functions and MCP tools alike; it wraps no tool.

## Install

```bash
pip install "agent-airlock[agent-framework]"
```

The extra installs `agent-framework-core`; add the provider package you use. Verified on
agent-framework-core 1.26.0 and 1.29.0 by real agent runs in CI
(`tests/integrations/real_sdk/test_microsoft_agent_framework.py`); another version gets a
one-time `UserWarning`.

## Quickstart

```python
from agent_framework import Agent, tool

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.microsoft_agent_framework import AirlockFunctionMiddleware


@tool
def lookup(order_id: int) -> str:
    """Look up an order."""
    return f"order {order_id}"


agent = Agent(
    client=client,  # any Agent Framework chat client
    tools=[lookup],
    middleware=[
        # Last in the list: the framework runs middleware outside in, so this one is
        # closest to the tool and nothing after it can change a call it admitted.
        AirlockFunctionMiddleware(SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
    ],
)
```

## What happens to a call

1. The call is decided against the tool's own JSON Schema (`FunctionTool.parameters()`),
   in a worker thread, so an approver the policy names never blocks the event loop.
2. A refusal becomes the call's result (its error and fix hints, which the model reads)
   and the tool does not run. Arguments the gates changed replace `context.arguments`.
3. After the call, the result is masked as `@Airlock` masks a tool's result: a string,
   each text item of a `list[Content]` (its text and its `additional_properties`), any
   other item (a URI, an error) through its own `to_dict` / `from_dict`, or a container
   value by value. A `data` item's base64 payload is left as it is, since masking inside it
   would corrupt the bytes. An item that cannot be read or rebuilt is reported, and withheld
   under `withhold_unmaskable_output`.

A schema the middleware cannot read refuses the call. A refusal the decision never saw (a
schema or arguments it could not read, a result withheld after the tool ran) gets an audit
record of its own; a record is the decision, not the tool's run.

The call's `call_id` is its `tool_call_id`, and the agent session's `session_id` its run,
unless the `AirlockContext` around the run names one.

Since 1.3.10 the call is decided inside that context, as `@Airlock` decides one: its
identity, metadata and run state (the halt latch, loops, data-flow taint, reauth counts,
`authorize_once` grants, delegation chain) apply, and so do the declarations on the tool's
own function (`@requires`, `@source` / `@sink`, `@lease_scoped`, `@reversibility`,
`@argument_roles`). A context that names another agent lends only its metadata and
delegation ceiling. A tool whose declarations cannot be read is refused, with an audit
record.

## What it checks

Agent Framework validates a call's arguments against the tool's own model before any
middleware runs, with Pydantic's lax rules: `"2"` becomes `2` and a key the tool does not
take is dropped. So the middleware checks the arguments the tool will receive, not the
model's raw call, and strict typing applies only where the framework's own check failed
and handed the raw arguments on (a value it cannot coerce, such as `"many"` for an
integer). The policy, the path, network, shell and secret checks apply to every call.

The framework also keeps an MCP tool's whole `CallToolResult` as the call's host payload,
outside the result middleware sees, so that copy is not masked.

## Approvals

An escalation needs the policy's own `approver`; without one the call is refused. The
framework's own `approval_mode` on a tool still applies, before the middleware runs.
