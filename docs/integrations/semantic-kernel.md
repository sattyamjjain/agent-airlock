# Semantic Kernel

`agent_airlock.integrations.semantic_kernel.AirlockKernelFilter` is a Semantic Kernel
filter for Python (0.18.0). `register(kernel)` adds it as an auto function invocation
filter, which Semantic Kernel runs around every function call a model asks for. It wraps no
function: it reads the call and the function's metadata, which every kernel function
carries, whatever plugin it came from (native functions are exercised by the real-SDK
tests).

Every path that runs a model's function calls goes through `Kernel.invoke_function_call`,
which runs these filters: a chat completion service with `FunctionChoiceBehavior.Auto()`,
`ChatCompletionAgent`, the Azure AI, OpenAI Assistant, Responses and Bedrock agents, and
realtime sessions (read in the semantic-kernel 1.47.0 source). The filter types and their
order are documented in
[Semantic Kernel Filters](https://learn.microsoft.com/en-us/semantic-kernel/concepts/enterprise-readiness/filters).

## Install

```bash
pip install "agent-airlock[semantic-kernel]"
```

Verified on semantic-kernel 1.47.0 and 1.48.0 by real agent runs in CI
(`tests/integrations/real_sdk/test_semantic_kernel.py`, a scripted chat completion
service driving `ChatCompletionAgent` and `kernel.invoke_prompt`); another version gets a
one-time `UserWarning`. semantic-kernel 1.47.0 and 1.48.0 pin `pydantic<2.14` and `mcp<2.0`, so the
extra is not part of `[all]`.

## Quickstart

```python
from typing import Annotated

from semantic_kernel import Kernel
from semantic_kernel.agents import ChatCompletionAgent
from semantic_kernel.connectors.ai.open_ai import OpenAIChatCompletion
from semantic_kernel.functions import kernel_function

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.semantic_kernel import AirlockKernelFilter


class Orders:
    @kernel_function(description="Look up an order.")
    def lookup(self, order_id: Annotated[int, "The order number"]) -> str:
        return f"order {order_id}"


kernel = Kernel()
kernel.add_plugin(Orders(), "Orders")
# After your other filters: the last one added is the closest to the function.
AirlockKernelFilter(
    SecurityPolicy(allowed_tools=["Orders-lookup"], default_deny=True)
).register(kernel)

agent = ChatCompletionAgent(service=OpenAIChatCompletion(), kernel=kernel, name="orders")
```

The policy names a function by its `fully_qualified_name` (`Plugin-function`), the name the
model sees, so two plugins' `lookup` functions are told apart.

## What happens to a call

1. The call is decided against the JSON Schema Semantic Kernel sends the model for the
   function (each parameter's `schema_data`, `required` from `is_required`), in a worker
   thread, so an approver the policy names never blocks the event loop.
2. A refusal becomes the call's `FunctionResult`, the refusal's error and fix hints, which
   the model reads, and `next` is not called, so the function does not run: the documented
   way to block a call from a filter. Arguments the gates changed (a masked secret, a
   resolved path) replace the call's `KernelArguments` entries.
3. After the call, the result's value is masked as `@Airlock` masks a tool's result, when
   the config sanitises output: a string or a container value by value, a `TextContent`
   and a `ChatMessageContent` (the text the model reads), a list of those (a prompt
   function's completions), and a stream item by item. Another object is reported, and
   withheld under `withhold_unmaskable_output`.

A function whose schema the filter cannot read refuses the call. The function call's `id`
is its `tool_call_id`.

## What it checks

The check reads the arguments of the parameters the model is shown, from the call's
`KernelArguments`; the application's other variables in `KernelArguments` are not the
function's arguments. Semantic Kernel fills four parameters by name from the kernel,
whatever the call says (`kernel`, `service`, `execution_settings`, `arguments`), so they
are left out of the contract.

Semantic Kernel answers a model's call that names an argument the function does not take,
or leaves out a required one, itself, before any filter runs: a ghost argument never
reaches Airlock, and the function does not run. It would parse `"2"` into an `int`
parameter; Airlock's strict check refuses it first.

## Order and the function invocation filter

Semantic Kernel runs filters of one type in the order they were added, the first added
outermost. Function invocation filters run inside every auto function invocation filter,
though, so a function invocation filter can still change a call after Airlock admitted it.

`register(kernel, every_function=True)` also adds Airlock as a function invocation filter,
which runs around every kernel function invocation, the application's own included:
`kernel.invoke`, functions a prompt template calls, and the kernel's MCP server mode
(`kernel.as_mcp_server`). A call the auto function filter admitted is not decided again
while its arguments are the ones decided; one a function invocation filter changed is.

It also checks the application's own prompt functions. `kernel.invoke_prompt` runs a
kernel function with a generated name, so a policy that denies unlisted tools refuses it:
use `every_function=True` on a kernel whose functions are all tools, such as one served
with `as_mcp_server`.

## Approvals

An escalation needs the policy's own `approver`; without one the call is refused.

## Identity

Pass `agent_id=` (and `agent_roles=`), or set an `AirlockContext` around the run; a policy
with `require_agent_id=True` refuses a call with neither. Set
`AirlockContext(session_id=...)` around the run to scope the policy's per-run state to it.

Since 1.3.10 the call is decided inside that context, as `@Airlock` decides one: its
identity, metadata and run state (the halt latch, loops, data-flow taint, reauth counts,
`authorize_once` grants, delegation chain) apply, and so do the declarations on the tool's
own function (`@requires`, `@source` / `@sink`, `@lease_scoped`, `@reversibility`,
`@argument_roles`). A context that names another agent lends only its metadata and
delegation ceiling. A tool whose declarations cannot be read is refused, with an audit
record.

## Audit

The audit log goes where `AirlockConfig.audit_log_path` says, one record per decision. A
refusal the decision never saw (a schema or arguments the filter could not read, a result
withheld after the function ran) gets a record of its own. A record is the decision, not
the function's run.
