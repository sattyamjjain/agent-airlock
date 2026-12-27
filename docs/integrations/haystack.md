# Haystack

`agent_airlock.integrations.haystack.AirlockToolHooks` gives a Haystack `Agent` two hooks
(0.18.0): one at `before_tool`, which decides every tool call the model asks for before any
of them runs, and one at `after_tool`, which masks the results. It wraps no tool, so the
check does not depend on the tool's type: it reads only the call and the tool's
`parameters` schema, which every Haystack `Tool` carries.

Haystack 3.0 removed `ToolInvoker`: tools run inside the `Agent`, and hooks are the way in
([migration guide](https://docs.haystack.deepset.ai/docs/migration),
[hooks](https://docs.haystack.deepset.ai/docs/hooks)).

## Install

```bash
pip install "agent-airlock[haystack]"
```

The extra installs `haystack-ai`; add the chat generator package you use. Verified on
haystack-ai 3.5.0 and 3.6.0 by real agent runs in CI (`tests/integrations/real_sdk/test_haystack.py`,
driven through Haystack's own `MockChatGenerator`); another version gets a one-time
`UserWarning`.

## Quickstart

```python
from typing import Annotated

from haystack.components.agents import Agent
from haystack.components.generators.chat import OpenAIChatGenerator
from haystack.dataclasses import ChatMessage
from haystack.tools import tool

from agent_airlock import AirlockConfig, FilesystemPolicy, SecurityPolicy
from agent_airlock.integrations.haystack import AirlockToolHooks


@tool
def read_file(path: Annotated[str, "The file to read"]) -> str:
    """Read a file."""
    with open(path) as handle:
        return handle.read()


airlock = AirlockToolHooks(
    SecurityPolicy(allowed_tools=["read_file"], default_deny=True),
    config=AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=["./workspace"])),
)
agent = Agent(
    chat_generator=OpenAIChatGenerator(),
    tools=[read_file],
    hooks=airlock.hooks(),
)
agent.run(messages=[ChatMessage.from_user("Summarise workspace/notes.txt")])
```

`airlock.hooks(existing)` returns the `hooks=` mapping with your own hooks kept: Airlock's
`before_tool` hook goes last and its `after_tool` hook first. Haystack runs a hook point's
hooks in list order, so those are the positions closest to the tool: no other hook can
change a call after Airlock admitted it, or read a result before Airlock masked it.

```python
agent = Agent(
    chat_generator=OpenAIChatGenerator(),
    tools=[read_file],
    hooks=airlock.hooks({"before_tool": [confirmation_hook], "after_tool": [offload_hook]}),
)
```

Each hook can only be registered at its own point (`allowed_hook_points`); Haystack refuses
the Agent otherwise.

## What happens to a call

| Hook point | What Airlock does |
|---|---|
| `before_tool` | Decides each pending call (the last message's `tool_calls`) against the tool's own JSON Schema (`Tool.parameters`): the policy and every gate, as under `@Airlock`. A refused call is taken out of the pending message and answered with an error tool result (`ChatMessage.from_tool(..., error=True)`) carrying the refusal's error and fix hints, in the layout Haystack's own `ConfirmationHook` uses for a rejection; the tool does not run, and the other calls of the step still do. Arguments the gates changed (a masked secret, a resolved path) replace the call's `arguments`. |
| `after_tool` | Masks the results of the step's tool calls, as `@Airlock` masks a tool's result, when the config sanitises output: a string result, and each part of a list result (a `TextContent`'s text; an image or file part's other fields, its base64 payload left as it is). A result withheld as unmaskable is replaced by the refusal text. |

The schema is the contract: a key it does not name is a ghost argument, handled by
`AirlockConfig.unknown_args` (stripped by default, refused under `BLOCK`), and a value of
the wrong type is refused. Haystack hands a tool the model's arguments as they are, so
without the check `"2"` would reach an `int` parameter as a string. A tool the hook cannot
find, or whose schema it cannot read, is refused.

Parameters Haystack fills from the agent's `State` (`inputs_from_state`, a `State`
parameter) are not in the tool's schema, so the model cannot set them: one it sends is a
ghost argument, and Haystack then fills the parameter from `State`.

## What it does not see

- Haystack sends each tool result to the agent's streaming callback, and writes a tool's
  `outputs_to_state` into `State`, while the tools run, before any `after_tool` hook. Those
  two copies are not masked.
- A tool your code calls with `Tool.invoke` outside an `Agent` runs no hook.

## Identity

Pass `agent_id=` (and `agent_roles=`), or set an `AirlockContext` around the run; a policy
with `require_agent_id=True` refuses a call with neither. The call's `ToolCall.id` is its
`tool_call_id`; set `AirlockContext(session_id=...)` around `agent.run` to scope the
policy's per-run state to one run.

Since 1.3.10 the call is decided inside that context, as `@Airlock` decides one: its
identity, metadata and run state (the halt latch, loops, data-flow taint, reauth counts,
`authorize_once` grants, delegation chain) apply, and so do the declarations on the tool's
own function (`@requires`, `@source` / `@sink`, `@lease_scoped`, `@reversibility`,
`@argument_roles`). A context that names another agent lends only its metadata and
delegation ceiling. A tool whose declarations cannot be read is refused, with an audit
record.

## Approvals

An escalation needs the policy's own `approver`; without one the call is refused. In an
async run (`agent.run_async`) Haystack runs the hook in a worker thread, so an approver
does not block the event loop. Haystack's own `ConfirmationHook` still applies; register it
in `existing`, and Airlock decides what it confirmed or modified.

## Serialisation

The hooks hold a live policy, so `Agent.to_dict()` raises rather than write a file that
would come back without them. Build the hooks in code.

## Audit

The audit log goes where `AirlockConfig.audit_log_path` says, one record per decision. A
refusal the decision never saw (a schema or arguments the hook could not read, a result
withheld after the tool ran) gets a record of its own. A record is the decision, not the
tool's run.
