# LlamaIndex

`agent_airlock.integrations.llamaindex.AirlockLlamaIndexTools` guards LlamaIndex tools
(0.18.0). It returns a guarded copy of each tool for a `FunctionAgent`, `ReActAgent`,
`CodeActAgent` or `AgentWorkflow`, and every call is decided before the tool runs.

## Install

```bash
pip install "agent-airlock[llama-index]"
```

Verified on llama-index-core 0.14.26 by real `FunctionAgent` runs in CI
(`tests/integrations/real_sdk/test_llamaindex.py`); another version gets a one-time
`UserWarning`.

## Quickstart

```python
from llama_index.core.agent.workflow import FunctionAgent

from agent_airlock import AirlockConfig, FilesystemPolicy, SecurityPolicy
from agent_airlock.integrations.llamaindex import AirlockLlamaIndexTools


def read_file(path: str) -> str:
    """Read a file."""
    with open(path) as handle:
        return handle.read()


airlock = AirlockLlamaIndexTools(
    SecurityPolicy(allowed_tools=["read_file"], default_deny=True),
    config=AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=["./workspace"])),
)
agent = FunctionAgent(tools=airlock.wrap_tools([read_file]), llm=llm)
```

`wrap` and `wrap_tools` take any `BaseTool` (a `FunctionTool`, or another tool such as a
`QueryEngineTool`) or a plain function, which becomes `FunctionTool.from_defaults(fn)`
first. A guarded tool has the original's metadata, so the
LLM sees the same tool, and the original is left as it was.

## What happens to a call

| Step | What the guarded tool does |
|---|---|
| Before the tool | Decides the call against the tool's JSON Schema, the one the LLM is shown (`tool.metadata.get_parameters_dict()`): the policy and every gate, as under `@Airlock`. A key the schema does not name is a ghost argument (stripped by default, refused under `UnknownArgsMode.BLOCK`); a value of the wrong type is refused. A schema that cannot be read refuses the call. |
| A refusal | The tool does not run. `call` and `acall` return `ToolOutput(is_error=True)` whose content is the refusal's error and fix hints: LlamaIndex's own error shape, which the agent workflows hand to the LLM as the tool result. |
| An allowed call | Runs the original tool with the arguments the gates passed on (a masked secret, a resolved path). |
| After the tool | Masks the `ToolOutput` as `@Airlock` masks a result, when the config sanitises output: each text block's text and the `raw_output`. A non-text block, or a `raw_output` that is an object (a query engine's `Response`), is returned as it is and what was found in it is logged, or the call is refused under `withhold_unmaskable_output`. |

`acall`, which the agent workflows use, decides in a worker thread, so an approver never
blocks the event loop.

A one-property tool that `call_tool` calls with its value positionally is checked under
that property's name. Any other positional call to a tool that is not a `FunctionTool` is
refused, since it cannot be read.

## `FunctionTool`s

A guarded `FunctionTool` is still a `FunctionTool`, so a workflow still hands a tool that
takes a `Context` its `ctx`. That parameter is not in the schema; it is checked to be a
real `Context`, and a call whose `ctx` is anything else is refused.

Its `fn`, `async_fn` and `real_fn` are guarded too: `CodeActAgent` puts `real_fn` into the
code the LLM writes. Called as a function, a guarded tool returns the masked raw output and
raises `LlamaIndexToolRefused` for a refusal; it keeps the original's signature, positional
arguments named by it.

## Identity and session

Pass `agent_id=` (and `agent_roles=`), or set an `AirlockContext` around the run; a policy
with `require_agent_id=True` refuses a call with neither. The call's session is the
`AirlockContext`'s.

Since 1.3.10 the call is decided inside that context, as `@Airlock` decides one: its
identity, metadata and run state (the halt latch, loops, data-flow taint, reauth counts,
`authorize_once` grants, delegation chain) apply, and so do the declarations on the tool's
own function (`@requires`, `@source` / `@sink`, `@lease_scoped`, `@reversibility`,
`@argument_roles`). A context that names another agent lends only its metadata and
delegation ceiling. A tool whose declarations cannot be read is refused, with an audit
record.

## Approvals

An escalation (`SecurityPolicy(escalate_tools={...})`) needs an approver: with the
policy's own `approver`, Airlock asks it; without one, the call is refused and audited as
a refusal.

## Audit

The audit log goes where `AirlockConfig.audit_log_path` says, one record per decision. A
refusal the decision never saw (a call that could not be read, a `ctx` that is not a
`Context`, a result withheld after the tool ran) gets a record of its own.

## Decorating a function instead

`@Airlock` under `FunctionTool.from_defaults(fn=...)` still works for one function
([example](https://github.com/sattyamjjain/agent-airlock/blob/main/examples/llamaindex_integration.py)),
but its refusal reaches the LLM as an ordinary result, not `is_error`.

Sources: LlamaIndex's [tools guide](https://developers.llamaindex.ai/python/framework/module_guides/deploying/agents/tools/),
its [agent state guide](https://developers.llamaindex.ai/python/framework/understanding/agent/state/)
on `Context` parameters, and the llama-index-core 0.14.26 source
(`tools/function_tool.py`, `tools/types.py`, `tools/calling.py`,
`agent/workflow/base_agent.py`, `agent/workflow/codeact_agent.py`).
