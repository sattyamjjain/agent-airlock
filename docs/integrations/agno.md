# agno

`agent_airlock.integrations.agno.AirlockAgnoHook` is an agno tool hook (0.18.0). agno runs
an agent's or a team's `tool_hooks` around every tool call it makes, so the hook decides
each call before it runs: the agent's `@tool` functions and a `Toolkit`'s methods alike.
An MCP toolkit is a `Toolkit` too, and a `Team` takes `tool_hooks` as an agent does,
though no test here runs either. The hook wraps no tool.

## Install

```bash
pip install "agent-airlock[agno]"
```

Verified on agno 3.3.1 and 3.3.6 by real agent runs in CI (`tests/integrations/real_sdk/test_agno.py`);
another version gets a one-time `UserWarning`.

## Quickstart

```python
from agno.agent import Agent
from agno.tools import tool

from agent_airlock import AirlockConfig, FilesystemPolicy, SecurityPolicy
from agent_airlock.integrations.agno import AirlockAgnoHook


@tool
def read_file(path: str) -> str:
    """Read a file."""
    with open(path) as handle:
        return handle.read()


airlock = AirlockAgnoHook(
    SecurityPolicy(allowed_tools=["read_file"], default_deny=True),
    config=AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=["./workspace"])),
)
agent = Agent(tools=[read_file], tool_hooks=[airlock])  # first in tool_hooks
```

## What happens to a call

| Step | What the hook does |
|---|---|
| Before the tool | Decides the call against the tool's JSON Schema, the one agno shows the model: the policy and every gate, as under `@Airlock`. A key the schema does not name is a ghost argument (stripped by default, refused under `UnknownArgsMode.BLOCK`); a value of the wrong type is refused, where agno's own check would coerce `"2"` to `2`. |
| A refusal | The hook raises `AgnoToolRefused` and the tool does not run. agno turns what a hook raises into the call's error, so the model reads the refusal's error and fix hints as the tool result, marked `tool_call_error`. |
| A changed call | When the gates change the arguments (a ghost argument stripped, a secret masked, a path resolved), the hook applies the change to the call in place. |
| After the tool | Masks the result as `@Airlock` masks one, when the config sanitises output: a string or container, a `ToolResult`'s `content` and `metadata`, and each item a generator tool yields. Anything else is returned as it is and what was found in it is logged, or the call is refused under `withhold_unmaskable_output`. |

In an async run (`agent.arun`) the decision runs in a worker thread, so an approver never
blocks the event loop. The hook is a plain function to agno, which drops an `async` hook
from a synchronous run; it returns a coroutine when the run is asynchronous.

## Put it first in `tool_hooks`

agno runs `tool_hooks` outside in, the first hook outermost, and it runs the tool with the
call's own arguments whatever a hook passes on to the next one
(`FunctionCall._build_nested_execution_chain`, agno 3.3.1). Only the first hook holds the
dict agno runs the tool with, so only the first hook can change a call. When Airlock's
gates admit a call with changed arguments and the hook is not first in its agent's (or
team's) `tool_hooks`, the call is refused, naming the arguments, rather than run with
arguments Airlock did not admit.

## Where the schema comes from

agno hands a tool hook the tool's name and arguments, not the tool. The hook finds the tool
where agno does: in the tools the agent or team resolved for the run (`run_context.tools`,
else its `tools` list) and the run's `client_tools`, and reads its schema through agno's
own `Function` processing. A tool it cannot find there is refused. That includes agno's
built-in agent tools, which agno adds when a run starts (knowledge search, chat history,
memory and session-state updates, skills): with this hook, those calls are refused.

## Identity and session

Pass `agent_id=` (and `agent_roles=`), or set an `AirlockContext` around the run; a policy
with `require_agent_id=True` refuses a call with neither. The call's session is the agno
session's (`run_context.session_id`), else the `AirlockContext`'s. agno does not pass a
hook the call's id, so a policy that needs a `tool_call_id` (an at-most-once effect guard)
refuses these calls.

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

## Decorating a function instead

`@Airlock` on the function also works, below agno's `@tool`, and runs every `@Airlock`
check on that one function:

```python
@tool
@Airlock(policy=policy)
def delete_records(table: str) -> str:
    return f"deleted {table}"
```

A refusal then comes back as the tool's result, a dict with `success: False`,
`block_reason` and `fix_hints`, rather than as the call's error.

## Not a `pre_hook`

agno runs a tool's `pre_hook` before the tool and catches what it raises. It re-raises
only its own `AgentRunException` (`StopAgentRun`, `RetryAgentRun`) and
`RunCancelledException`; anything else, a `PermissionError` included, is logged as `Error in
pre-hook callback` and the tool runs anyway (`FunctionCall._handle_pre_hook` in agno 3.3.1;
agno-agi/agno#11404, open). A permission check there does not stop the call.

## Audit

The audit log goes where `AirlockConfig.audit_log_path` says, one record per decision. A
refusal the decision never saw (a tool the hook could not find, a changed call it could
not apply, a result withheld after the tool ran) gets a record of its own.

Sources: agno's [tool hooks page](https://docs.agno.com/tools/hooks) and the agno 3.3.1
source (`agno/tools/function.py`, `agno/agent/_tools.py`, `agno/models/base.py`).
