# DSPy

`agent_airlock.integrations.dspy.AirlockDSPyTools` guards DSPy tools (0.18.0). It returns a
guarded copy of each tool for `dspy.ReAct`, or for `ToolCalls.execute` with native function
calling, and every call is decided before the tool runs.

## Install

```bash
pip install "agent-airlock[dspy]"
```

Verified on dspy 3.5.0 and 3.5.1 by real `ReAct` runs in CI (`tests/integrations/real_sdk/test_dspy.py`);
another version gets a one-time `UserWarning`.

## Quickstart

```python
import dspy

from agent_airlock import AirlockConfig, FilesystemPolicy, SecurityPolicy
from agent_airlock.integrations.dspy import AirlockDSPyTools


def read_file(path: str) -> str:
    """Read a file."""
    with open(path) as handle:
        return handle.read()


airlock = AirlockDSPyTools(
    SecurityPolicy(allowed_tools=["read_file"], default_deny=True),
    config=AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=["./workspace"])),
)
react = dspy.ReAct("question -> answer", tools=airlock.wrap_tools([read_file]))
```

`wrap` and `wrap_tools` take a `dspy.Tool` (one `Tool.from_mcp_tool` builds included) or
a plain function, which becomes `dspy.Tool(fn)` first. A
guarded tool is a `dspy.Tool` with the original's name, description and argument schemas,
so the LM sees the same tool. The original is left as it was.

## What happens to a call

| Step | What the guarded tool does |
|---|---|
| Before the tool | Decides the call against the tool's JSON Schema: its `args` as the properties, and as required the arguments with no default that the function requires (closed unless the function takes `**kwargs`). The arguments are the LM's, as it sent them, before DSPy's own validation. A key the schema does not name is a ghost argument (stripped by default, refused under `UnknownArgsMode.BLOCK`); a value of the wrong type is refused. |
| A refusal | The tool does not run, and the guarded tool raises `DSPyToolRefused`. `ReAct` turns what a tool raises into `Execution error in <tool>: ...`, the refusal's error and fix hints with a short traceback summary, marked `is_error`, and the LM reads it as the observation. |
| An allowed call | Runs through the original tool with the arguments the gates passed on (a masked secret, a resolved path), so DSPy's own validation and callbacks still run. |
| After the tool | Masks the result as `@Airlock` masks one, when the config sanitises output. A result that cannot be masked is returned as it is and what was found in it is logged, or the call is refused under `withhold_unmaskable_output`. |

`acall` (used by `ReAct.acall`) decides in a worker thread, so an approver never blocks the
event loop. The guarded tool's `func` is guarded too, since `ToolCalls.execute(functions=[...])`
calls `tool.func` directly; called with positional arguments it names them by the
function's signature, and refuses a call it cannot name.

A tool built from an MCP schema takes `**kwargs`, and DSPy keeps that schema's `required`
list only in each argument's description. Airlock therefore requires none of its
arguments; the MCP server checks what it requires.

## Not a callback

DSPy's callbacks (`BaseCallback.on_tool_start`) see every tool call, but they cannot stop
one: DSPy logs what a callback raises and runs the tool anyway (`with_callbacks` in
`dspy/utils/callback.py`, DSPy 3.5.0). Guard the tools instead.

## Identity and session

Pass `agent_id=` (and `agent_roles=`), or set an `AirlockContext` around the run; a policy
with `require_agent_id=True` refuses a call with neither. DSPy has no session of its own,
so the call's session is the `AirlockContext`'s.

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
refusal the decision never saw (a call that could not be read, a result withheld after the
tool ran) gets a record of its own.

Sources: DSPy's [ReAct and tools guide](https://dspy.ai/current/getting-started/react-and-tools/)
and the DSPy 3.5.0 source (`dspy/adapters/types/tool.py`, `dspy/predict/react.py`,
`dspy/utils/callback.py`).
