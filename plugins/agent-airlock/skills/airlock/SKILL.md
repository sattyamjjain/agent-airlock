---
name: airlock
description: Guard AI agent tool calls with agent-airlock (Python). Use when writing or reviewing tools an LLM agent or MCP server can call, adding argument validation, allowlists, rate limits, human approval, path/URL/shell checks or output masking to them, or reading an AIRLOCK_BLOCK refusal and fixing the call.
---

# agent-airlock

agent-airlock is a Python library that checks every call an AI agent makes to a tool before
the tool runs: strict argument types, invented arguments, tool allowlists, rate limits,
human approval, path, URL and shell checks, secrets in arguments, and output masking after
the tool returns. It runs in-process, as a decorator.

This skill is written guidance. The examples need the library in the user's project. If it
is not there, say so and leave adding the dependency to the user; do not install it.

It is not a sandbox, a prompt-injection detector or a gateway. It limits what an agent
can do with a tool call; it cannot stop the agent from being persuaded to try.

## Wrap a tool

```python
from agent_airlock import Airlock


@Airlock()
def transfer_funds(amount: int, to: str) -> str:
    return f"Sent ${amount} to {to}"
```

With no arguments this already does three things: a wrong type (`amount="500"`) is
refused instead of coerced, an argument not in the signature is stripped, and secrets and
personal data in the result are masked. Every call is written to a JSON Lines audit log
(`airlock_audit.json` in the working directory unless `AIRLOCK_AUDIT_LOG_PATH` or
`AirlockConfig(audit_log_path=...)` says otherwise).

Type the signature precisely. The type hints are the contract: `int`, `Literal[...]`,
Pydantic models and `Annotated[...]` constraints are all enforced strictly.

## Add a policy

```python
from agent_airlock import Airlock, SecurityPolicy

policy = SecurityPolicy(
    allowed_tools=["read_*", "search"],
    denied_tools=["delete_*"],
    default_deny=True,
    rate_limits={"*": "100/minute"},
)


@Airlock(policy=policy)
def read_file(path: str) -> str:
    with open(path) as handle:
        return handle.read()
```

- Name the tools in `allowed_tools`. Since 0.20.0 an empty one refuses every tool
  (`default_deny=True` is the default); `["*"]` allows every tool not denied.
- `escalate_tools` plus an `approver` asks a human before a matching tool runs; the
  approval covers that call's exact arguments only.
- Value checks are opt-in policy fields: `shell_command_policy=ShellCommandPolicy(...)` for
  tools that run shell commands, `tool_arg_sink_guard=ToolArgSinkGuard(...)` for arguments
  that reach a shell or package installer on an MCP server, and `argument_secret_guard` for
  secrets in arguments.
- Path and URL checks live on the config: `AirlockConfig(filesystem_policy=...)` and
  `AirlockConfig(endpoint_policies={...})`.

`agent_airlock.policy_presets.list_active()` lists the curated presets. A preset that
returns a `SecurityPolicy` (for example `owasp_mcp_top_10_2026_policy()`) is passed as
`policy=`; most others return a dict of guards you call yourself, so read the preset's
docstring before assuming it is enforced.

## MCP servers

```python
from fastmcp import FastMCP

from agent_airlock.mcp import secure_tool

mcp = FastMCP("files")


@secure_tool(mcp)
def read_file(path: str) -> str:
    with open(path) as handle:
        return handle.read()
```

This needs the library's `mcp` extra. `create_secure_mcp_server(name, default_policy=...,
pin_guard=...)` builds a server whose tools are all guarded and, with a pin guard, checks
its own tool definitions on every `tools/list` and `tools/call`.

## Agent frameworks

Adapters exist for LangChain and LangGraph, the OpenAI Agents SDK, the Anthropic Messages
API and the Claude Agent SDK, smolagents, the Gemini 3 and GPT-5.5 tool shapes, PydanticAI,
CrewAI, Google ADK, Strands Agents, Microsoft Agent Framework, Agno, DSPy, LlamaIndex,
Haystack, Semantic Kernel and FastMCP. Each checks the framework's tool calls on the
framework's own call path: some wrap the tools, others hook or filter every call. The
project's integration docs name the entry point of each.

## Read a refusal

A refused call returns a dict instead of raising:

```python
from agent_airlock import is_refusal, refusal_text

result = transfer_funds(amount="500", to="alice")
if is_refusal(result):
    print(result["block_reason"])  # for example "validation_error"
    print(refusal_text(result))  # the error plus the fix hints, for the model
```

- `error` starts with `AIRLOCK_BLOCK:` and says what was refused.
- `block_reason` names the check (`validation_error`, `ghost_arguments`,
  `policy_violation`, `rate_limit`, `path_violation`, `endpoint_blocked`,
  `escalation_required`, `tool_arg_sink`, `argument_secret`, and more).
- `fix_hints` tell the model how to call the tool correctly. Retry with the hints
  applied when the refusal is a mistake in the call; do not retry a policy refusal by
  rephrasing the same request.
- `retryable: false` means the same call will be refused again.

When a refusal blocks something the user really wants, change the policy deliberately
(and say so), never by loosening types or catching the refusal and calling the function
directly.

## Command line

The `airlock` command ships with the package:

| Command | Use |
| --- | --- |
| `airlock doctor` | Scan a codebase for unguarded tools and unsafe patterns |
| `airlock scan-tools` | Check MCP tool declarations (types, contracts, poisoning cues); SARIF output |
| `airlock explain` | Suggest least-privilege policy changes |
| `airlock policy coverage` | Find tools a policy admits only by a catch-all (`"*"`, or an empty allowlist under `default_deny=False`) |
| `airlock audit summarize` | Summarize an audit log for a periodic review |
| `airlock conformance export` | Export an evidence bundle (EU AI Act Art. 12, or `--profile aiuc-1`) |
| `airlock serve` | Decide tool calls for hooks, gateways and other languages (loopback or a Unix socket) |
| `airlock hook --host <agent>` | A coding agent's pre-tool-use hook (`claude-code`, `codex`, `copilot`, `cursor`, `gemini`, `amp`, `augment`, `devin`, `droid`, `kilo`, `kiro`, `opencode`), or Docker MCP Gateway's interceptor (`docker-mcp`) |
| `airlock check` | Decide one tool call: an `airlock.check/v1` request in, a verdict out |

`airlock --help` lists every command.

## Limits

- Prompt injection is not detected. Airlock bounds what an injected agent can do through
  the calls it guards.
- Only guarded calls are checked. A tool called without the decorator, or a file the agent
  writes that something else runs later, is outside it. The hook sees the calls its host
  shows it: not a hosted tool the host runs itself, and on hosts without a fail-closed
  setting, not a call made while the hook is failing.
- `@Airlock(sandbox=True)` dispatches to E2B; Airlock does not isolate processes itself.
