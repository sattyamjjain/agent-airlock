# Framework quickstarts

Three common setups, each the smallest working version. Every one routes the call through
the same `@Airlock` pipeline; [framework integrations](../COMPATIBILITY.md) lists the rest.

## LangChain

`secure_tool` goes under LangChain's `@tool`, so the tool LangChain builds calls the
guarded function:

```python
from langchain_core.tools import tool

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.langchain import secure_tool

policy = SecurityPolicy(allowed_tools=["search_docs"], default_deny=True)


@tool
@secure_tool(policy=policy)
def search_docs(query: str, limit: int = 5) -> str:
    """Search the documentation."""
    return f"{limit} results for {query}"
```

A refused call returns Airlock's refusal (`success: false`, `block_reason`, `fix_hints`)
as the tool's result, which the model reads and can correct.

## Anthropic Messages API

`ToolRegistry` builds the tools' JSON Schemas from their type hints (what the model is
shown is what Airlock enforces) and turns the response's `tool_use` blocks into the
`tool_result` blocks of the next request:

```python
import anthropic

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.anthropic import ToolRegistry, process_message_tools

registry = ToolRegistry(policy=SecurityPolicy(allowed_tools=["get_weather"], default_deny=True))


@registry.tool
def get_weather(city: str) -> str:
    """Get the weather for a city."""
    return f"Sunny in {city}"


client = anthropic.Anthropic()
messages = [{"role": "user", "content": "Weather in Pune?"}]
response = client.messages.create(
    model="claude-sonnet-5-5",
    max_tokens=1024,
    tools=registry.get_tool_definitions(),
    messages=messages,
)
results = process_message_tools(response, registry)
# Send back: messages + [{"role": "assistant", "content": response.content},
#                        {"role": "user", "content": results}]
```

A refusal comes back as a `tool_result` with `is_error: true` and the fix hints as text.

## smolagents

`@Airlock` sits closest to the function, under smolagents' `@tool`:

```python
from smolagents import tool

from agent_airlock import Airlock, SecurityPolicy

policy = SecurityPolicy(allowed_tools=["read_report"], default_deny=True)


@tool
@Airlock(policy=policy)
def read_report(name: str) -> str:
    """Read a report.

    Args:
        name: The report's name.
    """
    return f"contents of {name}"
```

For a whole agent, `agent_airlock.integrations.smolagents_wrapper.wrap_agent` runs a bundle
of guards on every tool the agent holds.
