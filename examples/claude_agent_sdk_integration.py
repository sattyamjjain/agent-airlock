"""Claude Agent SDK integration example for Agent-Airlock.

This example demonstrates how to integrate Agent-Airlock with Anthropic's
Claude Agent SDK. It shows:

1. Defining tools with the claude-agent-sdk ``tool`` decorator
2. Wrapping them with ``wrap_tools`` for Airlock security
3. Serving tools from an in-process SDK MCP server
4. Validated tool calls that succeed
5. Calls that Airlock refuses (ghost arguments, wrong types)

Requirements:
    pip install agent-airlock[claude-agent]

References:
    - Claude Agent SDK: https://docs.claude.com/en/agents-and-tools/agent-skills
    - GitHub: https://github.com/anthropics/claude-agent-sdk-python
"""

from __future__ import annotations

import asyncio
from typing import Any

from agent_airlock import (
    AirlockConfig,
    SecurityPolicy,
)
from agent_airlock.integrations.anthropic_claude_agent_sdk import wrap_tools

# Check if Claude Agent SDK is available
try:
    import claude_agent_sdk as sdk
except ImportError:
    print("Claude Agent SDK is required for this example.")
    print("Install with: pip install agent-airlock[claude-agent]")
    raise SystemExit(1) from None


# =============================================================================
# CONFIGURATION
# =============================================================================

config = AirlockConfig(
    strict_mode=True,
    mask_pii=True,
    mask_secrets=True,
)


# =============================================================================
# TOOL DEFINITIONS (using claude-agent-sdk ``tool`` decorator)
# =============================================================================

# Tool 1: A simple search tool - will work correctly with Airlock
@sdk.tool("search", "Search for information", {"query": str})
async def search_tool(args: dict) -> dict:
    """Search for information query.

    Args:
        args: Dict with 'query' key
    """
    query = args.get("query", "")
    return {
        "content": [
            {"type": "text", "text": f"Search results for '{query}': found 5 items"}
        ]
    }


# Tool 2: A code execution tool - will be refused by Airlock due to type mismatch
@sdk.tool(
    "code_exec",
    "Execute code snippet",
    {"code": str, "timeout": int},
)
async def code_exec_tool(args: dict) -> dict:
    """Execute a code snippet.

    Args:
        args: Dict with 'code' and 'timeout' keys
    """
    code = args.get("code", "")
    timeout = args.get("timeout", 30)
    return {
        "content": [
            {"type": "text", "text": f"Executed: {code[:50]}..."}
        ]
    }


# Tool 3: A tool with a ghost argument (extra key not in schema)
@sdk.tool(
    "ghost_tool",
    "A tool with a ghost argument",
    {"name": str},
)
async def ghost_tool_handler(args: dict) -> dict:
    """A tool that accepts a 'name' argument.

    Args:
        args: Dict with 'name' key
    """
    name = args.get("name", "")
    return {
        "content": [
            {"type": "text", "text": f"Hello, {name}!"}
        ]
    }


# =============================================================================
# ASYNC HELPER TO RUN TOOLS
# =============================================================================

async def run_tool(handler: Any, args: dict[str, Any]) -> Any:
    """Run a wrapped tool handler and return the result.

    Args:
        handler: The wrapped tool handler (async callable)
        args: Dict of arguments to pass

    Returns:
        The tool's result dict
    """
    return await handler(args)


# =============================================================================
# WRAP TOOLS WITH AIRLOCK
# =============================================================================

policy = SecurityPolicy(allowed_tools=["*", "search", "ghost_tool"])

wrapped_tools = wrap_tools(
    [search_tool, code_exec_tool, ghost_tool_handler],
    policy=policy,
)

print("Wrapped tools successfully:")
for tool in wrapped_tools:
    print(f"  - {tool.name}: handler accepts dict args")


# =============================================================================
# DEMONSTRATION: Successful call
# =============================================================================

print("\n" + "=" * 60)
print("DEMONSTRATION: Successful tool call")
print("=" * 60)

# Run search_tool with valid input (matches input_schema as a dict)
result = asyncio.run(run_tool(wrapped_tools[0].handler, {"query": "Python security"}))
print("\nTool: search_tool")
print("Input: {'query': 'Python security'}")
print(f"Output: {result}")


# =============================================================================
# DEMONSTRATION: Airlock refusal (ghost argument)
# =============================================================================

print("\n" + "=" * 60)
print("DEMONSTRATION: Airlock refusal (ghost argument)")
print("=" * 60)

# Run ghost_tool_handler with an extra key not in input_schema {"name": str}
# The extra "category" key is a ghost argument - Airlock should strip it
# and the handler should be called with just {"name": "Alice"}
result = asyncio.run(run_tool(wrapped_tools[2].handler, {"name": "Alice", "category": "extra_key_ignored"}))
print("\nTool: ghost_tool_handler")
print("Input: {'name': 'Alice', 'category': 'extra_key_ignored'}")
print(f"Output: {result}")
if isinstance(result, dict) and result.get("is_error"):
    print(f"\n  Refusal block_reason: {result.get('block_reason', 'N/A')}")
    print(f"  Fix hints: {result.get('fix_hints', [])}")
    print(f"  Model sees is_error: {result.get('is_error')}")


# =============================================================================
# DEMONSTRATION: Wrong type validation
# =============================================================================

print("\n" + "=" * 60)
print("DEMONSTRATION: Type validation refusal")
print("=" * 60)

# Run code_exec_tool with wrong type for timeout (should be int, not str)
result = asyncio.run(run_tool(wrapped_tools[1].handler, {"code": "print('hello')", "timeout": "not_a_number"}))
print("\nTool: code_exec_tool")
print("Input: {'code': 'print(\\'hello\\')', 'timeout': 'not_a_number'}")
print(f"Output: {result}")
if isinstance(result, dict) and result.get("is_error"):
    print(f"\n  Refusal block_reason: {result.get('block_reason', 'N/A')}")
    print(f"  Fix hints: {result.get('fix_hints', [])}")


# =============================================================================
# SUMMARY
# =============================================================================

print("\n" + "=" * 60)
print("EXAMPLE SUMMARY")
print("=" * 60)
print("""
This example demonstrates the Claude Agent SDK integration with Agent-Airlock:

1. Tools are defined using ``claude_agent_sdk.tool()`` decorator
2. ``wrap_tools()`` fronts each handler with a proxy that:
   - Derives keyword parameters from ``input_schema``
   - Strips ghost arguments (keys not in schema)
   - Validates argument types strictly
   - Applies SecurityPolicy before the handler runs
   - Masks output for PII and secrets
3. A refusal reaches the model as an error result (is_error: True)
   with Airlock's error message and fix hints

Key patterns:
- ✅ Valid call: all schema keys present, types match → success
- ✅ Ghost argument: extra key stripped before handler runs → handler called with valid args
- ❌ Wrong type: argument type mismatch → refusal with fix hints
- ❌ Unknown key: key not in schema → ghost argument handling
""")


# =============================================================================
# MAIN
# =============================================================================

async def main() -> None:
    print("=" * 60)
    print("Agent-Airlock + Claude Agent SDK Integration")
    print("=" * 60)
    print()
    print("This example requires the claude-agent-sdk extra:")
    print("  pip install agent-airlock[claude-agent]")
    print()
    print("Running example...")


if __name__ == "__main__":
    asyncio.run(main())
