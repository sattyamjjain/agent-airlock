# Agent-Airlock Integration Examples

This directory contains comprehensive examples showing how to integrate Agent-Airlock with all major AI agent frameworks in 2026.

## Quick Start

```bash
# Install Agent-Airlock with your preferred framework
pip install agent-airlock[mcp]           # FastMCP integration
pip install agent-airlock langchain      # LangChain integration
pip install agent-airlock crewai         # CrewAI integration
pip install agent-airlock openai-agents  # OpenAI Agents SDK
pip install agent-airlock pydantic-ai    # PydanticAI
pip install agent-airlock llama-index    # LlamaIndex
pip install agent-airlock smolagents     # Hugging Face smolagents
pip install agent-airlock anthropic      # Anthropic Claude
pip install "agent-airlock[semantic-kernel]"  # Semantic Kernel

# For sandbox execution
pip install agent-airlock[sandbox]       # E2B integration
```

## The Golden Rule

> **Always put `@Airlock` closest to the function definition.**

```python
# ✅ CORRECT
@framework_decorator
@Airlock()
def my_tool(x: int) -> str:
    return str(x)

# ❌ WRONG
@Airlock()
@framework_decorator
def my_tool(x: int) -> str:
    return str(x)
```

Agent-Airlock preserves `__signature__` and `__annotations__` so frameworks can introspect the function correctly.

## Example Files

### Core Examples

| File | Description |
|------|-------------|
| [`basic_usage.py`](basic_usage.py) | Core features: validation, ghost args, strict mode |
| [`policy_example.py`](policy_example.py) | Security policies, rate limits, RBAC |
| [`shadow_mode.py`](shadow_mode.py) | Try an allowlist policy in shadow mode, then compare it with enforcement and the audit summary |
| [`e2b_sandbox.py`](e2b_sandbox.py) | E2B Firecracker sandbox execution |
| [`async_tools.py`](async_tools.py) | Async function support with Airlock |
| [`streaming.py`](streaming.py) | Generator/streaming support with per-chunk sanitization |
| [`conversation_tracking.py`](conversation_tracking.py) | Multi-agent conversation validation |
| [`workspace_pii.py`](workspace_pii.py) | Workspace-specific PII masking |
| [`error_hooks.py`](error_hooks.py) | Error recovery hooks (on_validation_error, on_blocked, on_rate_limit) |
| [`webhook_approver.py`](webhook_approver.py) | An approver for `SecurityPolicy(approver=...)` that asks a person through an HTTPS webhook (HMAC-SHA256 both ways, poll on 202), with a loopback approval service; Airlock ships no approval channel, so this is yours to adapt (`--auto grant` / `--auto deny` for CI) |
| [`hr_dismissal_escalation.py`](hr_dismissal_escalation.py) | Dismissal and discipline run only after a person approves that exact call, once (approval ledger; EU Quality Jobs Act proposal, not yet law) |
| [`agt_policy_backend.py`](agt_policy_backend.py) | Airlock's argument contract as a policy backend inside Microsoft's Agent Governance Toolkit (`PolicyEvaluator.add_backend`). An example, not a shipped adapter; it needs the toolkit's pinned environment (`benchmarks/vs_agt/requirements-agt.txt`) |
| [`capability_union_boundary.py`](capability_union_boundary.py) | Two individually approved leases, one to read files and one to reach the network, each fine alone: the second is denied because of the combination |
| [`escalation_threshold.py`](escalation_threshold.py) | Transfers under $500 proceed; over $500 ask a human |
| [`handle_capability.py`](handle_capability.py) | A handle passed as an argument is a bearer capability, so check who issued it, its scope and its expiry |
| [`model_tier_budget.py`](model_tier_budget.py) | Per-model-tier cost budget: a worst-case estimate is checked against the tier's cap before the tool runs |

### MCP Integration

| File | Description |
|------|-------------|
| [`fastmcp_integration.py`](fastmcp_integration.py) | FastMCP server with all security features |
| [`airlock_run/`](airlock_run/) | `airlock run` in front of a FastMCP stdio server: a policy file, a client, one call refused |

### Coding-agent hooks

| File | Description |
|------|-------------|
| [`coding-agent-policies/`](coding-agent-policies/) | Five policy files for `airlock hook --host claude-code`, one per role (discovery, validation, patching, reporting, a CI review of an untrusted pull request), each commented with what it enforces and what it does not ([guide](../docs/guide/coding-agent-policies.md)) |

### Framework Integrations

| File | Framework | Key Features |
|------|-----------|--------------|
| [`google_adk_integration.py`](google_adk_integration.py) | Google ADK | `wrap_agent`, deny-by-default policy (no API key), refused call |
| [`langchain_integration.py`](langchain_integration.py) | LangChain | @tool decorator, create_agent, Pydantic schemas |
| [`langgraph_integration.py`](langgraph_integration.py) | LangGraph | StateGraph, ToolNode, multi-agent routing |
| [`crewai_integration.py`](crewai_integration.py) | CrewAI | Multi-agent crews, role-based access |
| [`openai_agents_sdk_integration.py`](openai_agents_sdk_integration.py) | OpenAI Agents SDK | @function_tool, handoffs, manager pattern |
| [`pydanticai_integration.py`](pydanticai_integration.py) | PydanticAI | @agent.tool, dependencies, structured outputs |
| [`llamaindex_integration.py`](llamaindex_integration.py) | LlamaIndex | FunctionTool, ReActAgent, QueryEngineTool |
| [`smolagents_integration.py`](smolagents_integration.py) | smolagents | CodeAgent, @tool decorator, E2B native |
| [`anthropic_integration.py`](anthropic_integration.py) | Anthropic Claude | Tool schemas, programmatic tool calling |
| [`anthropic_tool_registry.py`](anthropic_tool_registry.py) | Anthropic Messages API | `ToolRegistry` on hand-written `tool_use` blocks, no API key: masked output, refused tool, mistyped argument |
| [`strands_agents_integration.py`](strands_agents_integration.py) | AWS Strands Agents | AirlockStrandsHooks, @tool, BeforeToolCallEvent / AfterToolCallEvent |
| [`semantic_kernel_integration.py`](semantic_kernel_integration.py) | Semantic Kernel | `AirlockKernelFilter`, scripted model (no API key), refused call |
| [`haystack_integration.py`](haystack_integration.py) | Haystack | `AirlockToolHooks`, `MockChatGenerator` (no API key), refused call |
| [`dspy_integration.py`](dspy_integration.py) | DSPy | `AirlockDSPyTools`, `DummyLM` (no API key), refused call |
| [`agno_integration.py`](agno_integration.py) | Agno | `AirlockAgnoHook`, `ScriptedModel` (no API key), refused call |
| [`microsoft_agent_framework_integration.py`](microsoft_agent_framework_integration.py) | Microsoft Agent Framework | `AirlockFunctionMiddleware`, scripted client (no API key), refused call |
| [`claude_agent_sdk_integration.py`](claude_agent_sdk_integration.py) | Claude Agent SDK | `wrap_tools`, `create_sdk_mcp_server` (no API key), PII masking, refused calls |
| [`litellm_guardrail_integration.py`](litellm_guardrail_integration.py) | LiteLLM Proxy | `AirlockGuardrail`, `pre_mcp_call` (no API key), ghost-arg stripping, refused calls |

## Common Patterns

### 1. Basic Validation

```python
from agent_airlock import Airlock, AirlockConfig, UnknownArgsMode

config = AirlockConfig(unknown_args=UnknownArgsMode.BLOCK)

@Airlock(config=config)
def my_tool(x: int, y: str) -> str:
    return f"{x}: {y}"
```

### 2. Read-Only Policy

```python
from agent_airlock import Airlock, READ_ONLY_POLICY

@Airlock(policy=READ_ONLY_POLICY)
def get_data(id: str) -> dict:
    return {"id": id, "data": "..."}
```

### 3. Rate Limiting

```python
from agent_airlock import Airlock, SecurityPolicy

API_POLICY = SecurityPolicy(
    allowed_tools=["*"],
    rate_limits={"*": "30/minute"}
)

@Airlock(policy=API_POLICY)
def call_api(endpoint: str) -> str:
    return f"Response from {endpoint}"
```

### 4. PII Masking

```python
config = AirlockConfig(mask_pii=True, mask_secrets=True)

@Airlock(config=config)
def get_user(id: str) -> str:
    # Email, phone, SSN will be masked
    return "Name: John, Email: john@example.com"
```

### 5. Sandboxed Execution

```python
@Airlock(sandbox=True, sandbox_required=True)
def execute_code(code: str) -> str:
    # ONLY runs in E2B sandbox
    # sandbox_required=True prevents local fallback
    exec(code)
    return "done"
```

## Running Examples

Each example file can be run directly:

```bash
# Basic usage demo
python examples/basic_usage.py

# LangChain integration
python examples/langchain_integration.py

# FastMCP server (starts MCP server)
python examples/fastmcp_integration.py
```

## Security Features by Example

| Feature | Basic | Policy | Sandbox | FastMCP | All Others |
|---------|-------|--------|---------|---------|------------|
| Ghost arg stripping | ✅ | ✅ | ✅ | ✅ | ✅ |
| Strict type validation | ✅ | ✅ | ✅ | ✅ | ✅ |
| Self-healing errors | ✅ | ✅ | ✅ | ✅ | ✅ |
| Read-only policy | | ✅ | | ✅ | ✅ |
| Rate limiting | | ✅ | | ✅ | ✅ |
| Time restrictions | | ✅ | | ✅ | ✅ |
| Role-based access | | ✅ | | ✅ | ✅ |
| PII masking | ✅ | ✅ | ✅ | ✅ | ✅ |
| Secret masking | ✅ | ✅ | ✅ | ✅ | ✅ |
| E2B sandbox | | | ✅ | ✅ | ✅ |
| sandbox_required | | | ✅ | ✅ | ✅ |

## Framework Compatibility Matrix

| Framework | Version | Status | Notes |
|-----------|---------|--------|-------|
| FastMCP | 2.x | ✅ Full | Use `@secure_tool` for convenience |
| LangChain | 0.3+ | ✅ Full | Use `@tool` then `@Airlock` |
| LangGraph | 1.x | ✅ Full | Works with ToolNode |
| CrewAI | 0.50+ | ✅ Full | Use `@tool()` then `@Airlock` |
| OpenAI Agents SDK | 0.7+ | ✅ Full | Use `@function_tool` then `@Airlock` |
| PydanticAI | 0.3+ | ✅ Full | Use `@agent.tool_plain` then `@Airlock` |
| LlamaIndex | 0.11+ | ✅ Full | Works with FunctionTool.from_defaults |
| smolagents | 1.x | ✅ Full | Use `@tool` then `@Airlock` |
| Anthropic | 0.40+ | ✅ Full | Define function, create schema |

## Need Help?

- 📖 [Full Documentation](https://github.com/sattyamjjain/agent-airlock#readme)
- 🔒 [Security Guide](../docs/SECURITY.md)
- 🤝 [Compatibility Guide](../docs/COMPATIBILITY.md)
- 🐛 [Report Issues](https://github.com/sattyamjjain/agent-airlock/issues)
