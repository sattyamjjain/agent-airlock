# LiteLLM Guardrail Example

This example demonstrates Agent-Airlock as a `pre_mcp_call` guardrail running inside the
LiteLLM proxy. It protects a small local FastMCP stdio server with a policy that only allows
the ``lookup`` tool.

## Requirements

```bash
pip install 'litellm[proxy]'
pip install -e ".[dev,mcp]"
```

## Start the FastMCP server

```bash
# From the examples/litellm_guardrail folder
python examples/litellm_guardrail/mcp_server.py
```

The server will start a stdio-based MCP server listening for ``tools/call`` requests.

## Start the LiteLLM proxy

```bash
# From the examples/litellm_guardrail folder
litellm --config config.yaml
```

The proxy reads ``config.yaml``, which registers the ``AirlockGuardrail`` in
``pre_mcp_call`` mode with the policy file ``policy.toml`` (only the ``lookup`` tool is
allowed; all other tools are refused by default).

## Run an allowed tool call

```bash
# From a fresh shell, from the examples/litellm_guardrail folder
python -c "
import asyncio
from litellm.proxy._types import UserAPIKeyAuth
from litellm.proxy.utils import ProxyLogging
from litellm.caching.caching import DualCache

proxy = ProxyLogging(user_api_key_cache=DualCache())
auth = UserAPIKeyAuth(user_id='u-1', team_id='t-1', api_key='hashed-key')

kwargs = {
    'name': 'lookup',
    'arguments': {'city': 'Pune', 'limit': 3},
    'server_name': 'example',
    'user_api_key_auth': auth,
    'user_api_key_user_id': 'u-1',
    'user_api_key_team_id': 't-1',
    'user_api_key_hash': 'hashed-key',
    'tool_description': 'Look up a city.',
    'tool_input_schema': {
        'type': 'object',
        'properties': {'city': {'type': 'string'}, 'limit': {'type': 'integer'}},
        'required': ['city'],
    },
}
request = proxy.create_mcp_request_object_from_kwargs(kwargs)
data = proxy.convert_mcp_to_llm_format(request, kwargs)
answer = asyncio.run(proxy.pre_call_hook(user_api_key_dict=auth, data=data, call_type='call_mcp_tool'))
sent = proxy.convert_mcp_hook_response_to_kwargs(answer, kwargs)
print('Allowed call result:', sent['arguments'])
"
```

Expected output: `Allowed call result: {'city': 'Pune', 'limit': '3'}`

## Run a refused tool call

```bash
# From a fresh shell, from the examples/litellm_guardrail folder
python -c "
import asyncio
from litellm.proxy._types import UserAPIKeyAuth
from litellm.proxy.utils import ProxyLogging
from litellm.caching.caching import DualCache

proxy = ProxyLogging(user_api_key_cache=DualCache())
auth = UserAPIKeyAuth(user_id='u-1', team_id='t-1', api_key='hashed-key')

kwargs = {
    'name': 'wipe',
    'arguments': {'city': 'x'},
    'server_name': 'example',
    'user_api_key_auth': auth,
    'user_api_key_user_id': 'u-1',
    'user_api_key_team_id': 't-1',
    'user_api_key_hash': 'hashed-key',
    'tool_description': 'Look up a city.',
    'tool_input_schema': {
        'type': 'object',
        'properties': {'city': {'type': 'string'}, 'limit': {'type': 'integer'}},
        'required': ['city'],
    },
}
request = proxy.create_mcp_request_object_from_kwargs(kwargs)
data = proxy.convert_mcp_to_llm_format(request, kwargs)
answer = asyncio.run(proxy.pre_call_hook(user_api_key_dict=auth, data=data, call_type='call_mcp_tool'))
" 2>&1 | head -5
```

Expected output: Exception containing ``AIRLOCK_BLOCK`` — the ``wipe`` tool is not in the
policy's ``allowed_tools`` list, so the guardrail refuses the call.

## How it works

1. The LiteLLM proxy starts with ``config.yaml``, which activates ``AirlockGuardrail``
   in ``pre_mcp_call`` mode.
2. Each ``tools/call`` request passes through the guardrail's ``async_pre_call_hook``.
3. The guardrail consults the ``DecisionEngine`` against ``policy.toml``.
4. Allowed calls (``lookup`` with valid arguments) pass through with modified or unchanged
   arguments.
5. Refused calls (any tool other than ``lookup\", or ``lookup`` with invalid arguments) raise
   ``GuardrailRaisedException``, which LiteLLM renders as an ``isError`` result.