"""Natural-language policy authoring (v0.5.9+). EXPERIMENTAL.

The compiler turns plain English ("block any MCP server bound to
0.0.0.0 without auth") into a typed :class:`PolicyChain` and the
matching YAML. The explainer reverses it.

**Experimental (0.18.0).** Nothing in agent-airlock loads or enforces a
:class:`PolicyChain`: a compiled chain is a draft to read, not a policy.
Four of its six conditions (``bind_address_public``,
``missing_auth_header``, ``parallel_tool_calls_above``,
``model_id_prefix``) have no call-path gate to map to, so there is no
honest way to turn a chain into a policy file; write a policy file
(:mod:`agent_airlock.policy_file`, ``airlock policy check``) to enforce a
policy. Constructing :class:`PolicyCompiler` issues a ``FutureWarning``,
and this API may change or be removed in a later minor release, no
earlier than ``RELEASES.md`` allows.

The compiler is **deterministic**:

* The prompt template is hash-pinned (:data:`PROMPT_HASH`) so silent
  upstream LLM drift surfaces as a CI diff, not a behaviour change.
* Compiled outputs are cached by ``(prompt_hash, request_hash)`` so
  re-running the same English text never burns LLM tokens twice.
* The LLM backend is a ``Protocol`` — tests inject a deterministic
  stub. Real backends (OpenAI / Anthropic / DeepSeek / local) are
  optional. None ship with the runtime; users wire them via
  ``register_llm_backend()``.
"""

from __future__ import annotations

from .cache import CompileCache
from .compiler import (
    EXPERIMENTAL_NOTE,
    CompiledPolicy,
    PolicyChain,
    PolicyCompiler,
    PolicyRule,
    register_llm_backend,
)
from .explainer import explain_preset
from .prompt import PROMPT_HASH, compile_prompt_template

__all__ = [
    "EXPERIMENTAL_NOTE",
    "CompileCache",
    "CompiledPolicy",
    "PROMPT_HASH",
    "PolicyChain",
    "PolicyCompiler",
    "PolicyRule",
    "compile_prompt_template",
    "explain_preset",
    "register_llm_backend",
]
