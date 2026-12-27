"""LlamaIndex: every tool call checked before it runs (0.18.0).

``AirlockLlamaIndexTools(policy).wrap_tools(tools)`` returns guarded copies of LlamaIndex
tools for a ``FunctionAgent``, ``ReActAgent``, ``CodeActAgent`` or ``AgentWorkflow``, or
any code that calls a tool's ``call`` / ``acall``. It takes any ``BaseTool`` (a
``FunctionTool``, or another tool such as a ``QueryEngineTool``) or a plain function, which
becomes ``FunctionTool.from_defaults(fn)`` first.

* Before the call, :class:`~agent_airlock.doors.engine.DecisionEngine` decides it against
  the tool's own JSON Schema (``tool.metadata.get_parameters_dict()``, the schema the LLM
  is shown); a schema that cannot be read refuses the call. A key the schema does not name
  is a ghost argument. An async call is decided in a worker thread, so an approver the
  policy names never blocks the event loop.
* A refusal never runs the tool. ``call`` / ``acall`` return it in LlamaIndex's own error
  shape, ``ToolOutput(is_error=True)`` whose content is the refusal's error and fix hints:
  the agent workflows hand that content to the LLM as the tool result, as they do when a
  tool raises (``BaseWorkflowAgent._call_tool``, llama-index-core 0.14.26).
* Arguments the gates changed (a masked secret, a resolved path) are the ones the tool
  receives. An escalation with no approver is refused: give the policy an ``approver``.
* After the call, the ``ToolOutput`` is masked as ``@Airlock`` masks a tool's result,
  under the config's ``sanitize_output``: each text block's text and the ``raw_output``. A
  non-text block, or a ``raw_output`` that is an object (a ``Response`` from a query
  engine), is returned as it is and what was found in it is logged, or the result is
  withheld under ``withhold_unmaskable_output``.

A guarded ``FunctionTool`` is still a ``FunctionTool``, so a workflow still hands a tool
that takes a ``Context`` its ``ctx`` (the parameter is not part of the schema and is
checked to be a real ``Context``). Its ``fn``, ``async_fn`` and ``real_fn`` are guarded
too: ``CodeActAgent`` puts ``real_fn`` into the code the LLM writes, and there a refusal
raises :class:`LlamaIndexToolRefused`.

The call's session is that of the ``AirlockContext`` set around the run, and its identity
the adapter's ``agent_id``, else that context's. Sources: LlamaIndex's tools guide
(https://developers.llamaindex.ai/python/framework/module_guides/deploying/agents/tools/),
its agent state guide on ``Context`` parameters
(https://developers.llamaindex.ai/python/framework/understanding/agent/state/), and the
llama-index-core 0.14.26 source (``tools/function_tool.py``, ``tools/types.py``,
``agent/workflow/base_agent.py``, ``agent/workflow/codeact_agent.py``).

LlamaIndex is imported when the adapter is built, so this module imports without it.
"""

from __future__ import annotations

import functools
import inspect
import threading
import warnings
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .._log import structlog
from ..config import AirlockConfig
from ..doors.engine import PolicySource
from ..doors.schema import Verdict
from ..exceptions import AirlockError
from ._engine_hooks import ToolCallGate, message, tool_objects

logger = structlog.get_logger("agent-airlock.integrations.llamaindex")

__all__ = [
    "SUPPORTED_LLAMA_INDEX_VERSIONS",
    "AirlockLlamaIndexTools",
    "LlamaIndexMissingError",
    "LlamaIndexToolRefused",
]

SUPPORTED_LLAMA_INDEX_VERSIONS: tuple[str, ...] = ("0.14.26",)
"""llama-index-core versions this adapter has been verified against, by real agent runs
(``tests/integrations/real_sdk/test_llamaindex.py``). Another version warns once."""

_INSTALL_HINT = (
    'llama-index-core is not installed. Install the extra: pip install "agent-airlock[llama-index]"'
)


class LlamaIndexMissingError(AirlockError):
    """``AirlockLlamaIndexTools`` was built without llama-index-core installed."""


class LlamaIndexToolRefused(AirlockError):
    """A guarded tool's ``fn`` / ``async_fn`` / ``real_fn`` was refused.

    ``call`` and ``acall`` return a refusal as ``ToolOutput(is_error=True)``; a function
    has no such shape, so it raises this with the same text.
    """

    def __init__(self, tool: str, text: str) -> None:
        self.tool = tool
        self.text = text
        super().__init__(text)


_TYPES: dict[tuple[type, type], type] = {}
_TYPES_LOCK = threading.Lock()
_VERSION_WARNED = False


def _sdk() -> tuple[Any, Any, Any, Any, Callable[[Any], Any]]:
    """LlamaIndex's tool classes and its sync-to-async adapter.

    Raises:
        LlamaIndexMissingError: llama-index-core is not installed.
    """
    try:
        from llama_index.core.tools import FunctionTool, ToolOutput
        from llama_index.core.tools.types import AsyncBaseTool, adapt_to_async_tool
        from llama_index.core.workflow import Context
    except ImportError as exc:
        raise LlamaIndexMissingError(_INSTALL_HINT) from exc
    return FunctionTool, AsyncBaseTool, ToolOutput, Context, adapt_to_async_tool


def _check_version() -> None:
    global _VERSION_WARNED
    if _VERSION_WARNED:
        return
    from importlib.metadata import PackageNotFoundError, version

    try:
        installed = version("llama-index-core")
    except PackageNotFoundError:
        installed = "unknown"
    if installed not in SUPPORTED_LLAMA_INDEX_VERSIONS:
        _VERSION_WARNED = True
        warnings.warn(
            f"llama-index-core {installed} is outside SUPPORTED_LLAMA_INDEX_VERSIONS "
            f"{SUPPORTED_LLAMA_INDEX_VERSIONS}; the adapter uses LlamaIndex's public tool "
            "classes, but this version has not been verified",
            UserWarning,
            stacklevel=3,
        )


def _guarded_type(mixin: type, base: type) -> type:
    """``mixin`` on the installed LlamaIndex ``base``, built once per base."""
    with _TYPES_LOCK:
        built = _TYPES.get((mixin, base))
        if built is None:
            name = "Airlock" + base.__name__
            namespace = {"__module__": __name__, "__qualname__": name}
            built = _TYPES[(mixin, base)] = type(name, (mixin, base), namespace)
        return built


def _input_schema(tool: Any) -> Mapping[str, Any] | None:
    """The JSON Schema the LLM is shown for ``tool``; None when it cannot be read."""
    try:
        schema = tool.metadata.get_parameters_dict()
    except Exception as exc:  # noqa: BLE001 - an unreadable schema refuses the call
        logger.warning("llamaindex_schema_unreadable", error_type=type(exc).__name__)
        return None
    return schema if isinstance(schema, Mapping) else None


def _tool_name(tool: Any) -> str:
    try:
        return str(tool.metadata.get_name())
    except Exception:  # noqa: BLE001 - a nameless tool is still decided, as ""
        return ""


class AirlockLlamaIndexTools:
    """Guards LlamaIndex tools so every call is decided first (see the module docstring).

    Args:
        policy: A ``SecurityPolicy``, or a resolver such as ``PolicyFile``.
        config: The ``AirlockConfig`` the gates and the output masking run under; its
            audit log goes where it says, as under ``@Airlock``.
        agent_id: The caller's identity; left out, the ``AirlockContext`` around the run
            names it.
        agent_roles: The caller's roles, for a policy's role rules.
        strict_contracts: Refuse a tool whose schema uses a keyword Airlock cannot
            enforce (the default), rather than drop the keyword.

    Raises:
        LlamaIndexMissingError: llama-index-core is not installed.
    """

    def __init__(
        self,
        policy: PolicySource,
        *,
        config: AirlockConfig | None = None,
        agent_id: str | None = None,
        agent_roles: tuple[str, ...] = (),
        strict_contracts: bool = True,
    ) -> None:
        _sdk()
        _check_version()
        self._gate = ToolCallGate(
            policy,
            host="llama-index",
            config=config,
            agent_id=agent_id,
            agent_roles=agent_roles,
            strict_contracts=strict_contracts,
        )

    def wrap(self, tool: Any) -> Any:
        """A guarded copy of ``tool``; the original is left as it was.

        Args:
            tool: A LlamaIndex ``BaseTool``, or a function (made a ``FunctionTool`` first).

        Returns:
            A guarded ``FunctionTool`` for a ``FunctionTool`` or a function, else a guarded
            ``AsyncBaseTool``. A tool this adapter already guards is returned as it is.

        Raises:
            TypeError: ``tool`` is neither a ``BaseTool`` nor callable.
        """
        function_tool, async_base, _, _, _ = _sdk()
        from llama_index.core.tools.types import BaseTool

        if isinstance(tool, _GuardedTool) and tool._airlock_owner is self:
            return tool
        if not isinstance(tool, BaseTool):
            if not callable(tool):
                raise TypeError(f"not a LlamaIndex tool or a function: {type(tool).__name__}")
            tool = function_tool.from_defaults(fn=tool)
        if isinstance(tool, function_tool):
            built = _guarded_type(_GuardedFunctionTool, function_tool)
        else:
            built = _guarded_type(_GuardedTool, async_base)
        guarded: _GuardedTool = object.__new__(built)
        guarded._airlock_bind(tool, self)
        return guarded

    def wrap_tools(self, tools: Iterable[Any]) -> list[Any]:
        """:meth:`wrap` each of ``tools``, in order."""
        return [self.wrap(tool) for tool in tools]

    # -- the decision -------------------------------------------------------------------

    def _decide(
        self,
        name: str,
        schema: Mapping[str, Any] | None,
        arguments: Mapping[str, Any],
        tool: Any = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """``(arguments to run with, None)`` or ``(None, the refusal the LLM reads)``;
        ``tool`` is the inner tool, whose and whose function's declarations apply."""
        verdict = self._gate.check(
            name, schema, arguments, tags_from=tool_objects(tool, "_real_fn", "fn")
        )
        return self._admitted(name, verdict, arguments)

    async def _adecide(
        self,
        name: str,
        schema: Mapping[str, Any] | None,
        arguments: Mapping[str, Any],
        tool: Any = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """:meth:`_decide`, with the check in a worker thread."""
        verdict = await self._gate.acheck(
            name, schema, lambda: arguments, tags_from=tool_objects(tool, "_real_fn", "fn")
        )
        return self._admitted(name, verdict, arguments)

    @staticmethod
    def _admitted(
        name: str, verdict: Verdict, arguments: Mapping[str, Any]
    ) -> tuple[dict[str, Any] | None, str | None]:
        if verdict.decision != "allow":
            # No deferral is configured, so "ask" cannot come back; refused all the same.
            logger.info("llamaindex_call_refused", tool=name, decision=verdict.decision)
            return None, message(verdict)
        if verdict.updated_arguments is not None:
            return dict(verdict.updated_arguments), None
        return dict(arguments), None

    def _masked(self, output: Any, name: str) -> tuple[Any, str | None]:
        """``output`` masked, keeping its type; ``(None, refusal)`` when it is withheld."""
        _, _, tool_output, _, _ = _sdk()
        if not isinstance(output, tool_output):
            return self._gate.sanitized(output, name)
        blocks: list[Any] = []
        changed = False
        for block in output.blocks:
            masked, refusal = self._masked_block(block, name)
            if refusal is not None:
                return None, refusal
            changed = changed or masked is not block
            blocks.append(masked)
        raw, refusal = self._gate.sanitized(output.raw_output, name)
        if refusal is not None:
            return None, refusal
        if not changed and raw is output.raw_output:
            return output, None
        return output.model_copy(update={"blocks": blocks, "raw_output": raw}), None

    def _masked_block(self, block: Any, name: str) -> tuple[Any, str | None]:
        text = getattr(block, "text", None)
        if getattr(block, "block_type", None) != "text" or not isinstance(text, str):
            # Masking inside an image or a document would corrupt it: report, or withhold.
            return self._gate.sanitized(block, name)
        masked, refusal = self._gate.sanitized(text, name)
        if refusal is not None:
            return None, refusal
        if masked == text:
            return block, None
        return block.model_copy(update={"text": masked}), None

    def _refusal(self, name: str, text: str, raw_input: Mapping[str, Any]) -> Any:
        _, _, tool_output, _, _ = _sdk()
        return tool_output(
            content=text,
            tool_name=name,
            raw_input=dict(raw_input),
            raw_output=text,
            is_error=True,
        )


class _GuardedTool:
    """A guarded ``AsyncBaseTool`` around any LlamaIndex tool (built by ``wrap``)."""

    _airlock_inner: Any
    _airlock_owner: AirlockLlamaIndexTools

    def _airlock_bind(self, inner: Any, owner: AirlockLlamaIndexTools) -> None:
        self._airlock_inner = inner
        self._airlock_owner = owner

    @property
    def metadata(self) -> Any:
        return self._airlock_inner.metadata

    def __copy__(self) -> Any:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> Any:
        """The same tool, so every copy shares one decision state (rate limits, budgets)."""
        return self

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.call(*args, **kwargs)

    def call(self, *args: Any, **kwargs: Any) -> Any:
        """Decide the call, run the tool when allowed, and mask its output."""
        output, refusal, read = self._airlock_run(args, kwargs)
        name = _tool_name(self._airlock_inner)
        return output if refusal is None else self._airlock_owner._refusal(name, refusal, read)

    async def acall(self, *args: Any, **kwargs: Any) -> Any:
        """The async :meth:`call`; the decision runs in a worker thread."""
        output, refusal, read = await self._airlock_arun(args, kwargs)
        name = _tool_name(self._airlock_inner)
        return output if refusal is None else self._airlock_owner._refusal(name, refusal, read)

    # -- reading the call -------------------------------------------------------------

    def _airlock_read(
        self, args: tuple[Any, ...], kwargs: dict[str, Any], schema: Mapping[str, Any] | None
    ) -> tuple[dict[str, Any], str | None, str | None]:
        """``(the LLM's arguments, the one property a lone positional fills, refusal)``.

        LlamaIndex's ``call_tool`` passes a one-property tool its value positionally; that
        value is checked under the property's name. Any other positional call cannot be
        read, so it is refused.
        """
        if not args:
            return dict(kwargs), None, None
        properties = schema.get("properties") if schema is not None else None
        if len(args) == 1 and not kwargs and isinstance(properties, Mapping):
            if len(properties) == 1:
                (only,) = properties
                return {str(only): args[0]}, str(only), None
        name = _tool_name(self._airlock_inner)
        return dict(kwargs), None, f"AIRLOCK_BLOCK: the call to '{name}' could not be read"

    def _airlock_prepare(
        self, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[str, Mapping[str, Any] | None, dict[str, Any], Any, str | None]:
        name = _tool_name(self._airlock_inner)
        schema = _input_schema(self._airlock_inner)
        arguments, positional, refusal = self._airlock_read(args, kwargs, schema)
        if refusal is not None:
            self._airlock_unseen(name, refusal)
        return name, schema, arguments, positional, refusal

    def _airlock_unseen(self, name: str, refusal: str) -> None:
        """Audit a refusal the engine never saw: a call the adapter could not read."""
        self._airlock_owner._gate.record(
            name, blocked=True, reason=refusal, block_reason="policy_indeterminate",
            rule_id="adapter_error", session_id=None,
        )  # fmt: skip

    def _airlock_run(
        self, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[Any, str | None, dict[str, Any]]:
        owner = self._airlock_owner
        name, schema, arguments, positional, refusal = self._airlock_prepare(args, kwargs)
        if refusal is not None:
            return None, refusal, arguments
        admitted, refusal = owner._decide(name, schema, arguments, self._airlock_inner)
        if admitted is None:
            return None, refusal, arguments
        if positional is not None:
            output = self._airlock_inner(admitted[positional])
        else:
            output = self._airlock_inner(**admitted)
        masked, refusal = owner._masked(output, name)
        return masked, refusal, arguments

    async def _airlock_arun(
        self, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[Any, str | None, dict[str, Any]]:
        owner = self._airlock_owner
        name, schema, arguments, positional, refusal = self._airlock_prepare(args, kwargs)
        if refusal is not None:
            return None, refusal, arguments
        admitted, refusal = await owner._adecide(name, schema, arguments, self._airlock_inner)
        if admitted is None:
            return None, refusal, arguments
        inner = _sdk()[4](self._airlock_inner)
        if positional is not None:
            output = await inner.acall(admitted[positional])
        else:
            output = await inner.acall(**admitted)
        masked, refusal = owner._masked(output, name)
        return masked, refusal, arguments


class _GuardedFunctionTool(_GuardedTool):
    """A guarded ``FunctionTool`` (built by ``wrap``): still a ``FunctionTool``, so a
    workflow passes a ``Context`` to a tool that takes one, and its functions are guarded.

    ``FunctionTool.__init__`` is never run: every attribute LlamaIndex reads on a
    ``FunctionTool`` from outside it is answered here, from the tool it guards.
    """

    requires_context: bool
    ctx_param_name: str | None
    partial_params: dict[str, Any]

    def _airlock_bind(self, inner: Any, owner: AirlockLlamaIndexTools) -> None:
        super()._airlock_bind(inner, owner)
        self.requires_context = bool(getattr(inner, "requires_context", False))
        self.ctx_param_name = getattr(inner, "ctx_param_name", None)
        # The tool it guards applies its own partial parameters when it runs.
        self.partial_params = {}

    def _airlock_read(
        self, args: tuple[Any, ...], kwargs: dict[str, Any], schema: Mapping[str, Any] | None
    ) -> tuple[dict[str, Any], str | None, str | None]:
        """Positional arguments are named by the function's own signature."""
        name = _tool_name(self._airlock_inner)
        if not args:
            return dict(kwargs), None, None
        try:
            signature = inspect.signature(self._airlock_inner.real_fn)
            bound = signature.bind_partial(*args, **kwargs)
        except (TypeError, ValueError):
            return dict(kwargs), None, f"AIRLOCK_BLOCK: the call to '{name}' could not be read"
        kinds = {p.name: p.kind for p in signature.parameters.values()}
        if any(kinds[key] not in _KEYWORD_KINDS for key in bound.arguments):
            return dict(kwargs), None, f"AIRLOCK_BLOCK: the call to '{name}' could not be read"
        return dict(bound.arguments), None, None

    def _airlock_split(self, arguments: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        """Take the workflow's ``Context`` out of the arguments: it is not the LLM's."""
        if not self.requires_context or self.ctx_param_name is None:
            return {}, None
        if self.ctx_param_name not in arguments:
            return {}, None  # the tool itself says the context is missing
        context = arguments.pop(self.ctx_param_name)
        if not isinstance(context, _sdk()[3]):
            name = _tool_name(self._airlock_inner)
            refusal = (
                f"AIRLOCK_BLOCK: '{self.ctx_param_name}' of '{name}' is not a workflow "
                "Context, so the call is refused"
            )
            self._airlock_unseen(name, refusal)
            return {}, refusal
        return {self.ctx_param_name: context}, None

    def _airlock_run(
        self, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[Any, str | None, dict[str, Any]]:
        owner = self._airlock_owner
        name, schema, arguments, _, refusal = self._airlock_prepare(args, kwargs)
        if refusal is not None:
            return None, refusal, arguments
        host, refusal = self._airlock_split(arguments)
        if refusal is not None:
            return None, refusal, arguments
        admitted, refusal = owner._decide(name, schema, arguments, self._airlock_inner)
        if admitted is None:
            return None, refusal, arguments
        output = self._airlock_inner.call(**admitted, **host)
        masked, refusal = owner._masked(output, name)
        return masked, refusal, arguments

    async def _airlock_arun(
        self, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[Any, str | None, dict[str, Any]]:
        owner = self._airlock_owner
        name, schema, arguments, _, refusal = self._airlock_prepare(args, kwargs)
        if refusal is not None:
            return None, refusal, arguments
        host, refusal = self._airlock_split(arguments)
        if refusal is not None:
            return None, refusal, arguments
        admitted, refusal = await owner._adecide(name, schema, arguments, self._airlock_inner)
        if admitted is None:
            return None, refusal, arguments
        output = await self._airlock_inner.acall(**admitted, **host)
        masked, refusal = owner._masked(output, name)
        return masked, refusal, arguments

    # -- the functions LlamaIndex reads off a FunctionTool ------------------------------

    @property
    def fn(self) -> Callable[..., Any]:
        return self._airlock_function(asynchronous=False)

    @property
    def async_fn(self) -> Callable[..., Any]:
        return self._airlock_function(asynchronous=True)

    @property
    def real_fn(self) -> Callable[..., Any]:
        real = self._airlock_inner.real_fn
        return self._airlock_function(asynchronous=inspect.iscoroutinefunction(real))

    def _airlock_function(self, *, asynchronous: bool) -> Callable[..., Any]:
        """The tool as a function with the original's signature: the decision first, the
        masked raw output after, and :class:`LlamaIndexToolRefused` for a refusal."""
        real = self._airlock_inner.real_fn
        name = _tool_name(self._airlock_inner)
        if asynchronous:

            @functools.wraps(real)
            async def guarded_async(*args: Any, **kwargs: Any) -> Any:
                output, refusal, _ = await self._airlock_arun(args, kwargs)
                if refusal is not None:
                    raise LlamaIndexToolRefused(name, refusal)
                return getattr(output, "raw_output", output)

            return guarded_async

        @functools.wraps(real)
        def guarded(*args: Any, **kwargs: Any) -> Any:
            output, refusal, _ = self._airlock_run(args, kwargs)
            if refusal is not None:
                raise LlamaIndexToolRefused(name, refusal)
            return getattr(output, "raw_output", output)

        return guarded


_KEYWORD_KINDS = frozenset(
    {inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY}
)
