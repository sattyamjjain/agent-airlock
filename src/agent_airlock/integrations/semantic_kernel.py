"""Semantic Kernel (Python): every function call the model makes checked before it runs
(0.18.0).

:class:`AirlockKernelFilter` is a Semantic Kernel filter, an async callable taking
``(context, next)``. ``AirlockKernelFilter(policy).register(kernel)`` adds it to the kernel
as an auto function invocation filter, which Semantic Kernel runs around every function call
a model asks for, whoever runs the loop: a chat completion service with
``FunctionChoiceBehavior.Auto()``, ``ChatCompletionAgent``, the Azure AI, OpenAI Assistant,
Responses and Bedrock agents, and realtime sessions all call ``Kernel.invoke_function_call``,
which runs these filters. It wraps no function: it reads the call and the function's
metadata, which every kernel function carries, whatever plugin it came from (native
functions are exercised by the real-SDK tests).

* Before the call, :class:`~agent_airlock.doors.engine.DecisionEngine` decides it, in a
  worker thread so an approver the policy names never blocks the event loop, against the
  JSON Schema Semantic Kernel sends the model for the function (each parameter's
  ``schema_data``, ``required`` from ``is_required``, as
  ``kernel_function_metadata_to_function_call_format`` builds it). The tool's name is the
  function's ``fully_qualified_name`` (``Plugin-function``), the name the model sees. A
  refusal becomes the call's ``FunctionResult``, carrying the refusal's error and fix hints,
  which the model reads, and ``next`` is not called, so the function does not run: the
  documented way to block a call from a filter. Arguments the gates changed (a masked
  secret, a resolved path) replace the call's ``KernelArguments`` entries. An escalation
  with no approver is refused: give the policy an ``approver`` to ask a person.
* After the call, the result's value is masked as ``@Airlock`` masks a tool's result, under
  the config's ``sanitize_output``: a string or a container value by value, Semantic
  Kernel's ``TextContent`` and ``ChatMessageContent`` (the text the model reads), a list of
  those (a prompt function's completions), and a stream item by item. Another object is
  reported, and withheld under ``withhold_unmaskable_output``.

What the check reads: the arguments of the parameters the model is shown, from the call's
``KernelArguments``. Semantic Kernel fills four parameters by name from the kernel, whatever
the call says (``kernel``, ``service``, ``execution_settings``, ``arguments``;
``KernelFunctionFromMethod.gather_function_parameters``), so they are left out of the
contract. Before any filter runs, Semantic Kernel answers a model's call that names an
argument the function does not take, or leaves out a required one, itself, so a model's
ghost argument never reaches this filter; other ``KernelArguments`` entries are the
application's own variables and are not the function's arguments.

Register it after your other filters: Semantic Kernel runs filters of one type in the order
they were added, the first added outermost, so the last one added is the closest to the
function. Function invocation filters run inside every auto function invocation filter,
though, so one of those can still change a call after this filter admitted it.

``register(kernel, every_function=True)`` also adds it as a function invocation filter,
which Semantic Kernel runs around every kernel function invocation, the model's calls and
the application's own: ``kernel.invoke``, functions a prompt template calls, and the
kernel's MCP server mode. A call the auto function filter admitted is not decided again
while its arguments are the ones decided; one a function invocation filter changed is. It
checks the application's own prompt functions too, ``kernel.invoke_prompt``'s included (a
function with a generated name), so a policy that denies unlisted tools refuses those.

Sources, read 2026-12-08 against semantic-kernel 1.47.0:
https://learn.microsoft.com/en-us/semantic-kernel/concepts/enterprise-readiness/filters
(filter types, ordering) and
https://learn.microsoft.com/en-us/semantic-kernel/concepts/plugins/using-task-automation-functions
(blocking a call by setting the result and not calling ``next``).

Semantic Kernel is imported when the filter is built, so this module imports without it.
"""

from __future__ import annotations

import contextlib
import copy
import json
import warnings
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from contextvars import ContextVar
from typing import Any

from .._log import structlog
from ..config import AirlockConfig
from ..doors.engine import PolicySource
from ..exceptions import AirlockError
from ._engine_hooks import ToolCallGate, message, tool_objects

logger = structlog.get_logger("agent-airlock.integrations.semantic_kernel")

__all__ = [
    "INJECTED_PARAMETERS",
    "SUPPORTED_SEMANTIC_KERNEL_VERSIONS",
    "AirlockKernelFilter",
    "SemanticKernelMissingError",
]

SUPPORTED_SEMANTIC_KERNEL_VERSIONS: tuple[str, ...] = ("1.47.0", "1.48.0")
"""semantic-kernel versions this adapter has been verified against, by real agent runs
(``tests/integrations/real_sdk/test_semantic_kernel.py``). Another version warns once."""

#: Parameters Semantic Kernel fills from the kernel by name, whatever the call says
#: (``KernelFunctionFromMethod.gather_function_parameters``, semantic-kernel 1.47.0).
INJECTED_PARAMETERS = frozenset({"kernel", "service", "execution_settings", "arguments"})

_INSTALL_HINT = (
    "semantic-kernel is not installed. Install the extra: "
    'pip install "agent-airlock[semantic-kernel]"'
)

_VERSION_WARNED = False


class _Admitted:
    """The call the auto function filter admitted and is running. The function invocation
    filter lets that one invocation through undecided, once, and only while its arguments
    are the ones decided: a function invocation filter runs inside every auto function
    invocation filter, so one registered there could change them after the decision."""

    def __init__(self, function: Any, arguments: dict[str, Any]) -> None:
        self.function = function
        self.used = False
        try:
            self.arguments: dict[str, Any] | None = copy.deepcopy(arguments)
        except Exception:  # noqa: BLE001 - arguments that cannot be copied are decided again
            self.arguments = None


_ADMITTED: ContextVar[_Admitted | None] = ContextVar("airlock_sk_admitted", default=None)


def _decided_already(function: Any, arguments: dict[str, Any]) -> bool:
    """Whether this function invocation is the one the auto function filter admitted, with
    the arguments it decided; marks it used."""
    admitted = _ADMITTED.get()
    if admitted is None or admitted.used or admitted.function is not function:
        return False
    if admitted.arguments is None or admitted.arguments != arguments:
        return False
    admitted.used = True
    return True


class SemanticKernelMissingError(AirlockError):
    """``AirlockKernelFilter`` was built without semantic-kernel installed."""


def _sdk() -> dict[str, Any]:
    """The Semantic Kernel names the filter uses.

    Raises:
        SemanticKernelMissingError: semantic-kernel is not installed.
    """
    try:
        from semantic_kernel.contents import ChatMessageContent, TextContent
        from semantic_kernel.filters import FilterTypes
        from semantic_kernel.functions import FunctionResult
    except ImportError as exc:
        raise SemanticKernelMissingError(_INSTALL_HINT) from exc
    return {
        "ChatMessageContent": ChatMessageContent,
        "FilterTypes": FilterTypes,
        "FunctionResult": FunctionResult,
        "TextContent": TextContent,
    }


def _check_version() -> None:
    global _VERSION_WARNED
    if _VERSION_WARNED:
        return
    from importlib.metadata import PackageNotFoundError, version

    try:
        installed = version("semantic-kernel")
    except PackageNotFoundError:
        installed = "unknown"
    if installed not in SUPPORTED_SEMANTIC_KERNEL_VERSIONS:
        _VERSION_WARNED = True
        warnings.warn(
            f"semantic-kernel {installed} is outside SUPPORTED_SEMANTIC_KERNEL_VERSIONS "
            f"{SUPPORTED_SEMANTIC_KERNEL_VERSIONS}; the filter uses Semantic Kernel's public "
            "filters, but this version has not been verified",
            UserWarning,
            stacklevel=3,
        )


def _model_argument_names(call: Any) -> tuple[str, ...] | None:
    """The names of the arguments the model sent; None when they cannot be read."""
    raw = getattr(call, "arguments", None)
    if raw is None or raw == "":
        return ()
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    if not isinstance(raw, Mapping):
        return None
    return tuple(str(key) for key in raw)


def _hidden_parameters(function: Any) -> frozenset[str]:
    """The function's parameters the model is not shown and Semantic Kernel does not fill:
    the application's own (``include_in_function_choices=False``)."""
    try:
        return frozenset(
            str(p.name)
            for p in function.metadata.parameters
            if not p.include_in_function_choices and p.name not in INJECTED_PARAMETERS
        )
    except Exception:  # noqa: BLE001 - the contract read refuses an unreadable function
        return frozenset()


def _contract(function: Any) -> tuple[Mapping[str, Any] | None, tuple[str, ...]]:
    """The JSON Schema the model is shown for ``function``, less the injected parameters,
    and the parameter names it holds. ``(None, ())`` when it cannot be read, which refuses
    the call."""
    try:
        parameters = list(function.metadata.parameters)
        properties: dict[str, Any] = {}
        required: list[str] = []
        for parameter in parameters:
            name = parameter.name
            if not parameter.include_in_function_choices or name in INJECTED_PARAMETERS:
                continue
            if not isinstance(name, str) or not isinstance(parameter.schema_data, Mapping):
                return None, ()
            properties[name] = dict(parameter.schema_data)
            if parameter.is_required:
                required.append(name)
    except Exception as exc:  # noqa: BLE001 - an unreadable schema refuses the call
        logger.warning("semantic_kernel_schema_unreadable", error_type=type(exc).__name__)
        return None, ()
    schema = {"type": "object", "properties": properties, "required": required}
    return schema, tuple(properties)


class AirlockKernelFilter:
    """A Semantic Kernel filter deciding every function call the model makes (module
    docstring).

    Args:
        policy: A ``SecurityPolicy``, or a resolver such as ``PolicyFile``.
        config: The ``AirlockConfig`` the gates and the output masking run under; its
            audit log goes where it says, as under ``@Airlock``.
        agent_id: The caller's identity; left out, the ``AirlockContext`` around the run
            names it.
        agent_roles: The caller's roles, for a policy's role rules.
        strict_contracts: Refuse a function whose schema uses a keyword Airlock cannot
            enforce (the default), rather than drop the keyword.

    Raises:
        SemanticKernelMissingError: semantic-kernel is not installed.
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
        self._sdk = _sdk()
        _check_version()
        self._gate = ToolCallGate(
            policy,
            host="semantic-kernel",
            config=config,
            agent_id=agent_id,
            agent_roles=agent_roles,
            strict_contracts=strict_contracts,
        )

    def register(self, kernel: Any, *, every_function: bool = False) -> None:
        """Add the filter to ``kernel``: as an auto function invocation filter, and with
        ``every_function`` as a function invocation filter as well (module docstring).
        Call it after adding your other filters."""
        types = self._sdk["FilterTypes"]
        kernel.add_filter(types.AUTO_FUNCTION_INVOCATION, self)
        if every_function:
            kernel.add_filter(types.FUNCTION_INVOCATION, self)

    async def __call__(
        self,
        context: Any,
        next: Callable[[Any], Awaitable[None]],  # Semantic Kernel passes it by this name
    ) -> None:
        """Decide the call, run it when allowed, and mask its result."""
        function = context.function
        auto = hasattr(context, "function_call_content")
        schema, names = _contract(function)
        arguments = context.arguments
        sent = {key: arguments[key] for key in names if key in arguments}
        if not auto and _decided_already(function, sent):
            await next(context)  # the auto function filter decided this very call
            return
        name = str(getattr(function, "fully_qualified_name", "") or "")
        call = getattr(context, "function_call_content", None)
        call_id = getattr(call, "id", None)
        model_keys = _model_argument_names(call) if auto else ()
        hidden = sorted(set(model_keys or ()) & _hidden_parameters(function))
        if model_keys is None or hidden:
            # 0.18.0 review: a parameter the model is not shown (include_in_function_choices
            # False) is the application's to set; a model that sends one, or arguments that
            # cannot be read, is refused rather than let past the gates unseen.
            logger.info("semantic_kernel_call_refused", tool=name, hidden=hidden)
            text = (
                f"AIRLOCK_BLOCK: '{name}' was called with arguments it does not offer the "
                "model, so the call is refused."
                if hidden
                else f"AIRLOCK_BLOCK: the arguments of '{name}' could not be read, so the "
                "call is refused."
            )
            self._set_result(context, self._result(function, text), auto)
            return
        # Any other key the model sent that the schema does not name reaches the gates as a
        # ghost argument (stripped or refused as configured), as under @Airlock.
        for key in model_keys or ():
            if key not in sent and key not in INJECTED_PARAMETERS and key in arguments:
                sent[key] = arguments[key]
        checked = dict.fromkeys((*names, *sent))
        verdict = await self._gate.acheck(
            name,
            schema,
            lambda: {key: arguments[key] for key in checked if key in arguments},
            tool_call_id=call_id if isinstance(call_id, str) else None,
            tags_from=tool_objects(function, "method"),
        )
        if verdict.decision != "allow":
            # No deferral is configured, so "ask" cannot come back; refused all the same.
            logger.info("semantic_kernel_call_refused", tool=name, decision=verdict.decision)
            self._set_result(context, self._result(function, message(verdict)), auto)
            return
        if verdict.updated_arguments is not None:
            for key in sent:
                if key in verdict.updated_arguments:
                    arguments[key] = verdict.updated_arguments[key]
                else:
                    del arguments[key]
        decided = {key: arguments[key] for key in names if key in arguments}
        token = _ADMITTED.set(_Admitted(function, decided)) if auto else None
        try:
            await next(context)
        finally:
            if token is not None:
                _ADMITTED.reset(token)
        result = context.function_result if auto else context.result
        if result is not None and self._gate.config.sanitize_output:
            self._set_result(context, self._masked_result(result, name), auto)

    def _result(self, function: Any, value: Any) -> Any:
        return self._sdk["FunctionResult"](function=function.metadata, value=value)

    @staticmethod
    def _set_result(context: Any, result: Any, auto: bool) -> None:
        if auto:
            context.function_result = result
        else:
            context.result = result

    def _masked_result(self, result: Any, tool: str) -> Any:
        """``result`` with its value masked; a stream is masked item by item."""
        value = result.value
        if isinstance(value, AsyncGenerator):
            return result.model_copy(update={"value": self._masked_stream(value, tool)})
        masked, refusal = self._masked_value(value, tool)
        if refusal is not None:
            return result.model_copy(update={"value": refusal})
        return result if masked is value else result.model_copy(update={"value": masked})

    async def _masked_stream(
        self, stream: AsyncGenerator[Any, Any], tool: str
    ) -> AsyncGenerator[Any, Any]:
        async with contextlib.aclosing(stream):
            async for item in stream:
                masked, refusal = self._masked_value(item, tool)
                if refusal is not None:
                    yield refusal
                    return
                yield masked

    def _masked_value(self, value: Any, tool: str) -> tuple[Any, str | None]:
        """A value masked keeping its type, Semantic Kernel's text contents included."""
        text_type = self._sdk["TextContent"]
        message_type = self._sdk["ChatMessageContent"]
        if isinstance(value, text_type):
            masked, refusal = self._gate.sanitized(value.text, tool)
            if refusal is not None:
                return None, refusal
            if masked == value.text:
                return value, None
            return value.model_copy(update={"text": masked}), None
        if isinstance(value, message_type):
            items: list[Any] = []
            for item in value.items:
                if isinstance(item, text_type):
                    masked_item, refusal = self._masked_value(item, tool)
                else:
                    # 0.18.0 review: another item (an image, a function result) is handed to
                    # the gate like any other object, so it is reported, and withheld under
                    # withhold_unmaskable_output, rather than passed on unread.
                    masked_item, refusal = self._gate.sanitized(item, tool)
                if refusal is not None:
                    return None, refusal
                items.append(masked_item)
            metadata, refusal = self._gate.sanitized(dict(value.metadata or {}), tool)
            if refusal is not None:
                return None, refusal
            unchanged_items = all(new is old for new, old in zip(items, value.items, strict=True))
            if unchanged_items and metadata == dict(value.metadata or {}):
                return value, None
            return value.model_copy(update={"items": items, "metadata": metadata}), None
        if isinstance(value, list) and any(
            isinstance(item, text_type | message_type) for item in value
        ):
            masked_items: list[Any] = []
            for item in value:
                masked_item, refusal = self._masked_value(item, tool)
                if refusal is not None:
                    return None, refusal
                masked_items.append(masked_item)
            if all(new is old for new, old in zip(masked_items, value, strict=True)):
                return value, None
            return masked_items, None
        masked, refusal = self._gate.sanitized(value, tool)
        if refusal is None and masked == value:
            return value, None
        return masked, refusal
