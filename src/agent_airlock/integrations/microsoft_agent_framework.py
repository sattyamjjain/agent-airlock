"""Microsoft Agent Framework: every tool call checked before it runs (0.15.0).

``Agent(..., middleware=[AirlockFunctionMiddleware(policy)])`` adds function middleware,
which the framework runs around every function (tool) invocation, local functions and
MCP tools alike; it wraps no tool.

* Before the call, :class:`~agent_airlock.doors.engine.DecisionEngine` decides it against
  the tool's own JSON Schema (``FunctionTool.parameters()``), in a worker thread so an
  approver the policy names never blocks the event loop. A refusal becomes the call's
  result, the refusal's error and fix hints, which the model reads, and the tool does not
  run (``call_next`` is not called). Arguments the gates changed (a masked secret, a
  resolved path) replace ``context.arguments`` before the call. An escalation with no
  approver is refused: give the policy an ``approver`` to ask a person.
* After the call, the result is masked as ``@Airlock`` masks a tool's result, under the
  config's ``sanitize_output``: a string, each item of a ``list[Content]`` (a text item's
  text and ``additional_properties``, rebuilt with ``Content.from_text``; any other item
  through its own ``to_dict`` / ``from_dict``, a ``data`` item's base64 payload left as it
  is), or a container value by value.
* The call's ``call_id`` is its ``tool_call_id`` and the agent session's ``session_id`` its
  run, unless the ``AirlockContext`` around the run names one.

Put the middleware last in ``middleware=[...]``: the framework runs the list outside in, so
the last entry is closest to the tool, and a middleware inside this one could change a call
it already admitted. What it does not see: the framework validates and coerces arguments
(lax Pydantic) before any middleware runs, so it checks what the tool will receive; and the
framework keeps an MCP tool's whole ``CallToolResult`` as the call's host payload, outside
the middleware's result, unmasked.

The framework requires function middleware to subclass its ``FunctionMiddleware``, so
``AirlockFunctionMiddleware(policy)`` builds an instance of a class on the installed
framework's base; the framework is imported then, so this module imports without it.
"""

from __future__ import annotations

import asyncio
import threading
import warnings
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, cast

from .._log import structlog
from ..config import AirlockConfig
from ..doors.engine import PolicySource
from ..exceptions import AirlockError
from ._engine_hooks import ToolCallGate, message, tool_objects

logger = structlog.get_logger("agent-airlock.integrations.microsoft_agent_framework")

__all__ = [
    "SUPPORTED_AGENT_FRAMEWORK_VERSIONS",
    "AgentFrameworkMissingError",
    "AirlockFunctionMiddleware",
]

SUPPORTED_AGENT_FRAMEWORK_VERSIONS: tuple[str, ...] = ("1.26.0",)
"""agent-framework-core versions this adapter has been verified against, by real agent
runs (``tests/integrations/real_sdk/test_microsoft_agent_framework.py``). Another version
warns once."""

_INSTALL_HINT = (
    "agent-framework-core is not installed. Install the extra: "
    'pip install "agent-airlock[agent-framework]"'
)


class AgentFrameworkMissingError(AirlockError):
    """``AirlockFunctionMiddleware`` was built without agent-framework-core installed."""


_TYPES: dict[type, type] = {}
_TYPES_LOCK = threading.Lock()
_VERSION_WARNED = False


def _middleware_type() -> type:
    """``AirlockFunctionMiddleware`` on the installed framework's ``FunctionMiddleware``.

    Raises:
        AgentFrameworkMissingError: agent-framework-core is not installed.
    """
    try:
        from agent_framework import FunctionMiddleware
    except ImportError as exc:
        raise AgentFrameworkMissingError(_INSTALL_HINT) from exc
    with _TYPES_LOCK:
        built = _TYPES.get(FunctionMiddleware)
        if built is None:
            namespace = {"__module__": __name__, "__qualname__": "AirlockFunctionMiddleware"}
            built = _TYPES[FunctionMiddleware] = type(
                "AirlockFunctionMiddleware",
                (AirlockFunctionMiddleware, FunctionMiddleware),
                namespace,
            )
        return built


def _check_version() -> None:
    global _VERSION_WARNED
    if _VERSION_WARNED:
        return
    from importlib.metadata import PackageNotFoundError, version

    try:
        installed = version("agent-framework-core")
    except PackageNotFoundError:
        installed = "unknown"
    if installed not in SUPPORTED_AGENT_FRAMEWORK_VERSIONS:
        _VERSION_WARNED = True
        warnings.warn(
            f"agent-framework-core {installed} is outside SUPPORTED_AGENT_FRAMEWORK_VERSIONS "
            f"{SUPPORTED_AGENT_FRAMEWORK_VERSIONS}; the middleware uses the framework's "
            "public FunctionMiddleware, but this version has not been verified",
            UserWarning,
            stacklevel=4,
        )


def _input_schema(function: Any) -> Mapping[str, Any] | None:
    """A ``FunctionTool``'s parameter schema (``parameters()``, or the attribute); None when
    it cannot be read, which refuses the call."""
    try:
        parameters = getattr(function, "parameters", None)
        schema = parameters() if callable(parameters) else parameters
    except Exception as exc:  # noqa: BLE001 - an unreadable schema refuses the call
        logger.warning("agent_framework_schema_unreadable", error_type=type(exc).__name__)
        return None
    return schema if isinstance(schema, Mapping) else None


def _arguments(arguments: Any) -> Any:
    """``context.arguments`` as a mapping: a pydantic model is dumped as JSON would be."""
    dump = getattr(arguments, "model_dump", None)
    if callable(dump) and not isinstance(arguments, Mapping):
        return dump(mode="json")
    return arguments


class AirlockFunctionMiddleware:
    """Agent Framework function middleware deciding every tool call (module docstring).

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
        AgentFrameworkMissingError: agent-framework-core is not installed.
    """

    def __new__(cls, *_args: Any, **_kwargs: Any) -> AirlockFunctionMiddleware:
        built = _middleware_type() if cls is AirlockFunctionMiddleware else cls
        return cast(AirlockFunctionMiddleware, object.__new__(built))

    def __init__(
        self,
        policy: PolicySource,
        *,
        config: AirlockConfig | None = None,
        agent_id: str | None = None,
        agent_roles: tuple[str, ...] = (),
        strict_contracts: bool = True,
    ) -> None:
        _check_version()
        self._gate = ToolCallGate(
            policy,
            host="agent-framework",
            config=config,
            agent_id=agent_id,
            agent_roles=agent_roles,
            strict_contracts=strict_contracts,
        )

    async def process(self, context: Any, call_next: Callable[[], Awaitable[None]]) -> None:
        """Decide the call, run it when allowed, and mask its result."""
        function = context.function
        name = str(getattr(function, "name", "") or "")
        session = getattr(context, "session", None)
        metadata = getattr(context, "metadata", None)
        call_id = metadata.get("call_id") if isinstance(metadata, Mapping) else None
        verdict = await asyncio.to_thread(
            self._gate.check,
            name,
            _input_schema(function),
            _arguments(context.arguments),
            tool_call_id=call_id if isinstance(call_id, str) else None,
            session_id=getattr(session, "session_id", None),
            tags_from=tool_objects(function, "func"),
        )
        if verdict.decision != "allow":
            # No deferral is configured, so "ask" cannot come back; refused all the same.
            context.result = message(verdict)
            logger.info("agent_framework_call_refused", tool=name, decision=verdict.decision)
            return
        if verdict.updated_arguments is not None:
            context.arguments = verdict.updated_arguments
        await call_next()
        context.result = self._masked(context.result, name, getattr(session, "session_id", None))

    def _masked(self, result: Any, tool: str, session_id: str | None) -> Any:
        """The call's result masked, keeping its shape; a refusal's text when it cannot be.

        Each item of a ``list[Content]`` is masked: a text item's text and its
        ``additional_properties`` (rebuilt with ``Content.from_text``); any other item (a
        URI, an error, reasoning) through its own ``to_dict`` / ``from_dict``, every string
        in it masked. A ``data`` item's base64 payload is left as it is (masking inside it
        would corrupt the bytes); the rest of it is masked. An item that cannot be read or
        rebuilt is reported, and withheld under ``withhold_unmaskable_output``.
        """
        if not isinstance(result, list):
            masked, refusal = self._gate.sanitized(result, tool, session_id=session_id)
            return refusal if refusal is not None else masked
        items: list[Any] = []
        changed = False
        for item in result:
            masked, refusal = self._masked_item(item, tool, session_id)
            if refusal is not None:
                return refusal
            changed = changed or masked is not item
            items.append(masked)
        return items if changed else result

    def _masked_item(self, item: Any, tool: str, session_id: str | None) -> tuple[Any, str | None]:
        text = getattr(item, "text", None)
        if getattr(item, "type", None) != "text" or not isinstance(text, str):
            return self._masked_object(item, tool, session_id)
        masked_text, refusal = self._gate.sanitized(text, tool, session_id=session_id)
        if refusal is not None:
            return None, refusal
        extra = getattr(item, "additional_properties", None)
        masked_extra, refusal = self._gate.sanitized(extra, tool, session_id=session_id)
        if refusal is not None:
            return None, refusal
        if masked_text == text and masked_extra is extra:
            return item, None
        rebuilt = type(item).from_text(
            masked_text,
            annotations=getattr(item, "annotations", None),
            additional_properties=masked_extra,
        )
        return rebuilt, None

    def _masked_object(
        self, item: Any, tool: str, session_id: str | None
    ) -> tuple[Any, str | None]:
        """A non-text item masked through its own serialised form (``to_dict``)."""
        to_dict = getattr(item, "to_dict", None)
        from_dict = getattr(type(item), "from_dict", None)
        if not callable(to_dict) or not callable(from_dict) or isinstance(item, Mapping):
            return self._gate.sanitized(item, tool, session_id=session_id)
        try:
            fields = to_dict()
        except Exception as exc:  # noqa: BLE001 - an unreadable item is withheld or reported
            return self._unreadable(item, tool, session_id, exc)
        payload = fields.pop("uri", None) if fields.get("type") == "data" else None
        masked, refusal = self._gate.sanitized(fields, tool, session_id=session_id)
        if refusal is not None:
            return None, refusal
        if masked is fields:
            return item, None
        if payload is not None:
            masked = {**masked, "uri": payload}
        try:
            return from_dict(masked), None
        except Exception as exc:  # noqa: BLE001 - an unreadable item is withheld or reported
            return self._unreadable(item, tool, session_id, exc)

    def _unreadable(
        self, item: Any, tool: str, session_id: str | None, exc: Exception
    ) -> tuple[Any, str | None]:
        logger.warning(
            "agent_framework_result_unmasked",
            tool=tool,
            item_type=str(getattr(item, "type", type(item).__name__)),
            error_type=type(exc).__name__,
        )
        if not self._gate.config.withhold_unmaskable_output:
            return item, None
        text = f"AIRLOCK_BLOCK: the result of '{tool}' could not be masked, so it is withheld"
        self._gate.record(
            tool, blocked=True, reason=text, block_reason="output_unreadable",
            rule_id="output_withheld", session_id=session_id, ran=True,
        )  # fmt: skip
        return None, text
