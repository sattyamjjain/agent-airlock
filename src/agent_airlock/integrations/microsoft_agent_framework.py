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
  config's ``sanitize_output``: a string, each text item of a ``list[Content]`` (rebuilt
  with ``Content.from_text``, its annotations kept), or a container value by value.
* The call's ``call_id`` is its ``tool_call_id`` and the agent session's ``session_id`` its
  run, unless the ``AirlockContext`` around the run names one.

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
from ._engine_hooks import ToolCallGate, message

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
    """A ``FunctionTool``'s parameter schema (``parameters()``, or the attribute)."""
    parameters = getattr(function, "parameters", None)
    schema = parameters() if callable(parameters) else parameters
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
        )
        if verdict.decision != "allow":
            if verdict.decision == "ask":
                context.result = (
                    f"AIRLOCK_BLOCK: {verdict.reason} No approver is configured, so the call "
                    "is refused."
                )
            else:
                context.result = message(verdict)
            logger.info("agent_framework_call_refused", tool=name, decision=verdict.decision)
            return
        if verdict.updated_arguments is not None:
            context.arguments = verdict.updated_arguments
        await call_next()
        context.result = self._masked(context.result, name)

    def _masked(self, result: Any, tool: str) -> Any:
        """The call's result masked, keeping its shape; a refusal's text when it cannot be."""
        if isinstance(result, list):
            items: list[Any] = []
            changed = False
            for item in result:
                kind = getattr(item, "type", None)
                text = getattr(item, "text", None)
                if kind == "text" and isinstance(text, str):
                    masked, refusal = self._gate.sanitized(text, tool)
                    if refusal is None and masked != text:
                        masked = type(item).from_text(
                            masked,
                            annotations=getattr(item, "annotations", None),
                            additional_properties=getattr(item, "additional_properties", None),
                        )
                    else:
                        masked = item
                elif isinstance(kind, str) and not isinstance(item, Mapping):
                    masked, refusal = item, None  # an image, a file: no text to mask
                else:
                    masked, refusal = self._gate.sanitized(item, tool)
                if refusal is not None:
                    return refusal
                changed = changed or masked is not item
                items.append(masked)
            return items if changed else result
        masked, refusal = self._gate.sanitized(result, tool)
        return refusal if refusal is not None else masked
