"""DSPy: every tool call checked before it runs (0.18.0).

``AirlockDSPyTools(policy).wrap_tools(tools)`` returns guarded copies of DSPy tools for
``dspy.ReAct``, or for ``ToolCalls.execute`` with native function calling.
It takes a ``dspy.Tool`` (one ``Tool.from_mcp_tool`` builds included) or a plain
function, which becomes ``dspy.Tool(fn)`` first. A guarded tool is a
``dspy.Tool``, with the name, description and argument schemas the LM is shown unchanged.

* Before the call, :class:`~agent_airlock.doors.engine.DecisionEngine` decides it against
  the tool's own JSON Schema: its ``args`` as the properties, those without a default
  required (the schema DSPy 3.5.0's ``Tool.as_function_tool`` sends a model), closed
  unless the function takes ``**kwargs``. The arguments are the LM's, as it sent them,
  before DSPy's own validation runs. A key the schema does not name is a ghost argument.
  An async call is decided in a worker thread.
* A refusal never runs the tool. It raises :class:`DSPyToolRefused`, DSPy's own error
  shape for a tool: ``ReAct`` catches what a tool raises and gives the LM ``Execution
  error in <tool>: ...`` with the exception's text (the refusal's error and fix hints)
  and a short traceback summary, marked ``is_error`` (``ReAct._execute_tool_calls``, DSPy
  3.5.0).
* Arguments the gates changed (a masked secret, a resolved path) are the ones the tool
  receives, through the original tool, so DSPy's validation and callbacks still run. An
  escalation with no approver is refused: give the policy an ``approver``.
* After the call, the result is masked as ``@Airlock`` masks a tool's result, under the
  config's ``sanitize_output``; one that cannot be masked is returned as it is and what
  was found in it logged, or refused under ``withhold_unmaskable_output``.

A guarded tool's ``func`` is guarded too: ``ToolCalls.execute(functions=[...])`` calls
``tool.func`` directly. DSPy's callbacks (``BaseCallback.on_tool_start``) cannot stand in
for this: DSPy logs what a callback raises and runs the tool anyway (``with_callbacks``,
``dspy/utils/callback.py``, DSPy 3.5.0).

The call's session is that of the ``AirlockContext`` set around the run, and its identity
the adapter's ``agent_id``, else that context's. Sources: DSPy's ReAct and tools guide
(https://dspy.ai/current/getting-started/react-and-tools/) and the DSPy 3.5.0 source
(``dspy/adapters/types/tool.py``, ``dspy/predict/react.py``, ``dspy/utils/callback.py``).

DSPy is imported when the adapter is built, so this module imports without it.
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

logger = structlog.get_logger("agent-airlock.integrations.dspy")

__all__ = [
    "SUPPORTED_DSPY_VERSIONS",
    "AirlockDSPyTools",
    "DSPyMissingError",
    "DSPyToolRefused",
]

SUPPORTED_DSPY_VERSIONS: tuple[str, ...] = ("3.5.0", "3.5.1")
"""dspy versions this adapter has been verified against, by real ``ReAct`` runs
(``tests/integrations/real_sdk/test_dspy.py``). Another version warns once."""

_INSTALL_HINT = 'dspy is not installed. Install the extra: pip install "agent-airlock[dspy]"'


class DSPyMissingError(AirlockError):
    """``AirlockDSPyTools`` was built without dspy installed."""


class DSPyToolRefused(AirlockError):
    """Airlock refused a call to a guarded DSPy tool; the text is what the LM reads."""

    def __init__(self, tool: str, text: str) -> None:
        self.tool = tool
        self.text = text
        super().__init__(text)


_TYPES: dict[type, type] = {}
_TYPES_LOCK = threading.Lock()
_VERSION_WARNED = False


def _tool_class() -> Any:
    """``dspy.Tool``.

    Raises:
        DSPyMissingError: dspy is not installed.
    """
    try:
        from dspy import Tool
    except ImportError as exc:
        raise DSPyMissingError(_INSTALL_HINT) from exc
    return Tool


def _check_version() -> None:
    global _VERSION_WARNED
    if _VERSION_WARNED:
        return
    from importlib.metadata import PackageNotFoundError, version

    try:
        installed = version("dspy")
    except PackageNotFoundError:
        installed = "unknown"
    if installed not in SUPPORTED_DSPY_VERSIONS:
        _VERSION_WARNED = True
        warnings.warn(
            f"dspy {installed} is outside SUPPORTED_DSPY_VERSIONS {SUPPORTED_DSPY_VERSIONS}; "
            "the adapter uses DSPy's public Tool class, but this version has not been "
            "verified",
            UserWarning,
            stacklevel=3,
        )


def _guarded_type(base: type) -> type:
    """:class:`_GuardedTool` on the installed ``dspy.Tool``, built once per base."""
    from pydantic import PrivateAttr

    with _TYPES_LOCK:
        built = _TYPES.get(base)
        if built is None:
            namespace = {
                "__module__": __name__,
                "__qualname__": "AirlockTool",
                "_airlock_inner": PrivateAttr(default=None),
                "_airlock_owner": PrivateAttr(default=None),
            }
            built = _TYPES[base] = type("AirlockTool", (_GuardedTool, base), namespace)
        return built


def _input_schema(tool: Any) -> Mapping[str, Any] | None:
    """The JSON Schema DSPy describes ``tool``'s input with; None when it cannot be read.

    An argument is required when it has no ``default`` (DSPy's own rule) and, where the
    function's signature can be read, the function requires it: a tool built from an MCP
    schema takes ``**kwargs``, and DSPy keeps that schema's ``required`` only as text.
    """
    args = getattr(tool, "args", None)
    if not isinstance(args, Mapping) or not all(isinstance(v, Mapping) for v in args.values()):
        return None
    required = [key for key, schema in args.items() if "default" not in schema]
    extra = bool(getattr(tool, "has_kwargs", False))
    try:
        parameters = list(inspect.signature(tool.func).parameters.values())
    except (AttributeError, TypeError, ValueError):
        pass
    else:
        needed = {p.name for p in parameters if p.default is p.empty and p.kind in _NAMED}
        required = [key for key in required if key in needed]
        # 0.18.0 review: a function that takes only *args / **kwargs (what
        # Tool.from_mcp_tool builds) has its whole input in ``args``, the server's schema:
        # a key outside it is a ghost argument, not an extra the function asked for.
        if args and not any(p.kind in _NAMED for p in parameters):
            extra = False
    return {
        "type": "object",
        "properties": dict(args),
        "required": required,
        "additionalProperties": extra,
    }


_NAMED = frozenset({inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY})


class AirlockDSPyTools:
    """Guards DSPy tools so every call is decided first (see the module docstring).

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
        DSPyMissingError: dspy is not installed.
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
        _tool_class()
        _check_version()
        self._gate = ToolCallGate(
            policy,
            host="dspy",
            config=config,
            agent_id=agent_id,
            agent_roles=agent_roles,
            strict_contracts=strict_contracts,
        )

    def wrap(self, tool: Any) -> Any:
        """A guarded copy of ``tool``; the original is left as it was.

        Args:
            tool: A ``dspy.Tool``, or a function (made a ``dspy.Tool`` first).

        Returns:
            A guarded ``dspy.Tool``. A tool this adapter already guards is returned as it is.

        Raises:
            TypeError: ``tool`` is neither a ``dspy.Tool`` nor callable.
        """
        tool_class = _tool_class()
        if isinstance(tool, _GuardedTool) and tool._airlock_owner is self:
            return tool
        if not isinstance(tool, tool_class):
            if not callable(tool):
                raise TypeError(f"not a DSPy tool or a function: {type(tool).__name__}")
            tool = tool_class(tool)
        built: Any = _guarded_type(tool_class)
        guarded: Any = built.model_construct(
            func=_guarded_function(tool, self),
            name=tool.name,
            desc=tool.desc,
            args=tool.args,
            arg_types=tool.arg_types,
            arg_desc=tool.arg_desc,
            has_kwargs=tool.has_kwargs,
        )
        guarded._airlock_inner = tool
        guarded._airlock_owner = self
        return guarded

    def wrap_tools(self, tools: Iterable[Any]) -> list[Any]:
        """:meth:`wrap` each of ``tools``, in order."""
        return [self.wrap(tool) for tool in tools]

    # -- the decision -------------------------------------------------------------------

    def _decide(self, tool: Any, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """The arguments to run ``tool`` with.

        Raises:
            DSPyToolRefused: the call is refused.
        """
        name = str(getattr(tool, "name", "") or "")
        verdict = self._gate.check(
            name, _input_schema(tool), dict(arguments), tags_from=tool_objects(tool, "func")
        )
        return self._admitted(name, verdict, arguments)

    async def _adecide(self, tool: Any, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """:meth:`_decide`, with the check in a worker thread."""
        name = str(getattr(tool, "name", "") or "")
        verdict = await self._gate.acheck(
            name,
            _input_schema(tool),
            lambda: dict(arguments),
            tags_from=tool_objects(tool, "func"),
        )
        return self._admitted(name, verdict, arguments)

    @staticmethod
    def _admitted(name: str, verdict: Verdict, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if verdict.decision != "allow":
            # No deferral is configured, so "ask" cannot come back; refused all the same.
            logger.info("dspy_call_refused", tool=name, decision=verdict.decision)
            raise DSPyToolRefused(name, message(verdict))
        if verdict.updated_arguments is not None:
            return dict(verdict.updated_arguments)
        return dict(arguments)

    def _masked(self, tool: Any, result: Any) -> Any:
        """``result`` masked, keeping its type.

        Raises:
            DSPyToolRefused: the result is withheld.
        """
        name = str(getattr(tool, "name", "") or "")
        masked, refusal = self._gate.sanitized(result, name)
        if refusal is not None:
            raise DSPyToolRefused(name, refusal)
        return masked

    def _call(self, tool: Any, arguments: Mapping[str, Any]) -> Any:
        admitted = self._decide(tool, arguments)
        return self._masked(tool, tool(**admitted))

    async def _acall(self, tool: Any, arguments: Mapping[str, Any]) -> Any:
        admitted = await self._adecide(tool, arguments)
        return self._masked(tool, await tool.acall(**admitted))


def _guarded_function(tool: Any, owner: AirlockDSPyTools) -> Callable[..., Any]:
    """``tool.func`` guarded, keeping its signature: what ``ToolCalls.execute`` calls.

    Positional arguments are named by the function's signature (as DSPy's ``RLM`` names
    them); a call that cannot be named that way is refused.
    """
    func = tool.func
    try:
        signature: inspect.Signature | None = inspect.signature(func)
    except (TypeError, ValueError):
        signature = None

    def named(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
        if not args:
            return kwargs
        try:
            if signature is None:
                raise TypeError("no signature")
            return {**signature.bind_partial(*args).arguments, **kwargs}
        except TypeError:
            refusal = f"AIRLOCK_BLOCK: the call to '{tool.name}' could not be read"
            owner._gate.record(
                str(tool.name), blocked=True, reason=refusal,
                block_reason="policy_indeterminate", rule_id="adapter_error", session_id=None,
            )  # fmt: skip
            raise DSPyToolRefused(str(tool.name), refusal) from None

    # A coroutine function, or an object whose __call__ is one (as DSPy's RLM tells them).
    if inspect.iscoroutinefunction(func) or inspect.iscoroutinefunction(type(func).__call__):

        @functools.wraps(func)
        async def guarded_async(*args: Any, **kwargs: Any) -> Any:
            return await owner._acall(tool, named(args, kwargs))

        return guarded_async

    @functools.wraps(func)
    def guarded(*args: Any, **kwargs: Any) -> Any:
        return owner._call(tool, named(args, kwargs))

    return guarded


class _GuardedTool:
    """A guarded ``dspy.Tool`` (built by ``AirlockDSPyTools.wrap``, never directly)."""

    _airlock_inner: Any
    _airlock_owner: AirlockDSPyTools

    def __copy__(self) -> Any:
        return self

    def __deepcopy__(self, memo: dict[int, Any] | None = None) -> Any:
        """The same tool, so every copy of a program shares one decision state (rate
        limits, budgets): ``Module.deepcopy`` copies a program's tools."""
        return self

    def __call__(self, **kwargs: Any) -> Any:
        """Decide the call, run the original tool when allowed, and mask its result."""
        return self._airlock_owner._call(self._airlock_inner, kwargs)

    async def acall(self, **kwargs: Any) -> Any:
        """The async :meth:`__call__`; the decision runs in a worker thread."""
        return await self._airlock_owner._acall(self._airlock_inner, kwargs)
