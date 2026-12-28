"""Agno: every tool call checked before it runs (0.18.0).

``Agent(tools=[...], tool_hooks=[AirlockAgnoHook(policy)])`` adds an agno tool hook. agno
runs an agent's ``tool_hooks`` around every tool call it makes, its functions and a
``Toolkit`` 's methods alike. (An MCP toolkit is a ``Toolkit``, and a ``Team`` takes
``tool_hooks`` too, the hook reading a team's tools the same way; no test here runs
either.) The hook wraps no tool, and agno never skips it: it is a plain function to agno
(agno drops an ``async`` hook from a synchronous run), and it returns a coroutine when the
run is asynchronous.

* Before the call, :class:`~agent_airlock.doors.engine.DecisionEngine` decides it against
  the tool's JSON Schema. agno hands a hook the tool's name and arguments, not its
  definition, so the hook finds the tool where agno does, in the tools the agent (or team)
  resolved for the run (``run_context.tools``, else its ``tools``) and the run's
  ``client_tools``, and reads its schema through agno's own ``Function`` processing. A tool
  it cannot find there is refused: agno's built-in tools (knowledge search, chat history,
  memory and session-state updates, skills) are added when a run starts and are not among
  them. A key the schema does not name is a ghost argument.
* A refusal never runs the tool: the hook raises :class:`AgnoToolRefused`, and agno turns
  what a hook raises into the call's error, which the model reads as the tool result
  (``tool_call_error``). That is agno's documented way to stop a call from a hook.
* agno runs the tool with the call's own arguments whatever a hook passes on, so a hook
  can change them only in place, and only as the outermost hook. When the gates change a
  call (strip a ghost argument, mask a secret, resolve a path), the hook applies the change
  in place when it is first in its owner's ``tool_hooks``; anywhere else the call is
  refused rather than run with arguments Airlock did not admit. Put it first.
* An escalation with no approver is refused: give the policy an ``approver``. In an async
  run the decision runs in a worker thread.
* After the call, the result is masked as ``@Airlock`` masks a tool's result, under the
  config's ``sanitize_output``: a string or container, a ``ToolResult`` 's ``content`` and
  ``metadata``, and each item a generator tool yields. Anything else is returned as it is
  and what was found in it logged, or refused under ``withhold_unmaskable_output``.

A ``pre_hook`` cannot stand in for this: agno logs what a ``pre_hook`` raises and runs the
tool anyway (``FunctionCall._handle_pre_hook``, agno 3.3.1; agno-agi/agno#11404). The
call's session is the agno session's, else that of the ``AirlockContext`` set around the
run; its identity is the hook's ``agent_id``, else that context's. Sources: agno's tool
hooks page (https://docs.agno.com/tools/hooks) and the agno 3.3.1 source
(``agno/tools/function.py``: ``_build_hook_args``, ``_build_nested_execution_chain``,
``_execute``; ``agno/agent/_tools.py``: ``parse_tools``; ``agno/models/base.py``:
``create_function_call_result``).

agno is imported when the hook is built, so this module imports without it.
"""

from __future__ import annotations

import copy
import inspect
import warnings
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from typing import Any

from .._log import structlog
from ..config import AirlockConfig
from ..doors.engine import PolicySource
from ..doors.schema import Verdict
from ..exceptions import AirlockError
from ._engine_hooks import ToolCallGate, message, tool_objects

logger = structlog.get_logger("agent-airlock.integrations.agno")

__all__ = [
    "SUPPORTED_AGNO_VERSIONS",
    "AgnoMissingError",
    "AgnoToolRefused",
    "AirlockAgnoHook",
]

SUPPORTED_AGNO_VERSIONS: tuple[str, ...] = ("3.3.1", "3.3.6")
"""agno versions this hook has been verified against, by real agent runs
(``tests/integrations/real_sdk/test_agno.py``). Another version warns once."""

_INSTALL_HINT = 'agno is not installed. Install the extra: pip install "agent-airlock[agno]"'


class AgnoMissingError(AirlockError):
    """``AirlockAgnoHook`` was built without agno installed."""


class AgnoToolRefused(AirlockError):
    """Airlock refused a tool call; agno shows the text to the model as the call's error."""

    def __init__(self, tool: str, text: str) -> None:
        self.tool = tool
        self.text = text
        super().__init__(text)


_VERSION_WARNED = False


def _sdk() -> tuple[Any, Any, Any]:
    """agno's ``Function``, ``Toolkit`` and ``ToolResult``.

    Raises:
        AgnoMissingError: agno is not installed.
    """
    try:
        from agno.tools.function import Function, ToolResult
        from agno.tools.toolkit import Toolkit
    except ImportError as exc:
        raise AgnoMissingError(_INSTALL_HINT) from exc
    return Function, Toolkit, ToolResult


def _check_version() -> None:
    global _VERSION_WARNED
    if _VERSION_WARNED:
        return
    from importlib.metadata import PackageNotFoundError, version

    try:
        installed = version("agno")
    except PackageNotFoundError:
        installed = "unknown"
    if installed not in SUPPORTED_AGNO_VERSIONS:
        _VERSION_WARNED = True
        warnings.warn(
            f"agno {installed} is outside SUPPORTED_AGNO_VERSIONS {SUPPORTED_AGNO_VERSIONS}; "
            "the hook uses agno's public tool hooks, but this version has not been verified",
            UserWarning,
            stacklevel=3,
        )


def _run_tools(owner: Any, run_context: Any) -> list[Any]:
    """The tools agno resolved for the run: ``run_context.tools``, else the owner's list,
    then the run's ``client_tools`` (``get_resolved_tools`` and ``get_tools``, agno 3.3.1)."""
    resolved = getattr(run_context, "tools", None)
    if resolved is None:
        own = getattr(owner, "tools", None)
        resolved = own if isinstance(own, list) else None
    client = getattr(run_context, "client_tools", None) or []
    return [*(resolved or []), *client]


def _find_function(name: str, owner: Any, run_context: Any) -> Any | None:
    """The agno ``Function`` the model called, or None when it is not among the run's."""
    function, toolkit, _ = _sdk()
    for tool in _run_tools(owner, run_context):
        if isinstance(tool, dict):
            continue  # a provider's built-in tool: the provider runs it, not agno
        if isinstance(tool, toolkit):
            found = tool.get_async_functions().get(name)
            if found is not None:
                return found
        elif isinstance(tool, function):
            if tool.name == name:
                return tool
        elif callable(tool) and getattr(tool, "__name__", None) == name:
            return function.from_callable(tool)
    return None


def _tool_objects(name: str, owner: Any, run_context: Any, function_call: Any) -> tuple[Any, ...]:
    """The ``Function`` the model called, its entrypoint and the callable agno hands the
    hook: their declarations apply to the call. Only the callable when the ``Function``
    cannot be found (its schema cannot then be read either, which refuses the call)."""
    try:
        found = _find_function(name, owner, run_context)
    except Exception:  # noqa: BLE001 - _input_schema meets the same failure and refuses
        found = None
    return (*tool_objects(found, "entrypoint"), function_call)


def _input_schema(name: str, owner: Any, run_context: Any) -> Mapping[str, Any] | None:
    """The JSON Schema agno shows the model for ``name``; None when it cannot be found or
    read, which refuses the call."""
    try:
        found = _find_function(name, owner, run_context)
        if found is None:
            return None
        # Processed as parse_tools processes the run's copy, on a copy of our own.
        processed = found.model_copy(deep=False)
        processed.parameters = copy.deepcopy(found.parameters)
        processed.process_entrypoint(strict=bool(found.strict))
        schema = processed.parameters
    except Exception as exc:  # noqa: BLE001 - an unreadable schema refuses the call
        logger.warning("agno_schema_unreadable", tool=name, error_type=type(exc).__name__)
        return None
    return schema if isinstance(schema, Mapping) else None


class AirlockAgnoHook:
    """An agno tool hook deciding every tool call (see the module docstring).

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
        AgnoMissingError: agno is not installed.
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
            host="agno",
            config=config,
            agent_id=agent_id,
            agent_roles=agent_roles,
            strict_contracts=strict_contracts,
        )

    def __copy__(self) -> AirlockAgnoHook:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> AirlockAgnoHook:
        """The same hook, so every copy of an agent shares one decision state (rate limits,
        budgets): agno deep-copies an agent's ``tool_hooks`` when it copies the agent
        (``deep_copy_field``)."""
        return self

    def __call__(
        self,
        function_name: str,
        function_call: Callable[..., Any],
        arguments: dict[str, Any],
        agent: Any = None,
        team: Any = None,
        run_context: Any = None,
    ) -> Any:
        """agno's tool-hook entry point: the parameter names are the ones agno fills.

        Raises:
            AgnoToolRefused: the call is refused (synchronous runs; an async run's
                coroutine raises it).
        """
        owner = agent if agent is not None else team
        session = getattr(run_context, "session_id", None)
        session = session if isinstance(session, str) else None
        name = str(function_name)
        if inspect.iscoroutinefunction(function_call):
            return self._acall(name, function_call, arguments, owner, run_context, session)
        schema = _input_schema(name, owner, run_context)
        holders = _tool_objects(name, owner, run_context, function_call)
        self._admit(name, schema, arguments, owner, session, holders)
        return self._masked(function_call(**arguments), name, session)

    async def _acall(
        self,
        name: str,
        function_call: Callable[..., Any],
        arguments: dict[str, Any],
        owner: Any,
        run_context: Any,
        session: str | None,
    ) -> Any:
        schema = _input_schema(name, owner, run_context)
        holders = _tool_objects(name, owner, run_context, function_call)
        verdict = await self._gate.acheck(
            name, schema, lambda: arguments, session_id=session, tags_from=holders
        )
        self._apply(verdict, name, arguments, owner, session)
        return self._masked(await function_call(**arguments), name, session)

    # -- the decision -------------------------------------------------------------------

    def _admit(
        self,
        name: str,
        schema: Mapping[str, Any] | None,
        arguments: dict[str, Any],
        owner: Any,
        session: str | None,
        holders: tuple[Any, ...] = (),
    ) -> None:
        """Decide the call and :meth:`_apply` the verdict. ``holders`` are the ``Function``
        and its callables, whose declarations apply.

        Raises:
            AgnoToolRefused: as :meth:`_apply` raises it.
        """
        verdict = self._gate.check(name, schema, arguments, session_id=session, tags_from=holders)
        self._apply(verdict, name, arguments, owner, session)

    def _apply(
        self,
        verdict: Verdict,
        name: str,
        arguments: dict[str, Any],
        owner: Any,
        session: str | None,
    ) -> None:
        """Apply ``verdict``: refuse the call, or make what the gates changed of
        ``arguments``, in place.

        Raises:
            AgnoToolRefused: the call is refused, or the gates changed it and the change
                cannot reach the tool.
        """
        if verdict.decision != "allow":
            # No deferral is configured, so "ask" cannot come back; refused all the same.
            logger.info("agno_call_refused", tool=name, decision=verdict.decision)
            raise AgnoToolRefused(name, message(verdict))
        admitted = verdict.updated_arguments
        if admitted is None or admitted == arguments:
            return
        if arguments and self._outermost(owner):
            arguments.clear()
            arguments.update(admitted)
            return
        changed = sorted(set(arguments) ^ set(admitted) | _differing(arguments, admitted))
        text = (
            f"AIRLOCK_BLOCK: the call to '{name}' was admitted only with its arguments "
            f"changed ({', '.join(changed)}), and agno runs a tool with the arguments the "
            "model sent unless the Airlock hook is first in tool_hooks, so it is refused"
        )
        self._gate.record(
            name, blocked=True, reason=text, block_reason="policy_indeterminate",
            rule_id="arguments_not_applied", session_id=session,
        )  # fmt: skip
        raise AgnoToolRefused(name, text)

    def _outermost(self, owner: Any) -> bool:
        """Whether this hook is first in the owner's ``tool_hooks``: agno runs that list
        outside in, and only the first hook holds the dict agno runs the tool with."""
        hooks = getattr(owner, "tool_hooks", None)
        return isinstance(hooks, list) and bool(hooks) and hooks[0] is self

    # -- the result ---------------------------------------------------------------------

    def _masked(self, result: Any, name: str, session: str | None) -> Any:
        """``result`` masked, keeping its type.

        Raises:
            AgnoToolRefused: the result is withheld.
        """
        if inspect.isgenerator(result):
            return self._masked_items(result, name, session)
        if inspect.isasyncgen(result):
            return self._amasked_items(result, name, session)
        tool_result = _sdk()[2]
        if isinstance(result, tool_result):
            content = self._sanitized(result.content, name, session)
            metadata = self._sanitized(result.metadata, name, session)
            if content is result.content and metadata is result.metadata:
                return result
            return result.model_copy(update={"content": content, "metadata": metadata})
        return self._sanitized(result, name, session)

    def _sanitized(self, value: Any, name: str, session: str | None) -> Any:
        masked, refusal = self._gate.sanitized(value, name, session_id=session)
        if refusal is not None:
            raise AgnoToolRefused(name, refusal)
        return masked

    def _masked_items(self, items: Iterator[Any], name: str, session: str | None) -> Iterator[Any]:
        for item in items:
            yield self._sanitized(item, name, session)

    async def _amasked_items(
        self, items: AsyncIterator[Any], name: str, session: str | None
    ) -> AsyncIterator[Any]:
        async for item in items:
            yield self._sanitized(item, name, session)


def _differing(before: Mapping[str, Any], after: Mapping[str, Any]) -> set[str]:
    """The keys both hold with different values (named in a refusal, never the values)."""
    return {key for key in set(before) & set(after) if before[key] != after[key]}
