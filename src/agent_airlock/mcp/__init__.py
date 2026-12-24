"""FastMCP integration for Agent-Airlock.

Provides integration with FastMCP servers:
- Decorator composition (@mcp.tool + @MCPAirlock, or @secure_tool(mcp))
- Refused calls raised as FastMCP's ``ToolError``, which the client receives as an error
  result carrying the refusal and its fix hints
- Progress notifications at the start and end of a call
- ``MCPContextExtractor`` for reading identifiers off a FastMCP ``Context``
- ``create_secure_mcp_server(..., pin_guard=...)``: the server's own tools checked against
  a ``ToolDefinitionPinGuard`` at startup and on every ``tools/list`` and ``tools/call``
  (V0.10.29)

FastMCP validates and coerces a call's arguments against the tool's schema before the
tool, and so Airlock, sees them.
"""

from __future__ import annotations

import contextlib
import functools
import inspect
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any, ParamSpec, TypeVar

from .._log import structlog
from ..config import DEFAULT_CONFIG, AirlockConfig
from ..exceptions import AirlockError
from ..mcp_spec.tool_definition_pin_guard import ToolListingDriftError
from ..policy import SecurityPolicy

if TYPE_CHECKING:
    from fastmcp import Context

    from ..mcp_spec.tool_definition_pin_guard import ToolDefinitionPinGuard, ToolListingDecision

logger = structlog.get_logger("agent-airlock.mcp")

P = ParamSpec("P")
R = TypeVar("R")


def _check_fastmcp_available() -> bool:
    """Check if FastMCP is installed."""
    try:
        import fastmcp  # noqa: F401 - probes the [mcp] extra

        return True
    except ImportError:
        return False


def _is_refusal(result: Any) -> bool:
    """Whether ``result`` is Airlock's own refusal (``AirlockResponse.to_dict()``).

    ``status == "blocked"`` is checked as well as ``success``: a tool may itself return a
    dict with ``"success": False``, and that is its result, not a refusal.
    """
    return (
        isinstance(result, dict)
        and result.get("success") is False
        and result.get("status") == "blocked"
    )


def _refusal_text(refusal: dict[str, Any]) -> str:
    """The refusal as the text the model reads: the error, then the fix hints."""
    text = f"Error: {refusal.get('error', 'Unknown error')}"
    hints = refusal.get("fix_hints") or []
    if hints:
        text += "\n\nSuggested fixes:\n" + "\n".join(f"- {hint}" for hint in hints)
    return text


def _refuse(refusal: dict[str, Any]) -> str:
    """Raise FastMCP's ToolError with the refusal text; without FastMCP, return the text.

    FastMCP sends a ToolError to the client as an error result with this text, whatever
    the tool's return type. Until 0.10.18 the text was returned as the tool's result,
    which fails FastMCP's output-schema check on a tool declared ``-> dict`` or
    ``-> int``, so the client got a schema error instead of the refusal.
    """
    text = _refusal_text(refusal)
    try:
        from fastmcp.exceptions import ToolError
    except ImportError:
        return text
    raise ToolError(text)


def _mcp_context(kwargs: dict[str, Any]) -> Any | None:
    """The FastMCP ``Context`` among a tool's arguments, whatever its parameter is named."""
    try:
        from fastmcp import Context
    except ImportError:
        return kwargs.get("ctx")
    for value in kwargs.values():
        if isinstance(value, Context):
            return value
    return kwargs.get("ctx")


async def _report_progress_async(ctx: Any, progress: float, message: str, function: str) -> None:
    """Send a progress notification from an async tool. Never fails the call."""
    try:
        outcome = ctx.report_progress(progress, 100, message)
        if inspect.isawaitable(outcome):
            await outcome
    except Exception as e:
        logger.debug("progress_report_failed", function=function, progress=progress, error=str(e))


def _report_progress_sync(ctx: Any, progress: float, message: str, function: str) -> None:
    """Send a progress notification from a sync tool. Never fails the call.

    ``Context.report_progress`` is a coroutine function. FastMCP 3.x and later run a sync
    tool in an AnyIO worker thread, from which it can be run on the server's event loop.
    FastMCP 2.x runs a sync tool on the event loop's own thread, where nothing can be
    awaited, so no notification is sent there.
    """
    try:
        from anyio.from_thread import run as run_on_event_loop

        run_on_event_loop(ctx.report_progress, progress, 100, message)
    except Exception as e:
        logger.debug("progress_report_failed", function=function, progress=progress, error=str(e))


class MCPAirlock:
    """MCP-aware Airlock decorator for FastMCP tools.

    Provides the same security features as @Airlock but with MCP-specific
    enhancements:
    - A refused call raises FastMCP's ``ToolError``, so the client receives an error
      result carrying the refusal and its fix hints, for sync and async tools alike
    - Optional progress notifications at the start and end of each call

    It does not derive an agent identity from the MCP session. ``MCPContextExtractor``
    reads identifiers off a ``Context``, but ``client_id`` is whatever the client sends,
    so it is not a basis for access checks.

    Example:
        from fastmcp import FastMCP
        from agent_airlock.mcp import MCPAirlock, secure_tool

        mcp = FastMCP("My Server")

        @mcp.tool
        @MCPAirlock()
        def read_file(filename: str) -> str:
            with open(filename) as f:
                return f.read()

        # Or use the convenience decorator:
        @secure_tool(mcp)
        def write_file(filename: str, content: str) -> str:
            with open(filename, 'w') as f:
                f.write(content)
            return "Written"
    """

    def __init__(
        self,
        *,
        sandbox: bool = False,
        config: AirlockConfig | None = None,
        policy: SecurityPolicy | None = None,
        report_progress: bool = False,
        tool_origin: str | None = None,
    ) -> None:
        """Initialize the MCP Airlock decorator.

        Args:
            sandbox: If True, execute in E2B sandbox.
            config: Configuration options.
            policy: Security policy to enforce.
            report_progress: If True, send a progress notification (0 of 100, then 100
                of 100) at the start and end of each call, through the tool's
                FastMCP ``Context``. A client receives them only when it asked for
                progress; from a sync tool they are sent on FastMCP 3.x and later.
            tool_origin: V0.12.0. Where the tool comes from (``"mcp:<server name>"``), for
                each call's audit and decision records when the host declares no
                ``tool_origin`` on the call's context metadata. ``secure_tool`` and
                ``create_secure_mcp_server`` set it from the server's name.

        Raises:
            TypeError: ``tool_origin`` is not a string.
        """
        if tool_origin is not None and not isinstance(tool_origin, str):
            raise TypeError(f"tool_origin must be a str, got {type(tool_origin).__name__}")
        self.sandbox = sandbox
        self.config = config or DEFAULT_CONFIG
        self.policy = policy
        self.report_progress = report_progress
        self.tool_origin = tool_origin
        # V0.12.0: looks up the definition the tool is pinned at, at call time (a pin can
        # be approved after registration); set by create_secure_mcp_server(pin_guard=...).
        self._definition_digest: Callable[[], str | None] | None = None

    def __call__(self, func: Callable[P, R]) -> Callable[P, R]:
        """Apply the decorator to a function."""
        # Import here to avoid circular imports
        from ..core import Airlock

        # Create base Airlock decorator
        airlock = Airlock(
            sandbox=self.sandbox,
            config=self.config,
            policy=self.policy,
            return_dict=False,  # MCP tools should return direct values
        )
        airlock._tool_origin = self.tool_origin
        airlock._tool_definition_digest = self._definition_digest

        # Wrap with Airlock first
        airlocked_func = airlock(func)
        name = func.__name__
        wrapper: Callable[..., Any]

        # Until 0.10.18 an async tool got the sync wrapper below: the refusal check saw a
        # coroutine, so a refused async call returned Airlock's raw response dict, and the
        # progress coroutines were never awaited (with the message passed as ``total``).
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
                ctx = _mcp_context(kwargs) if self.report_progress else None
                if ctx is not None:
                    await _report_progress_async(ctx, 0, f"Starting {name}...", name)

                result = await airlocked_func(*args, **kwargs)  # type: ignore[misc]
                if _is_refusal(result):
                    return _refuse(result)

                if ctx is not None:
                    await _report_progress_async(ctx, 100, f"Completed {name}", name)
                return result

            wrapper = async_wrapper
        else:

            @functools.wraps(func)
            def sync_wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
                ctx = _mcp_context(kwargs) if self.report_progress else None
                if ctx is not None:
                    _report_progress_sync(ctx, 0, f"Starting {name}...", name)

                result = airlocked_func(*args, **kwargs)
                if _is_refusal(result):
                    return _refuse(result)  # type: ignore[arg-type]

                if ctx is not None:
                    _report_progress_sync(ctx, 100, f"Completed {name}", name)
                return result

            wrapper = sync_wrapper

        # Preserve function signature for MCP/LLM framework introspection
        # FastMCP and other frameworks use inspect.signature() to generate
        # JSON schemas for tool calls
        with contextlib.suppress(ValueError, TypeError):
            wrapper.__signature__ = inspect.signature(func)  # type: ignore[union-attr]

        wrapper.__annotations__ = getattr(func, "__annotations__", {})
        # (1.3.0) mark the ``@Airlock`` wrapper beneath, as a decorator that copies its
        # attributes would: ``@argument_roles`` and ``@requires`` applied above this one
        # reach it (they set their attribute on the marked wrapper, which reads it per call)
        wrapper.__airlock_wrapper__ = airlocked_func  # type: ignore[union-attr]

        return wrapper  # type: ignore[return-value]


def secure_tool(
    mcp: Any,
    *,
    sandbox: bool = False,
    config: AirlockConfig | None = None,
    policy: SecurityPolicy | None = None,
    name: str | None = None,
    description: str | None = None,
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Convenience decorator that combines @mcp.tool and @MCPAirlock.

    This is the recommended way to create secure MCP tools.

    Example:
        from fastmcp import FastMCP
        from agent_airlock.mcp import secure_tool

        mcp = FastMCP("Secure Server")

        @secure_tool(mcp, sandbox=True)
        def run_code(code: str) -> str:
            '''Execute code safely in sandbox.'''
            exec(code)
            return "Executed"

        @secure_tool(mcp, policy=READ_ONLY_POLICY)
        def read_database(query: str) -> list:
            '''Query the database (read-only).'''
            return db.execute(query)

    Args:
        mcp: FastMCP instance.
        sandbox: If True, execute in E2B sandbox.
        config: Configuration options.
        policy: Security policy to enforce.
        name: Optional tool name (defaults to function name).
        description: Optional tool description (defaults to docstring).

    Each call's audit and decision records name the server as the tool's origin,
    ``"mcp:<mcp.name>"`` (V0.12.0), unless the host declares ``tool_origin`` on the call's
    context metadata.

    Returns:
        Decorator function.
    """
    return _secure_tool(
        mcp,
        sandbox=sandbox,
        config=config,
        policy=policy,
        name=name,
        description=description,
        tool_origin=_server_origin(mcp),
        pin_guard=None,
    )


def _server_origin(mcp: Any) -> str | None:
    """``"mcp:<name>"`` for a server whose ``name`` is a non-empty string, else None."""
    try:
        name = getattr(mcp, "name", None)
    except Exception:  # noqa: BLE001 - a server whose name cannot be read is not named
        return None
    return f"mcp:{name}" if isinstance(name, str) and name else None


def _pinned_digest(guard: ToolDefinitionPinGuard, tool_name: str) -> Callable[[], str | None]:
    """A lookup of the definition ``tool_name`` is pinned at in ``guard``, at call time, as
    ``"v<pin version>:<digest>"``; None while it has no pin."""

    def lookup() -> str | None:
        pin = guard.pins.get(tool_name)
        return f"v{pin[1]}:{pin[0]}" if pin is not None else None

    return lookup


def _secure_tool(
    mcp: Any,
    *,
    sandbox: bool,
    config: AirlockConfig | None,
    policy: SecurityPolicy | None,
    name: str | None,
    description: str | None,
    tool_origin: str | None,
    pin_guard: ToolDefinitionPinGuard | None,
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """:func:`secure_tool`'s work, with the origin and the pin guard its records name."""

    def decorator(func: Callable[P, R]) -> Callable[P, R]:
        # Apply MCPAirlock first
        airlock = MCPAirlock(
            sandbox=sandbox,
            config=config,
            policy=policy,
            report_progress=True,
            tool_origin=tool_origin,
        )
        if pin_guard is not None:
            airlock._definition_digest = _pinned_digest(pin_guard, name or func.__name__)
        secured = airlock(func)

        # Then register with MCP
        tool_kwargs: dict[str, Any] = {}
        if name:
            tool_kwargs["name"] = name
        if description:
            tool_kwargs["description"] = description

        return mcp.tool(**tool_kwargs)(secured)  # type: ignore[no-any-return]

    return decorator


def _fields(audit_event: dict[str, Any]) -> dict[str, Any]:
    """An audit event's fields as log keywords: its ``event`` name is the log line's own."""
    return {key: value for key, value in audit_event.items() if key != "event"}


def _wire_definition(tool: Any) -> Any:
    """A FastMCP tool as the definition ``tools/list`` sends for it."""
    return tool.to_mcp_tool().model_dump(by_alias=True, exclude_none=True, mode="json")


async def tool_definitions(server: Any) -> list[dict[str, Any]]:
    """The definitions a FastMCP server serves, one per tool name: the version a call of
    that name resolves to. Approve them into a ``ToolDefinitionPinGuard`` to pin the server's
    own tools, and keep ``guard.pins`` (V0.10.29)."""
    names = sorted({tool.name for tool in await _server_tools(server)})
    definitions = []
    for tool_name in names:
        tool = await _server_tool(server, tool_name)
        if tool is not None:
            definitions.append(_wire_definition(tool))
    return definitions


async def _server_tools(server: Any) -> list[Any]:
    """Every tool a FastMCP server holds, without running its middleware.

    FastMCP 3 and later have ``list_tools(run_middleware=False)``; FastMCP 2 has only
    ``get_tools()``, a dict by name. ``[mcp]`` allows both, and until 0.10.33 ``pin_guard``
    called the first alone, so a 2.x server raised ``AttributeError`` at startup.
    """
    list_tools = getattr(server, "list_tools", None)
    if list_tools is not None:
        return list(await list_tools(run_middleware=False))
    get_tools = getattr(server, "get_tools", None)
    if get_tools is not None:
        return list((await get_tools()).values())
    raise TypeError(
        f"{type(server).__name__} has neither list_tools nor get_tools, so its tools cannot "
        "be checked against their pins"
    )


def _not_found() -> tuple[type[BaseException], ...]:
    """FastMCP's ``NotFoundError``, which FastMCP 2 raises for an unknown name."""
    try:
        from fastmcp.exceptions import NotFoundError
    except ImportError:  # pragma: no cover - every FastMCP the pin allows defines it
        return ()
    return (NotFoundError,)


async def _server_tool(server: Any, tool_name: str, version: Any = None) -> Any:
    """The tool a call of ``tool_name`` resolves to, or None when there is none.

    ``version`` is the FastMCP ``VersionSpec`` the call names, None for none (FastMCP 3 and
    later then pick the newest version the caller may use). FastMCP 3 and later return None
    for an unknown name; FastMCP 2 raises ``NotFoundError``.
    """
    try:
        if version is None:
            return await server.get_tool(tool_name)
        return await server.get_tool(tool_name, version)
    except _not_found():
        return None


async def _app_tool(server: Any, tool_name: str, version: Any) -> Any:
    """The app tool a hashed address reaches, or None.

    The address is ``<hash>_<name>``, ``__<hash>_<name>`` since FastMCP 4.2, read with
    FastMCP's own ``parse_hashed_backend_name``. Looked up as FastMCP's core looks it up
    when no tool has that name: ``get_tool_by_hash``
    with the call's version where it takes one (FastMCP 4.2), without it where it does not
    (3.4 to 4.1, whose core passes none). FastMCP before 3.4 has no such address.
    """
    by_hash = getattr(server, "get_tool_by_hash", None)
    if by_hash is None:
        return None
    try:
        from fastmcp.server.providers.addressing import parse_hashed_backend_name
    except ImportError:
        return None
    parsed = parse_hashed_backend_name(tool_name)
    if parsed is None:
        return None
    digest, local_name = parsed
    try:
        if "version" in inspect.signature(by_hash).parameters:
            return await by_hash(digest, local_name, version=version)
        return await by_hash(digest, local_name)
    except _not_found():
        return None


async def _resolve(server: Any, tool_name: str, version: Any) -> Any:
    """The tool a call of ``tool_name`` at ``version`` runs: by name, then by address."""
    tool = await _server_tool(server, tool_name, version)
    if tool is None:
        tool = await _app_tool(server, tool_name, version)
    return tool


def _injected_tool(server: Any, tool_name: str) -> Any:
    """The tool a ``ToolInjectionMiddleware`` answers a call of ``tool_name`` with, or None.

    Where that middleware answers a call itself (FastMCP 2, FastMCP 3 before 3.4.17 and 4.0,
    which define ``on_call_tool`` on it), the tool it holds runs whatever version the call
    names and whatever the server's own tool of that name is, and ``get_tool`` does not know
    it. Later releases serve injected tools through ``get_tool``. One placed before Airlock's
    middleware answers before Airlock sees the call, so the first in the chain that holds the
    name is the one that runs.
    """
    try:
        from fastmcp.server.middleware.tool_injection import ToolInjectionMiddleware
    except ImportError:
        return None
    if "on_call_tool" not in vars(ToolInjectionMiddleware):
        return None
    for each in getattr(server, "middleware", ()):
        if isinstance(each, ToolInjectionMiddleware):
            held = getattr(each, "_tools_to_inject_by_name", None)
            if isinstance(held, Mapping) and tool_name in held:
                return held[tool_name]
    return None


def _keeps_versions(server: Any) -> bool:
    """Whether this FastMCP may hold several versions of one tool name (3.0 and later).

    FastMCP 2 has none: its ``get_tool`` takes no version and returns the tool a call runs.
    A tool it mounts under a prefix keeps its own ``name``, so counting tools by ``name``
    there checked a tool no call of that name reaches.
    """
    get_tool = getattr(server, "get_tool", None)
    if get_tool is None:
        return True
    try:
        return "version" in inspect.signature(get_tool).parameters
    except (TypeError, ValueError):  # a signature that cannot be read takes the stricter path
        return True


async def check_server_tools(server: Any, guard: ToolDefinitionPinGuard) -> ToolListingDecision:
    """Judge a FastMCP server's own tools against ``guard``'s pins (V0.10.29).

    Raises:
        ToolListingDriftError: A tool is unpinned or has drifted and ``guard.enforce`` is on.
    """
    decision = guard.check_listing(await tool_definitions(server))
    if not decision.allowed:
        logger.warning("mcp_server_tools_refused", **_fields(decision.audit_event))
        if guard.enforce:
            raise ToolListingDriftError(decision)
    return decision


async def _warn_on_versions_not_admitted(server: Any, guard: ToolDefinitionPinGuard) -> None:
    """Log one warning naming each tool that has a version the pins do not admit.

    ``tools/list`` shows one version per name, the one ``tool_definitions`` pins, but a call
    may name another (FastMCP 3 and later); such a call is refused, and this says so early.
    """
    if not _keeps_versions(server):
        return
    versions: dict[str, list[Any]] = {}
    for tool in await _server_tools(server):
        versions.setdefault(tool.name, []).append(tool)
    names = sorted(
        name
        for name, tools in versions.items()
        if len(tools) > 1 and any(not guard.check(_wire_definition(t)).allowed for t in tools)
    )
    if names:
        logger.warning(
            "mcp_tool_versions_not_admitted",
            tools=names,
            detail="a call naming a version the pins do not admit is refused",
        )


def _tool_pin_lifespan(guard: ToolDefinitionPinGuard) -> Callable[[Any], Any]:
    """A FastMCP lifespan that refuses to start serving while a tool is not admitted."""

    @contextlib.asynccontextmanager
    async def lifespan(server: Any) -> Any:
        await check_server_tools(server, guard)
        await _warn_on_versions_not_admitted(server, guard)
        yield {}

    return lifespan


def _version_reader() -> Callable[[Any], Any] | None:
    """FastMCP's own reader of the version a ``tools/call`` message names, or None.

    ``fastmcp.server.middleware.authorization._requested_version`` takes the message's
    ``_meta`` (a model on MCP SDK 1, a dict on SDK 2) and returns a ``VersionSpec``, or None
    for none or for one it cannot read. FastMCP 4.2's core reads the message back with it
    after the middleware ran (``_message_version``); FastMCP before 3.4.3 has none.
    """
    try:
        from fastmcp.server.middleware.authorization import _requested_version
    except ImportError:
        return None
    reader: Callable[[Any], Any] = _requested_version
    return reader


def _shows_version() -> bool:
    """Whether this FastMCP names a call's version in the message a middleware reads.

    fastmcp-slim 3.4.3 added ``_version_request_meta`` for it. Before that, and on FastMCP 2,
    the version a call runs never reaches a middleware. A FastMCP without the name takes the
    stricter path: every version of the name must meet the pin.
    """
    try:
        import fastmcp.server.server as server_module
    except ImportError:
        return False
    return hasattr(server_module, "_version_request_meta")


def _plain_meta() -> bool:
    """Whether a request's ``_meta`` is a plain dict (MCP SDK 2) rather than a model (SDK 1)."""
    try:
        from mcp.types import RequestParams
    except ImportError:
        return True
    return not hasattr(RequestParams, "Meta")


def _names_a_version(meta: Any) -> bool:
    """Whether a message's ``_meta`` holds anything in the place FastMCP reads a version from.

    A ``fastmcp`` entry that is not a mapping counts: what it means cannot be read.
    """
    if meta is None:
        return False
    if hasattr(meta, "model_dump"):
        meta = meta.model_dump(exclude_none=True)
    if not isinstance(meta, Mapping):
        return True
    fastmcp_meta = meta.get("fastmcp")
    if fastmcp_meta is None:
        return False
    return not isinstance(fastmcp_meta, Mapping) or fastmcp_meta.get("version") is not None


def _at_version(context: Any, version: str) -> Any:
    """``context`` with its message naming ``version`` alone, in the shape FastMCP writes.

    Any other key FastMCP put beside it (``auth_pinned``, which lets a later
    ``AuthMiddleware`` lower the version) is dropped, so a later middleware, FastMCP's core
    and a task extension all read the version that was checked as the one the caller named.
    """
    meta = dict(context.message.meta or {})
    meta["fastmcp"] = {"version": version}
    return context.copy(message=context.message.model_copy(update={"meta": meta}))


class _CallRefused(AirlockError):
    """A ``tools/call`` the pins do not admit; ``detail`` is the text the client receives."""

    def __init__(self, detail: str, audit_event: dict[str, Any] | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        self.audit_event = audit_event


def _request_version_unread(context: Any) -> bool:
    """Whether the request's own ``_meta`` names a version FastMCP's wire reader drops.

    FastMCP reads ``_meta.fastmcp.version`` from the wire only as a non-empty string and
    drops anything else before a middleware sees the message, but a proxied tool forwards
    the request's own ``_meta`` to its backend, which then runs a version of its choosing.
    Such a value is refused like one FastMCP cannot read in the message. A call with no
    request (in-process) has none.
    """
    request = getattr(getattr(context, "fastmcp_context", None), "request_context", None)
    meta = getattr(request, "meta", None)
    if meta is None:
        return False
    if hasattr(meta, "model_dump"):
        meta = meta.model_dump()
    if not isinstance(meta, Mapping):
        return True
    fastmcp_meta = meta.get("fastmcp")
    if not isinstance(fastmcp_meta, Mapping) or "version" not in fastmcp_meta:
        return False
    value = fastmcp_meta["version"]
    return not (isinstance(value, str) and value)


def _call_version(message: Any, reader: Callable[[Any], Any]) -> Any:
    """The ``VersionSpec`` a ``tools/call`` message names, read with FastMCP's reader.

    Returns None when the message names none.

    Raises:
        _CallRefused: The message holds a version that reader cannot read: it is never
            taken for "no version".
    """
    if not _names_a_version(message.meta):
        return None
    version = reader(message.meta)
    if version is None:
        raise _CallRefused(
            f"the version the call to '{message.name}' names cannot be read as FastMCP "
            "reads it, so it cannot be checked against its pin"
        )
    return version


def _has_auth_middleware(server: Any) -> bool:
    """Whether an ``AuthMiddleware`` may pick the version a call that names none runs."""
    try:
        from fastmcp.server.middleware.authorization import AuthMiddleware
    except ImportError:
        return False
    return any(isinstance(each, AuthMiddleware) for each in getattr(server, "middleware", ()))


async def _versions_named(
    context: Any,
    server: Any,
    tool: Any,
    version: Any,
    guard: ToolDefinitionPinGuard,
    reader: Callable[[Any], Any],
) -> tuple[Any, list[Any]]:
    """On MCP SDK 2: ``context`` with the checked tool's version named in its message, and
    the further tools to check (FastMCP 4.2 runs the version the message names).

    A call is left as it came when an ``AuthMiddleware`` may pick or lower the version it
    runs (one before Airlock's marks its choice so that a later one may lower it) and every
    version of the name is admitted: whichever version then runs meets its pin.

    Raises:
        _CallRefused: The named version resolves to no tool.
    """
    tool_name = context.message.name
    if _has_auth_middleware(server):
        names = {tool_name, tool.name}
        versions = [t for t in await _server_tools(server) if t.name in names]
        if all(guard.check(_wire_definition(each)).allowed for each in versions):
            return context, versions
    context = _at_version(context, tool.version)
    pinned = reader(context.message.meta)
    if pinned is not None and pinned == version:
        return context, []
    # A backstop: FastMCP's own providers resolve the written version to the same tool.
    again = await _resolve(server, tool_name, pinned) if pinned is not None else None
    if again is None:
        raise _CallRefused(f"the definition of '{tool_name}' at '{tool.version}' could not be read")
    return context, [again]


async def _tools_run(
    context: Any, server: Any, guard: ToolDefinitionPinGuard
) -> tuple[Any, list[Any]]:
    """``context`` (on MCP SDK 2 with the checked version written in) and every server tool
    the call may run: the one it resolves to, and where the message does not show the version
    (FastMCP 3 before 3.4.3) every tool of that name.

    Raises:
        _CallRefused: The call's version cannot be read, or it resolves to no tool.
    """
    tool_name = context.message.name
    reader = _version_reader() if _shows_version() else None
    version = _call_version(context.message, reader) if reader is not None else None
    tool = await _resolve(server, tool_name, version)
    if tool is None:
        raise _CallRefused(
            f"the definition of '{tool_name}' could not be read at the version the call names"
        )
    checked = [tool]
    if reader is None:
        if _keeps_versions(server):
            names = {tool_name, tool.name}
            checked.extend(t for t in await _server_tools(server) if t.name in names)
    elif _plain_meta() and isinstance(getattr(tool, "version", None), str) and tool.version:
        context, further = await _versions_named(context, server, tool, version, guard, reader)
        checked.extend(further)
    return context, checked


async def _admitted_call(context: Any, guard: ToolDefinitionPinGuard) -> Any:
    """``context`` once every tool definition the call may run meets its pin.

    The call's version is read as FastMCP reads it and looked up as FastMCP's core looks it
    up, by name and then by app tool address. Where the message does not show the version
    (FastMCP before 3.4.3), it is not read: every version of the name is checked instead.
    A middleware placed before Airlock that rewrites the version in ``_meta`` is outside this
    check, since FastMCP 3.4.3 to 4.1 run the version the request named, not the message's;
    a client cannot make that rewrite.

    A tool a ``ToolInjectionMiddleware`` answers with is checked as the tool that runs.

    Raises:
        _CallRefused: A definition does not meet its pin, or what runs cannot be read.
    """
    tool_name = context.message.name
    server = getattr(context.fastmcp_context, "fastmcp", None)
    if server is None:
        raise _CallRefused(
            f"the definition of '{tool_name}' could not be read, so it cannot be checked "
            "against its pin"
        )
    if _request_version_unread(context):
        raise _CallRefused(
            f"the version the call to '{tool_name}' names cannot be read as FastMCP reads it, "
            "so it cannot be checked against its pin"
        )
    injected = _injected_tool(server, tool_name)
    if injected is not None:
        checked = [injected]
    else:
        context, checked = await _tools_run(context, server, guard)
    for each in checked:
        decision = guard.check(_wire_definition(each))
        if not decision.allowed:
            raise _CallRefused(decision.detail, decision.audit_event)
    return context


def _tool_pin_middleware(guard: ToolDefinitionPinGuard) -> Any:
    """FastMCP middleware: list only admitted tools and refuse a call of any other.

    Every ``tools/list`` is checked, so a tool added or changed after startup is caught
    the next time a client lists, after the ``list_changed`` notification FastMCP sends.
    A call is checked at the version it names and by an app tool's hashed address too
    (:func:`_admitted_call`). With ``guard.enforce`` off a call is passed on
    as it came.
    """
    from fastmcp.exceptions import ToolError
    from fastmcp.server.middleware import Middleware

    class ToolPinMiddleware(Middleware):  # type: ignore[misc,unused-ignore]  # Any without fastmcp
        async def on_list_tools(self, context: Any, call_next: Any) -> Any:
            tools = await call_next(context)
            kept = []
            for tool in tools:
                decision = guard.check(_wire_definition(tool))
                if decision.allowed or not guard.enforce:
                    kept.append(tool)
                else:
                    logger.warning("mcp_tool_not_listed", **_fields(decision.audit_event))
            return kept

        async def on_call_tool(self, context: Any, call_next: Any) -> Any:
            if not guard.enforce:
                return await call_next(context)
            try:
                context = await _admitted_call(context, guard)
            except _CallRefused as refused:
                fields = refused.audit_event or {"tool": context.message.name}
                logger.warning("mcp_tool_call_refused", **_fields(fields))
                raise ToolError(f"AIRLOCK_BLOCK: {refused.detail}") from None
            except ToolError:
                raise
            except Exception as exc:  # noqa: BLE001 - a lookup that fails shows nothing to check
                logger.warning(
                    "mcp_tool_call_refused", tool=context.message.name, error=type(exc).__name__
                )
                raise ToolError(
                    f"AIRLOCK_BLOCK: the definition of '{context.message.name}' could not be "
                    "read, so it cannot be checked against its pin"
                ) from exc
            return await call_next(context)

    return ToolPinMiddleware()


def create_secure_mcp_server(
    name: str,
    *,
    config: AirlockConfig | None = None,
    default_policy: SecurityPolicy | None = None,
    pin_guard: ToolDefinitionPinGuard | None = None,
) -> tuple[Any, Callable[..., Any]]:
    """Create a FastMCP server with pre-configured Airlock security.

    Returns a tuple of (mcp_server, secure_tool_decorator).

    Example:
        from agent_airlock.mcp import create_secure_mcp_server

        mcp, secure = create_secure_mcp_server(
            "My Secure Server",
            default_policy=READ_ONLY_POLICY,
        )

        @secure
        def read_file(path: str) -> str:
            with open(path) as f:
                return f.read()

        @secure(sandbox=True)  # Override for dangerous operations
        def run_script(code: str) -> str:
            exec(code)
            return "Done"

    Args:
        name: Name of the MCP server.
        config: Default Airlock configuration.
        default_policy: Default security policy for all tools.
        pin_guard: V0.10.29. Pins for the server's own tools
            (:class:`~agent_airlock.mcp_spec.tool_definition_pin_guard.ToolDefinitionPinGuard`).
            The server refuses to start while one of its tools is unpinned or drifted, and
            afterwards lists only the tools the pins admit and refuses a call of any other.
            A call is checked at the tool version it names, read as FastMCP reads it, and
            an app tool's hashed address is checked like its name; a name or version that
            resolves to no tool is refused. Where FastMCP does not show a middleware the
            version (before 3.4.3), every version of the name must be admitted. With the
            guard's ``enforce`` off, startup logs what it would refuse, and listings and
            calls pass unchanged. Since 0.12.0 each call's audit
            and decision records carry the definition its tool is pinned at, as
            ``tool_definition_digest`` (``"v<pin version>:<digest>"``), looked up when the
            call is recorded; a tool with no pin has none.

    Each call's records name the server as the tool's origin, ``"mcp:<name>"``
    (V0.12.0), unless the host declares ``tool_origin`` on the call's context metadata.

    Returns:
        Tuple of (FastMCP instance, secure_tool decorator).

    Raises:
        ImportError: If FastMCP is not installed.
    """
    if not _check_fastmcp_available():
        raise ImportError(
            "FastMCP is required for MCP integration. Install with: pip install agent-airlock[mcp]"
        )

    from fastmcp import FastMCP

    if pin_guard is None:
        mcp = FastMCP(name)
    else:
        mcp = FastMCP(
            name,
            middleware=[_tool_pin_middleware(pin_guard)],
            lifespan=_tool_pin_lifespan(pin_guard),
        )
    config = config or DEFAULT_CONFIG
    origin = f"mcp:{name}" if isinstance(name, str) and name else _server_origin(mcp)

    def make_secure_tool(
        func: Callable[P, R] | None = None,
        *,
        sandbox: bool = False,
        policy: SecurityPolicy | None = None,
        tool_name: str | None = None,
        tool_description: str | None = None,
    ) -> Callable[P, R] | Callable[[Callable[P, R]], Callable[P, R]]:
        """Create a secure tool with optional overrides."""
        effective_policy = policy or default_policy

        def decorator(fn: Callable[P, R]) -> Callable[P, R]:
            return _secure_tool(
                mcp,
                sandbox=sandbox,
                config=config,
                policy=effective_policy,
                name=tool_name,
                description=tool_description,
                tool_origin=origin,
                pin_guard=pin_guard,
            )(fn)

        if func is None:
            return decorator
        return decorator(func)

    return mcp, make_secure_tool


class MCPContextExtractor:
    """Utility class for extracting information from MCP context.

    Use this to build agent identity from MCP requests.
    """

    @staticmethod
    def extract_agent_id(ctx: Context) -> str | None:
        """Extract an identifier from MCP context.

        Returns the first of ``client_id``, ``session_id`` and ``request_id`` that has a
        value, or None when none does or reading one raises. A FastMCP ``Context`` has all
        three and leaves ``client_id`` None unless the client sends one; until 0.10.18 that
        None came back as the string ``"None"``. ``client_id`` is whatever the client
        sends, so do not base access checks on it.
        """
        for field_name in ("client_id", "session_id", "request_id"):
            try:
                value = getattr(ctx, field_name, None)
            except Exception as e:
                logger.debug(
                    "context_extraction_failed",
                    field=field_name,
                    error=str(e),
                )
                return None
            if value is not None and value != "":
                return str(value)
        return None

    @staticmethod
    def extract_metadata(ctx: Context) -> dict[str, Any]:
        """Extract metadata from MCP context."""
        metadata: dict[str, Any] = {}

        try:
            if hasattr(ctx, "client_info"):
                metadata["client_info"] = ctx.client_info
            if hasattr(ctx, "protocol_version"):
                metadata["protocol_version"] = ctx.protocol_version
        except Exception as e:
            logger.debug(
                "metadata_extraction_failed",
                error=str(e),
            )

        return metadata


# Re-export for convenience
__all__ = [
    "MCPAirlock",
    "MCPContextExtractor",
    "check_server_tools",
    "create_secure_mcp_server",
    "secure_tool",
    "tool_definitions",
]
