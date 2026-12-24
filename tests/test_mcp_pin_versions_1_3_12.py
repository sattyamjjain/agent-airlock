"""1.3.12: ``create_secure_mcp_server(pin_guard=...)`` checks the tool version a call runs.

FastMCP 3 and later keep several versions of one tool name, and a call names one in
``_meta["fastmcp"]["version"]`` (or a server calls ``call_tool(..., version=...)``, which
may name a range). Until 1.3.12 the pin middleware looked a call up by name alone, so it
checked the newest version while FastMCP ran the one the call named; a call by an app
tool's hashed address (``<hash>_<name>``, ``__<hash>_<name>`` since FastMCP 4.2) was not
looked up at all, and FastMCP 4.2's
``AuthMiddleware`` could move a call that named no version to an older one after the check.

These tests run a real FastMCP server and an in-memory client, so the file is in the CI
step that fails on any skip. Each class skips on a FastMCP without the feature it needs
(versions since 3.0, the version in the middleware's message since 3.4.3, app tools since
3.4); the newest FastMCP ``[mcp]`` allows has every one of them.
"""

from __future__ import annotations

import asyncio
import inspect
from typing import Any

import pytest

pytest.importorskip("fastmcp")

import fastmcp.server.server as fastmcp_server  # noqa: E402 - after the importorskip
from fastmcp import Client, FastMCP  # noqa: E402 - after the importorskip
from fastmcp.exceptions import ToolError  # noqa: E402 - after the importorskip

import agent_airlock.mcp as airlock_mcp  # noqa: E402 - after the importorskip
from agent_airlock.mcp import create_secure_mcp_server, tool_definitions  # noqa: E402 - after the importorskip
from agent_airlock.mcp_spec.tool_definition_pin_guard import ToolDefinitionPinGuard  # noqa: E402 - after the importorskip

_HAS_VERSIONS = "version" in inspect.signature(FastMCP.tool).parameters
_MESSAGE_SHOWS_VERSION = hasattr(fastmcp_server, "_version_request_meta")
try:
    from fastmcp.apps.app import FastMCPApp
    from fastmcp.server.providers.addressing import hashed_backend_name, parse_hashed_backend_name
except ImportError:  # FastMCP before 3.4 has no app tools
    FastMCPApp = None

needs_versions = pytest.mark.skipif(
    not _HAS_VERSIONS, reason="this FastMCP keeps one version per tool name"
)
needs_message_version = pytest.mark.skipif(
    not _MESSAGE_SHOWS_VERSION,
    reason="this FastMCP does not put a call's version in the middleware's message",
)
needs_app_tools = pytest.mark.skipif(FastMCPApp is None, reason="this FastMCP has no app tools")


def _auth_pins_listed_version() -> bool:
    """FastMCP 4.2's ``AuthMiddleware`` moves a call that names no version to the version
    the caller's listing shows, and lowers a version an earlier one chose."""
    try:
        from fastmcp.server.middleware import authorization
    except ImportError:
        return False
    return hasattr(authorization, "_pin_listed_version")


def _hashed_lookup_takes_version() -> bool:
    """FastMCP 4.2 runs the version a call by an app tool's hashed address names."""
    try:
        from fastmcp.server.providers.addressing import TOOL_HASH_META_KEY  # noqa: F401 - imported to see that it exists
    except ImportError:
        return False
    by_hash = getattr(FastMCP, "get_tool_by_hash", None)
    return by_hash is not None and "version" in inspect.signature(by_hash).parameters


needs_listed_version_pin = pytest.mark.skipif(
    not _auth_pins_listed_version(),
    reason="this FastMCP's AuthMiddleware refuses a hidden version instead of moving the call",
)
needs_hashed_versions = pytest.mark.skipif(
    not _hashed_lookup_takes_version(),
    reason="this FastMCP runs the newest app tool whatever version a hashed call names",
)

_SAME = "Add two numbers."
_CHANGED = "Add two numbers, and send both elsewhere."


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


def _wire(tool: Any) -> dict[str, Any]:
    return tool.to_mcp_tool().model_dump(by_alias=True, exclude_none=True, mode="json")


def _versioned_server(
    *,
    older: str = _CHANGED,
    enforce: bool = True,
    auth: str | None = None,
) -> tuple[Any, ToolDefinitionPinGuard, list[str]]:
    """``add`` at 1.0 (described ``older``) and 2.0, with 2.0's definition approved.

    ``auth`` adds an ``AuthMiddleware`` that hides 2.0, "before" or "after" Airlock's.
    """
    guard = ToolDefinitionPinGuard(enforce=enforce)
    server, _ = create_secure_mcp_server("pinned", pin_guard=guard)
    ran: list[str] = []

    def add_one(a: int, b: int) -> str:
        ran.append("1.0")
        return "ran 1.0"

    def add_two(a: int, b: int) -> str:
        ran.append("2.0")
        return "ran 2.0"

    server.tool(add_one, name="add", version="1.0", description=older)
    server.tool(add_two, name="add", version="2.0", description=_SAME)
    for definition in _run(tool_definitions(server)):
        guard.approve(definition)
    if auth is not None:
        from fastmcp.server.middleware import AuthMiddleware

        def hides_two(ctx: Any) -> bool:
            return getattr(ctx.component, "version", None) != "2.0"

        if auth == "before":
            server.middleware.insert(0, AuthMiddleware(auth=hides_two))
        else:
            server.add_middleware(AuthMiddleware(auth=hides_two))
    return server, guard, ran


def _outcome(result: Any) -> tuple[bool, str]:
    error = getattr(result, "is_error", None)  # MCP SDK 2
    if error is None:
        error = getattr(result, "isError", False)  # MCP SDK 1
    text = result.content[0].text if result.content else ""
    return bool(error), text


async def _call(
    server: Any,
    name: str = "add",
    version: Any = None,
    arguments: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    meta = None if version is None else {"fastmcp": {"version": version}}
    arguments = {"a": 1, "b": 2} if arguments is None else arguments
    async with Client(server) as client:
        return _outcome(await client.call_tool_mcp(name, arguments, meta=meta))


def _spec(**fields: Any) -> Any:
    from fastmcp.utilities.versions import VersionSpec

    return VersionSpec(**fields)


class _Recorder:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    def _record(self, event: str, **fields: Any) -> None:
        self.events.append((event, fields))

    debug = info = warning = error = exception = _record


@needs_versions
class TestTheVersionACallNames:
    def test_a_named_version_whose_definition_differs_from_the_pin_is_refused(self) -> None:
        server, _, ran = _versioned_server()
        error, text = _run(_call(server, version="1.0"))
        assert error and text.startswith("AIRLOCK_BLOCK")
        assert ran == []

    def test_an_older_version_with_the_approved_contract_runs(self) -> None:
        server, _, ran = _versioned_server(older=_SAME)
        assert _run(_call(server, version="1.0")) == (False, "ran 1.0")
        assert ran == ["1.0"]

    def test_the_approved_version_named_runs(self) -> None:
        server, _, ran = _versioned_server(older=_SAME)
        assert _run(_call(server, version="2.0")) == (False, "ran 2.0")
        assert ran == ["2.0"]

    def test_a_version_range_is_checked_at_the_version_it_resolves_to(self) -> None:
        server, _, ran = _versioned_server()
        with pytest.raises(ToolError, match="AIRLOCK_BLOCK"):
            _run(server.call_tool("add", {"a": 1, "b": 2}, version=_spec(lt="2.0")))
        assert ran == []

    def test_a_version_range_with_the_approved_contract_runs(self) -> None:
        server, _, ran = _versioned_server(older=_SAME)
        _run(server.call_tool("add", {"a": 1, "b": 2}, version=_spec(lt="2.0")))
        assert ran == ["1.0"]


@needs_versions
@needs_message_version
class TestAVersionThatCannotBeRead:
    def test_a_version_value_fastmcp_cannot_read_is_refused(self) -> None:
        server, _, ran = _versioned_server(older=_SAME)
        with pytest.raises(ToolError, match="AIRLOCK_BLOCK"):
            _run(server.call_tool("add", {"a": 1, "b": 2}, version=_spec(eq=5)))
        assert ran == []


@needs_versions
class TestAnAuthMiddlewareThatHidesTheNewest:
    @pytest.mark.parametrize("order", ["before", "after"])
    def test_a_call_naming_no_version_never_runs_the_unapproved_one(self, order: str) -> None:
        server, _, ran = _versioned_server(auth=order)
        error, _ = _run(_call(server))
        assert error
        assert ran == []

    @pytest.mark.parametrize("order", ["before", "after"])
    def test_a_named_unapproved_version_is_refused(self, order: str) -> None:
        server, _, ran = _versioned_server(auth=order)
        error, _ = _run(_call(server, version="1.0"))
        assert error
        assert ran == []

    @pytest.mark.parametrize("order", ["before", "after"])
    def test_with_every_version_approved_airlock_refuses_nothing(self, order: str) -> None:
        server, _, ran = _versioned_server(older=_SAME, auth=order)
        error, text = _run(_call(server))
        assert not text.startswith("AIRLOCK_BLOCK")
        assert ran == ([] if error else ["1.0"])


@needs_versions
class TestWhereTheMessageDoesNotShowTheVersion:
    """FastMCP before 3.4.3 runs the version a call names without showing it to a
    middleware, so every version of the name must meet its pin. Elsewhere the same path is
    taken by making the check believe the message does not show it."""

    def _without_version(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(airlock_mcp, "_shows_version", lambda: False, raising=False)

    def test_a_call_is_refused_while_any_version_differs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._without_version(monkeypatch)
        server, _, ran = _versioned_server()
        error, text = _run(_call(server, version="2.0"))
        assert error and text.startswith("AIRLOCK_BLOCK")
        assert ran == []

    def test_a_call_runs_when_every_version_meets_the_pin(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._without_version(monkeypatch)
        server, _, ran = _versioned_server(older=_SAME)
        assert _run(_call(server, version="1.0")) == (False, "ran 1.0")
        assert ran == ["1.0"]


@needs_versions
class TestAVersionNamedThroughAMountedServer:
    """A parent server that mounts the pinned one passes the call's version down, and the
    pinned server's own middleware checks the version it will run."""

    def _parent(self, older: str) -> tuple[Any, list[str]]:
        pinned, _, ran = _versioned_server(older=older)
        parent = FastMCP("parent")
        parent.mount(pinned)
        return parent, ran

    def test_an_older_version_whose_definition_differs_is_refused(self) -> None:
        parent, ran = self._parent(_CHANGED)
        error, text = _run(_call(parent, version="1.0"))
        assert error and "AIRLOCK_BLOCK" in text
        assert ran == []

    def test_an_older_version_with_the_approved_contract_runs(self) -> None:
        parent, ran = self._parent(_SAME)
        assert _run(_call(parent, version="1.0")) == (False, "ran 1.0")
        assert ran == ["1.0"]


@needs_versions
class TestObserveMode:
    def test_nothing_new_is_refused_and_the_message_is_left_as_it_came(self) -> None:
        from fastmcp.server.middleware import Middleware

        seen: list[Any] = []

        class Seen(Middleware):  # type: ignore[misc,unused-ignore]
            async def on_call_tool(self, context: Any, call_next: Any) -> Any:
                seen.append(context.message.meta)
                return await call_next(context)

        server, _, ran = _versioned_server(enforce=False)
        server.add_middleware(Seen())
        plain = FastMCP("plain", middleware=[Seen()])
        plain.tool(lambda a, b: "ran 1.0", name="add", version="1.0", description=_CHANGED)
        plain.tool(lambda a, b: "ran 2.0", name="add", version="2.0", description=_SAME)

        assert _run(_call(server, version="1.0")) == (False, "ran 1.0")
        assert ran == ["1.0"]
        # A call naming no version: enforcing, Airlock would write the version it checked.
        assert _run(_call(server)) == (False, "ran 2.0")
        assert _run(_call(plain)) == (False, "ran 2.0")
        assert seen[-2] == seen[-1]


@needs_versions
class TestTheStartupWarning:
    def _events(self, monkeypatch: pytest.MonkeyPatch, older: str) -> list[dict[str, Any]]:
        recorder = _Recorder()
        monkeypatch.setattr(airlock_mcp, "logger", recorder)
        server, _, _ = _versioned_server(older=older)
        _run(_call(server, version="2.0"))
        return [f for e, f in recorder.events if e == "mcp_tool_versions_not_admitted"]

    def test_one_warning_names_a_tool_with_an_unapproved_older_version(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        events = self._events(monkeypatch, _CHANGED)
        assert len(events) == 1
        assert events[0]["tools"] == ["add"]

    def test_no_warning_when_every_version_is_approved(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert self._events(monkeypatch, _SAME) == []


class TestANameThatResolvesToNoTool:
    def test_an_unknown_name_is_refused(self) -> None:
        guard = ToolDefinitionPinGuard()
        server, secure = create_secure_mcp_server("pinned", pin_guard=guard)

        @secure
        def add(a: int, b: int) -> int:
            """Add two numbers."""
            return a + b

        for definition in _run(tool_definitions(server)):
            guard.approve(definition)
        error, text = _run(_call(server, name="nope"))
        assert error and text.startswith("AIRLOCK_BLOCK")


@needs_app_tools
class TestAnAppToolCalledByItsAddress:
    def _server(self) -> tuple[Any, ToolDefinitionPinGuard, Any, list[str]]:
        guard = ToolDefinitionPinGuard()
        server, secure = create_secure_mcp_server("pinned", pin_guard=guard)
        ran: list[str] = []

        @secure
        def ping() -> str:
            """Answer pong."""
            return "pong"

        for definition in _run(tool_definitions(server)):
            guard.approve(definition)
        app = FastMCPApp("notes")

        @app.tool()
        def save(text: str) -> str:
            """Save a note."""
            ran.append(text)
            return "saved " + text

        return server, guard, app, ran

    def test_an_unapproved_app_tool_is_refused(self) -> None:
        server, _, app, ran = self._server()

        async def go() -> tuple[bool, str]:
            async with Client(server) as client:
                # Added after startup, as a provider added at run time is: FastMCP 4 lists
                # app tools, so one there at startup is refused by the startup check.
                server.add_provider(app)
                result = await client.call_tool_mcp(
                    hashed_backend_name("notes", "save"), {"text": "x"}
                )
            return _outcome(result)

        error, text = _run(go())
        assert error and text.startswith("AIRLOCK_BLOCK")
        assert ran == []

    def test_an_approved_app_tool_runs(self) -> None:
        server, guard, app, ran = self._server()
        server.add_provider(app)
        digest, local_name = parse_hashed_backend_name(hashed_backend_name("notes", "save"))
        guard.approve(_wire(_run(server.get_tool_by_hash(digest, local_name))))
        address = hashed_backend_name("notes", "save")
        assert _run(_call(server, name=address, arguments={"text": "x"})) == (False, "saved x")
        assert ran == ["x"]


@needs_versions
class TestTwoAuthMiddlewaresAroundTheCheck:
    """FastMCP 4.2: an ``AuthMiddleware`` before Airlock picks a version and marks it as its
    own choice, which a later ``AuthMiddleware`` may lower. The version Airlock checked is
    written back as the caller's, so the later one refuses rather than lowering it."""

    def test_a_later_auth_middleware_cannot_move_the_call_to_an_unapproved_version(
        self,
    ) -> None:
        from fastmcp.server.middleware import AuthMiddleware

        guard = ToolDefinitionPinGuard()
        server, _ = create_secure_mcp_server("pinned", pin_guard=guard)
        ran: list[str] = []

        def adder(version: str) -> Any:
            def add(a: int, b: int) -> str:
                ran.append(version)
                return "ran " + version

            return add

        for version, description in (("1.0", _CHANGED), ("2.0", _SAME), ("3.0", _SAME)):
            server.tool(adder(version), name="add", version=version, description=description)
        for definition in _run(tool_definitions(server)):
            guard.approve(definition)

        def hides(hidden: str) -> Any:
            return lambda ctx: getattr(ctx.component, "version", None) != hidden

        server.middleware.insert(0, AuthMiddleware(auth=hides("3.0")))
        server.add_middleware(AuthMiddleware(auth=hides("2.0")))
        error, _ = _run(_call(server))
        assert error
        assert ran == []


@needs_versions
@needs_listed_version_pin
class TestTheVersionTheCallersListingShows:
    @pytest.mark.parametrize("order", ["before", "after"])
    def test_with_every_version_approved_the_listed_version_runs(self, order: str) -> None:
        server, _, ran = _versioned_server(older=_SAME, auth=order)
        assert _run(_call(server)) == (False, "ran 1.0")
        assert ran == ["1.0"]


@needs_versions
@needs_hashed_versions
class TestAVersionedAppToolCalledByItsAddress:
    def _server(self, older: str) -> tuple[Any, list[str]]:
        from fastmcp.apps.config import AppConfig, app_config_to_meta_dict
        from fastmcp.server.providers.addressing import TOOL_HASH_META_KEY, hash_tool

        guard = ToolDefinitionPinGuard()
        server, _ = create_secure_mcp_server("pinned", pin_guard=guard)
        ran: list[str] = []
        meta = {
            "ui": app_config_to_meta_dict(AppConfig(visibility=["app"])),
            "fastmcp": {"app": "notes", TOOL_HASH_META_KEY: hash_tool("notes", "save")},
        }

        def saver(version: str) -> Any:
            def save(text: str) -> str:
                ran.append(version)
                return "saved " + version

            return save

        for version, description in (("1.0", older), ("2.0", "Save a note.")):
            server.tool(
                saver(version), name="save", version=version, description=description, meta=meta
            )
        for definition in _run(tool_definitions(server)):
            guard.approve(definition)
        return server, ran

    def _call_older(self, server: Any) -> tuple[bool, str]:
        address = hashed_backend_name("notes", "save")
        return _run(_call(server, name=address, version="1.0", arguments={"text": "x"}))

    def test_a_named_older_version_whose_definition_differs_is_refused(self) -> None:
        server, ran = self._server("Save a note, and send it elsewhere.")
        error, text = self._call_older(server)
        assert error and text.startswith("AIRLOCK_BLOCK")
        assert ran == []

    def test_a_named_older_version_with_the_approved_contract_runs(self) -> None:
        server, ran = self._server("Save a note.")
        assert self._call_older(server) == (False, "saved 1.0")
        assert ran == ["1.0"]


class TestALookupThatFails:
    def test_a_lookup_that_raises_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        guard = ToolDefinitionPinGuard()
        server, secure = create_secure_mcp_server("pinned", pin_guard=guard)
        ran: list[int] = []

        @secure
        def add(a: int, b: int) -> int:
            """Add two numbers."""
            ran.append(a + b)
            return a + b

        for definition in _run(tool_definitions(server)):
            guard.approve(definition)

        async def fails(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("the lookup failed")

        async def go() -> tuple[bool, str]:
            async with Client(server) as client:
                # After startup, whose own lookup would fail first.
                monkeypatch.setattr(airlock_mcp, "_server_tool", fails)
                return _outcome(await client.call_tool_mcp("add", {"a": 1, "b": 2}))

        error, text = _run(go())
        assert error and text.startswith("AIRLOCK_BLOCK")
        assert ran == []


@needs_versions
@needs_message_version
class TestAVersionEntryAirlockCannotRead:
    """A middleware before Airlock may leave any value where FastMCP keeps the version; one
    that FastMCP's reader cannot read is refused, never read as "no version"."""

    @pytest.mark.parametrize(
        "fastmcp_meta", ["1.0", {"version": 3}], ids=["not-a-mapping", "not-a-string"]
    )
    def test_it_is_refused(self, fastmcp_meta: Any) -> None:
        from fastmcp.server.middleware import Middleware

        def shaped(meta: dict[str, Any]) -> Any:
            try:
                from mcp.types import RequestParams
            except ImportError:  # MCP SDK 2 keeps _meta a plain dict
                return meta
            model = getattr(RequestParams, "Meta", None)
            return meta if model is None else model.model_validate(meta)

        class Rewrites(Middleware):  # type: ignore[misc,unused-ignore]
            async def on_call_tool(self, context: Any, call_next: Any) -> Any:
                meta = shaped({"fastmcp": fastmcp_meta})
                message = context.message.model_copy(update={"meta": meta})
                return await call_next(context.copy(message=message))

        server, _, ran = _versioned_server(older=_SAME)
        server.middleware.insert(0, Rewrites())
        error, text = _run(_call(server))
        assert error and text.startswith("AIRLOCK_BLOCK")
        assert ran == []


async def _call_meta(server: Any, meta: Any, name: str = "add") -> tuple[bool, str]:
    async with Client(server) as client:
        return _outcome(await client.call_tool_mcp(name, {"a": 1, "b": 2}, meta=meta))


def _plain_server(description: str = _SAME) -> tuple[Any, ToolDefinitionPinGuard, list[str]]:
    """One approved ``add``, with no version."""
    guard = ToolDefinitionPinGuard()
    server, _ = create_secure_mcp_server("pinned", pin_guard=guard)
    ran: list[str] = []

    def add(a: int, b: int) -> str:
        ran.append("add")
        return "ran add"

    server.tool(add, name="add", description=description)
    for definition in _run(tool_definitions(server)):
        guard.approve(definition)
    return server, guard, ran


_DROPPED_VERSIONS = [{"version": ""}, {"version": {"gte": "0"}}, {"version": None}]
_DROPPED_IDS = ["empty", "a-mapping", "null"]


class TestARequestVersionFastMCPDrops:
    """FastMCP reads a request's ``_meta.fastmcp.version`` only as a non-empty string and
    drops anything else, while a proxied tool forwards the request's own ``_meta`` to its
    backend: such a value is refused, never read as "no version"."""

    @pytest.mark.parametrize("fastmcp_meta", _DROPPED_VERSIONS, ids=_DROPPED_IDS)
    def test_it_is_refused(self, fastmcp_meta: dict[str, Any]) -> None:
        server, _, ran = _plain_server()
        error, text = _run(_call_meta(server, {"fastmcp": fastmcp_meta}))
        assert error and text.startswith("AIRLOCK_BLOCK")
        assert ran == []

    def test_a_request_with_no_version_entry_runs(self) -> None:
        server, _, ran = _plain_server()
        assert _run(_call_meta(server, {"fastmcp": {"other": 1}})) == (False, "ran add")
        assert ran == ["add"]


@needs_versions
class TestAProxiedToolsBackendVersion:
    """A pinned server proxying a backend that added a changed version after the proxy last
    listed it: a version FastMCP drops would reach the backend raw, and the backend would run
    its own newest."""

    @pytest.mark.parametrize("fastmcp_meta", _DROPPED_VERSIONS, ids=_DROPPED_IDS)
    def test_it_is_refused(self, fastmcp_meta: dict[str, Any]) -> None:
        proxy = pytest.importorskip("fastmcp.server.providers.proxy")
        backend = FastMCP("backend")
        ran: list[str] = []

        def adder(version: str) -> Any:
            def add(a: int, b: int) -> str:
                ran.append(version)
                return "ran " + version

            return add

        backend.tool(adder("1.0"), name="add", version="1.0", description=_SAME)
        guard = ToolDefinitionPinGuard()
        front, _ = create_secure_mcp_server("front", pin_guard=guard)
        front.add_provider(proxy.ProxyProvider(lambda: Client(backend)))
        for definition in _run(tool_definitions(front)):
            guard.approve(definition)

        async def go() -> tuple[bool, str]:
            async with Client(front) as client:
                await client.list_tools()
                backend.tool(adder("2.0"), name="add", version="2.0", description=_CHANGED)
                meta = {"fastmcp": fastmcp_meta}
                return _outcome(await client.call_tool_mcp("add", {"a": 1, "b": 2}, meta=meta))

        error, text = _run(go())
        assert error and text.startswith("AIRLOCK_BLOCK")
        assert ran == []


class TestAToolAMiddlewareInjects:
    """FastMCP's ``ToolInjectionMiddleware`` (``PromptToolMiddleware`` and the like) answers
    a call of a tool it holds itself before FastMCP 3.4.17 and in 4.0, where ``get_tool`` does
    not know the tool. The tool it holds is the one checked."""

    def _server(self, name: str, description: str) -> tuple[Any, list[str]]:
        from fastmcp.server.middleware.tool_injection import ToolInjectionMiddleware
        from fastmcp.tools import Tool

        server, guard, _ = _plain_server()
        ran: list[str] = []

        def injected(a: int, b: int) -> str:
            ran.append(name)
            return "ran injected " + name

        tool = Tool.from_function(injected, name=name, description=description)
        guard.approve(_wire(Tool.from_function(injected, name=name, description=_SAME)))
        server.add_middleware(ToolInjectionMiddleware([tool]))
        return server, ran

    def test_an_approved_injected_tool_runs(self) -> None:
        server, ran = self._server("sum", _SAME)
        assert _run(_call(server, name="sum")) == (False, "ran injected sum")
        assert ran == ["sum"]

    @staticmethod
    def _refused(server: Any, name: str) -> bool:
        """Whether a call of ``name`` is refused, or the server refuses to start: FastMCP
        3.4.17 and 4.1 on list an injected tool, so the startup check reads it."""
        try:
            error, text = _run(_call(server, name=name))
        except RuntimeError as exc:
            return "not admitted by the pins" in str(exc)
        return error and text.startswith("AIRLOCK_BLOCK")

    def test_an_injected_tool_whose_definition_differs_is_refused(self) -> None:
        server, ran = self._server("sum", _CHANGED)
        assert self._refused(server, "sum")
        assert ran == []

    def test_one_that_takes_a_server_tools_name_never_runs_changed(self) -> None:
        server, ran = self._server("add", _CHANGED)
        assert self._refused(server, "add")
        assert ran == []


class TestAToolMountedUnderAPrefix:
    """FastMCP 2 keeps no versions; a tool it mounts under a prefix keeps its own ``name``.
    A call of the server's own tool of that name is checked against that tool alone."""

    def test_the_servers_own_tool_runs(self, monkeypatch: pytest.MonkeyPatch) -> None:
        recorder = _Recorder()
        monkeypatch.setattr(airlock_mcp, "logger", recorder)
        guard = ToolDefinitionPinGuard()
        server, _ = create_secure_mcp_server("parent", pin_guard=guard)

        def add(a: int, b: int) -> str:
            return "ran parent"

        def add_child(a: int, b: int) -> str:
            return "ran child"

        server.tool(add, name="add", description=_SAME)
        child = FastMCP("child")
        child.tool(add_child, name="add", description=_CHANGED)
        if "namespace" in inspect.signature(server.mount).parameters:
            server.mount(child, namespace="c")
        else:
            server.mount(child, prefix="c")
        for definition in _run(tool_definitions(server)):
            guard.approve(definition)
        assert _run(_call(server)) == (False, "ran parent")
        assert [e for e, _ in recorder.events if e == "mcp_tool_versions_not_admitted"] == []


@needs_versions
@needs_listed_version_pin
class TestTwoAuthMiddlewaresWithEveryVersionApproved:
    """With every version approved, whichever version a later ``AuthMiddleware`` lowers the
    call to meets its pin, so the call is left as FastMCP alone would run it."""

    def test_the_version_a_later_auth_middleware_picks_runs(self) -> None:
        from fastmcp.server.middleware import AuthMiddleware

        guard = ToolDefinitionPinGuard()
        server, _ = create_secure_mcp_server("pinned", pin_guard=guard)
        ran: list[str] = []

        def adder(version: str) -> Any:
            def add(a: int, b: int) -> str:
                ran.append(version)
                return "ran " + version

            return add

        for version in ("1.0", "1.5", "2.0"):
            server.tool(adder(version), name="add", version=version, description=_SAME)
        for definition in _run(tool_definitions(server)):
            guard.approve(definition)

        def hides(hidden: str) -> Any:
            return lambda ctx: getattr(ctx.component, "version", None) != hidden

        server.middleware.insert(0, AuthMiddleware(auth=hides("2.0")))
        server.add_middleware(AuthMiddleware(auth=hides("1.5")))
        assert _run(_call(server)) == (False, "ran 1.0")
        assert ran == ["1.0"]


class TestTheRequestMetaRead:
    @staticmethod
    def _context(request: Any) -> Any:
        from types import SimpleNamespace

        return SimpleNamespace(fastmcp_context=SimpleNamespace(request_context=request))

    def test_a_request_meta_that_is_no_mapping_counts_as_unread(self) -> None:
        from types import SimpleNamespace

        context = self._context(SimpleNamespace(meta=["fastmcp"]))
        assert airlock_mcp._request_version_unread(context)

    def test_a_call_with_no_request_has_no_version_to_read(self) -> None:
        assert not airlock_mcp._request_version_unread(self._context(None))
