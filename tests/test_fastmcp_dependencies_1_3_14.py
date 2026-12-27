"""What FastMCP resolves for a tool does not stop an approval (1.3.14).

FastMCP keeps ``db=Depends(get_db)`` out of the tool's schema, drops a client's value under
that name and passes what the factory gave, often an object with no value to read. Only that
very object is left out of what an approval has to read: one passed past the resolver, or
picked by an argument the tool never sees, still stops it.
"""
# ruff: noqa: B008 - ``Depends(...)`` as a default is how FastMCP declares a dependency

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated, Any

import pytest

fastmcp = pytest.importorskip("fastmcp")
if int(fastmcp.__version__.split(".")[0]) < 3:
    pytest.skip("this module imports what FastMCP 3 exports", allow_module_level=True)

from fastmcp import Client, Context, FastMCP  # noqa: E402 - after the version check
from fastmcp.dependencies import Depends  # noqa: E402 - after the version check

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy  # noqa: E402 - after the version check
from agent_airlock._arg_walk import host_types, signature_of  # noqa: E402 - after the version check
from agent_airlock.approvals import read_arguments  # noqa: E402 - after the version check
from agent_airlock.effect_guard import EffectGuard  # noqa: E402 - after the version check
from agent_airlock.filesystem import FilesystemPolicy  # noqa: E402 - after the version check
from agent_airlock.oversight import (  # noqa: E402 - after the version check
    OversightRequest,
    OversightResponse,
    OversightVerdict,
    requires_human_oversight,
)


class Db:
    """A connection: no value to read."""

    def __init__(self, account: str = "") -> None:
        self.account = account


def _grant(request: OversightRequest) -> OversightResponse:
    return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.GRANT)


POLICY = SecurityPolicy(allowed_tools=["*"], escalate_tools={"*": "ask"}, approver=_grant)


def _get_db() -> Db:
    return Db("host")


def _through(tool: Any, arguments: dict[str, Any]) -> str:
    """The text a client gets from ``tool`` registered on a FastMCP server."""

    async def go() -> str:
        server = FastMCP("t")
        server.tool(tool)
        async with Client(server) as client:
            result = await client.call_tool(tool.__name__, arguments, raise_on_error=False)
        return " ".join(getattr(block, "text", "") for block in result.content)

    return asyncio.run(go())


def _pay(policy: SecurityPolicy, ran: list[str]) -> Any:
    @Airlock(policy=policy)
    def pay(amount: int, db: Any = Depends(_get_db)) -> Any:
        ran.append(db.account)
        return f"paid {amount}"

    return pay


class TestFastMCPsDependencies:
    def test_a_resolved_one_does_not_stop_an_approval(self) -> None:
        ran: list[str] = []
        assert "paid 1" in _through(_pay(POLICY, ran), {"amount": 1})
        assert ran == ["host"]

    def test_nor_in_an_async_tool(self) -> None:
        @Airlock(policy=POLICY)
        async def pay(amount: int, db: Any = Depends(_get_db)) -> Any:
            return f"paid {amount} from {db.account}"

        assert "paid 1 from host" in _through(pay, {"amount": 1})

    def test_nor_under_the_decorator(self) -> None:
        @requires_human_oversight(approver=_grant)
        def pay(amount: int, db: Any = Depends(_get_db)) -> Any:
            return f"paid {amount} from {db.account}"

        assert "paid 1 from host" in _through(pay, {"amount": 1})

    def test_nor_when_declared_in_the_annotation(self) -> None:
        from fastmcp import dependencies

        if not hasattr(dependencies, "CallArgument"):
            pytest.skip("this FastMCP reads the default alone")

        @Airlock(policy=POLICY)
        def pay(amount: int, db: Annotated[Any, Depends(_get_db)]) -> Any:
            return f"paid {amount} from {db.account}"

        assert "paid 1 from host" in _through(pay, {"amount": 1})

    def test_nor_does_the_context(self) -> None:
        @Airlock(policy=POLICY)
        def pay(amount: int, ctx: Context) -> Any:
            return f"paid {amount} for {ctx.fastmcp.name}"

        assert "paid 1 for t" in _through(pay, {"amount": 1})

    def test_a_client_cannot_supply_it(self) -> None:
        ran: list[str] = []
        assert "paid" not in _through(_pay(POLICY, ran), {"amount": 1, "db": "evil"})
        assert ran == []

    def test_a_result_replays_beside_it(self) -> None:
        from agent_airlock.context import tool_call_scope

        ran: list[str] = []
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())

        def call() -> str:
            with tool_call_scope("c1"):
                return _through(_pay(policy, ran), {"amount": 1})

        assert "paid 1" in call() and "paid 1" in call()
        assert ran == ["host"]

    def test_a_result_replays_when_a_path_was_rewritten(self, tmp_path: Path) -> None:
        """Step 3 puts the resolved path in the argument's place before the effect guard."""
        from agent_airlock.context import tool_call_scope

        ran: list[str] = []
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        paths = FilesystemPolicy(allowed_roots=[tmp_path], bind_resolved_paths=True)
        config = AirlockConfig(filesystem_policy=paths)

        @Airlock(policy=policy, config=config)
        def read(path: str, db: Any = Depends(_get_db)) -> Any:
            ran.append(path)
            return "contents"

        for _ in range(2):
            with tool_call_scope("c1"):
                assert "contents" in _through(read, {"path": f"{tmp_path}/a/../b.txt"})
        assert ran == [str(tmp_path / "b.txt")]

    def test_an_object_passed_past_the_resolver_is_refused(self) -> None:
        ran: list[str] = []
        result = _pay(POLICY, ran)(amount=1, db=Db("other"))
        assert result["block_reason"] == "policy_indeterminate"
        assert ran == []

    def test_an_object_passed_on_inside_another_call_is_refused(self) -> None:
        ran: list[str] = []
        inner = _pay(POLICY, ran)

        def outer(amount: int, db: Any = Depends(_get_db)) -> Any:
            return str(inner(amount=amount, db=Db("other")))

        assert "policy_indeterminate" in _through(outer, {"amount": 1})
        assert ran == []

    def test_an_ordinary_default_is_refused(self) -> None:
        @Airlock(policy=POLICY)
        def pay(amount: int, note: str = "", db: Any = None) -> Any:
            return "paid"

        assert pay(amount=1, db=Db())["block_reason"] == "policy_indeterminate"


class TestADependencyTheModelSteers:
    """``CallArgument`` lets a dependency read an argument of the call."""

    @pytest.fixture
    def call_argument(self) -> Any:
        from fastmcp import dependencies

        if not hasattr(dependencies, "CallArgument"):
            pytest.skip("this FastMCP has no CallArgument")
        return dependencies.CallArgument

    def test_by_an_argument_the_tool_does_not_get(self, call_argument: Any) -> None:
        def account(user_id: str = call_argument()) -> Db:
            return Db(user_id)

        ran: list[str] = []

        @Airlock(policy=POLICY)
        def pay(amount: int, db: Any = Depends(account)) -> Any:
            ran.append(db.account)
            return "paid"

        assert "policy_indeterminate" in _through(pay, {"amount": 1, "user_id": "eve"})
        assert ran == []

    def test_by_an_argument_the_tool_gets(self, call_argument: Any) -> None:
        def account(user_id: str = call_argument()) -> Db:
            return Db(user_id)

        asked: list[Any] = []

        def approver(request: OversightRequest) -> OversightResponse:
            asked.append(request.args_preview)
            return _grant(request)

        policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"*": "ask"}, approver=approver)

        @Airlock(policy=policy)
        def pay(amount: int, user_id: str, db: Any = Depends(account)) -> Any:
            return f"paid {db.account}"

        assert "paid eve" in _through(pay, {"amount": 1, "user_id": "eve"})
        assert "eve" in str(asked[0]["user_id"])


def _mcp_sdk() -> tuple[Any, Any]:
    """The MCP SDK's own server class and context, which 2.0 renamed."""
    try:
        from mcp.server.mcpserver import Context as Renamed
        from mcp.server.mcpserver import MCPServer
    except ImportError:
        from mcp.server.fastmcp import Context as SdkContext
        from mcp.server.fastmcp import FastMCP as SdkServer

        return SdkServer, SdkContext
    return MCPServer, Renamed


class TestTheMcpSdksContext:
    @pytest.mark.parametrize("generic", [True, False])
    def test_does_not_stop_an_approval(self, generic: bool) -> None:
        """It keeps the request in private attributes, which JSON cannot write."""
        server, context = _mcp_sdk()

        def pay(amount: int, ctx: Any) -> Any:
            return f"paid {amount}"

        parameters = context.__pydantic_generic_metadata__["parameters"]
        form = context[(Any,) * len(parameters)] if generic else context
        pay.__annotations__["ctx"] = form
        guarded = Airlock(policy=POLICY)(pay)
        host = server("t")
        host.tool()(guarded)
        held = context(request_context=object())
        assert guarded(amount=1, ctx=held) == "paid 1"
        assert read_arguments({"ctx": held}).unbindable == ("ctx",)

    def test_is_passed_by_the_sdk(self) -> None:
        server, context = _mcp_sdk()
        held: list[Any] = []

        def pay(amount: int, ctx: Any) -> Any:
            held.append(ctx)
            return f"paid {amount}"

        pay.__annotations__["ctx"] = context
        host = server("t")
        host.tool()(Airlock(policy=POLICY)(pay))

        async def call() -> Any:
            if hasattr(host, "_mcp_server"):
                return await host.call_tool("pay", {"amount": 1})
            from mcp import Client as SdkClient

            async with SdkClient(host) as client:
                return await client.call_tool("pay", {"amount": 1})

        assert "paid 1" in str(asyncio.run(call()))
        assert isinstance(held[0], context)

    def test_a_model_with_fields_is_the_models(self) -> None:
        from mcp.types import Tool

        def pay(amount: int, tool: Any) -> None: ...

        pay.__annotations__["tool"] = Tool
        assert host_types(pay, signature_of(pay)) == {}
