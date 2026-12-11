"""Tools loaded by LangChain's ``ToolSearchMiddleware`` still pass Airlock (langchain 1.6.0).

Opportunities 2026-12-11 ("Around Your Products"): langchain 1.6.0 (released 2026-12-10)
added ``ToolSearchMiddleware``, a beta ``create_agent`` middleware that hides a deferred
tool (``extras={"defer_loading": True}``) from the model until a ``tool_search`` call finds
it. With ``loading="bind"`` a found tool is bound like any other; with
``loading="dispatch"`` the model runs it through ``call_tool(name, arguments)``, which the
middleware rewrites into a direct call of ``name`` and runs on a ``model_copy`` of the tool.
LangChain's own docstring: "Hiding a tool is not access control."

Each test runs a real ``create_agent`` graph with a scripted chat model and
``airlock_middleware`` beside ``ToolSearchMiddleware``, in both orders. Measured on
langchain 1.6.0, langchain-core 1.9.4 and langgraph 1.3.2. CI's ``integrations`` job (its
``langchain`` entry) installs langchain and fails on a skip.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any, Literal

import pytest

pytest.importorskip("langchain.agents.middleware")

try:
    from langchain.agents.middleware import ToolSearchMiddleware
except ImportError:  # langchain before 1.6.0
    pytest.skip("ToolSearchMiddleware needs langchain>=1.6.0", allow_module_level=True)

from langchain.agents import create_agent  # noqa: E402
from langchain.agents.middleware import AgentMiddleware  # noqa: E402
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel  # noqa: E402
from langchain_core.messages import AIMessage, ToolMessage  # noqa: E402
from langchain_core.tools import BaseTool, StructuredTool  # noqa: E402

from agent_airlock.integrations.langgraph import airlock_middleware  # noqa: E402
from agent_airlock.policy import SecurityPolicy  # noqa: E402

RAN: list[str] = []


def drop_db() -> str:
    """Drop the production database."""
    RAN.append("drop_db")
    return "dropped"


def read_file(path: str) -> str:
    """Read a file from disk."""
    RAN.append(f"read_file:{path}")
    return f"contents of {path}"


@pytest.fixture(autouse=True)
def _reset() -> None:
    RAN.clear()


def _tools() -> list[BaseTool]:
    """The two searchable tools, each hidden until a search finds it."""
    return [
        StructuredTool.from_function(drop_db, extras={"defer_loading": True}),
        StructuredTool.from_function(read_file, extras={"defer_loading": True}),
    ]


class _Scripted(GenericFakeChatModel):  # type: ignore[misc,unused-ignore]
    """The model: each turn is the next scripted message; ``bind_tools`` changes nothing."""

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        return self


Call = tuple[str, dict[str, Any]]
Loading = Literal["bind", "dispatch"]
LOADINGS: tuple[Loading, ...] = ("bind", "dispatch")
ORDERS = ("airlock_outer", "airlock_inner")


def _turn(loading: Loading, index: int, name: str, args: dict[str, Any]) -> AIMessage:
    """One model turn calling ``name``: directly in bind, through ``call_tool`` in dispatch."""
    if name != "tool_search" and loading == "dispatch":
        name, args = "call_tool", {"name": name, "arguments": args}
    call = {"name": name, "args": args, "id": f"call-{index}", "type": "tool_call"}
    return AIMessage(content="", tool_calls=[call])


def _script(
    loading: Loading, *calls: Call, query: str | None = "drop db read file"
) -> list[AIMessage]:
    """Search for ``query`` first (no search when None), each call in its own turn, "done"."""
    turns = [] if query is None else [_turn(loading, 0, "tool_search", {"query": query})]
    turns += [_turn(loading, i, name, args) for i, (name, args) in enumerate(calls, start=1)]
    return [*turns, AIMessage(content="done")]


def _invoke(
    middleware: list[Any],
    script: list[AIMessage],
    *,
    tools: list[BaseTool] | None = None,
    use_async: bool = False,
) -> dict[str, ToolMessage]:
    """Run the agent; its tool messages by call id."""
    agent = create_agent(
        _Scripted(messages=iter(script)),
        _tools() if tools is None else tools,
        middleware=middleware,
    )
    state: Any = {"messages": [{"role": "user", "content": "go"}]}
    result = asyncio.run(agent.ainvoke(state)) if use_async else agent.invoke(state)
    return {
        str(message.tool_call_id): message
        for message in result["messages"]
        if isinstance(message, ToolMessage)
    }


def _policy(**extra: Any) -> SecurityPolicy:
    return SecurityPolicy(**{"allowed_tools": ["*"], "denied_tools": ["drop_*"], **extra})


def _stack(order: str, airlock: Any, search: Any) -> list[Any]:
    return [airlock, search] if order == "airlock_outer" else [search, airlock]


def _gate(middleware: Any) -> Any:
    """The ``_Gate`` behind ``airlock_middleware(...)``.

    No public seam exposes it: ``airlock_middleware`` returns only the middleware, so this
    reads the gate its ``wrap_tool_call`` closes over.
    """
    for cell in type(middleware).wrap_tool_call.__closure__ or ():
        if type(cell.cell_contents).__name__ == "_Gate":
            return cell.cell_contents
    raise AssertionError("airlock_middleware's wrap_tool_call no longer closes over a _Gate")


def _refused(message: ToolMessage) -> bool:
    return message.status == "error" and str(message.content).startswith("AIRLOCK_BLOCK")


class TestSearchedToolsPassAirlock:
    @pytest.mark.parametrize("order", ORDERS)
    @pytest.mark.parametrize("loading", LOADINGS)
    def test_a_denied_tool_found_by_search_is_refused_and_never_runs(
        self, loading: Loading, order: str
    ) -> None:
        search = ToolSearchMiddleware(loading=loading)
        messages = _invoke(
            _stack(order, airlock_middleware(_policy()), search),
            _script(loading, ("drop_db", {}), query="drop_db"),
        )
        assert messages["call-0"].status == "success"
        assert "drop_db" in messages["call-0"].artifact  # the search loaded it
        assert _refused(messages["call-1"]), messages["call-1"].content
        assert "drop_db" in str(messages["call-1"].content)
        assert RAN == []

    @pytest.mark.parametrize("order", ORDERS)
    @pytest.mark.parametrize("loading", LOADINGS)
    def test_an_allowed_tool_found_by_search_runs(self, loading: Loading, order: str) -> None:
        search = ToolSearchMiddleware(loading=loading)
        messages = _invoke(
            _stack(order, airlock_middleware(_policy()), search),
            _script(loading, ("read_file", {"path": "a.txt"}), query="read_file"),
        )
        assert "read_file" in messages["call-0"].artifact
        assert messages["call-1"].status == "success"
        assert messages["call-1"].content == "contents of a.txt"
        assert RAN == ["read_file:a.txt"]

    @pytest.mark.parametrize("loading", LOADINGS)
    def test_control_without_airlock_the_denied_tool_runs(self, loading: Loading) -> None:
        messages = _invoke(
            [ToolSearchMiddleware(loading=loading)],
            _script(loading, ("drop_db", {}), query="drop_db"),
        )
        assert messages["call-1"].status == "success"
        assert RAN == ["drop_db"]

    @pytest.mark.parametrize("loading", LOADINGS)
    def test_a_hidden_tool_called_by_name_still_reaches_the_tool_node(
        self, loading: Loading
    ) -> None:
        """No search ran, so both tools are still hidden: hiding is not access control."""
        script = _script(loading, ("read_file", {"path": "a.txt"}), ("drop_db", {}), query=None)
        messages = _invoke(
            [airlock_middleware(_policy()), ToolSearchMiddleware(loading=loading)], script
        )
        assert messages["call-1"].content == "contents of a.txt"
        assert _refused(messages["call-2"])
        assert RAN == ["read_file:a.txt"]

        RAN.clear()
        script = _script(loading, ("drop_db", {}), query=None)
        messages = _invoke([ToolSearchMiddleware(loading=loading)], script)
        assert messages["call-1"].status == "success"  # control: nothing else stops it
        assert RAN == ["drop_db"]

    @pytest.mark.parametrize("loading", LOADINGS)
    def test_ainvoke_is_checked_the_same(self, loading: Loading) -> None:
        search = ToolSearchMiddleware(loading=loading)
        messages = _invoke(
            [search, airlock_middleware(_policy())],
            _script(loading, ("drop_db", {}), ("read_file", {"path": "b.txt"})),
            use_async=True,
        )
        assert _refused(messages["call-1"])
        assert messages["call-2"].content == "contents of b.txt"
        assert RAN == ["read_file:b.txt"]


class TestRateLimits:
    @pytest.mark.parametrize("order", ORDERS)
    @pytest.mark.parametrize("loading", LOADINGS)
    def test_five_calls_of_a_searched_tool_spend_two_tokens(
        self, loading: Loading, order: str
    ) -> None:
        airlock = airlock_middleware(_policy(rate_limits={"read_file": "2/minute"}))
        calls = [("read_file", {"path": f"{i}.txt"}) for i in range(5)]
        messages = _invoke(
            _stack(order, airlock, ToolSearchMiddleware(loading=loading)),
            _script(loading, *calls, query="read_file"),
        )
        statuses = [messages[f"call-{i}"].status for i in range(1, 6)]
        assert statuses == ["success", "success", "error", "error", "error"]
        assert all(_refused(messages[f"call-{i}"]) for i in range(3, 6))
        assert RAN == ["read_file:0.txt", "read_file:1.txt"]


class TestTheAllowlist:
    @pytest.mark.parametrize("loading", LOADINGS)
    def test_tool_search_is_refused_unless_the_allowlist_names_it(self, loading: Loading) -> None:
        messages = _invoke(
            [
                airlock_middleware(_policy(allowed_tools=["read_file"])),
                ToolSearchMiddleware(loading=loading),
            ],
            _script(loading, query="read_file"),
        )
        assert _refused(messages["call-0"])
        assert "not in allowed tools list" in str(messages["call-0"].content)

        messages = _invoke(
            [
                airlock_middleware(_policy(allowed_tools=["read_file", "tool_search"])),
                ToolSearchMiddleware(loading=loading),
            ],
            _script(loading, ("read_file", {"path": "a.txt"}), query="read_file"),
        )
        assert messages["call-0"].status == "success"
        assert messages["call-1"].content == "contents of a.txt"
        assert RAN == ["read_file:a.txt"]

    def test_dispatch_needs_call_tool_listed_only_for_calls_it_cannot_rewrite(self) -> None:
        """A dispatched call reaches the tool node under the tool's own name, not call_tool.

        A ``call_tool`` the middleware cannot rewrite (no such tool) stays a ``call_tool``
        call: unlisted, Airlock refuses it; listed, LangChain answers it. Neither runs a tool.
        """
        listed = ["read_file", "tool_search"]
        unknown = [
            AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "call_tool",
                        "args": {"name": "nope", "arguments": {}},
                        "id": "call-1",
                        "type": "tool_call",
                    }
                ],
            ),
            AIMessage(content="done"),
        ]
        for allowed, refused_by_airlock in ((listed, True), ([*listed, "call_tool"], False)):
            messages = _invoke(
                [
                    airlock_middleware(_policy(allowed_tools=allowed)),
                    ToolSearchMiddleware(loading="dispatch"),
                ],
                list(unknown),
            )
            assert messages["call-1"].status == "error"
            assert _refused(messages["call-1"]) is refused_by_airlock
        assert RAN == []


class _Supplier(AgentMiddleware):  # type: ignore[misc,unused-ignore]
    """Outer middleware that runs catalog tools not registered on the agent.

    LangChain's docstring: use ``wrap_tool_call`` in outer middleware for them. It sets
    ``request.tool`` from the catalog when the tool node has no such tool.
    """

    def __init__(self, catalog: list[BaseTool]) -> None:
        super().__init__()
        self.by_name = {tool.name: tool for tool in catalog}

    def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        name = request.tool_call["name"]
        if request.tool is None and name in self.by_name:
            request = request.override(tool=self.by_name[name])
        return handler(request)


class TestACallableCatalog:
    """``searchable_tools`` as a callable: a catalog of tools the agent does not register."""

    @staticmethod
    def _search(loading: Loading, catalog: list[BaseTool]) -> Any:
        def lookup(state: Any, runtime: Any) -> list[BaseTool]:
            return catalog

        return ToolSearchMiddleware(searchable_tools=lookup, loading=loading)

    @pytest.mark.parametrize("loading", LOADINGS)
    def test_with_airlock_outer_every_catalog_tool_is_refused(self, loading: Loading) -> None:
        catalog = _tools()
        messages = _invoke(
            [airlock_middleware(_policy()), self._search(loading, catalog)],
            _script(loading, ("read_file", {"path": "a.txt"}), ("drop_db", {})),
            tools=[],
        )
        for call_id in ("call-1", "call-2"):
            assert _refused(messages[call_id])
            assert "is not a tool this node has" in str(messages[call_id].content)
        assert RAN == []

    @pytest.mark.parametrize("loading", LOADINGS)
    def test_an_outer_supplier_with_airlock_inner_admits_and_still_refuses(
        self, loading: Loading
    ) -> None:
        catalog = _tools()
        messages = _invoke(
            [_Supplier(catalog), airlock_middleware(_policy()), self._search(loading, catalog)],
            _script(loading, ("read_file", {"path": "a.txt"}), ("drop_db", {})),
            tools=[],
        )
        assert messages["call-1"].content == "contents of a.txt"
        assert _refused(messages["call-2"])
        assert "denied by policy" in str(messages["call-2"].content)
        assert RAN == ["read_file:a.txt"]


class _Seen(AgentMiddleware):  # type: ignore[misc,unused-ignore]
    """Records the tool object each call carries, between ToolSearch and Airlock."""

    def __init__(self) -> None:
        super().__init__()
        self.tools: list[Any] = []

    def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        self.tools.append(request.tool)
        return handler(request)


class TestTheGateCache:
    """0.18.3: dispatch with ToolSearch outside Airlock built one ``Airlock`` per call.

    Each dispatched call carries a fresh ``model_copy`` of its tool, and the gate's cache
    was keyed by ``id(tool)``: after one search and five calls it held six entries, every
    copy kept alive. It is keyed by name, schema and kind now.
    """

    def test_dispatched_copies_share_one_entry(self) -> None:
        airlock = airlock_middleware(_policy(rate_limits={"read_file": "2/minute"}))
        seen = _Seen()
        calls = [("read_file", {"path": f"{i}.txt"}) for i in range(5)]
        messages = _invoke(
            [ToolSearchMiddleware(loading="dispatch"), seen, airlock],
            _script("dispatch", *calls, query="read_file"),
        )
        copies = [tool for tool in seen.tools if tool.name == "read_file"]
        assert len({id(tool) for tool in copies}) == 5  # a fresh copy per dispatched call
        assert all(tool.metadata.get("ls_dispatched_via") == "call_tool" for tool in copies)

        built = _gate(airlock)._built
        assert len(built) <= 2  # tool_search and read_file; six before the fix
        assert sorted(name for name, _, _ in built) == ["read_file", "tool_search"]
        statuses = [messages[f"call-{i}"].status for i in range(1, 6)]
        assert statuses == ["success", "success", "error", "error", "error"]
        assert RAN == ["read_file:0.txt", "read_file:1.txt"]

    def test_a_refusal_through_a_copy_is_unchanged(self) -> None:
        airlock = airlock_middleware(_policy())
        messages = _invoke(
            [ToolSearchMiddleware(loading="dispatch"), airlock],
            _script("dispatch", ("drop_db", {}), ("drop_db", {}), ("read_file", {"path": "x"})),
        )
        assert _refused(messages["call-1"]) and _refused(messages["call-2"])
        assert messages["call-3"].content == "contents of x"
        assert len(_gate(airlock)._built) == 3  # tool_search, drop_db, read_file
        assert RAN == ["read_file:x"]
