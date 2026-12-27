"""Which arguments a framework fills, so an approval does not wait on reading them (1.3.14).

LangChain writes the run's config, which holds callbacks, over the parameter annotated
``RunnableConfig``. An argument that only looks like it still stops an approval when it
cannot be read. ``test_fastmcp_dependencies_1_3_14`` holds the same for FastMCP.
"""

from __future__ import annotations

import sys
import time
from types import ModuleType, SimpleNamespace
from typing import Annotated, Any

import pytest
from typing_extensions import TypedDict  # pydantic refuses typing.TypedDict on 3.11

from agent_airlock import Airlock, SecurityPolicy
from agent_airlock._arg_walk import (
    dependency_markers,
    host_params,
    resolved_params,
    signature_of,
)
from agent_airlock.approvals import InMemoryApprovalLedger
from agent_airlock.oversight import (
    OversightRequest,
    OversightResponse,
    OversightVerdict,
)


class Db:
    """A connection: no value to read."""

    def __init__(self, account: str = "") -> None:
        self.account = account


def _grant(request: OversightRequest) -> OversightResponse:
    return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.GRANT)


POLICY = SecurityPolicy(allowed_tools=["*"], escalate_tools={"*": "ask"}, approver=_grant)


class TestLangChainsRunConfig:
    @pytest.fixture
    def config_class(self, monkeypatch: pytest.MonkeyPatch) -> type:
        class RunnableConfig(TypedDict, total=False):
            callbacks: Any
            metadata: dict[str, Any]

        module = ModuleType("langchain_core.runnables.config")
        module.RunnableConfig = RunnableConfig  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "langchain_core.runnables.config", module)
        return RunnableConfig

    @staticmethod
    def _host(annotation: Any, **more: Any) -> frozenset[str]:
        def tool(n: int, config: Any = None, other: Any = None) -> str:
            return "ran"

        tool.__annotations__.update(config=annotation, **more)
        return host_params(tool, signature_of(tool))

    def test_is_told_by_its_class(self, config_class: type) -> None:
        assert self._host(config_class) == {"config"}
        assert self._host(Annotated[config_class, "doc"]) == {"config"}

    def test_a_lookalike_is_not(self, config_class: type) -> None:
        class RunnableConfig(TypedDict):
            callbacks: Any

        for annotation in (Any, dict, dict[str, Any], RunnableConfig, config_class | None):
            assert self._host(annotation) == frozenset()

    def test_only_the_first_is_the_frameworks(self, config_class: type) -> None:
        assert self._host(config_class, other=config_class) == {"config"}

    def test_no_langchain_no_config(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delitem(sys.modules, "langchain_core.runnables.config", raising=False)
        assert self._host(dict) == frozenset()

    def test_on_the_call_path(self, config_class: type) -> None:
        def pay(amount: int, config: Any) -> str:
            return f"paid {amount}"

        def named(amount: int, config: Any) -> str:
            return f"paid {amount}"

        pay.__annotations__["config"] = config_class
        config = {"callbacks": [Db()]}
        assert Airlock(policy=POLICY)(pay)(amount=1, config=config) == "paid 1"
        refused = Airlock(policy=POLICY)(named)(amount=1, config=config)
        assert refused["block_reason"] == "policy_indeterminate"

    def test_a_config_of_plain_values_is_bound_by_value(self, config_class: type) -> None:
        """Under a host that lets the model write it, JSON is all it can hold."""
        ledger = InMemoryApprovalLedger()
        asked: list[str] = []

        def approver(request: OversightRequest) -> OversightResponse:
            asked.append(str(request.args_digest))
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.DENY)

        def pay(amount: int, config: Any) -> str:
            return "paid"

        pay.__annotations__["config"] = config_class
        tool = Airlock(
            policy=SecurityPolicy(
                allowed_tools=["*"],
                escalate_tools={"*": "ask"},
                approver=approver,
                approval_ledger=ledger,
            )
        )(pay)
        tool(amount=1, config={"metadata": {"to": "bob"}})
        ledger.grant("pay", asked[0], expires_at=time.time() + 60)
        assert tool(amount=1, config={"metadata": {"to": "eve"}})["success"] is False
        assert tool(amount=1, config={"metadata": {"to": "bob"}}) == "paid"


class TestAMarkerNobodyResolved:
    """``Depends`` as another host sees it: a default like any other."""

    def test_an_ordinary_default_is_no_marker(self) -> None:
        def tool(n: int, db: Any = Db()) -> None: ...  # noqa: B008 - FastMCP names a dependency by a default

        assert dependency_markers(tool, signature_of(tool)) == {}

    def test_a_record_that_cannot_be_read_proves_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db, marker = Db(), object()
        module = ModuleType("uncalled_for.frames")
        frame = SimpleNamespace(provided={}, resolved={"db": db})
        module.current_frame = lambda: frame  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "uncalled_for.frames", module)
        assert resolved_params({"db": marker}, {"db": db}) == {"db"}
        del frame.provided
        assert resolved_params({"db": marker}, {"db": db}) == frozenset()
