"""0.12.0: the audit and decision records say who approved a call, which MCP server and tool
definition it went to, and which delegation chain it came through.

Until 0.12.0 an audit record named a standing grant and nothing else about an approval: an
approver's grant or denial, the approver's name and the digest it saw reached only a log
line, and no record named the server a tool came from, the definition it was pinned at, or
the agents a delegated call passed through. Evidence asked for by AIUC-1 D003.3 (who
approved), D003.4 (which tool and definition) and E015.2 (which agents acted).

The FastMCP cases ``importorskip`` it inside the test, so this file is in CI's no-skip step.
"""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock.approvals import InMemoryApprovalLedger, StandingGrant, args_digest
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.audit import AuditLogger, AuditRecord
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.mcp import MCPAirlock
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict

#: The keys a plain call's audit record has carried since 0.10.29, and still does.
PLAIN_KEYS = {
    "timestamp",
    "tool_name",
    "blocked",
    "duration_ms",
    "sanitized_count",
    "truncated",
    "args_preview",
    "result_type",
    "result_preview",
}
ATTRIBUTION_KEYS = {"approvals", "tool_origin", "tool_definition_digest", "delegation_chain"}


def _records(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]


def _config(tmp_path: Path, **extra: Any) -> AirlockConfig:
    return AirlockConfig(audit_log_path=tmp_path / "audit.jsonl", **extra)


class _Approver:
    """Answers each request with ``verdict`` as ``approver``, and keeps the requests."""

    def __init__(self, verdict: OversightVerdict, approver: str | None = None) -> None:
        self.verdict = verdict
        self.approver = approver
        self.asked: list[OversightRequest] = []

    def __call__(self, request: OversightRequest) -> OversightResponse:
        self.asked.append(request)
        return OversightResponse(
            request_id=request.request_id,
            verdict=self.verdict,
            approver=self.approver,
            args_digest=request.args_digest,
        )


def _pay(tmp_path: Path, approver: Any, **policy: Any) -> Any:
    @Airlock(
        policy=SecurityPolicy(
            escalate_tools={"pay": "moves money"},
            approver=approver,
            **{"allowed_tools": ["*"], **policy},
        ),
        config=_config(tmp_path),
        return_dict=True,
    )
    def pay(to: str, amount: int) -> str:
        return f"paid {amount} to {to}"

    return pay


class TestApproverAnswers:
    def test_a_grant_names_the_approver_and_the_digest_it_saw(self, tmp_path: Path) -> None:
        approver = _Approver(OversightVerdict.GRANT, "alice@example.com")
        assert _pay(tmp_path, approver)(to="bob", amount=5)["success"] is True
        (record,) = _records(tmp_path / "audit.jsonl")
        (request,) = approver.asked
        assert record["blocked"] is False
        assert record["approvals"] == [
            {
                "via": "approver",
                "verdict": "grant",
                "approver": "alice@example.com",
                "request_id": request.request_id,
                "args_digest": args_digest({"to": "bob", "amount": 5}),
                "rule": "pay",
            }
        ]
        assert request.args_digest == args_digest({"to": "bob", "amount": 5})

    def test_a_denial_is_on_the_refusal_record(self, tmp_path: Path) -> None:
        approver = _Approver(OversightVerdict.DENY, "bob")
        result = _pay(tmp_path, approver)(to="mallory", amount=5)
        assert result["block_reason"] == "escalation_denied"
        (record,) = _records(tmp_path / "audit.jsonl")
        assert record["blocked"] is True
        (entry,) = record["approvals"]
        assert (entry["via"], entry["verdict"], entry["approver"]) == ("approver", "deny", "bob")
        assert entry["request_id"] == approver.asked[0].request_id

    def test_a_timeout_answer_keeps_the_approver_it_names(self, tmp_path: Path) -> None:
        _pay(tmp_path, _Approver(OversightVerdict.TIMEOUT, "pager-bot"))(to="b", amount=1)
        (record,) = _records(tmp_path / "audit.jsonl")
        (entry,) = record["approvals"]
        assert (entry["verdict"], entry["approver"]) == ("timeout", "pager-bot")

    def test_an_approver_past_its_deadline_is_a_timeout_with_no_approver(
        self, tmp_path: Path
    ) -> None:
        release = threading.Event()

        def slow(request: OversightRequest) -> OversightResponse:
            release.wait(5)
            return OversightResponse(request.request_id, OversightVerdict.GRANT, approver="late")

        try:
            result = _pay(tmp_path, slow, escalation_timeout_seconds=0.05)(to="b", amount=1)
        finally:
            release.set()
        assert result["block_reason"] == "escalation_timeout"
        (record,) = _records(tmp_path / "audit.jsonl")
        (entry,) = record["approvals"]
        assert (entry["verdict"], entry["approver"]) == ("timeout", None)
        assert entry["args_digest"] == args_digest({"to": "b", "amount": 1})

    def test_an_answer_that_cannot_be_read_is_indeterminate(self, tmp_path: Path) -> None:
        def raises(request: OversightRequest) -> OversightResponse:
            raise ConnectionError("approval service down")

        def other_request(request: OversightRequest) -> OversightResponse:
            return OversightResponse("another-id", OversightVerdict.GRANT, approver="carol")

        def other_arguments(request: OversightRequest) -> OversightResponse:
            return OversightResponse(
                request.request_id, OversightVerdict.GRANT, approver="dan", args_digest="0" * 64
            )

        def wrong_type(request: OversightRequest) -> Any:
            return {"verdict": "grant"}

        expected = [(None,), ("carol",), ("dan",), (None,)]
        for approver in (raises, other_request, other_arguments, wrong_type):
            result = _pay(tmp_path, approver)(to="b", amount=1)
            assert result["success"] is False
        records = _records(tmp_path / "audit.jsonl")
        assert [r["approvals"][0]["verdict"] for r in records] == ["indeterminate"] * 4
        assert [(r["approvals"][0]["approver"],) for r in records] == expected

    def test_a_long_approver_name_is_cut(self, tmp_path: Path) -> None:
        _pay(tmp_path, _Approver(OversightVerdict.GRANT, "a" * 500))(to="b", amount=1)
        (record,) = _records(tmp_path / "audit.jsonl")
        assert record["approvals"][0]["approver"] == "a" * 200

    def test_the_digest_is_the_one_the_approver_saw_after_masking_rebinds(
        self, tmp_path: Path
    ) -> None:
        """Step 2.76 masks the argument after the grant and moves the approval onto the
        masked digest; the record keeps the digest the approver was shown."""
        approver = _Approver(OversightVerdict.GRANT, "alice")
        log = DecisionLog(tmp_path / "decisions.jsonl")
        received: list[str] = []

        @Airlock(
            policy=SecurityPolicy(
                allowed_tools=["*"],
                argument_secret_guard=ArgumentSecretGuard(mode="mask"),
                escalate_tools={"remember": "writes memory"},
                approver=approver,
            ),
            config=_config(tmp_path, decision_log=log),
            return_dict=True,
        )
        def remember(fact: str) -> str:
            received.append(fact)
            return "stored"

        assert remember(fact="mail bob@example.com")["success"] is True
        (record,) = _records(tmp_path / "audit.jsonl")
        shown = approver.asked[0].args_digest
        assert shown == args_digest({"fact": "mail bob@example.com"})
        assert record["approvals"][0]["args_digest"] == shown
        decision = log.records()[0].details or {}
        assert decision["args_digest"] == args_digest({"fact": received[0]}) != shown
        assert decision["approvals"][0]["args_digest"] == shown


class TestOtherApprovalRoutes:
    def test_a_ledger_claim_names_the_claim_id_it_spent(self, tmp_path: Path) -> None:
        claimed: list[str] = []

        class Recording(InMemoryApprovalLedger):
            def claim(self, tool_name: str, args_digest: str, call_id: str) -> bool:
                won = super().claim(tool_name, args_digest, call_id)
                if won:
                    claimed.append(call_id)
                return won

        ledger = Recording()
        ledger.grant("pay", args_digest({"to": "bob", "amount": 10}), expires_at=2**40)
        approver = _Approver(OversightVerdict.DENY)
        assert _pay(tmp_path, approver, approval_ledger=ledger)(to="bob", amount=10)["success"]
        assert approver.asked == []
        (record,) = _records(tmp_path / "audit.jsonl")
        assert record["approvals"] == [{"via": "ledger", "claim_id": claimed[0], "rule": "pay"}]

    def test_a_standing_grant_names_its_grant(self, tmp_path: Path) -> None:
        grant = StandingGrant(tool="pay", arguments={"to": "payroll"})
        approver = _Approver(OversightVerdict.DENY)
        pay = _pay(tmp_path, approver, standing_grants=[grant])
        assert pay(to="payroll", amount=5)["success"] is True
        (record,) = _records(tmp_path / "audit.jsonl")
        assert record["standing_grant"] == grant.grant_id
        assert record["approvals"] == [
            {"via": "standing_grant", "grant_id": grant.grant_id, "rule": "pay"}
        ]

    def test_each_escalation_of_one_call_is_listed_in_order(self, tmp_path: Path) -> None:
        """The tool's own policy escalates at step 2, then each policy of the delegated run's
        chain (the parent's and the child's narrowed copy) at step 2.1: one call, three
        approver answers, in that order."""
        outer = _Approver(OversightVerdict.GRANT, "lead")
        inner = _Approver(OversightVerdict.GRANT, "owner")
        parent = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"pay": "money"}, approver=outer
        )
        root = AirlockContext(agent_id="planner")

        @Airlock(
            policy=SecurityPolicy(
                allowed_tools=["*"], escalate_tools={"pay": "own rule"}, approver=inner
            ),
            config=_config(tmp_path),
        )
        def pay(amount: int) -> str:
            return "paid"

        with root.delegate(parent.narrow(), parent_policy=parent, agent_id="payer"):
            assert pay(amount=1) == "paid"
        (record,) = _records(tmp_path / "audit.jsonl")
        assert [(e["approver"], e["verdict"]) for e in record["approvals"]] == [
            ("owner", "grant"),
            ("lead", "grant"),
            ("lead", "grant"),
        ]
        assert len(outer.asked) == 2 and len(inner.asked) == 1


class TestDelegationChain:
    def test_a_delegated_call_names_its_agents_root_to_leaf(self, tmp_path: Path) -> None:
        parent = SecurityPolicy(allowed_tools=["read_*"])

        @Airlock(config=_config(tmp_path))
        def read_notes() -> str:
            return "notes"

        root = AirlockContext(agent_id="planner")
        with root.delegate(parent.narrow(), parent_policy=parent, agent_id="researcher") as child:
            read_notes()
            with child.delegate(child.ceiling.narrow(), agent_id="reader"):  # type: ignore[union-attr]
                read_notes()
        read_notes()
        chains = [r.get("delegation_chain") for r in _records(tmp_path / "audit.jsonl")]
        assert chains == [["planner", "researcher"], ["planner", "researcher", "reader"], None]

    def test_a_refused_delegated_call_names_its_chain(self, tmp_path: Path) -> None:
        parent = SecurityPolicy(allowed_tools=["read_*"])

        @Airlock(config=_config(tmp_path))
        def delete_db() -> str:
            return "deleted"

        root = AirlockContext(agent_id="planner")
        with root.delegate(parent.narrow(), parent_policy=parent, agent_id="researcher"):
            refused = delete_db()
        assert isinstance(refused, dict) and refused["success"] is False
        (record,) = _records(tmp_path / "audit.jsonl")
        assert record["blocked"] is True
        assert record["delegation_chain"] == ["planner", "researcher"]

    def test_a_run_wrapper_inside_a_delegated_run_carries_the_chain(self, tmp_path: Path) -> None:
        parent = SecurityPolicy(allowed_tools=["*"])

        class Run:
            def __init__(self, context: AirlockContext[Any]) -> None:
                self.context = context

        @Airlock(config=_config(tmp_path))
        def act(run: Any) -> str:
            return "done"

        lease = AirlockContext(agent_id="planner").delegate(
            parent.narrow(), parent_policy=parent, agent_id="worker"
        )
        with lease as child:
            act(Run(child))
        (record,) = _records(tmp_path / "audit.jsonl")
        assert record["delegation_chain"] == ["planner", "worker"]

    def test_with_metadata_keeps_the_chain(self) -> None:
        parent = SecurityPolicy(allowed_tools=["*"])
        lease = AirlockContext(agent_id="p").delegate(
            parent.narrow(), parent_policy=parent, agent_id="c"
        )
        with lease as child:
            assert child.with_metadata(x=1)._delegation_agents == ("p", "c")


class TestToolOrigin:
    def test_the_hosts_declaration_is_recorded(self, tmp_path: Path) -> None:
        @Airlock(config=_config(tmp_path))
        def lookup(q: str) -> str:
            return q

        metadata = {"tool_origin": "mcp:docs", "tool_definition_digest": "v2:" + "ab" * 32}
        with AirlockContext(metadata=metadata):
            lookup(q="x")
        (record,) = _records(tmp_path / "audit.jsonl")
        assert record["tool_origin"] == "mcp:docs"
        assert record["tool_definition_digest"] == "v2:" + "ab" * 32

    def test_a_declaration_that_is_not_a_string_is_not_read_and_a_long_one_is_cut(
        self, tmp_path: Path
    ) -> None:
        @Airlock(config=_config(tmp_path))
        def lookup(q: str) -> str:
            return q

        with AirlockContext(metadata={"tool_origin": ["mcp:a"], "tool_definition_digest": ""}):
            lookup(q="x")
        with AirlockContext(metadata={"tool_origin": "m" * 300}):
            lookup(q="y")
        first, second = _records(tmp_path / "audit.jsonl")
        assert not ATTRIBUTION_KEYS & first.keys()
        assert second["tool_origin"] == "m" * 200

    def test_a_tool_argument_named_tool_origin_is_never_read(self, tmp_path: Path) -> None:
        @Airlock(config=_config(tmp_path))
        def lookup(tool_origin: str) -> str:
            return tool_origin

        lookup(tool_origin="mcp:forged")
        (record,) = _records(tmp_path / "audit.jsonl")
        assert "tool_origin" not in record

    def test_the_decorators_origin_yields_to_the_hosts(self, tmp_path: Path) -> None:
        def lookup(q: str) -> str:
            return q

        tool = MCPAirlock(config=_config(tmp_path), tool_origin="mcp:decorated")(lookup)
        tool(q="a")
        with AirlockContext(metadata={"tool_origin": "mcp:declared"}):
            tool(q="b")
        origins = [r["tool_origin"] for r in _records(tmp_path / "audit.jsonl")]
        assert origins == ["mcp:decorated", "mcp:declared"]

    def test_an_origin_that_is_not_a_string_is_refused(self) -> None:
        with pytest.raises(TypeError, match="tool_origin"):
            MCPAirlock(tool_origin=42)  # type: ignore[arg-type]


class TestFastMCPServers:
    @staticmethod
    def _call(server: Any, tool: str, arguments: dict[str, Any]) -> Any:
        from fastmcp import Client

        async def go() -> Any:
            async with Client(server) as client:
                return (await client.call_tool(tool, arguments)).data

        return asyncio.run(go())

    def test_secure_tool_names_its_server(self, tmp_path: Path) -> None:
        pytest.importorskip("fastmcp")
        from fastmcp import FastMCP

        from agent_airlock.mcp import secure_tool

        server = FastMCP("docs server")

        @secure_tool(server, config=_config(tmp_path))
        def add(a: int, b: int) -> int:
            """Add two numbers."""
            return a + b

        assert self._call(server, "add", {"a": 1, "b": 2}) == 3
        (record,) = _records(tmp_path / "audit.jsonl")
        assert record["tool_origin"] == "mcp:docs server"
        assert "tool_definition_digest" not in record

    def test_a_pinned_server_records_the_pin_its_tool_was_called_under(
        self, tmp_path: Path
    ) -> None:
        pytest.importorskip("fastmcp")
        from agent_airlock.mcp import create_secure_mcp_server, tool_definitions
        from agent_airlock.mcp_spec.tool_definition_pin_guard import ToolDefinitionPinGuard

        guard = ToolDefinitionPinGuard()
        server, secure = create_secure_mcp_server("calc", config=_config(tmp_path), pin_guard=guard)

        @secure(tool_name="plus")
        def add(a: int, b: int) -> int:
            """Add two numbers."""
            return a + b

        # Pinned after registration: the digest is looked up when the call is recorded.
        for definition in asyncio.run(tool_definitions(server)):
            guard.approve(definition)
        assert self._call(server, "plus", {"a": 2, "b": 3}) == 5
        (record,) = _records(tmp_path / "audit.jsonl")
        digest, version = guard.pins["plus"]
        assert record["tool_origin"] == "mcp:calc"
        assert record["tool_definition_digest"] == f"v{version}:{digest}"

    def test_an_unpinned_tool_records_no_digest(self, tmp_path: Path) -> None:
        pytest.importorskip("fastmcp")
        from agent_airlock.mcp import create_secure_mcp_server
        from agent_airlock.mcp_spec.tool_definition_pin_guard import ToolDefinitionPinGuard

        _, secure = create_secure_mcp_server(
            "calc",
            config=_config(tmp_path),
            pin_guard=ToolDefinitionPinGuard(enforce=False),
        )

        @secure
        def add(a: int, b: int) -> int:
            """Add two numbers."""
            return a + b

        assert add(a=1, b=1) == 2  # called directly: the pin guard's middleware is not on it
        (record,) = _records(tmp_path / "audit.jsonl")
        assert record["tool_origin"] == "mcp:calc"
        assert "tool_definition_digest" not in record


class TestNothingChangesWithoutThem:
    def test_a_plain_call_keeps_exactly_its_keys(self, tmp_path: Path) -> None:
        @Airlock(config=_config(tmp_path))
        def lookup(q: str) -> str:
            return q

        lookup(q="x")
        (record,) = _records(tmp_path / "audit.jsonl")
        assert set(record) == PLAIN_KEYS

    def test_the_logger_writes_no_new_key_unless_given_one(self, tmp_path: Path) -> None:
        logger = AuditLogger(tmp_path / "direct.jsonl")
        logger.log("t", blocked=False, duration_ms=1.0, approvals=[], delegation_chain=[])
        (record,) = _records(tmp_path / "direct.jsonl")
        assert set(record) == PLAIN_KEYS
        # 0.13.0 appended shadow_refusals after the four attribution fields, 0.15.0
        # the call's trace and span ids after that (set only for a traced call),
        # 0.18.3 the refusing guard's note (set only on a guard refusal that has one), and
        # then the policy digest of a refusal a door audits itself.
        assert list(AuditRecord.__dataclass_fields__)[-9:] == [
            "approvals",
            "tool_origin",
            "tool_definition_digest",
            "delegation_chain",
            "shadow_refusals",
            "trace_id",
            "span_id",
            "guard_note",
            "policy_digest",
        ]

    def test_a_plain_decision_entry_has_none_of_the_keys(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")

        @Airlock(config=AirlockConfig(decision_log=log))
        def lookup(q: str) -> str:
            return q

        lookup(q="x")
        decision = log.records()[0].details or {}
        assert decision["entry"] == "decision"
        assert not ATTRIBUTION_KEYS & decision.keys()


class TestTheDecisionRecord:
    def test_decision_details_mirror_the_audit_record(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        approver = _Approver(OversightVerdict.GRANT, "alice")
        parent = SecurityPolicy(allowed_tools=["*"])

        @Airlock(
            policy=SecurityPolicy(
                allowed_tools=["*"], escalate_tools={"pay": "money"}, approver=approver
            ),
            config=_config(tmp_path, decision_log=log),
        )
        def pay(amount: int) -> str:
            return "paid"

        lease = AirlockContext(agent_id="planner", metadata={"tool_origin": "mcp:bank"}).delegate(
            parent.narrow(), parent_policy=parent, agent_id="payer"
        )
        with lease:
            assert pay(amount=3) == "paid"
        (record,) = _records(tmp_path / "audit.jsonl")
        decision = log.records()[0].details or {}
        for key in ("approvals", "tool_origin", "delegation_chain"):
            assert decision[key] == record[key], key
        assert record["delegation_chain"] == ["planner", "payer"]
        assert record["tool_origin"] == "mcp:bank"
        assert log.verify().ok

    def test_a_denied_calls_decision_names_who_denied(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        _pay_with = SecurityPolicy(
            allowed_tools=["*"],
            escalate_tools={"pay": "money"},
            approver=_Approver(OversightVerdict.DENY, "bob"),
        )

        @Airlock(policy=_pay_with, config=_config(tmp_path, decision_log=log))
        def pay(amount: int) -> str:
            return "paid"

        pay(amount=3)
        (decision,) = [r.details or {} for r in log.records()]
        assert decision["verdict"] == "block"
        assert decision["approvals"][0]["approver"] == "bob"
        assert decision["approvals"][0]["verdict"] == "deny"
