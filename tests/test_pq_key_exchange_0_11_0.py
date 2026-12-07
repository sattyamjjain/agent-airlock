"""0.11.0: ``SecurityPolicy.require_pq_key_exchange`` and step 2.2.

Airlock encrypts nothing and sees no TLS or SSH handshake, so it cannot make a transport
post-quantum. What it can do is refuse a call whose host has not declared one: under
``require_pq_key_exchange=True`` a call runs only when the host put a ``transport`` mapping
on the call's context metadata whose ``key_exchange`` names a post-quantum hybrid group
(``agent_airlock._pq.PQ_KEY_EXCHANGE_GROUPS``). The declaration is read the way step 2.7
reads the authenticated-transport one (``_call_metadata``): a tool argument named
``transport`` is the model's and declares nothing.

The field joins the policy digest only when set, so every existing policy keeps its digest,
and delegation compares it, so a child policy cannot drop a requirement its parent sets.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator, Mapping
from enum import Enum
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock._pq import PQ_KEY_EXCHANGE_GROUPS
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.delegation import DelegationRefused, subset_problems

QUIET = AirlockConfig(enable_audit_log=False)
REQUIRING = SecurityPolicy(allowed_tools=["*"], require_pq_key_exchange=True)
HYBRID = {"transport": {"key_exchange": "X25519MLKEM768"}}


def _violation(result: Any) -> str | None:
    """A refusal's violation type, else its block reason; None when the call ran."""
    if isinstance(result, dict) and result.get("success") is False:
        return str(result.get("metadata", {}).get("violation_type") or result["block_reason"])
    return None


def _tool(policy: SecurityPolicy = REQUIRING, config: AirlockConfig = QUIET) -> Any:
    @Airlock(policy=policy, config=config)
    def send(text: str, transport: dict[str, Any] | None = None) -> str:
        return "sent"

    return send


class _Run:
    """A host's run wrapper whose ``context`` is an ``AirlockContext``."""

    def __init__(self, context: AirlockContext[Any]) -> None:
        self.context = context


class _Group(str, Enum):
    HYBRID = "X25519MLKEM768"


class _Unreadable(Mapping[str, Any]):
    """A host mapping whose lookups raise."""

    def __getitem__(self, key: str) -> Any:
        raise RuntimeError("backend gone")

    def __iter__(self) -> Iterator[str]:
        return iter(())

    def __len__(self) -> int:
        return 0


class TestADeclaredHybridIsAdmitted:
    @pytest.mark.parametrize(
        "group",
        [
            "X25519MLKEM768",
            "x25519mlkem768",
            "X25519MLKEM768 ",
            "SecP256r1MLKEM768",
            "secp384r1mlkem1024",
            "MLKEM1024",
            "mlkem768x25519-sha256",
            "MLKEM768X25519-SHA256",
            "sntrup761x25519-sha512@openssh.com",
        ],
    )
    def test_each_accepted_spelling(self, group: str) -> None:
        with AirlockContext(metadata={"transport": {"key_exchange": group}}):
            assert _tool()(text="hi") == "sent"

    def test_every_listed_group(self) -> None:
        send = _tool()
        for group in sorted(PQ_KEY_EXCHANGE_GROUPS):
            with AirlockContext(metadata={"transport": {"key_exchange": group}}):
                assert send(text="hi") == "sent", group

    def test_a_str_enum_is_read_by_its_value(self) -> None:
        with AirlockContext(metadata={"transport": {"key_exchange": _Group.HYBRID}}):
            assert _tool()(text="hi") == "sent"

    def test_the_run_wrappers_context_declares_it(self) -> None:
        @Airlock(policy=REQUIRING, config=QUIET)
        def send(run: Any, text: str) -> str:
            return "sent"

        assert send(_Run(AirlockContext(agent_id="a", metadata=HYBRID)), text="hi") == "sent"
        assert _violation(send(_Run(AirlockContext(agent_id="a")), text="hi")) == (
            "pq_key_exchange_required"
        )

    def test_other_keys_of_the_declaration_are_not_read(self) -> None:
        declared = {"transport": {"key_exchange": "X25519MLKEM768", "tls": False, "peer": 7}}
        with AirlockContext(metadata=declared):
            assert _tool()(text="hi") == "sent"


class TestAnythingElseIsRefused:
    @pytest.mark.parametrize(
        "metadata",
        [
            {},
            {"transport": {}},
            {"transport": {"key_exchange": None}},
            {"transport": {"key_exchange": "X25519"}},
            {"transport": {"key_exchange": "secp256r1"}},
            {"transport": {"key_exchange": "curve25519-sha256"}},
            {"transport": {"key_exchange": "x25519kyber768draft00"}},
            {"transport": {"key_exchange": 42}},
            {"transport": {"key_exchange": b"X25519MLKEM768"}},
            {"transport": {"key_exchange": ["X25519MLKEM768"]}},
            {"transport": {"key_exchange": ""}},
            {"transport": {"key_exchange": "   "}},
            {"transport": "X25519MLKEM768"},
            {"transport": ["X25519MLKEM768"]},
            {"transport": {"group": "X25519MLKEM768"}},
            {"key_exchange": "X25519MLKEM768"},
        ],
    )
    def test_a_missing_or_classical_declaration(self, metadata: dict[str, Any]) -> None:
        with AirlockContext(metadata=metadata):
            result = _tool()(text="hi")
        assert result["success"] is False
        assert result["block_reason"] == "policy_violation"
        assert result["metadata"]["violation_type"] == "pq_key_exchange_required"
        assert result["fix_hints"] and all(isinstance(h, str) and h for h in result["fix_hints"])
        assert result["retryable"] is False
        assert result["error"].startswith("AIRLOCK_BLOCK")

    def test_no_context_at_all(self) -> None:
        assert _violation(_tool()(text="hi")) == "pq_key_exchange_required"

    def test_a_mapping_that_cannot_be_read(self) -> None:
        with AirlockContext(metadata={"transport": _Unreadable()}):
            result = _tool()(text="hi")
        assert _violation(result) == "pq_key_exchange_required"
        assert "could not be read" in result["error"]

    def test_a_model_written_transport_argument_declares_nothing(self) -> None:
        result = _tool()(text="hi", transport={"key_exchange": "X25519MLKEM768"})
        assert _violation(result) == "pq_key_exchange_required"
        with AirlockContext(metadata={"transport": {"key_exchange": "X25519"}}):
            result = _tool()(text="hi", transport={"key_exchange": "X25519MLKEM768"})
        assert _violation(result) == "pq_key_exchange_required"

    def test_the_hints_name_the_metadata_key_and_the_accepted_groups(self) -> None:
        hints = " ".join(_tool()(text="hi")["fix_hints"])
        assert "'transport'" in hints and "'key_exchange'" in hints
        assert "ssl.SSLSocket.group()" in hints
        assert "changing the arguments will not help" in hints
        for group in PQ_KEY_EXCHANGE_GROUPS:
            assert group in hints

    def test_the_refusal_names_the_declared_group_and_no_other_metadata(self) -> None:
        blocked: list[tuple[Any, ...]] = []
        config = AirlockConfig(
            enable_audit_log=False, on_blocked=lambda *args: blocked.append(args)
        )
        metadata = {
            "transport": {"key_exchange": "X25519", "peer": "db.internal.example"},
            "access_token_claims": {"sub": "tenant-secret-7"},
        }
        with AirlockContext(metadata=metadata):
            result = _tool(config=config)(text="hi")
        assert "'X25519'" in result["error"]
        rendered = repr(result) + repr(blocked)
        assert "db.internal.example" not in rendered
        assert "tenant-secret-7" not in rendered
        ((func_name, _reason, details),) = blocked
        assert func_name == "send"
        assert details == {
            "violation_type": "pq_key_exchange_required",
            "policy": "SecurityPolicy",
            "declared_key_exchange": "X25519",
            # 0.17.0: every on_blocked info names the caller and the block reason.
            "agent_id": None,
            "session_id": None,
            "block_reason": "policy_violation",
        }

    def test_a_long_declared_name_is_cut(self) -> None:
        with AirlockContext(metadata={"transport": {"key_exchange": "X" * 500}}):
            result = _tool()(text="hi")
        assert "X" * 64 + "..." in result["error"]
        assert "X" * 65 not in result["error"]

    def test_the_tool_does_not_run(self) -> None:
        ran: list[str] = []

        @Airlock(policy=REQUIRING, config=QUIET)
        def send(text: str) -> str:
            ran.append(text)
            return "sent"

        assert _violation(send(text="hi")) == "pq_key_exchange_required"
        assert ran == []


class TestTheFieldOff:
    def test_the_default_reads_nothing(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"])
        assert policy.require_pq_key_exchange is False
        assert _tool(policy)(text="hi") == "sent"
        with AirlockContext(metadata={"transport": {"key_exchange": "X25519"}}):
            assert _tool(policy)(text="hi") == "sent"
        with AirlockContext(metadata={"transport": "unreadable"}):
            assert _tool(policy)(text="hi") == "sent"

    def test_a_tool_with_no_policy(self) -> None:
        @Airlock(config=QUIET)
        def send(text: str) -> str:
            return "sent"

        assert send(text="hi") == "sent"

    def test_a_non_bool_is_refused_at_construction(self) -> None:
        with pytest.raises(TypeError, match="require_pq_key_exchange must be a bool"):
            SecurityPolicy(require_pq_key_exchange="yes")  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="require_pq_key_exchange must be a bool"):
            SecurityPolicy(require_pq_key_exchange=1)  # type: ignore[arg-type]


class TestAsyncTools:
    def test_the_async_path_refuses_and_admits(self) -> None:
        @Airlock(policy=REQUIRING, config=QUIET)
        async def send(text: str) -> str:
            return "sent"

        async def run() -> tuple[Any, Any]:
            refused = await send(text="hi")
            async with AirlockContext(metadata=HYBRID):
                admitted = await send(text="hi")
            return refused, admitted

        refused, admitted = asyncio.run(run())
        assert _violation(refused) == "pq_key_exchange_required"
        assert admitted == "sent"


class TestTheDecisionRecord:
    def test_the_layer_is_step_2_2(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        send = _tool(config=AirlockConfig(enable_audit_log=False, decision_log=log))
        with AirlockContext(metadata={"transport": {"key_exchange": "X25519"}}):
            send(text="hi")
        (decision,) = [record.details or {} for record in log.records()]
        assert decision["verdict"] == "block"
        assert decision["layer"] == "2.2:pq_key_exchange"
        assert decision["rule_id"] == "pq_key_exchange_required"
        assert decision["policy_digest"] == REQUIRING._compute_policy_digest()

    def test_an_admitted_call_is_recorded_as_allowed(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        send = _tool(config=AirlockConfig(enable_audit_log=False, decision_log=log))
        with AirlockContext(metadata=HYBRID):
            assert send(text="hi") == "sent"
        decision = log.records()[0].details or {}
        assert (decision["verdict"], decision["layer"]) == ("allow", "no_refusal")

    def test_it_runs_after_the_policy_check(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        policy = SecurityPolicy(denied_tools=["send"], require_pq_key_exchange=True)
        _tool(policy, AirlockConfig(enable_audit_log=False, decision_log=log))(text="hi")
        decision = log.records()[0].details or {}
        assert decision["layer"] == "2:policy"


class TestDelegation:
    PARENT = SecurityPolicy(allowed_tools=["send", "read_*"], require_pq_key_exchange=True)

    def test_a_child_that_drops_the_requirement_is_not_a_subset(self) -> None:
        child = SecurityPolicy(allowed_tools=["send"])
        assert subset_problems(child, self.PARENT) == [
            "require_pq_key_exchange: the child admits calls whose host declared no "
            "post-quantum hybrid key exchange"
        ]
        assert not child.is_subset_of(self.PARENT)
        with pytest.raises(DelegationRefused) as refused:
            AirlockContext(agent_id="planner").delegate(child, parent_policy=self.PARENT)
        assert any("require_pq_key_exchange" in p for p in refused.value.problems)

    def test_a_child_may_add_it_and_narrow_keeps_it(self) -> None:
        parent = SecurityPolicy(allowed_tools=["send"])
        child = SecurityPolicy(allowed_tools=["send"], require_pq_key_exchange=True)
        assert subset_problems(child, parent) == []
        assert self.PARENT.narrow(allowed_tools=["send"]).require_pq_key_exchange is True

    def test_the_ceiling_applies_it_to_a_tool_whose_own_policy_does_not(self) -> None:
        @Airlock(config=QUIET)
        def send(text: str) -> str:
            return "sent"

        lease = AirlockContext(agent_id="planner").delegate(
            self.PARENT.narrow(allowed_tools=["send"]), parent_policy=self.PARENT
        )
        with lease:
            refused = send(text="hi")
        assert _violation(refused) == "pq_key_exchange_required"
        assert refused["metadata"]["policy"] == "DelegationCeiling"

        declared = AirlockContext(agent_id="planner", metadata=HYBRID)
        lease = declared.delegate(
            self.PARENT.narrow(allowed_tools=["send"]), parent_policy=self.PARENT
        )
        with lease:
            assert send(text="hi") == "sent"


class TestTheDigest:
    def test_a_default_policy_keeps_its_digest(self) -> None:
        default = SecurityPolicy()
        explicit = SecurityPolicy(require_pq_key_exchange=False)
        assert default._compute_policy_digest() == explicit._compute_policy_digest()
        assert b"require_pq_key_exchange" not in default._canonical_bytes()

    def test_setting_it_moves_the_digest(self) -> None:
        assert (
            SecurityPolicy(require_pq_key_exchange=True)._compute_policy_digest()
            != SecurityPolicy()._compute_policy_digest()
        )

    def test_freeze_carries_it_and_dropping_it_after_is_refused(self) -> None:
        frozen = REQUIRING.freeze()
        assert frozen.require_pq_key_exchange is True
        frozen.require_pq_key_exchange = False
        result = _tool(frozen)(text="hi")
        assert result["success"] is False
        assert result["metadata"]["policy"] == "FrozenSecurityPolicy"
