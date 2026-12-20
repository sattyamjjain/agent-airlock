"""AirlockPolicyBackend without the Agent Governance Toolkit (1.4.0).

What needs no evaluator: the error that names the extra, the version warning, the checks
made when the backend is built, and the decisions read straight from ``evaluate`` against a
stand-in for the toolkit's ``BackendDecision`` (its fields as agent-governance-toolkit-core
5.0.0 defines them). The toolkit's own evaluator drives the backend in
``tests/integrations/real_sdk/test_agt.py``.
"""

from __future__ import annotations

import sys
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.exceptions import AirlockError
from agent_airlock.integrations import agt
from agent_airlock.integrations.agt import AgtMissingError, AirlockPolicyBackend

SCHEMA = {
    "type": "object",
    "properties": {"city": {"type": "string"}, "limit": {"type": "integer"}},
    "required": ["city"],
}


@dataclass
class _BackendDecision:
    """The fields of ``agent_os.policies.backends.BackendDecision`` at 5.0.0."""

    allowed: bool
    action: str = "allow"
    reason: str = ""
    backend: str = ""
    raw_result: Any = None
    evaluation_ms: float = 0.0
    error: str | None = None
    proof_artefact: str | None = None
    verification_pointers: dict[str, str] = field(default_factory=dict)


@pytest.fixture
def toolkit(monkeypatch: pytest.MonkeyPatch) -> None:
    """A stand-in toolkit: ``agent_os.policies.backends`` with only ``BackendDecision``."""
    backends = types.ModuleType("agent_os.policies.backends")
    backends.BackendDecision = _BackendDecision  # type: ignore[attr-defined]
    policies = types.ModuleType("agent_os.policies")
    policies.backends = backends  # type: ignore[attr-defined]
    root = types.ModuleType("agent_os")
    root.policies = policies  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "agent_os", root)
    monkeypatch.setitem(sys.modules, "agent_os.policies", policies)
    monkeypatch.setitem(sys.modules, "agent_os.policies.backends", backends)
    monkeypatch.setattr(agt, "_VERSION_WARNED", True)


def _backend(tmp_path: Path, **kwargs: Any) -> AirlockPolicyBackend:
    return AirlockPolicyBackend(
        SecurityPolicy(allowed_tools=["lookup"]),
        {"lookup": SCHEMA},
        config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        **kwargs,
    )


class TestWithoutTheToolkit:
    def test_the_module_imports_without_it(self) -> None:
        assert agt.AirlockPolicyBackend is AirlockPolicyBackend

    def test_building_the_backend_names_the_extra(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for name in ("agent_os", "agent_os.policies", "agent_os.policies.backends"):
            monkeypatch.setitem(sys.modules, name, None)
        with pytest.raises(AgtMissingError, match=r"agent-airlock\[agt\]"):
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), {"lookup": SCHEMA})

    def test_the_error_is_an_airlock_error(self) -> None:
        assert issubclass(AgtMissingError, AirlockError)


class TestTheVersionCheck:
    @pytest.mark.parametrize("installed", ["4.1.0", None])
    def test_an_unverified_version_warns_once(
        self,
        tmp_path: Path,
        toolkit: None,
        monkeypatch: pytest.MonkeyPatch,
        installed: str | None,
    ) -> None:
        import importlib.metadata as metadata

        def version(name: str) -> str:
            assert name == "agent-governance-toolkit-core"
            if installed is None:
                raise metadata.PackageNotFoundError(name)
            return installed

        monkeypatch.setattr(metadata, "version", version)
        monkeypatch.setattr(agt, "_VERSION_WARNED", False)
        with pytest.warns(UserWarning, match="SUPPORTED_AGT_VERSIONS"):
            _backend(tmp_path)
        _backend(tmp_path)  # once per process: no second warning (would fail under -W error)

    def test_a_verified_version_does_not_warn(
        self, tmp_path: Path, toolkit: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import importlib.metadata as metadata
        import warnings

        monkeypatch.setattr(metadata, "version", lambda _name: agt.SUPPORTED_AGT_VERSIONS[0])
        monkeypatch.setattr(agt, "_VERSION_WARNED", False)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            _backend(tmp_path)


class TestWhatIsRefusedWhenBuilt:
    @pytest.mark.parametrize("tool", ["", 7, "x" * 257])
    def test_a_tool_name_that_cannot_be_read(self, toolkit: None, tool: Any) -> None:
        with pytest.raises(AirlockError, match="tool name"):
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), {tool: SCHEMA})

    def test_a_contract_that_is_no_schema(self, toolkit: None) -> None:
        with pytest.raises(AirlockError, match="input JSON Schema, not int"):
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), {"lookup": 3})

    def test_a_contract_that_is_not_json(self, toolkit: None) -> None:
        bad = {"type": "object", "properties": {"x": {"maximum": float("inf")}}}
        with pytest.raises(AirlockError, match="not JSON"):
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), {"lookup": bad})

    def test_a_keyword_the_check_cannot_enforce(self, toolkit: None, tmp_path: Path) -> None:
        loose = {"type": "object", "properties": {"tags": {"type": "array", "uniqueItems": True}}}
        with pytest.raises(AirlockError, match="uniqueItems"):
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), {"lookup": loose})
        AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["*"]),
            {"lookup": loose},
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            strict_contracts=False,
        )

    def test_a_pattern_that_cannot_be_compiled_refuses_its_calls(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        """The build reads keywords, not regular expressions: such a pattern is found at the
        tool's first call, and every call to it is refused."""
        bad = {"type": "object", "properties": {"q": {"type": "string", "pattern": "("}}}
        backend = AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["*"]),
            {"lookup": bad},
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )
        assert backend.evaluate({"tool_name": "lookup", "tool_args": {"q": "x"}}).allowed is False

    def test_contracts_that_are_not_a_mapping(self, toolkit: None) -> None:
        with pytest.raises(AirlockError, match="contracts must map"):
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), [SCHEMA])  # type: ignore[arg-type]

    def test_an_empty_name(self, toolkit: None) -> None:
        with pytest.raises(AirlockError, match="name"):
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), {}, name="")

    def test_a_typed_function_or_class_is_not_a_contract(self, toolkit: None) -> None:
        """A schema made from either drops what JSON Schema cannot carry (validators,
        ``SafePath``, ``HttpUrl``, roles, ``@requires``) or, for a class, every type: the
        review of 1.4.0 found both admitting calls the function refuses."""
        from pydantic import BaseModel, HttpUrl

        def fetch(url: HttpUrl) -> None:
            """Never called."""

        class Order(BaseModel):
            qty: int

        for contract in (fetch, Order):
            with pytest.raises(AirlockError, match="do not travel through a schema"):
                AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), {"t": contract})

    def test_the_contract_is_copied(self, toolkit: None, tmp_path: Path) -> None:
        schema = {"type": "object", "properties": {"city": {"type": "string"}}}
        backend = AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["lookup"]),
            {"lookup": schema},
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )
        schema["properties"]["city"] = {"type": "integer"}
        assert backend.evaluate({"tool_name": "lookup", "tool_args": {"city": "Pune"}}).allowed


class TestDecisions:
    def test_an_allowed_call(self, toolkit: None, tmp_path: Path) -> None:
        decision = _backend(tmp_path).evaluate(
            {"tool_name": "lookup", "tool_args": {"city": "Pune", "limit": 3}}
        )
        assert isinstance(decision, _BackendDecision)
        assert (decision.allowed, decision.action, decision.error) == (True, "allow", None)
        assert decision.backend == "airlock" and decision.evaluation_ms >= 0
        assert decision.raw_result["decision"] == "allow"
        assert "updated_arguments" not in decision.raw_result

    def test_a_refusal_carries_its_hints_for_the_model(self, toolkit: None, tmp_path: Path) -> None:
        decision = _backend(tmp_path).evaluate({"tool_name": "lookup", "tool_args": {"city": 5}})
        assert (decision.allowed, decision.action, decision.error) == (False, "deny", None)
        assert decision.reason.startswith("AIRLOCK_BLOCK")
        assert decision.raw_result["decision"] == "deny"

    @pytest.mark.parametrize("context", [None, "lookup", ["lookup"]])
    def test_a_context_that_is_not_a_mapping(
        self, toolkit: None, tmp_path: Path, context: Any
    ) -> None:
        decision = _backend(tmp_path).evaluate(context)
        assert decision.allowed is False and decision.error is None
        assert "not a mapping" in decision.reason

    def test_its_name_is_what_the_toolkit_records(self, toolkit: None, tmp_path: Path) -> None:
        backend = _backend(tmp_path, name="airlock-contract")
        assert backend.name == "airlock-contract"
        assert backend.evaluate({"tool_name": "lookup"}).backend == "airlock-contract"

    def test_an_exception_is_a_deny_that_names_it(
        self, toolkit: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        backend = _backend(tmp_path)

        def boom(*_: Any, **__: Any) -> Any:
            raise RuntimeError("injected")

        monkeypatch.setattr(backend._gate, "check", boom)
        decision = backend.evaluate({"tool_name": "lookup", "tool_args": {"city": "Pune"}})
        assert (decision.allowed, decision.action, decision.error) == (False, "deny", None)
        assert decision.raw_result == {"decision": "deny", "error": "RuntimeError"}
        assert "injected" not in decision.reason

    def test_an_exception_whose_log_line_fails_is_still_a_deny(
        self, toolkit: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        backend = _backend(tmp_path)

        def boom(*_: Any, **__: Any) -> Any:
            raise RuntimeError("injected")

        monkeypatch.setattr(backend._gate, "check", boom)
        monkeypatch.setattr(agt.logger, "error", boom)
        decision = backend.evaluate({"tool_name": "lookup", "tool_args": {"city": "Pune"}})
        assert decision.allowed is False

    def test_an_exception_whose_record_fails_is_still_a_deny(
        self, toolkit: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        backend = _backend(tmp_path)

        def boom(*_: Any, **__: Any) -> Any:
            raise RuntimeError("injected")

        monkeypatch.setattr(backend._gate, "check", boom)
        monkeypatch.setattr(backend._gate, "record", boom)
        decision = backend.evaluate({"tool_name": "lookup", "tool_args": {"city": "Pune"}})
        assert decision.allowed is False and decision.raw_result["error"] == "RuntimeError"


class TestSameArguments:
    """``tool_args`` and ``arguments`` together are read only when they are the same JSON."""

    @pytest.mark.parametrize(
        ("first", "second", "same"),
        [
            ({"n": 1, "s": "a", "l": [1, 2]}, {"l": [1, 2], "s": "a", "n": 1}, True),
            ({"n": 1}, {"n": True}, False),
            ({"n": 1}, {"n": 1.0}, False),
            ({"n": 0}, {"n": False}, False),
            ({"l": [1]}, {"l": [True]}, False),
            ({"l": [1]}, {"l": (1,)}, False),
            ({1: "a"}, {True: "a"}, False),
            ({"n": float("nan")}, {"n": float("nan")}, False),
            ({"n": {"m": 1}}, {"n": {"m": 1, "x": 2}}, False),
            ({"n": None}, {"n": None}, True),
        ],
    )
    def test_types_count(self, first: Any, second: Any, same: bool) -> None:
        assert agt._same_arguments(first, second) is same
