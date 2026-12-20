"""AirlockPolicyBackend without the Agent Governance Toolkit (1.4.0).

What needs no evaluator: the error that names the extra, the version warning, the checks
made when the backend is built, and the decisions read straight from ``evaluate`` against a
stand-in for the toolkit's ``BackendDecision`` (its fields as agent-governance-toolkit-core
5.0.0 defines them). The toolkit's own evaluator drives the backend in
``tests/integrations/real_sdk/test_agt.py``.
"""

from __future__ import annotations

import functools
import sys
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypedDict

import pytest
from pydantic import BaseModel, HttpUrl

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


def _typed_function(url: HttpUrl) -> None:
    """Never called."""


def _unannotated(account, amount):  # type: ignore[no-untyped-def]
    """Never called."""


def _takes_cls(cls: type, amount: int) -> None:
    """Never called."""


class _Model(BaseModel):
    qty: int


@dataclass
class _Data:
    qty: int


class _Typed(TypedDict):
    qty: int


class _Plain:
    def __call__(self, qty: int) -> None:
        """Never called."""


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


def _blocked(tmp_path: Path) -> list[dict[str, Any]]:
    from agent_airlock.audit_summary import iter_audit_records

    return [r for r in iter_audit_records(tmp_path / "audit.jsonl") if r.get("blocked")]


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

    @pytest.mark.parametrize(
        "properties",
        [
            {"q": {"type": "string", "pattern": "("}},
            {"q": {"type": "string", "pattern": "^(?!.*\\.\\.)[^/]+$"}},
            {"q": {"type": "array", "items": {"type": "string", "pattern": "a{2,1}"}}},
            {"q": {"type": "object", "properties": {"r": {"type": "string", "pattern": "("}}}},
            {"target-org": {"type": "string", "pattern": "("}},
        ],
        ids=["unclosed group", "lookahead", "in items", "nested", "not a parameter name"],
    )
    def test_a_pattern_the_check_cannot_compile_is_refused_when_built(
        self, toolkit: None, tmp_path: Path, properties: dict[str, Any]
    ) -> None:
        """The check compiles each ``pattern`` with Pydantic's regex engine, which has no
        lookaround; until the 1.4.0 review such a contract was built and every call to its
        tool refused, or (nested) raised Pydantic's ``SchemaError``."""
        with pytest.raises(AirlockError, match="does not build into the check"):
            AirlockPolicyBackend(
                SecurityPolicy(allowed_tools=["*"]),
                {"lookup": {"type": "object", "properties": properties}},
                config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            )

    def test_a_pattern_the_check_compiles_is_built(self, toolkit: None, tmp_path: Path) -> None:
        good = {"type": "object", "properties": {"q": {"type": "string", "pattern": "^[a-z]+$"}}}
        backend = AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["*"]),
            {"lookup": good},
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )
        assert backend.evaluate({"tool_name": "lookup", "tool_args": {"q": "abc"}}).allowed
        assert not backend.evaluate({"tool_name": "lookup", "tool_args": {"q": "ABC"}}).allowed

    def test_contracts_that_are_not_a_mapping(self, toolkit: None) -> None:
        with pytest.raises(AirlockError, match="contracts must map"):
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), [SCHEMA])  # type: ignore[arg-type]

    def test_an_empty_name(self, toolkit: None) -> None:
        with pytest.raises(AirlockError, match="name"):
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), {}, name="")

    @pytest.mark.parametrize(
        ("contract", "named"),
        [
            (_typed_function, "the callable _typed_function"),
            (_unannotated, "the callable _unannotated"),
            (_takes_cls, "the callable _takes_cls"),
            (_Model, "the class _Model"),
            (_Data, "the class _Data"),
            (_Typed, "the class _Typed"),
            (_Plain, "the class _Plain"),
            (_Plain(), "the callable _Plain"),
            (functools.partial(_typed_function), "the callable partial"),
            (3, "an int"),
            ([SCHEMA], "a list"),
            ("lookup", "a str"),
        ],
        ids=[
            "typed function",
            "unannotated function",
            "a cls parameter",
            "pydantic model",
            "dataclass",
            "TypedDict",
            "plain class",
            "callable instance",
            "partial",
            "int",
            "list",
            "str",
        ],
    )
    def test_what_is_not_a_schema_is_refused_by_name(
        self, toolkit: None, contract: Any, named: str
    ) -> None:
        """A schema made from a function or a class drops what JSON Schema cannot carry
        (validators, ``SafePath``, ``HttpUrl``, roles, ``@requires``) or, for a class or an
        unannotated function, every type: the review of 1.4.0 found both admitting calls the
        function refuses. The error says what to pass instead and what was passed."""
        with pytest.raises(AirlockError) as raised:
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), {"t": contract})
        assert type(raised.value) is AirlockError
        text = str(raised.value)
        assert "must be the tool's input JSON Schema" in text
        assert f"not {named}" in text

    @pytest.mark.parametrize("key", ["cls", "self"])
    def test_a_property_named_cls_or_self_is_held_to_its_type(
        self, toolkit: None, tmp_path: Path, key: str
    ) -> None:
        """A typed function's ``cls`` parameter was dropped from its schema; a schema's
        property of that name is a parameter like any other."""
        schema = {"type": "object", "properties": {key: {"type": "integer"}}, "required": [key]}
        backend = AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["t"]),
            {"t": schema},
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )
        assert backend.evaluate({"tool_name": "t", "tool_args": {key: 1}}).allowed is True
        assert backend.evaluate({"tool_name": "t", "tool_args": {key: "1"}}).allowed is False
        assert backend.evaluate({"tool_name": "t", "tool_args": {}}).allowed is False

    def test_a_policy_with_an_effect_guard_is_refused(self, toolkit: None) -> None:
        """The backend never runs the tool, so it has no result to store for a repeated
        call id; until the 1.4.0 review its check stored the engine's stand-in instead, and
        the host's own guarded tool on the same id returned that and never ran."""
        from agent_airlock.effect_guard import EffectGuard

        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        with pytest.raises(AirlockError, match="effect_guard"):
            AirlockPolicyBackend(policy, {"lookup": SCHEMA})

    @pytest.mark.parametrize(
        "schema",
        [
            {"type": "object", "properties": {1: {"type": "string"}, "1": {"type": "integer"}}},
            {"type": "object", "properties": {"a": {"type": "array", "items": {True: 1}}}},
            {"type": "object", "properties": {"a": {"anyOf": [{None: 1}, {"type": "string"}]}}},
            {"type": "object", ("x",): 1},
        ],
        ids=["int and str merged", "bool in items", "None in anyOf", "tuple at the root"],
    )
    def test_a_key_that_is_not_a_string_is_refused(
        self, toolkit: None, schema: dict[Any, Any]
    ) -> None:
        """The JSON copy would turn ``1`` into ``"1"`` and keep only the last of the two,
        so the contract checked would not be the one given."""
        with pytest.raises(AirlockError, match="not a string"):
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), {"lookup": schema})

    @pytest.mark.parametrize(
        ("depth", "refusal"),
        [(5_000, "items.items"), (50_000, "is not JSON")],
        ids=["past the contract's depth", "past the JSON copy's recursion limit"],
    )
    def test_a_schema_too_deep_is_refused(self, toolkit: None, depth: int, refusal: str) -> None:
        """Until the 1.4.0 review the JSON copy's ``RecursionError`` escaped as itself."""
        deep: dict[str, Any] = {"type": "string"}
        for _ in range(depth):
            deep = {"type": "array", "items": deep}
        schema = {"type": "object", "properties": {"a": deep}}
        with pytest.raises(AirlockError, match=refusal):
            AirlockPolicyBackend(SecurityPolicy(allowed_tools=["*"]), {"lookup": schema})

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

    def test_an_exception_whose_log_line_fails_is_still_a_deny_and_audited(
        self, toolkit: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        backend = _backend(tmp_path)

        def boom(*_: Any, **__: Any) -> Any:
            raise RuntimeError("injected")

        monkeypatch.setattr(backend._gate, "check", boom)
        monkeypatch.setattr(agt.logger, "error", boom)
        decision = backend.evaluate({"tool_name": "lookup", "tool_args": {"city": "Pune"}})
        assert decision.allowed is False
        assert [r["rule_id"] for r in _blocked(tmp_path)] == ["agt_error"]

    def test_a_refusal_whose_log_line_fails_keeps_its_own_record(
        self, toolkit: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Until the 1.4.0 review a log line that raised turned the refusal into the
        catch-all ``agt_error``, and its own rule was never recorded."""

        def boom(*_: Any, **__: Any) -> Any:
            raise RuntimeError("injected")

        for level in ("debug", "info", "warning", "error"):
            monkeypatch.setattr(agt.logger, level, boom)
        backend = _backend(tmp_path)
        for tool_args in ({"city": "Pune"}, {"city": 5}):
            decision = backend.evaluate({"tool_name": "unknown", "tool_args": tool_args})
            assert decision.allowed is False
        decision = backend.evaluate({"tool_name": "lookup", "action_type": "llm_call"})
        assert decision.allowed is False
        assert [r["rule_id"] for r in _blocked(tmp_path)] == [
            "agt_no_contract",
            "agt_no_contract",
            "agt_not_a_tool_call",
        ]

    def test_a_context_whose_get_raises_is_a_deny_and_audited(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        """Until the 1.4.0 review the failure record read the tool name in the same ``try``
        as the record, so this left a deny with no record at all."""

        class _Unreadable(dict[str, Any]):
            def get(self, *_: Any, **__: Any) -> Any:
                raise RuntimeError("unreadable")

        decision = _backend(tmp_path).evaluate(
            _Unreadable(tool_name="lookup", tool_args={"city": "Pune"})
        )
        assert decision.allowed is False
        assert [(r["rule_id"], r["tool_name"]) for r in _blocked(tmp_path)] == [
            ("agt_error", "<tool>")
        ]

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
            ({"n": 0.0}, {"n": -0.0}, False),
            ({"n": -0.0}, {"n": -0.0}, True),
            ({"n": 1.5}, {"n": 1.5}, True),
            ({"n": {1}}, {"n": {True}}, False),
            ({"n": {1}}, {"n": {1}}, False),
            ({"n": frozenset({1.0})}, {"n": frozenset({1})}, False),
            ({"n": b"a"}, {"n": b"a"}, False),
        ],
    )
    def test_types_count(self, first: Any, second: Any, same: bool) -> None:
        """Only JSON values are compared: a set, bytes or any other leaf JSON has no form
        for is never the same, and ``0.0`` and ``-0.0`` differ (Python's ``==`` reads both
        pairs as equal)."""
        assert agt._same_arguments(first, second) is same

    def test_a_signed_zero_under_the_other_key_is_refused(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        schema = {"type": "object", "properties": {"x": {"type": "number"}}}
        backend = AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["t"]),
            {"t": schema},
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )
        context = {"tool_name": "t", "tool_args": {"x": 0.0}, "arguments": {"x": -0.0}}
        decision = backend.evaluate(context)
        assert decision.allowed is False
        assert decision.raw_result["rule_id"] == "agt_context_unreadable"


class TestAPolicyResolver:
    """A resolver's policy is read per call, as the engine reads it."""

    def _resolved(self, tmp_path: Path, policy: SecurityPolicy) -> AirlockPolicyBackend:
        return AirlockPolicyBackend(
            lambda _context: policy,
            {"lookup": SCHEMA},
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )

    def test_a_resolved_policy_with_an_effect_guard_refuses_the_call(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        from agent_airlock.effect_guard import EffectGuard

        guarded = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        decision = self._resolved(tmp_path, guarded).evaluate(
            {"tool_name": "lookup", "tool_args": {"city": "Pune"}}
        )
        assert decision.allowed is False
        assert decision.raw_result["rule_id"] == "agt_effect_guard"
        assert "no result to store" in decision.reason
        rules = [r["rule_id"] for r in _blocked(tmp_path)]
        assert rules == ["policy_resolver_error", "agt_effect_guard"]

    def test_a_resolved_policy_without_one_decides_the_call(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        backend = self._resolved(tmp_path, SecurityPolicy(allowed_tools=["lookup"]))
        assert backend.evaluate({"tool_name": "lookup", "tool_args": {"city": "Pune"}}).allowed
        assert not backend.evaluate({"tool_name": "lookup", "tool_args": {"city": 5}}).allowed

    def test_a_policy_files_config_is_still_followed(self, toolkit: None, tmp_path: Path) -> None:
        """A resolver's ``config`` (a policy file's ``[airlock]`` table) still reaches the
        engine when the backend is given none."""
        from agent_airlock import UnknownArgsMode

        class _FileLike:
            config = AirlockConfig(
                audit_log_path=tmp_path / "audit.jsonl", unknown_args=UnknownArgsMode.BLOCK
            )

            def __call__(self, _context: Any) -> SecurityPolicy:
                return SecurityPolicy(allowed_tools=["lookup"])

        backend = AirlockPolicyBackend(_FileLike(), {"lookup": SCHEMA})
        decision = backend.evaluate(
            {"tool_name": "lookup", "tool_args": {"city": "Pune", "force": True}}
        )
        assert decision.allowed is False
        assert decision.raw_result["rule_id"] == "ghost_arguments"


class TestWhatTheContractChecks:
    """What the docs page says the check reads from a JSON Schema, measured."""

    def _decide(self, tmp_path: Path, properties: dict[str, Any], arguments: Any) -> Any:
        backend = AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["t"]),
            {"t": {"type": "object", "properties": properties}},
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )
        return backend.evaluate({"tool_name": "t", "tool_args": arguments})

    @pytest.mark.parametrize(
        ("inner", "admitted"),
        [
            ({"type": "object", "properties": {"a": {"type": "string"}}}, False),
            (
                {
                    "type": "object",
                    "properties": {"a": {"type": "string"}},
                    "additionalProperties": True,
                },
                True,
            ),
            ({"type": "object"}, True),
            ({"type": "object", "properties": {}}, True),
            ({"type": "object", "additionalProperties": False}, False),
        ],
        ids=[
            "declares properties",
            "declares them, additionalProperties true",
            "no properties",
            "properties {}",
            "no properties, additionalProperties false",
        ],
    )
    def test_an_undeclared_key_in_a_nested_object(
        self, toolkit: None, tmp_path: Path, inner: dict[str, Any], admitted: bool
    ) -> None:
        decision = self._decide(tmp_path, {"o": inner}, {"o": {"a": "x", "b": 1}})
        assert decision.allowed is admitted

    @pytest.mark.parametrize(
        ("extra", "rule"),
        [({}, "agt_arguments_changed"), ({"additionalProperties": True}, None)],
        ids=["declared properties only", "additionalProperties true"],
    )
    def test_an_undeclared_key_at_the_top_level(
        self, toolkit: None, tmp_path: Path, extra: dict[str, Any], rule: str | None
    ) -> None:
        backend = AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["t"]),
            {"t": {"type": "object", "properties": {"a": {"type": "string"}}, **extra}},
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )
        decision = backend.evaluate({"tool_name": "t", "tool_args": {"a": "x", "b": 1}})
        assert decision.allowed is (rule is None)
        assert decision.raw_result.get("rule_id") == rule

    def test_one_of_is_read_as_any_of(self, toolkit: None, tmp_path: Path) -> None:
        """A value that matches both members is admitted; JSON Schema's ``oneOf`` refuses it."""
        both = {"oneOf": [{"type": "integer"}, {"type": "integer", "minimum": 0}]}
        assert self._decide(tmp_path, {"v": both}, {"v": 5}).allowed is True

    def test_an_integer_refuses_a_whole_float(self, toolkit: None, tmp_path: Path) -> None:
        """JSON Schema admits ``5.0`` as an integer; the strict check does not."""
        assert self._decide(tmp_path, {"n": {"type": "integer"}}, {"n": 5.0}).allowed is False
        assert self._decide(tmp_path, {"n": {"type": "integer"}}, {"n": 5}).allowed is True
