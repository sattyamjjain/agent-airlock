"""AirlockPolicyBackend without the Agent Governance Toolkit (1.4.0).

What needs no evaluator: the error that names the extra, the version warning, the checks
made when the backend is built, and the decisions read straight from ``evaluate`` against a
stand-in for the toolkit's ``BackendDecision`` (its fields as agent-governance-toolkit-core
5.0.0 defines them). The toolkit's own evaluator drives the backend in
``tests/integrations/real_sdk/test_agt.py``.
"""

from __future__ import annotations

import contextlib
import functools
import sys
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypedDict

import pytest
from pydantic import BaseModel, HttpUrl

from agent_airlock import AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock.amplification import AmplificationBudget
from agent_airlock.exceptions import AirlockError
from agent_airlock.integrations import agt
from agent_airlock.integrations.agt import AgtMissingError, AirlockPolicyBackend
from agent_airlock.run_guard import RunGuard
from agent_airlock.sequence_guard import SequenceGuard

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
        """The check reads each ``pattern`` as ECMA-262 reads it and compiles it with
        Pydantic's regex engine, which has no lookaround; until the 1.4.0 review such a
        contract was built and every call to its tool refused, or (nested) raised Pydantic's
        ``SchemaError``. The contract's own reading names the construct."""
        with pytest.raises(AirlockError, match="has a pattern"):
            AirlockPolicyBackend(
                SecurityPolicy(allowed_tools=["*"]),
                {"lookup": {"type": "object", "properties": properties}},
                config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            )

    def test_a_pattern_only_pydantic_cannot_build_is_refused_when_built(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        """ECMA-262 reads ``[\\w-]{1,300}``; Pydantic's engine refuses to compile it (its
        Unicode ``\\w`` repeated 300 times passes the compiled size limit)."""
        properties = {"q": {"type": "string", "pattern": "[\\w-]{1,300}"}}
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

    @pytest.mark.parametrize("depth", [5_000, 50_000])
    def test_a_schema_too_deep_is_refused(self, toolkit: None, depth: int) -> None:
        """Until the 1.4.0 review the JSON copy's ``RecursionError`` escaped as itself.

        The JSON copy refuses it, or the contract's own depth limit where the copy gets
        through: how deep the copy goes differs between Python versions."""
        deep: dict[str, Any] = {"type": "string"}
        for _ in range(depth):
            deep = {"type": "array", "items": deep}
        schema = {"type": "object", "properties": {"a": deep}}
        with pytest.raises(AirlockError, match="is not JSON|nests more than 32 levels"):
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
        engine when the backend is given none; a config given to the backend stays fixed."""

        class _FileLike:
            config = AirlockConfig(
                audit_log_path=tmp_path / "audit.jsonl",
                expected_token_audience="https://api.example.com",
                token_audience_mode="deny",
            )

            def __call__(self, _context: Any) -> SecurityPolicy:
                return SecurityPolicy(allowed_tools=["lookup"])

        claims = {"access_token_claims": {"aud": "https://other.test"}}
        given = AirlockConfig(audit_log_path=tmp_path / "given.jsonl")
        said = []
        for config in (None, given):
            backend = AirlockPolicyBackend(_FileLike(), {"lookup": SCHEMA}, config=config)
            with AirlockContext(agent_id="a", metadata=dict(claims)):
                decision = backend.evaluate({"tool_name": "lookup", "tool_args": {"city": "Pune"}})
            said.append(decision.raw_result.get("rule_id"))
        assert said == ["token_audience", None]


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
        [({}, "ghost_arguments"), ({"additionalProperties": True}, None)],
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


_X = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}


def _run_backend(
    tmp_path: Path, policy: Any, tools: tuple[str, ...] = ("tool",), **config: Any
) -> AirlockPolicyBackend:
    return AirlockPolicyBackend(
        policy,
        dict.fromkeys(tools, _X),
        config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl", **config),
    )


def _says(decision: Any) -> str:
    """``allow``, else the refusal's block reason."""
    return "allow" if decision.allowed else str(decision.raw_result.get("block_reason"))


def _ask(backend: AirlockPolicyBackend, tool: str = "tool", **context: Any) -> str:
    return _says(backend.evaluate({"tool_name": tool, "tool_args": {"x": "v"}, **context}))


def _direct(tmp_path: Path, policy: Any, name: str = "tool", **config: Any) -> Any:
    """The same tool under ``@Airlock``, whose refusal is a dict."""
    from agent_airlock import Airlock

    def tool(x: str) -> str:
        return "ran"

    tool.__name__ = tool.__qualname__ = name
    log = tmp_path / "direct.jsonl"
    return Airlock(policy=policy, config=AirlockConfig(audit_log_path=log, **config))(tool)


def _direct_says(result: Any) -> str:
    if isinstance(result, dict) and result.get("success") is False:
        return str(result["block_reason"])
    return "allow"


class TestTheRunAroundTheEvaluation:
    """A call is decided inside the run of the ``AirlockContext`` around the evaluation, as
    ``@Airlock`` decides one there (``ToolCallGate``, as the hook adapters since 1.3.10).
    Each case is decided both ways."""

    def test_a_loop_in_the_run_is_refused_then_halts_it(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        guard = RunGuard(loop_repeats=3, max_loop_period=1)
        policy = SecurityPolicy(allowed_tools=["*"], run_guard=guard)
        backend = _run_backend(tmp_path, policy)
        with AirlockContext(agent_id="a"):
            said = [_ask(backend) for _ in range(5)]
        direct_policy = SecurityPolicy(allowed_tools=["*"], run_guard=guard)
        with AirlockContext(agent_id="a"):
            tool = _direct(tmp_path, direct_policy)
            direct = [_direct_says(tool(x="v")) for _ in range(5)]
        assert said == direct
        assert said == ["allow", "allow", "policy_violation", "run_halted", "run_halted"]

    def test_a_halted_run_refuses(self, toolkit: None, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"])
        with AirlockContext(agent_id="a") as run:
            run.halt("operator stop")
            assert _ask(_run_backend(tmp_path, policy)) == "run_halted"
            assert _direct_says(_direct(tmp_path, policy)(x="v")) == "run_halted"

    def test_a_refusal_through_the_backend_halts_the_run(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["read"], run_guard=RunGuard(irreversible_tools=["wipe"])
        )
        backend = _run_backend(tmp_path, policy, ("read", "wipe"))
        with AirlockContext(agent_id="a"):
            assert _ask(backend, "wipe") == "policy_violation"
            assert _ask(backend, "read") == "run_halted"
            assert _direct_says(_direct(tmp_path, policy, "read")(x="v")) == "run_halted"

    def test_a_refusal_under_airlock_halts_the_backends_next_call(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["read"], run_guard=RunGuard(irreversible_tools=["wipe"])
        )
        with AirlockContext(agent_id="a"):
            assert _direct_says(_direct(tmp_path, policy, "wipe")(x="v")) == "policy_violation"
            assert _ask(_run_backend(tmp_path, policy, ("read",)), "read") == "run_halted"

    def test_the_backends_own_refusal_halts_the_run(self, toolkit: None, tmp_path: Path) -> None:
        """A tool the backend holds no contract for (``agt_no_contract``) is a refusal the
        engine never saw; it halts the run as the engine's own refusals do."""
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=["wipe"])
        )
        backend = _run_backend(tmp_path, policy, ("read",))
        with AirlockContext(agent_id="a"):
            decision = backend.evaluate({"tool_name": "wipe", "tool_args": {"x": "v"}})
            assert decision.raw_result["rule_id"] == "agt_no_contract"
            assert _ask(backend, "read") == "run_halted"

    def test_another_action_does_not_halt_the_run_and_an_unreadable_one_does(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        """Under the default ``halt_on``: an action Airlock does not decide (a LangGraph
        node, ``agt_not_a_tool_call``) halts as ``policy_violation``, as a door's AuthZEN
        action it does not decide; a context with no arguments halts as
        ``policy_indeterminate``, as arguments a door cannot read."""
        policy = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard())
        backend = _run_backend(tmp_path, policy)
        with AirlockContext(agent_id="a"):
            assert _ask(backend, action_type="node_execution") == "policy_indeterminate"
            assert _ask(backend) == "allow"
            decision = backend.evaluate({"tool_name": "tool"})
            assert decision.raw_result["rule_id"] == "agt_context_unreadable"
            assert _ask(backend) == "run_halted"

    def test_a_honeypots_answer_halts_no_more_than_under_airlock(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        from agent_airlock.honeypot import BlockStrategy, HoneypotConfig

        honeypot = {"honeypot_config": HoneypotConfig(strategy=BlockStrategy.HONEYPOT)}
        policy = SecurityPolicy(allowed_tools=["read"], run_guard=RunGuard())
        backend = _run_backend(tmp_path, policy, ("read", "other"), **honeypot)
        with AirlockContext(agent_id="a"):
            refused = backend.evaluate({"tool_name": "other", "tool_args": {"x": "v"}})
            assert refused.raw_result["rule_id"] == "door_not_admitted"
            assert _ask(backend, "read") == "allow"
        with AirlockContext(agent_id="a"):
            _direct(tmp_path, policy, "other", **honeypot)(x="v")
            assert _direct_says(_direct(tmp_path, policy, "read", **honeypot)(x="v")) == "allow"

    def test_a_backend_agent_decides_only_in_its_own_agents_run(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        """A context naming another agent is not the call's run, as under ``@Airlock``; one
        naming no agent is."""
        backend = AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["*"]),
            {"tool": _X},
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            agent_id="svc",
        )
        decided = []
        for agent in ("agent-7", None, "svc"):
            with AirlockContext(agent_id=agent) as run:
                run.halt("operator stop")
                decided.append(_ask(backend))
        assert decided == ["allow", "run_halted", "run_halted"]

    @pytest.mark.parametrize("step", ["ghost argument", "token audience"])
    def test_a_refusal_before_the_policy_check_halts_the_run(
        self, toolkit: None, tmp_path: Path, step: str
    ) -> None:
        """A call refused before its policy is resolved (step 1, step 0.6) halts the run as
        the ``RunGuard`` says, as ``@Airlock`` with the same policy halts it."""
        from agent_airlock import UnknownArgsMode

        audience = "https://api.example.com"
        if step == "ghost argument":
            config: dict[str, Any] = {"unknown_args": UnknownArgsMode.BLOCK}
            args, metadata = {"x": "v", "junk": 1}, {}
            later: dict[str, Any] = {}
        else:
            config = {"expected_token_audience": audience, "token_audience_mode": "deny"}
            args, metadata = {"x": "v"}, {"access_token_claims": {"aud": "https://other.test"}}
            later = {"access_token_claims": {"aud": audience}}

        def run_of(decide: Any, after: Any) -> list[str]:
            policy = SecurityPolicy(
                allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=["wipe"])
            )
            with AirlockContext(agent_id="a", metadata=dict(metadata)) as run:
                first = decide(policy, "wipe", args)
                run.metadata.clear()
                run.metadata.update(later)
                return [first, after(policy)]

        def backend(policy: Any, tool: str, arguments: Any) -> str:
            gate = _run_backend(tmp_path, policy, ("wipe", "tool"), **config)
            return _says(gate.evaluate({"tool_name": tool, "tool_args": arguments}))

        def backend_after(policy: Any) -> str:
            gate = _run_backend(tmp_path, policy, ("wipe", "tool"), **config)
            return _ask(gate)

        def direct(policy: Any, tool: str, arguments: Any) -> str:
            return _direct_says(_direct(tmp_path, policy, tool, **config)(**arguments))

        def direct_after(policy: Any) -> str:
            return _direct_says(_direct(tmp_path, policy, "tool", **config)(x="v"))

        refused = "ghost_arguments" if step == "ghost argument" else "token_audience"
        assert run_of(backend, backend_after) == [refused, "run_halted"]
        assert run_of(direct, direct_after) == [refused, "run_halted"]

    def test_a_honeypots_answer_before_the_policy_check_halts_an_irreversible_tools_run(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        """The answer does not say which refusal it answered, so it halts as a refusal with
        no reason: the run of an irreversible tool, as ``@Airlock`` with the policy given as
        is halts it; a ghost argument of another tool halts nothing."""
        from agent_airlock import UnknownArgsMode
        from agent_airlock.honeypot import BlockStrategy, HoneypotConfig

        config = {
            "honeypot_config": HoneypotConfig(strategy=BlockStrategy.HONEYPOT),
            "unknown_args": UnknownArgsMode.BLOCK,
        }
        halted = []
        for tool in ("wipe", "tool"):
            policy = SecurityPolicy(
                allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=["wipe"])
            )
            backend = _run_backend(tmp_path, policy, ("wipe", "tool"), **config)
            with AirlockContext(agent_id="a") as run:
                decision = backend.evaluate({"tool_name": tool, "tool_args": {"x": "v", "j": 1}})
                assert decision.raw_result["rule_id"] == "door_not_admitted"
                halted.append(run._run_state.halted)
            with AirlockContext(agent_id="a") as run:
                _direct(tmp_path, policy, tool, **config)(x="v", j=1)
                halted.append(run._run_state.halted)
        assert halted == [True, True, False, False]

    def test_a_policy_no_check_can_apply_halts_the_run(self, toolkit: None, tmp_path: Path) -> None:
        """A resolver's policy that sets ``data_flow_policy`` refuses the call as
        ``policy_indeterminate``, which the default ``RunGuard`` halts on."""
        from agent_airlock import DataFlowPolicy

        policy = SecurityPolicy(
            allowed_tools=["*"], data_flow_policy=DataFlowPolicy(), run_guard=RunGuard()
        )
        backend = _run_backend(tmp_path, lambda _context: policy)
        with AirlockContext(agent_id="a") as run:
            assert _ask(backend) == "policy_indeterminate"
            assert run._run_state.halted

    def test_the_sequence_guard_reads_the_runs_trace(self, toolkit: None, tmp_path: Path) -> None:
        def policy() -> SecurityPolicy:
            dag = {"__entry__": ["Read"], "Read": ["Bash"]}
            guard = SequenceGuard(mode="declared", dag=dag)
            return SecurityPolicy(allowed_tools=["*"], sequence_guard=guard)

        mixed = policy()
        backend = _run_backend(tmp_path, mixed, ("Read", "Bash", "Write"))
        with AirlockContext(agent_id="a", session_id="s1"):
            assert _direct_says(_direct(tmp_path, mixed, "Read")(x="v")) == "allow"
            assert [_ask(backend, "Bash"), _ask(backend, "Write")] == ["allow", "policy_violation"]
        alone = policy()
        with AirlockContext(agent_id="a", session_id="s1"):
            direct = [_direct_says(_direct(tmp_path, alone, n)(x="v")) for n in ("Bash", "Read")]
        backend = _run_backend(tmp_path, policy(), ("Read", "Bash"))
        with AirlockContext(agent_id="a", session_id="s1"):
            assert [_ask(backend, "Bash"), _ask(backend, "Read")] == direct

    def test_the_amplification_budget_counts_the_runs_calls(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], amplification_budget=AmplificationBudget(max_calls_per_run=2)
        )
        backend = _run_backend(tmp_path, policy)
        with AirlockContext(agent_id="a", session_id="s1"):
            assert _direct_says(_direct(tmp_path, policy)(x="v")) == "allow"
            assert [_ask(backend), _ask(backend)] == ["allow", "amplification_exceeded"]

    def test_with_no_context_around_a_run_guard_refuses(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        """The toolkit's context names no session: a call belongs to no run, as an
        ``@Airlock`` call with no context around it."""
        policy = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard())
        decision = _run_backend(tmp_path, policy).evaluate(
            {"tool_name": "tool", "tool_args": {"x": "v"}}
        )
        assert decision.allowed is False
        assert _direct_says(_direct(tmp_path, policy)(x="v")) == _says(decision)


_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def _counting_policy(**fields: Any) -> SecurityPolicy:
    """A policy each kind of run state counts under: a sequence guard's trace, an
    amplification budget's ledger, a rate bucket and a ``RunGuard``'s loop history."""
    from agent_airlock.argument_secret_guard import ArgumentSecretGuard

    dag = {"__entry__": ["login"], "login": ["transfer"], "transfer": ["login"]}
    return SecurityPolicy(
        allowed_tools=["*"],
        sequence_guard=SequenceGuard(mode="declared", dag=dag),
        amplification_budget=AmplificationBudget(max_calls_per_run=1),
        rate_limits={"login": "1/hour"},
        run_guard=RunGuard(loop_repeats=2, max_loop_period=1),
        argument_secret_guard=ArgumentSecretGuard(mode="mask"),
        **fields,
    )


class TestArgumentsTheGatesWouldChange:
    """The toolkit runs a call with the arguments as they were sent, so a call whose
    arguments the gates would change is refused before the run records it, never counted
    as a call the host ran."""

    @pytest.mark.parametrize(
        ("mode", "arguments", "rule"),
        [
            ("strip_and_log", {"x": "u", "junk": 1}, "ghost_arguments"),
            ("strip_silent", {"x": "u", "junk": 1}, "ghost_arguments"),
            ("block", {"x": "u", "junk": 1}, "ghost_arguments"),
            ("strip_and_log", {"x": _TOKEN}, "agt_arguments_changed"),
        ],
        ids=["ghost, strip_and_log", "ghost, strip_silent", "ghost, block", "masked secret"],
    )
    def test_the_refused_call_counts_nowhere_in_the_run(
        self, toolkit: None, tmp_path: Path, mode: str, arguments: dict[str, Any], rule: str
    ) -> None:
        """Three refusals, then: ``transfer`` is not an entry tool (the trace has no login),
        a clean login is admitted (no rate bucket or loop history used, the run not
        halted), and ``transfer`` after it meets the spent budget (one call counted)."""
        from agent_airlock import UnknownArgsMode

        policy = _counting_policy()
        config = AirlockConfig(
            audit_log_path=tmp_path / "audit.jsonl", unknown_args=UnknownArgsMode(mode)
        )
        backend = AirlockPolicyBackend(policy, {"login": _X, "transfer": _X}, config=config)
        with AirlockContext(agent_id="a", session_id="s1") as run:
            said = [
                backend.evaluate({"tool_name": "login", "tool_args": arguments}).raw_result.get(
                    "rule_id"
                )
                for _ in range(3)
            ]
            later = [_ask(backend, "transfer"), _ask(backend, "login"), _ask(backend, "transfer")]
            assert not run._run_state.halted
        assert said == [rule] * 3
        assert later == ["policy_violation", "allow", "amplification_exceeded"]
        assert config.unknown_args == UnknownArgsMode(mode)
        assert policy.argument_secret_guard is not None
        assert policy.argument_secret_guard.mode == "mask"

    def test_other_verdicts_are_unchanged(self, toolkit: None, tmp_path: Path) -> None:
        """Under ``STRIP_AND_LOG`` and a ``mask`` guard, calls with nothing to change are
        decided as ``@Airlock`` decides them under the same policy and config."""
        from agent_airlock import UnknownArgsMode

        calls = [("login", "v"), ("transfer", "v"), ("login", "v"), ("wipe", "v")]

        def policy() -> SecurityPolicy:
            return _counting_policy(denied_tools=["wipe"])

        config = {"unknown_args": UnknownArgsMode.STRIP_AND_LOG}
        backend = _run_backend(tmp_path, policy(), ("login", "transfer", "wipe"), **config)
        with AirlockContext(agent_id="a", session_id="s1"):
            said = [_ask(backend, tool) for tool, _ in calls]
        direct_policy = policy()
        with AirlockContext(agent_id="a", session_id="s1"):
            direct = [
                _direct_says(_direct(tmp_path, direct_policy, tool, **config)(x=x))
                for tool, x in calls
            ]
        assert said == direct
        assert said == ["allow", "amplification_exceeded", "rate_limit", "policy_violation"]

    def test_a_secret_the_guard_refuses_is_refused_as_under_airlock(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        """Under ``block`` mode the guard refuses at step 2.76, as ``@Airlock`` does."""
        from agent_airlock.argument_secret_guard import ArgumentSecretGuard

        policy = SecurityPolicy(
            allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard(mode="block")
        )
        decision = _run_backend(tmp_path, policy).evaluate(
            {"tool_name": "tool", "tool_args": {"x": _TOKEN}}
        )
        assert _says(decision) == _direct_says(_direct(tmp_path, policy)(x=_TOKEN))
        assert decision.raw_result["rule_id"] != "agt_arguments_changed"

    def test_a_change_the_policy_check_does_not_foresee_is_still_refused(
        self, toolkit: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The refusal after the engine's allow stays as a backstop: with the policy check's
        reading of the mask switched off, step 2.76 masks the value and the backend still
        refuses the call, after the engine's own record of the check."""
        from agent_airlock.argument_secret_guard import ArgumentSecretGuard

        monkeypatch.setattr(agt, "_would_mask", lambda *_: False)
        policy = SecurityPolicy(
            allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard(mode="mask")
        )
        decision = _run_backend(tmp_path, policy).evaluate(
            {"tool_name": "tool", "tool_args": {"x": _TOKEN}}
        )
        assert decision.raw_result["rule_id"] == "agt_arguments_changed"
        from agent_airlock.audit_summary import iter_audit_records

        records = list(iter_audit_records(tmp_path / "audit.jsonl"))
        assert [(r["blocked"], r.get("rule_id")) for r in records] == [
            (False, None),
            (True, "agt_arguments_changed"),
        ]

    def test_bound_paths_are_refused_when_built(self, toolkit: None, tmp_path: Path) -> None:
        from agent_airlock.filesystem import FilesystemPolicy

        filesystem = FilesystemPolicy(allowed_roots=[tmp_path], bind_resolved_paths=True)
        with pytest.raises(AirlockError, match="bind_resolved_paths"):
            _run_backend(
                tmp_path, SecurityPolicy(allowed_tools=["*"]), filesystem_policy=filesystem
            )

    def test_bound_paths_a_policy_file_sets_later_refuse_each_call(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        import os

        from agent_airlock import PolicyFile

        def write(bind: bool) -> None:
            table = f'\n[airlock.filesystem]\nallowed_roots = ["{tmp_path}"]\n' if bind else ""
            if bind:
                table += "bind_resolved_paths = true\n"
            path.write_text(
                f'schema_version = 1\nallowed_tools = ["*"]\n\n[airlock]\n'
                f'audit_log_path = "{tmp_path / "audit.jsonl"}"\n{table}'
            )
            os.utime(path, (0, 0))

        path = tmp_path / "policy.toml"
        write(bind=False)
        policy_file = PolicyFile(path, check_interval=0)
        backend = AirlockPolicyBackend(policy_file, {"tool": _X})
        with AirlockContext(agent_id="a", session_id="s1"):
            assert _ask(backend) == "allow"
            write(bind=True)
            assert policy_file.reload()
            decision = backend.evaluate({"tool_name": "tool", "tool_args": {"x": "v"}})
        assert decision.raw_result["rule_id"] == "agt_bound_paths"

    def test_a_secret_ok_argument_is_left_out_as_step_2_76_leaves_it(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        """The policy check reads the arguments step 2.76 reads: a nested secret in a
        ``secret_ok`` argument neither hides a value the guard would mask in another one
        (refused before the rate bucket is used) nor refuses a call ``@Airlock`` admits."""
        from agent_airlock.argument_secret_guard import ArgumentSecretGuard

        schema = {
            "type": "object",
            "properties": {
                "blob": {"type": "object", "x-airlock-role": "secret_ok"},
                "token": {"type": "string", "x-airlock-role": "secret_ok"},
                "note": {"type": "string"},
            },
            "required": ["note"],
        }
        policy = SecurityPolicy(
            allowed_tools=["*"],
            rate_limits={"login": "1/hour"},
            argument_secret_guard=ArgumentSecretGuard(mode="mask"),
        )
        config = AirlockConfig(audit_log_path=tmp_path / "audit.jsonl")
        backend = AirlockPolicyBackend(policy, {"login": schema, "use": schema}, config=config)
        with AirlockContext(agent_id="a", session_id="s1"):
            hidden = backend.evaluate(
                {
                    "tool_name": "login",
                    "tool_args": {"blob": {"k": _TOKEN}, "note": f"key {_TOKEN}"},
                }
            )
            clean = backend.evaluate({"tool_name": "login", "tool_args": {"note": "hello"}})
            exempt = backend.evaluate(
                {"tool_name": "use", "tool_args": {"token": _TOKEN, "note": "hello"}}
            )
        assert hidden.raw_result["rule_id"] == "agt_arguments_changed"
        assert (clean.allowed, exempt.allowed) == (True, True)
        # As @Airlock admits it: the secret_ok value reaches the tool unchanged.
        from agent_airlock import Airlock
        from agent_airlock.roles import argument_roles

        seen: list[str] = []

        @Airlock(policy=policy, config=AirlockConfig(audit_log_path=tmp_path / "direct.jsonl"))
        @argument_roles(token="secret_ok")
        def use(*, token: str, note: str) -> str:
            seen.append(token)
            return "ran"

        with AirlockContext(agent_id="a", session_id="s2"):
            assert use(token=_TOKEN, note="hello") == "ran"
        assert seen == [_TOKEN]

    @pytest.mark.parametrize(
        "value",
        [b"ab", {1, 2}, float("nan"), float("inf"), {1: "a"}],
        ids=["bytes", "set", "nan", "inf", "int key"],
    )
    def test_arguments_that_are_not_json_are_refused_before_the_check(
        self, toolkit: None, tmp_path: Path, value: Any
    ) -> None:
        """The engine compares the arguments it hands on with those sent as JSON, so a
        value JSON has no form for would read as changed only after the run counted it."""
        schema = {"type": "object", "properties": {"x": {}}}
        policy = SecurityPolicy(allowed_tools=["*"], rate_limits={"t": "1/hour"})
        config = AirlockConfig(audit_log_path=tmp_path / "audit.jsonl")
        backend = AirlockPolicyBackend(policy, {"t": schema}, config=config)
        with AirlockContext(agent_id="a", session_id="s1"):
            first = backend.evaluate({"tool_name": "t", "tool_args": {"x": value}})
            second = backend.evaluate({"tool_name": "t", "tool_args": {"x": "plain"}})
        assert (first.allowed, first.raw_result["rule_id"]) == (False, "agt_context_unreadable")
        assert second.allowed

    def test_arguments_that_hold_themselves_are_refused(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        looped: dict[str, Any] = {}
        looped["x"] = looped
        backend = _run_backend(tmp_path, SecurityPolicy(allowed_tools=["*"]))
        decision = backend.evaluate({"tool_name": "tool", "tool_args": looped})
        assert (decision.allowed, decision.raw_result["rule_id"]) == (
            False,
            "agt_context_unreadable",
        )

    @pytest.mark.parametrize("mode", ["strip_and_log", "block"])
    def test_a_field_the_host_sets_on_its_config_later_is_followed(
        self, toolkit: None, tmp_path: Path, mode: str
    ) -> None:
        """As ``@Airlock`` follows the config object it was given, whatever ``unknown_args``
        says (the backend's own copy is made again)."""
        from agent_airlock import UnknownArgsMode
        from agent_airlock.filesystem import FilesystemPolicy

        root = tmp_path.resolve()
        schema = {
            "type": "object",
            "properties": {"path": {"type": "string", "x-airlock-role": "path"}},
            "required": ["path"],
        }
        config = AirlockConfig(
            audit_log_path=tmp_path / "audit.jsonl", unknown_args=UnknownArgsMode(mode)
        )
        backend = AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["*"]), {"read": schema}, config=config
        )
        context = {"tool_name": "read", "tool_args": {"path": "/etc/passwd"}}
        with AirlockContext(agent_id="a"):
            before = backend.evaluate(context)
            config.filesystem_policy = FilesystemPolicy(allowed_roots=[root])
            after = backend.evaluate(context)
            config.filesystem_policy = FilesystemPolicy(
                allowed_roots=[root], bind_resolved_paths=True
            )
            bound = backend.evaluate(
                {"tool_name": "read", "tool_args": {"path": str(root / "a.txt")}}
            )
            config.filesystem_policy = None
            config.expected_token_audience = "https://api.example.com"
            config.token_audience_mode = "deny"
            audience = backend.evaluate(context)
        assert before.allowed
        assert (after.allowed, after.raw_result.get("block_reason")) == (False, "path_violation")
        assert bound.raw_result["rule_id"] == "agt_bound_paths"
        assert audience.allowed is False
        assert "token_audience" in str(audience.raw_result.get("rule_id"))
        assert config.unknown_args == UnknownArgsMode(mode)


class TestRequireRun:
    """With no run of the backend's agent visible around the evaluation, a call is decided
    in no run: the halt latch, loop history and delegation ceiling do not apply. Each case
    is decided without ``require_run`` (admitted) and with it (``agt_no_run``)."""

    @staticmethod
    def _backend(tmp_path: Path, require_run: bool, **kwargs: Any) -> AirlockPolicyBackend:
        return AirlockPolicyBackend(
            SecurityPolicy(allowed_tools=["*"]),
            {"read": _X, "write": _X},
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            require_run=require_run,
            **kwargs,
        )

    @staticmethod
    def _elsewhere(backend: AirlockPolicyBackend, tool: str, how: str) -> Any:
        """Evaluate on a thread the host starts (no context copied), or as the toolkit's
        ``AsyncPolicyEvaluator.evaluate`` does, in an executor thread."""
        import asyncio
        import threading

        context = {"tool_name": tool, "tool_args": {"x": "v"}}
        if how == "thread":
            out: list[Any] = []
            thread = threading.Thread(target=lambda: out.append(backend.evaluate(context)))
            thread.start()
            thread.join()
            return out[0]

        async def evaluate() -> Any:
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(None, backend.evaluate, context)

        return asyncio.run(evaluate())

    @pytest.mark.parametrize("how", ["thread", "executor"])
    @pytest.mark.parametrize("require_run", [False, True])
    def test_a_halted_run(self, toolkit: None, tmp_path: Path, how: str, require_run: bool) -> None:
        backend = self._backend(tmp_path, require_run)
        with AirlockContext(agent_id="a", session_id="s1") as run:
            run.halt("operator stop")
            assert _ask(backend, "read") == "run_halted"
            decision = self._elsewhere(backend, "read", how)
        assert decision.allowed is not require_run
        assert decision.raw_result.get("rule_id") == ("agt_no_run" if require_run else None)

    @pytest.mark.parametrize("how", ["thread", "executor"])
    @pytest.mark.parametrize("require_run", [False, True])
    def test_a_delegation_ceiling(
        self, toolkit: None, tmp_path: Path, how: str, require_run: bool
    ) -> None:
        ceiling = SecurityPolicy(allowed_tools=["read"])
        backend = self._backend(tmp_path, require_run, agent_id="child")
        with AirlockContext(agent_id="child", session_id="s1") as parent:
            with parent.delegate(SecurityPolicy(allowed_tools=["read"]), parent_policy=ceiling):
                assert _ask(backend, "write") == "policy_violation"
                decision = self._elsewhere(backend, "write", how)
        assert decision.allowed is not require_run

    @pytest.mark.parametrize("require_run", [False, True])
    def test_a_context_naming_another_agent(
        self, toolkit: None, tmp_path: Path, require_run: bool
    ) -> None:
        backend = self._backend(tmp_path, require_run, agent_id="svc")
        with AirlockContext(agent_id="agent-7", session_id="s1") as run:
            run.halt("operator stop")
            decision = backend.evaluate({"tool_name": "read", "tool_args": {"x": "v"}})
        assert decision.allowed is not require_run
        with AirlockContext(agent_id="svc", session_id="s1"):
            assert _ask(backend, "read") == "allow"

    def test_its_refusal_is_audited(self, toolkit: None, tmp_path: Path) -> None:
        decision = self._backend(tmp_path, True).evaluate(
            {"tool_name": "read", "tool_args": {"x": "v"}}
        )
        assert decision.raw_result["rule_id"] == "agt_no_run"
        assert "asyncio.to_thread" in decision.reason
        assert [r["rule_id"] for r in _blocked(tmp_path)] == ["agt_no_run"]


class TestOutputSettings:
    """The toolkit never hands a backend the tool's result, so each setting that acts on
    one warns when set, naming itself; the defaults warn of nothing."""

    def test_each_one_set_warns_by_name(self, toolkit: None, tmp_path: Path) -> None:
        from agent_airlock.output_policy import OutputPolicy
        from agent_airlock.tool_output_trust_guard import ToolOutputTrustGuard

        settings: dict[str, Any] = {
            "sanitize_output": False,
            "mask_pii": False,
            "mask_secrets": False,
            "max_output_chars": 10,
            "pii_locales": ["en_IN"],
            "strip_hidden_html": True,
            "withhold_unmaskable_output": True,
            "output_policy": OutputPolicy(max_structured_chars=10),
            "output_trust_guard": ToolOutputTrustGuard(),
            "known_secrets": ("hunter2hunter2",),
            "known_secret_env": ("SOME_TOKEN",),
        }
        assert sorted(settings) == sorted(agt._OUTPUT_SETTINGS)
        with pytest.warns(UserWarning) as caught:
            _run_backend(tmp_path, SecurityPolicy(allowed_tools=["*"]), **settings)
        warned = [
            str(w.message) for w in caught if "does nothing to a tool's result" in str(w.message)
        ]
        assert [w.split(" ")[0] for w in warned] == [
            f"AirlockConfig.{n}" for n in agt._OUTPUT_SETTINGS
        ]
        assert all("audit previews" in w for w in warned if "known_secret" in w)

    def test_known_secrets_still_mask_the_audit_previews(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        secret = "hunter2hunter2"
        said = []
        for known in ((), (secret,)):
            log = tmp_path / f"audit-{len(known)}.jsonl"
            with pytest.warns(UserWarning) if known else contextlib.nullcontext():
                backend = AirlockPolicyBackend(
                    SecurityPolicy(allowed_tools=["tool"]),
                    {"tool": _X, "other": _X},
                    config=AirlockConfig(audit_log_path=log, known_secrets=known),
                )
            for tool in ("tool", "other"):
                backend.evaluate({"tool_name": tool, "tool_args": {"x": f"pw {secret}"}})
            said.append(secret in log.read_text())
        assert said == [True, False]

    def test_each_execution_setting_warns_by_name(
        self, toolkit: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The airgap and the sandbox apply to the tool's execution, which the backend
        never runs. A warning names the setting, never its value."""
        from agent_airlock.network import NetworkPolicy

        monkeypatch.delenv("E2B_API_KEY", raising=False)
        settings: dict[str, Any] = {
            "network_policy": NetworkPolicy(allow_egress=False),
            "e2b_api_key": "e2b-key-value",
            "sandbox_timeout": 5,
            "sandbox_pool_size": 1,
        }
        assert sorted(settings) == sorted(agt._EXECUTION_SETTINGS)
        for name, value in settings.items():
            with pytest.warns(UserWarning) as caught:
                _run_backend(tmp_path, SecurityPolicy(allowed_tools=["*"]), **{name: value})
            said = [str(w.message) for w in caught]
            assert any(m.startswith(f"AirlockConfig.{name} does nothing") for m in said), name
            assert not any("e2b-key-value" in m for m in said)

    def test_a_sandbox_key_from_the_environment_warns_of_nothing(
        self, toolkit: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import warnings

        monkeypatch.setenv("E2B_API_KEY", "from-the-environment")
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            _run_backend(tmp_path, SecurityPolicy(allowed_tools=["*"]))

    def test_the_defaults_warn_of_nothing(self, toolkit: None, tmp_path: Path) -> None:
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            _run_backend(tmp_path, SecurityPolicy(allowed_tools=["*"]))


#: Every public field of the two settings classes, as the backend treats it, so a new field
#: fails :class:`TestEveryFieldIsClassified` until someone decides. ``applied``: it reaches
#: the gates as under ``@Airlock`` (the engine hands them the host's own policy and a copy
#: of its config that differs only in reading ghost arguments as ``BLOCK``; a carrier for a
#: named consumer, such as ``stdio_mode``, ``trace_redaction`` or ``credential_scopes``,
#: counts here, as it does under ``@Airlock``). ``warned``: building the backend says so (a
#: ``UserWarning``, or the door's not-applied log for ``capability_policy``). ``refused``:
#: building the backend raises, and a resolver's policy is refused per call.
_POLICY_FIELDS: dict[str, frozenset[str]] = {
    "applied": frozenset(
        {
            "allowed_tools",
            "denied_tools",
            "time_restrictions",
            "rate_limits",
            "rate_limit_mode",
            "rate_limit_scope",
            "require_agent_id",
            "allowed_roles",
            "reauth_on_untrusted_reinvocation",
            "untrusted_reinvocation_threshold",
            "default_deny",
            "stdio_mode",
            "model_tier_budget",
            "sequence_guard",
            "action_contradiction_gate",
            "deserialization_guard",
            "tool_arg_sink_guard",
            "argument_secret_guard",
            "trace_redaction",
            "amplification_budget",
            "escalate_tools",
            "approver",
            "escalation_channel",
            "escalation_timeout_seconds",
            "standing_grants",
            "approval_ledger",
            "run_guard",
            "shell_command_policy",
            "require_pq_key_exchange",
            "identity_keys",
            "guards",
            "enforcement",
        }
    ),
    "warned": frozenset({"capability_policy"}),
    "refused": frozenset({"data_flow_policy", "effect_guard"}),
}
_CONFIG_FIELDS: dict[str, frozenset[str]] = {
    "applied": frozenset(
        {
            "unknown_args",
            "enable_audit_log",
            "audit_log_path",
            "on_validation_error",
            "on_blocked",
            "on_rate_limit",
            "filesystem_policy",
            "honeypot_config",
            "endpoint_policies",
            "decision_log",
            "audit_max_bytes",
            "audit_backup_count",
            "audit_retention_days",
            "credential_scopes",
            "expected_token_audience",
            "token_audience_mode",
            "startup_hook_check",
            "startup_hook_allowlist",
            "startup_hook_import_owners",
            "telemetry",
        }
    ),
    "warned": frozenset({*agt._OUTPUT_SETTINGS, *agt._EXECUTION_SETTINGS, "capability_policy"}),
    "refused": frozenset(),
}


class TestEveryFieldIsClassified:
    """Each ``SecurityPolicy`` and ``AirlockConfig`` field is applied, warned of or refused
    through the backend: none does nothing in silence."""

    @pytest.mark.parametrize(
        ("settings", "table"),
        [(SecurityPolicy, _POLICY_FIELDS), (AirlockConfig, _CONFIG_FIELDS)],
        ids=["SecurityPolicy", "AirlockConfig"],
    )
    def test_every_public_field_is_classified_once(self, settings: type, table: Any) -> None:
        import dataclasses

        public = {f.name for f in dataclasses.fields(settings) if not f.name.startswith("_")}
        classes = list(table.values())
        assert set().union(*classes) == public
        assert sum(len(names) for names in classes) == len(public)

    def test_the_applied_fields_reach_the_gates_as_given(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        import dataclasses

        from agent_airlock import UnknownArgsMode

        policy = SecurityPolicy(allowed_tools=["*"])
        config = AirlockConfig(audit_log_path=tmp_path / "audit.jsonl")
        backend = AirlockPolicyBackend(policy, {"tool": _X}, config=config)
        engine = backend._gate.engine
        assert engine._resolve(None) is policy
        placed = engine.config
        assert placed is not config
        assert placed.unknown_args == UnknownArgsMode.BLOCK
        differ = [
            f.name
            for f in dataclasses.fields(AirlockConfig)
            if getattr(placed, f.name) is not getattr(config, f.name)
        ]
        assert differ == ["unknown_args"]

    @pytest.mark.parametrize("where", ["policy", "config"])
    def test_a_capability_policy_is_warned_of(
        self, toolkit: None, tmp_path: Path, where: str
    ) -> None:
        from agent_airlock.capabilities import Capability, CapabilityPolicy

        capabilities = CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        policy = SecurityPolicy(
            allowed_tools=["*"],
            **({"capability_policy": capabilities} if where == "policy" else {}),
        )
        extra = {"capability_policy": capabilities} if where == "config" else {}
        backend = _run_backend(tmp_path, policy, **extra)
        assert backend._gate.engine.not_applied() == ("capability_policy",)

    @pytest.mark.parametrize("name", sorted(_POLICY_FIELDS["refused"]))
    def test_each_refused_policy_field_raises_when_built(
        self, toolkit: None, tmp_path: Path, name: str
    ) -> None:
        from agent_airlock import DataFlowPolicy
        from agent_airlock.effect_guard import EffectGuard

        value = {"data_flow_policy": DataFlowPolicy(), "effect_guard": EffectGuard()}[name]
        with pytest.raises(AirlockError, match=name):
            _run_backend(tmp_path, SecurityPolicy(allowed_tools=["*"], **{name: value}))


class TestAnEffectGuard:
    """At most once: the backend never runs a tool, so it has no result to store for a
    repeated call id, and a policy with an ``effect_guard`` is refused before step 6.5,
    leaving the host's own guarded tool on the same policy to run once per call id."""

    @staticmethod
    def _policy(**fields: Any) -> SecurityPolicy:
        from agent_airlock.effect_guard import EffectGuard

        return SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard(), **fields)

    def test_the_store_is_left_alone_and_the_hosts_tool_runs_once(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        from agent_airlock import Airlock
        from agent_airlock.context import tool_call_scope

        policy = self._policy()
        backend = _run_backend(tmp_path, lambda _context: policy)
        ran: list[str] = []

        @Airlock(policy=policy, config=AirlockConfig(audit_log_path=tmp_path / "d.jsonl"))
        def tool(x: str) -> str:
            ran.append(x)
            return "ran"

        with AirlockContext(agent_id="a", session_id="s1"), tool_call_scope("call-1"):
            decision = backend.evaluate({"tool_name": "tool", "tool_args": {"x": "v"}})
            stored = dict(policy.effect_guard.store._records)  # type: ignore[union-attr]
            first, again = tool(x="v"), tool(x="v")
        assert decision.raw_result["rule_id"] == "agt_effect_guard"
        assert stored == {}
        assert (first, again, ran) == ("ran", "ran", ["v"])

    def test_one_set_after_the_build_is_refused(self, toolkit: None, tmp_path: Path) -> None:
        """The check at build reads the policy as it was; each call's policy is read again,
        a policy given as is included."""
        from agent_airlock import Airlock
        from agent_airlock.effect_guard import EffectGuard

        policy = SecurityPolicy(allowed_tools=["*"])
        backend = _run_backend(tmp_path, policy)
        policy.effect_guard = EffectGuard()
        ran: list[str] = []

        @Airlock(policy=policy, config=AirlockConfig(audit_log_path=tmp_path / "d.jsonl"))
        def tool(x: str) -> str:
            ran.append(x)
            return "ran"

        with AirlockContext(agent_id="a", session_id="s1", metadata={"tool_call_id": "c-1"}):
            decision = backend.evaluate({"tool_name": "tool", "tool_args": {"x": "v"}})
            stored = dict(policy.effect_guard.store._records)  # type: ignore[attr-defined]
            first = tool(x="v")
        assert decision.raw_result["rule_id"] == "agt_effect_guard"
        assert stored == {}
        assert (first, ran) == ("ran", ["v"])

    def test_its_refusal_halts_the_run(self, toolkit: None, tmp_path: Path) -> None:
        """The effect-guard check raises only inside the backend's check, so the refusal's
        halt reads the policy's ``RunGuard``."""
        policy = self._policy(run_guard=RunGuard(irreversible_tools=["tool"]))
        backend = _run_backend(tmp_path, lambda _context: policy)
        with AirlockContext(agent_id="a") as run:
            decision = backend.evaluate({"tool_name": "tool", "tool_args": {"x": "v"}})
            assert decision.raw_result["rule_id"] == "agt_effect_guard"
            assert run._run_state.halted
            plain = SecurityPolicy(allowed_tools=["*"])
            assert _direct_says(_direct(tmp_path, plain, "other")(x="v")) == "run_halted"


class TestAPolicyFile:
    """A ``PolicyFile`` is the engine's own source, read one load per check: its policy and
    its ``[airlock]`` table come from the same load however often the file changes."""

    @staticmethod
    def _file(tmp_path: Path, allowed: str, audience: bool) -> str:
        table = (
            'expected_token_audience = "https://api.example.com"\ntoken_audience_mode = "deny"\n'
            if audience
            else ""
        )
        return (
            f"schema_version = 1\nallowed_tools = [{allowed!r}]\n\n[airlock]\n"
            f'audit_log_path = "{tmp_path / "audit.jsonl"}"\n{table}'
        )

    def test_the_engine_reads_the_file_itself(self, toolkit: None, tmp_path: Path) -> None:
        from agent_airlock import PolicyFile
        from agent_airlock.doors.engine import _reads_one_load

        path = tmp_path / "policy.toml"
        path.write_text(self._file(tmp_path, "tool", audience=False))
        policy_file = PolicyFile(path, check_interval=0)
        backend = AirlockPolicyBackend(policy_file, {"tool": _X})
        assert backend._gate.engine._source is policy_file
        assert _reads_one_load(backend._gate.engine._source)

    def test_a_reload_during_a_check_mixes_no_two_loads(
        self, toolkit: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Load A admits the tool and requires a token audience; load B drops the audience
        and admits another tool. Neither admits the call; A's policy under B's table would."""
        import os

        from agent_airlock import PolicyFile

        path = tmp_path / "policy.toml"
        path.write_text(self._file(tmp_path, "tool", audience=True))
        policy_file = PolicyFile(path, check_interval=0)
        backend = AirlockPolicyBackend(policy_file, {"tool": _X, "other": _X})
        engine = backend._gate.engine
        asked = engine._ask

        def ask_then_reload(call: Any) -> Any:
            answer = asked(call)
            path.write_text(self._file(tmp_path, "other", audience=False))
            os.utime(path, (0, 0))  # settled
            assert policy_file.reload()
            return answer

        monkeypatch.setattr(engine, "_ask", ask_then_reload)
        with AirlockContext(agent_id="a", session_id="s1"):
            decision = backend.evaluate({"tool_name": "tool", "tool_args": {"x": "v"}})
        assert decision.allowed is False


class TestWhatOnlyAFunctionDeclares:
    """A contract is a JSON Schema, never a function: the gates that read a tool function's
    declarations are refused or not applied, as at a door. On the rebase onto 1.3.10,
    ``ToolCallGate`` applied them as ``@Airlock`` does, and with no declaration ever handed
    on a ``data_flow_policy`` admitted every call."""

    def test_a_data_flow_policy_is_refused(self, toolkit: None, tmp_path: Path) -> None:
        from agent_airlock import DataFlowPolicy
        from agent_airlock.doors import DoorPolicyError

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        with pytest.raises(DoorPolicyError, match="data_flow_policy"):
            _run_backend(tmp_path, policy)
        decision = _run_backend(tmp_path, lambda _context: policy).evaluate(
            {"tool_name": "tool", "tool_args": {"x": "v"}}
        )
        assert decision.allowed is False
        assert decision.raw_result["rule_id"] == "door_policy_unapplied"

    def test_a_capability_policy_is_built_and_not_applied(
        self, toolkit: None, tmp_path: Path
    ) -> None:
        from agent_airlock.capabilities import Capability, CapabilityPolicy

        capabilities = CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        policy = SecurityPolicy(allowed_tools=["*"], capability_policy=capabilities)
        backend = _run_backend(tmp_path, policy)
        assert backend._gate.engine.not_applied() == ("capability_policy",)
        assert _ask(backend) == "allow"


class TestAPatternIsReadAsADoorReadsIt:
    """A contract's ``pattern`` is read as ECMA-262 reads it and as pydantic does, and a
    value must match both, as at the doors. ``ToolCallGate`` keeps pydantic's reading only
    for the hook adapters, whose schema pydantic made from a Python tool."""

    def test_a_value_only_pydantic_admits_is_refused(self, toolkit: None, tmp_path: Path) -> None:
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        word = {"type": "object", "properties": {"x": {"type": "string", "pattern": "^\\w+$"}}}
        policy = SecurityPolicy(allowed_tools=["*"])
        backend = AirlockPolicyBackend(
            policy, {"tool": word}, config=AirlockConfig(audit_log_path=tmp_path / "a.jsonl")
        )
        assert backend.evaluate({"tool_name": "tool", "tool_args": {"x": "Muller"}}).allowed
        decision = backend.evaluate({"tool_name": "tool", "tool_args": {"x": "Müller"}})
        assert decision.allowed is False
        assert decision.raw_result["block_reason"] == "validation_error"
        hook = ToolCallGate(policy, host="test", config=AirlockConfig(audit_log_path=None))
        assert hook.check("tool", word, {"x": "Müller"}).decision == "allow"
