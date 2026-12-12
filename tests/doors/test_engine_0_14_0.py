"""The door's contract, engine and ``airlock check`` (0.14.0).

A door decides a tool call described in JSON without running the tool: every gate runs
as for a Python tool, the verdict names the operator's rule, an escalation is ``ask`` only
when every later gate passed, and the identity never comes from the request.
"""

from __future__ import annotations

import io
import json
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.cli.check import main as check_main
from agent_airlock.doors import (
    ContractError,
    DecisionEngine,
    DoorInputError,
    ToolContract,
    read_json,
)
from agent_airlock.doors.schema import schema_texts
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict

WRITE = {
    "type": "object",
    "properties": {
        "file_path": {"type": "string", "x-airlock-role": "path"},
        "content": {"type": "string", "x-airlock-role": "free_text"},
    },
    "required": ["file_path", "content"],
    "additionalProperties": False,
}
BASH = {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}


def _request(tool: str, arguments: dict[str, Any], schema: Any = None, **extra: Any) -> dict:
    return {
        "schema": "airlock.check/v1",
        "tool": {"name": tool, "input_schema": schema},
        "arguments": arguments,
        **extra,
    }


def _engine(policy: SecurityPolicy, tmp_path: Path, **kwargs: Any) -> DecisionEngine:
    return DecisionEngine(policy, state_dir=tmp_path, **kwargs)


class TestContract:
    def test_non_identifier_keys_keep_their_names(self) -> None:
        contract = ToolContract.from_json_schema(
            "Grep",
            {"type": "object", "properties": {"-A": {"type": "integer"}, "q": {"type": "string"}}},
        )
        assert contract.own_parameters == {"q"}
        assert contract.to_wire({"-A": 3, "q": "x"}) == {"-A": 3, "q": "x"}

    def test_roles_come_from_the_schema(self) -> None:
        assert dict(ToolContract.from_json_schema("Write", WRITE).roles) == {
            "file_path": "path",
            "content": "free_text",
        }

    @pytest.mark.parametrize(
        "schema",
        [
            {"type": "object", "properties": {"a": {"type": "array", "uniqueItems": True}}},
            {"type": "object", "properties": {"a": {"$ref": "https://evil.example/s.json"}}},
            {
                "type": "object",
                "properties": {"a": {"$ref": "#/$defs/a"}},
                "$defs": {"a": {"$ref": "#/$defs/a"}},
            },
            {"type": "array"},
            {"type": "object", "properties": {"a": {"type": "string", "x-airlock-role": "shell"}}},
        ],
    )
    def test_refused_schemas(self, schema: dict[str, Any]) -> None:
        with pytest.raises(ContractError):
            ToolContract.from_json_schema("t", schema)

    def test_non_strict_drops_what_it_cannot_enforce(self) -> None:
        schema = {"type": "object", "properties": {"a": {"type": "array", "uniqueItems": True}}}
        assert ToolContract.from_json_schema("t", schema, strict=False).name == "t"


class TestEngine:
    def test_an_allowed_call(self, tmp_path: Path) -> None:
        verdict = _engine(SecurityPolicy(allowed_tools=["*"]), tmp_path).check(
            _request("Write", {"file_path": "/tmp/a", "content": "x"}, WRITE)
        )
        assert verdict.decision == "allow" and verdict.updated_arguments is None
        assert verdict.policy_digest and verdict.input_digest

    def test_a_refusal_names_the_rule(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["Read"], default_deny=True)
        verdict = _engine(policy, tmp_path).check(_request("Bash", {"command": "ls"}, BASH))
        assert (verdict.decision, verdict.block_reason, verdict.rule_id) == (
            "deny",
            "policy_violation",
            "tool_not_allowed",
        )
        assert verdict.reason and verdict.reason.startswith("AIRLOCK_BLOCK")

    def test_a_wrong_type_is_denied(self, tmp_path: Path) -> None:
        verdict = _engine(SecurityPolicy(allowed_tools=["*"]), tmp_path).check(
            _request("Write", {"file_path": "/tmp/a", "content": 5}, WRITE)
        )
        assert (verdict.decision, verdict.block_reason) == ("deny", "validation_error")

    def test_an_escalation_is_ask(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"Bash": "shell needs review"})
        verdict = _engine(policy, tmp_path).check(_request("Bash", {"command": "ls"}, BASH))
        assert verdict.decision == "ask"

    def test_ask_and_a_later_refusal_is_deny(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"Write": "writes need review"})
        config = AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
        verdict = _engine(policy, tmp_path, config=config).check(
            _request("Write", {"file_path": "/etc/passwd", "content": "x"}, WRITE)
        )
        assert (verdict.decision, verdict.block_reason) == ("deny", "path_violation")

    def test_the_policys_own_approver_decides(self, tmp_path: Path) -> None:
        def deny(request: OversightRequest) -> OversightResponse:
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.DENY)

        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"Bash": "review"}, approver=deny
        )
        verdict = _engine(policy, tmp_path).check(_request("Bash", {"command": "ls"}, BASH))
        assert (verdict.decision, verdict.block_reason) == ("deny", "escalation_denied")

    def test_a_masked_secret_comes_back_as_updated_arguments(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            argument_secret_guard=ArgumentSecretGuard(mode="mask", tools=("Write",)),
        )
        verdict = _engine(policy, tmp_path).check(
            _request("Write", {"file_path": "/tmp/a", "content": "AKIAIOSFODNN7EXAMPLE"}, WRITE)
        )
        assert verdict.decision == "allow"
        assert verdict.updated_arguments is not None
        assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(verdict.updated_arguments)

    def test_the_identity_is_never_read_from_the_request(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], require_agent_id=True)
        request = _request("Bash", {"command": "ls"}, BASH, context={"metadata": {"agent_id": "x"}})
        assert _engine(policy, tmp_path).check(request).decision == "deny"
        assert _engine(policy, tmp_path, agent_id="cc").check(request).decision == "allow"
        assert _engine(policy, tmp_path).check(request, principal="cc").decision == "allow"

    def test_a_bad_schema_is_denied_not_raised(self, tmp_path: Path) -> None:
        verdict = _engine(SecurityPolicy(), tmp_path).check(
            _request("t", {}, {"type": "object", "properties": {"a": {"not": {}}}})
        )
        assert (verdict.decision, verdict.rule_id) == ("deny", "contract")

    def test_the_audit_log_goes_to_the_state_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("AIRLOCK_AUDIT_LOG_PATH", raising=False)
        from agent_airlock import config as config_module

        monkeypatch.setattr(
            config_module, "_DEFAULT_AUDIT_LOG_PATH", config_module._DEFAULT_AUDIT_LOG_PATH
        )
        engine = DecisionEngine(SecurityPolicy(), config=AirlockConfig(), state_dir=tmp_path)
        assert Path(engine.config.audit_log_path).parent == tmp_path

    def test_a_non_identifier_property_is_typed_and_closed(self, tmp_path: Path) -> None:
        schema = {
            "type": "object",
            "properties": {"-A": {"type": "integer"}, "p_A": {"type": "integer"}},
        }
        engine = _engine(SecurityPolicy(allowed_tools=["*"]), tmp_path)
        assert engine.check(_request("Grep", {"-A": 3, "p_A": 4}, schema)).decision == "allow"
        wrong = engine.check(_request("Grep", {"-A": "three"}, schema))
        ghost = engine.check(_request("Grep", {"-A": 3, "-Z": 1}, schema))
        assert (wrong.decision, wrong.block_reason) == ("deny", "validation_error")
        assert (ghost.decision, ghost.block_reason) == ("deny", "validation_error")

    def test_policies_name_arguments_as_the_schema_does(self, tmp_path: Path) -> None:
        from agent_airlock.tool_arg_sink_guard import ToolArgSinkGuard

        schema = {"type": "object", "properties": {"target-org": {"type": "string"}}}
        policy = SecurityPolicy(
            allowed_tools=["*"], tool_arg_sink_guard=ToolArgSinkGuard(shell_args={"target-org"})
        )
        verdict = _engine(policy, tmp_path).check(
            _request("sf", {"target-org": "dev$(id)"}, schema)
        )
        assert (verdict.decision, verdict.block_reason) == ("deny", "tool_arg_sink")

    def test_contracts_are_cached_per_schema(self, tmp_path: Path) -> None:
        engine = _engine(
            SecurityPolicy(allowed_tools=["*"], rate_limits={"Bash": "1/hour"}), tmp_path
        )
        assert engine.check(_request("Bash", {"command": "ls"}, BASH)).decision == "allow"
        assert engine.check(_request("Bash", {"command": "ls"}, BASH)).block_reason == "rate_limit"


class TestReadJson:
    @pytest.mark.parametrize(
        "raw",
        [
            b'{"a": 1, "a": 2}',
            b'{"a": NaN}',
            b"\xff",
            b"{",
            b"[" * 40 + b"]" * 40,
            b"x" * 1_048_577,
        ],
    )
    def test_refused(self, raw: bytes) -> None:
        with pytest.raises(DoorInputError):
            read_json(raw)


class TestSchemas:
    def test_the_shipped_schemas_are_current(self) -> None:
        shipped = resources.files("agent_airlock").joinpath("schemas/door/v1")
        for name, text in schema_texts().items():
            assert shipped.joinpath(name).read_text("utf-8") == text, name


class TestCheckCli:
    def _policy(self, tmp_path: Path, text: str) -> str:
        path = tmp_path / "policy.toml"
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600)
        return str(path)

    def _run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        argv: list[str],
        stdin: str,
    ) -> tuple[int, str]:
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin.encode())))
        code = check_main(argv)
        return code, capsys.readouterr().out

    def test_allow_deny_and_bad_input(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path))
        policy = self._policy(
            tmp_path, 'schema_version = 1\nallowed_tools = ["Read"]\ndefault_deny = true\n'
        )
        code, out = self._run(
            monkeypatch, capsys, ["--policy", policy], json.dumps(_request("Read", {}))
        )
        assert code == 0 and json.loads(out)["decision"] == "allow"
        code, out = self._run(
            monkeypatch, capsys, ["--policy", policy], json.dumps(_request("Bash", {}))
        )
        assert code == 1 and json.loads(out)["rule_id"] == "tool_not_allowed"
        code, out = self._run(monkeypatch, capsys, ["--policy", policy], '{"a": 1, "a": 2}')
        assert code == 2 and out == ""

    def test_a_stateful_policy_needs_stateless_ok(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path))
        policy = self._policy(
            tmp_path,
            'schema_version = 1\nallowed_tools = ["*"]\nrate_limits = { Read = "1/hour" }\n',
        )
        code, _ = self._run(
            monkeypatch, capsys, ["--policy", policy], json.dumps(_request("Read", {}))
        )
        assert code == 2
        code, _ = self._run(
            monkeypatch,
            capsys,
            ["--policy", policy, "--stateless-ok"],
            json.dumps(_request("Read", {})),
        )
        assert code == 0

    def test_no_policy(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.delenv("AIRLOCK_POLICY_FILE", raising=False)
        code, _ = self._run(monkeypatch, capsys, [], "{}")
        assert code == 2
