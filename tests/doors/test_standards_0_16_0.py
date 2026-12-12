"""AuthZEN 1.0 and OWASP ACS v0.1.0 on ``airlock serve`` (0.16.0).

A real ``DoorServer`` answers each standard's request shape; the decisions are the doors'
own, the escalation refused (neither protocol can ask a person), the identity the token's.
"""

from __future__ import annotations

import http.client
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.server import DoorServer, ServeOptions

TOKEN = "t" * 40
SCHEMA = {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}


@pytest.fixture
def door(tmp_path: Path) -> Iterator[DoorServer]:
    policy = SecurityPolicy(
        allowed_tools=["lookup", "deploy"],
        default_deny=True,
        escalate_tools={"deploy": "ships code"},
    )
    server = DoorServer(
        DecisionEngine(policy, state_dir=tmp_path),
        ServeOptions(port=0, tokens={TOKEN: "alice"}),
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()


def _call(
    door: DoorServer,
    path: str,
    body: Any = None,
    *,
    method: str = "POST",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any], http.client.HTTPResponse]:
    port = int(door.server.server_address[1])  # type: ignore[index]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    data = json.dumps(body).encode() if body is not None else None
    sent = {"Authorization": f"Bearer {TOKEN}", **(headers or {})}
    if data is not None:
        sent["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=sent)
    response = conn.getresponse()
    return response.status, json.loads(response.read()), response


def _evaluation(tool: str, arguments: dict[str, Any], **context: Any) -> dict[str, Any]:
    return {
        "subject": {"type": "identity", "id": "alice@example.com"},
        "action": {"name": "tools/call"},
        "resource": {"type": "tool", "id": tool, "properties": {"input_schema": SCHEMA}},
        "context": {"arguments": arguments, **context},
    }


class TestAuthZen:
    def test_an_allowed_call(self, door: DoorServer) -> None:
        status, body, response = _call(
            door, "/access/v1/evaluation", _evaluation("lookup", {"city": "Pune"}),
            headers={"X-Request-ID": "req-1"},
        )  # fmt: skip
        assert status == 200 and body["decision"] is True
        assert response.getheader("X-Request-ID") == "req-1"

    def test_a_denied_tool_and_an_escalation_are_false(
        self, door: DoorServer, tmp_path: Path
    ) -> None:
        _, denied, _ = _call(door, "/access/v1/evaluation", _evaluation("wipe", {"city": "x"}))
        assert denied["decision"] is False
        assert denied["context"]["airlock"]["reason"].startswith("AIRLOCK_BLOCK")
        _, asked, _ = _call(door, "/access/v1/evaluation", _evaluation("deploy", {"city": "x"}))
        assert asked["decision"] is False
        log = door.standards_engine.config.audit_log_path
        records = [r for r in iter_audit_records(log) if r["tool_name"] == "deploy"]
        assert records and records[-1]["blocked"] is True  # audited as the refusal it is

    def test_changed_arguments_are_false_unless_the_pep_applies_them(
        self, door: DoorServer
    ) -> None:
        call = _evaluation("lookup", {"city": "Pune", "admin": True})
        _, body, _ = _call(door, "/access/v1/evaluation", call)
        assert body["decision"] is False
        assert body["context"]["airlock"]["updated_arguments"] == {"city": "Pune"}
        call["context"]["airlock_apply_updated_arguments"] = True
        _, body, _ = _call(door, "/access/v1/evaluation", call)
        assert body["decision"] is True

    def test_another_action_is_false(self, door: DoorServer) -> None:
        call = {**_evaluation("lookup", {"city": "Pune"}), "action": {"name": "can_read"}}
        assert _call(door, "/access/v1/evaluation", call)[1]["decision"] is False

    def test_a_malformed_request_is_400(self, door: DoorServer) -> None:
        status, _, _ = _call(door, "/access/v1/evaluation", {"action": {"name": "tools/call"}})
        assert status == 400

    @pytest.mark.parametrize(
        ("semantic", "decisions"),
        [
            ("execute_all", [True, False, True]),
            ("deny_on_first_deny", [True, False]),
            ("permit_on_first_permit", [True]),
        ],
    )
    def test_the_batch_semantics(
        self, door: DoorServer, semantic: str, decisions: list[bool]
    ) -> None:
        base = _evaluation("lookup", {"city": "Pune"})
        batch = {
            "subject": base["subject"], "action": base["action"], "context": base["context"],
            "options": {"evaluations_semantic": semantic},
            "evaluations": [
                {"resource": base["resource"]},
                {"resource": {**base["resource"], "id": "wipe"}},
                {"resource": base["resource"]},
            ],
        }  # fmt: skip
        status, body, _ = _call(door, "/access/v1/evaluations", batch)
        assert status == 200 and [e["decision"] for e in body["evaluations"]] == decisions

    def test_an_unknown_semantic_is_400(self, door: DoorServer) -> None:
        batch = {
            **_evaluation("lookup", {"city": "x"}),
            "evaluations": [{}],
            "options": {"evaluations_semantic": "any"},
        }
        assert _call(door, "/access/v1/evaluations", batch)[0] == 400

    def test_the_metadata(self, door: DoorServer) -> None:
        status, body, _ = _call(door, "/.well-known/authzen-configuration", method="GET")
        assert status == 200
        assert (
            body["access_evaluation_endpoint"]
            == f"{body['policy_decision_point']}/access/v1/evaluation"
        )

    def test_without_a_token_nothing_is_decided(self, door: DoorServer) -> None:
        port = int(door.server.server_address[1])  # type: ignore[index]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request(
            "POST",
            "/access/v1/evaluation",
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )
        assert conn.getresponse().status == 401

    def test_a_tool_with_no_schema_is_pinned_on_first_use(self, door: DoorServer) -> None:
        call = _evaluation("lookup", {"city": "Pune"})
        del call["resource"]["properties"]
        assert _call(door, "/access/v1/evaluation", call)[1]["decision"] is True
        other = _evaluation("lookup", {"city": "Pune", "zip": "411001"})
        del other["resource"]["properties"]
        assert _call(door, "/access/v1/evaluation", other)[1]["decision"] is False


def _acs(tool: str, arguments: dict[str, Any], **tool_fields: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0", "id": "1", "method": "steps/toolCallRequest",
        "params": {
            "acs_version": "0.1.0",
            "request_id": "b3e1c9f0-3b21-4b7a-9f2e-6a6d2e6a9a11",
            "timestamp": "2026-12-07T10:00:00Z",
            "metadata": {"agent_id": "research-assistant", "session_id": "5b7a6e2a-6a2e-4b7a-9f2e-6a6d2e6a9a22"},
            "payload": {"tool": {"name": tool, **tool_fields}, "arguments": {k: {"value": v} for k, v in arguments.items()}},
        },
    }  # fmt: skip


class TestAcs:
    def test_the_handshake(self, door: DoorServer) -> None:
        hello = {
            "jsonrpc": "2.0", "id": "0", "method": "handshake/hello",
            "params": {"acs_version": "0.1.0", "request_id": "r0", "payload": {
                "acs_versions_supported": ["0.1.0"], "methods_implemented": ["steps/toolCallRequest"],
                "transports_supported": ["http"], "provenance_producer": "none"}},
        }  # fmt: skip
        status, body, _ = _call(door, "/v1/acs", hello)
        server = body["result"]["payload"]
        assert status == 200 and server["negotiated_version"] == "0.1.0"
        assert server["methods_evaluated"] == ["steps/toolCallRequest"]
        assert server["on_decision_failure"] == "deny"

    def test_an_unsupported_version(self, door: DoorServer) -> None:
        request = _acs("lookup", {"city": "Pune"}, input_schema=SCHEMA)
        request["params"]["acs_version"] = "9.0.0"
        assert _call(door, "/v1/acs", request)[1]["error"]["code"] == -32001

    def test_allow_deny_and_modify(self, door: DoorServer) -> None:
        allowed = _call(door, "/v1/acs", _acs("lookup", {"city": "Pune"}, input_schema=SCHEMA))[1]
        assert allowed["result"]["decision"] == "allow" and allowed["result"]["type"] == "final"
        denied = _call(door, "/v1/acs", _acs("wipe", {"city": "x"}, input_schema=SCHEMA))[1][
            "result"
        ]
        assert denied["decision"] == "deny" and denied["reasoning"].startswith("AIRLOCK_BLOCK")
        assert denied["reason_codes"] == ["policy_violation"]
        ghost = _call(
            door, "/v1/acs", _acs("lookup", {"city": "x", "admin": True}, input_schema=SCHEMA)
        )[1]
        assert ghost["result"]["decision"] == "deny" and ghost["result"]["reason_codes"] == [
            "unknown_arguments"
        ]
        asked = _call(door, "/v1/acs", _acs("deploy", {"city": "x"}, input_schema=SCHEMA))[1]
        assert asked["result"]["decision"] == "deny"

    def test_a_changed_value_is_a_modify(self, tmp_path: Path) -> None:
        from agent_airlock.argument_secret_guard import ArgumentSecretGuard

        policy = SecurityPolicy(
            allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard(mode="mask")
        )
        server = DoorServer(
            DecisionEngine(policy, state_dir=tmp_path), ServeOptions(port=0, tokens={TOKEN: "a"})
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            key = "sk-ant-api03-" + "a" * 90
            schema = {"type": "object", "properties": {"note": {"type": "string"}}}
            body = _call(
                server, "/v1/acs", _acs("save", {"note": f"key {key}"}, input_schema=schema)
            )[1]
            result = body["result"]
            assert result["decision"] == "modify" and result["reasoning"]
            assert key not in result["modifications"]["parameter_overrides"]["note"]
        finally:
            server.shutdown()

    def test_unwrapped_arguments_and_unknown_methods(self, door: DoorServer) -> None:
        request = _acs("lookup", {"city": "Pune"})
        request["params"]["payload"]["arguments"] = {"city": "Pune"}
        assert _call(door, "/v1/acs", request)[1]["error"]["code"] == -32602
        other = {**_acs("lookup", {}), "method": "steps/turnStart"}
        assert _call(door, "/v1/acs", other)[1]["error"]["code"] == -32601
        assert _call(door, "/v1/acs", [_acs("lookup", {})])[1]["error"]["code"] == -32600


class TestAfterReview:
    """Failures inside Airlock and malformed requests: refused, audited, never a 500 or a
    ``true`` (0.16.0 review)."""

    @pytest.mark.parametrize("context", [[], False, 0, ""])
    def test_a_context_that_is_not_an_object_is_400(self, door: DoorServer, context: Any) -> None:
        call = _evaluation("lookup", {"city": "Pune"})
        call["context"] = context
        assert _call(door, "/access/v1/evaluation", call)[0] == 400

    def test_a_subject_or_resource_needs_a_type(self, door: DoorServer) -> None:
        call = _evaluation("lookup", {"city": "Pune"})
        del call["subject"]["type"]
        assert _call(door, "/access/v1/evaluation", call)[0] == 400
        other = _evaluation("lookup", {"city": "Pune"})
        del other["resource"]["type"]
        assert _call(door, "/access/v1/evaluation", other)[0] == 400

    @pytest.mark.parametrize("name", ["", "x" * 300])
    def test_a_tool_name_the_engine_cannot_take(self, door: DoorServer, name: str) -> None:
        assert _call(door, "/access/v1/evaluation", _evaluation(name, {"city": "x"}))[0] == 400
        acs = _call(door, "/v1/acs", _acs(name, {"city": "x"}, input_schema=SCHEMA))
        assert acs[0] == 200 and acs[1]["error"]["code"] == -32602

    def test_a_bad_entry_does_not_sink_the_batch(self, door: DoorServer) -> None:
        base = _evaluation("lookup", {"city": "Pune"})
        batch = {
            "subject": base["subject"], "action": base["action"], "context": base["context"],
            "evaluations": [{"resource": base["resource"]},
                            {"resource": {**base["resource"], "id": "x" * 300}}],
        }  # fmt: skip
        status, body, _ = _call(door, "/access/v1/evaluations", batch)
        assert status == 200 and [e["decision"] for e in body["evaluations"]] == [True, False]

    def test_an_unreadable_pin_store_is_a_refusal(self, door: DoorServer) -> None:
        log = door.standards_engine.config.audit_log_path
        # AIRLOCK_AUDIT_LOG_PATH can point every test at one log: count only this test's.
        before = (
            [r.get("rule_id") for r in iter_audit_records(log)].count("standard_check_failed")
            if log.exists()
            else 0
        )
        pins = door.standards_engine.state_dir / "pins.json"
        pins.parent.mkdir(parents=True, exist_ok=True)
        pins.write_text("{not json")
        pins.chmod(0o600)
        call = _evaluation("lookup", {"city": "Pune"})
        del call["resource"]["properties"]
        status, body, _ = _call(door, "/access/v1/evaluation", call)
        assert status == 200 and body["decision"] is False
        acs = _call(door, "/v1/acs", _acs("lookup", {"city": "Pune"}))[1]["result"]
        assert acs["decision"] == "deny" and acs["reason_codes"] == ["policy_indeterminate"]
        rules = [r.get("rule_id") for r in iter_audit_records(log)]
        assert rules.count("standard_check_failed") - before == 2

    def test_refusals_outside_the_engine_are_audited(self, door: DoorServer) -> None:
        call = {**_evaluation("lookup", {"city": "Pune"}), "action": {"name": "can_read"}}
        _call(door, "/access/v1/evaluation", call)
        first = _evaluation("lookup", {"city": "Pune"})
        del first["resource"]["properties"]
        _call(door, "/access/v1/evaluation", first)
        other = _evaluation("lookup", {"city": "Pune", "zip": "1"})
        del other["resource"]["properties"]
        _call(door, "/access/v1/evaluation", other)
        log = door.standards_engine.config.audit_log_path
        rules = [r.get("rule_id") for r in iter_audit_records(log)]
        assert "authzen_action" in rules and "pin_pending" in rules
