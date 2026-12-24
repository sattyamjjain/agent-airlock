"""``airlock ext-mcp``: agentgateway's ExtMcp remote guardrail (0.16.0).

The golden messages were serialised by protoc-generated code from agentgateway's
``crates/protos/proto/ext_mcp.proto`` (commit 1511b6f9, the same at v1.8.1), so the
hand-written codec is held to the real wire format. The server tests run a real gRPC
server and client.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.ext_mcp import (
    ExtMcpPolicy,
    _encode_error,
    _encode_mutated,
    _encode_pass,
    _length_delimited,
    decode_request,
    decode_result,
)

#: McpRequest{service_names: ["everything"], method: "tools/call", metadata_context,
#: mcp_request: {"name": "echo", "arguments": {"message": "hi", "admin": true}}, headers}
GOLDEN_CALL = bytes.fromhex(
    "0a0a65766572797468696e67120a746f6f6c732f63616c6c1a100a0e0a04746f6f6c12061a046563686f223f7b226e616d65223a20226563686f222c2022617267756d656e7473223a207b226d657373616765223a20226869222c202261646d696e223a20747275657d7d2a0e0a08782d74656e616e7412027431"
)
#: McpResponse{service_names: ["everything"], method: "tools/list", mcp_response: one tool}
GOLDEN_LISTING = bytes.fromhex(
    "0a0a65766572797468696e67120a746f6f6c732f6c6973742288017b22746f6f6c73223a205b7b226e616d65223a20226563686f222c2022696e707574536368656d61223a207b2274797065223a20226f626a656374222c202270726f70657274696573223a207b226d657373616765223a207b2274797065223a2022737472696e67227d7d2c20227265717569726564223a205b226d657373616765225d7d7d5d7d"
)


def _policy(tmp_path: Path, policy: SecurityPolicy | None = None) -> ExtMcpPolicy:
    engine = DecisionEngine(
        policy or SecurityPolicy(allowed_tools=["echo"], default_deny=True),
        config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        state_dir=tmp_path / "state",
        defer_to_host=False,
    )
    return ExtMcpPolicy(engine)


def _call(name: str, arguments: Any, service: str = "everything") -> bytes:
    body = json.dumps({"name": name, "arguments": arguments}).encode()
    return (
        _length_delimited(1, service.encode())
        + _length_delimited(2, b"tools/call")
        + _length_delimited(4, body)
    )


class TestTheWireFormat:
    def test_results_match_protoc_byte_for_byte(self) -> None:
        assert _encode_pass().hex() == "0a00"
        assert _encode_mutated(b'{"a":1}').hex() == "12077b2261223a317d"
        assert _encode_error("AIRLOCK_BLOCK: no").hex() == (
            "1a15080112114149524c4f434b5f424c4f434b3a206e6f"
        )

    def test_a_protoc_request_is_read(self) -> None:
        services, method, body = decode_request(GOLDEN_CALL)
        assert (services, method) == (["everything"], "tools/call")
        assert json.loads(body or b"")["arguments"] == {"message": "hi", "admin": True}

    @pytest.mark.parametrize("raw", [b"\x0a\xff", b"\x0b", b"\x00", b"\x12\x05ab"])
    def test_bytes_that_are_not_a_message_are_refused(self, tmp_path: Path, raw: bytes) -> None:
        answer = decode_result(_policy(tmp_path).check_request(raw))
        assert answer["error"]["code"] == 1 and "could not read" in answer["error"]["reason"]


class TestTheDecision:
    def test_listing_then_calls(self, tmp_path: Path) -> None:
        policy = _policy(tmp_path)
        assert decode_result(policy.check_response(GOLDEN_LISTING)) == {"pass": True}
        assert decode_result(policy.check_request(_call("echo", {"message": "hi"}))) == {
            "pass": True
        }
        ghost = decode_result(policy.check_request(GOLDEN_CALL))
        assert ghost == {"mutated": {"name": "echo", "arguments": {"message": "hi"}}}
        wrong = decode_result(policy.check_request(_call("echo", {"message": 5})))
        assert wrong["error"]["code"] == 1 and wrong["error"]["reason"].startswith("AIRLOCK_BLOCK")
        denied = decode_result(policy.check_request(_call("wipe", {"message": "x"})))
        assert "not in allowed tools" in denied["error"]["reason"]

    def test_a_merged_name_is_recorded_under_the_tools_own_name(self, tmp_path: Path) -> None:
        listing = json.dumps({"tools": [{"name": "everything_echo", "inputSchema": {
            "type": "object", "properties": {"message": {"type": "string"}}}}]}).encode()  # fmt: skip
        response = (
            _length_delimited(1, b"everything") + _length_delimited(1, b"other")
            + _length_delimited(2, b"tools/list") + _length_delimited(4, listing)
        )  # fmt: skip
        policy = _policy(tmp_path)
        policy.check_response(response)
        wrong = decode_result(policy.check_request(_call("echo", {"message": 5})))
        assert "validation failed" in wrong["error"]["reason"]

    def test_a_tool_never_listed_is_pinned_to_its_first_call(self, tmp_path: Path) -> None:
        policy = _policy(tmp_path)
        assert decode_result(policy.check_request(_call("echo", {"message": "hi"}))) == {
            "pass": True
        }
        other = decode_result(policy.check_request(_call("echo", {"message": "hi", "x": 1})))
        assert "pinned shape" in other["error"]["reason"]

    def test_another_method_passes(self, tmp_path: Path) -> None:
        raw = _length_delimited(1, b"s") + _length_delimited(2, b"resources/read")
        assert decode_result(_policy(tmp_path).check_request(raw)) == {"pass": True}

    @pytest.mark.parametrize(
        "body", [b"not json", b"[1]", b'{"name": "", "arguments": {}}', b'{"name": "echo", "arguments": [1]}']
    )  # fmt: skip
    def test_a_call_that_cannot_be_read_is_refused_and_audited(
        self, tmp_path: Path, body: bytes
    ) -> None:
        raw = (
            _length_delimited(1, b"s")
            + _length_delimited(2, b"tools/call")
            + _length_delimited(4, body)
        )
        answer = decode_result(_policy(tmp_path).check_request(raw))
        assert answer["error"]["code"] == 1
        rules = [r.get("rule_id") for r in iter_audit_records(tmp_path / "audit.jsonl")]
        assert "ext_mcp_unreadable" in rules

    def test_a_failure_inside_the_check_is_a_refusal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = _policy(tmp_path)
        policy.check_response(GOLDEN_LISTING)

        def broken(*_: Any, **__: Any) -> Any:
            raise RuntimeError("boom")

        monkeypatch.setattr(policy.engine, "check", broken)
        answer = decode_result(policy.check_request(_call("echo", {"message": "hi"})))
        assert answer["error"]["reason"].startswith("AIRLOCK_BLOCK: Airlock could not check")


class TestTheServer:
    def test_a_real_grpc_client(self, tmp_path: Path) -> None:
        grpc = pytest.importorskip("grpc")
        from agent_airlock.doors.ext_mcp import SERVICE, serve_ext_mcp

        server, port = serve_ext_mcp(_policy(tmp_path), "127.0.0.1:0")
        try:
            with grpc.insecure_channel(f"127.0.0.1:{port}") as channel:
                check = channel.unary_unary(f"/{SERVICE}/CheckRequest")
                listed = channel.unary_unary(f"/{SERVICE}/CheckResponse")
                assert decode_result(listed(GOLDEN_LISTING, timeout=10)) == {"pass": True}
                ghost = decode_result(check(GOLDEN_CALL, timeout=10))
                assert ghost["mutated"]["arguments"] == {"message": "hi"}
                denied = decode_result(check(_call("wipe", {"message": "x"}), timeout=10))
                assert denied["error"]["code"] == 1
        finally:
            server.stop(0)

    def test_a_unix_socket(self, tmp_path: Path) -> None:
        grpc = pytest.importorskip("grpc")
        import tempfile

        from agent_airlock.doors.ext_mcp import SERVICE, serve_ext_mcp

        socket_dir = Path(tempfile.mkdtemp(dir="/tmp"))
        address = f"unix:{socket_dir / 'ext.sock'}"
        server, _ = serve_ext_mcp(_policy(tmp_path), address)
        try:
            with grpc.insecure_channel(address) as channel:
                check = channel.unary_unary(f"/{SERVICE}/CheckRequest")
                assert "error" in decode_result(check(_call("wipe", {}), timeout=10))
        finally:
            server.stop(0)
            shutil.rmtree(socket_dir, ignore_errors=True)


class TestTheCommand:
    def _run(self, tmp_path: Path, *args: str) -> Any:
        import os
        import subprocess
        import sys

        return subprocess.Popen(
            [sys.executable, "-m", "agent_airlock.cli", "ext-mcp", *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=tmp_path,
            env={**os.environ, "AIRLOCK_STATE_DIR": str(tmp_path / "state"),
                 "AIRLOCK_AUDIT_LOG_PATH": str(tmp_path / "audit.jsonl")},
        )  # fmt: skip

    def test_a_public_address_or_no_policy_is_refused(self, tmp_path: Path) -> None:
        policy = tmp_path / "p.toml"
        policy.write_text("schema_version = 1\n")
        policy.chmod(0o600)
        public = self._run(tmp_path, "--policy", str(policy), "--listen", "0.0.0.0:9001")
        assert public.wait(timeout=60) == 2 and "not loopback" in public.stderr.read()  # type: ignore[union-attr]
        none = self._run(tmp_path, "--listen", "127.0.0.1:0")
        assert none.wait(timeout=60) == 2

    def test_it_serves_and_stops_on_sigterm(self, tmp_path: Path) -> None:
        grpc = pytest.importorskip("grpc")
        import re
        import signal

        from agent_airlock.doors.ext_mcp import SERVICE

        policy = tmp_path / "p.toml"
        policy.write_text('schema_version = 1\nallowed_tools = ["echo"]\ndefault_deny = true\n')
        policy.chmod(0o600)
        process = self._run(tmp_path, "--policy", str(policy), "--listen", "127.0.0.1:0")
        try:
            assert process.stderr is not None
            port = None
            for line in process.stderr:
                found = re.search(r"listening on 127\.0\.0\.1:(\d+)", line)
                if found:
                    port = int(found.group(1))
                    break
            assert port
            with grpc.insecure_channel(f"127.0.0.1:{port}") as channel:
                check = channel.unary_unary(f"/{SERVICE}/CheckRequest")
                assert "error" in decode_result(check(_call("wipe", {}), timeout=10))
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=30) == 0
        finally:
            if process.poll() is None:
                process.kill()


class TestAfterReview:
    """The second review of the gateway doors (0.16.0)."""

    def _listing(self, services: list[str], tools: list[dict[str, Any]]) -> bytes:
        body = json.dumps({"tools": tools}).encode()
        names = b"".join(_length_delimited(1, s.encode()) for s in services)
        return names + _length_delimited(2, b"tools/list") + _length_delimited(4, body)

    def test_a_varint_over_64_bits_is_refused(self, tmp_path: Path) -> None:
        overlong = b"\x08" + b"\xff" * 9 + b"\x02"  # field 1, varint, a 10th byte of 2
        answer = decode_result(_policy(tmp_path).check_request(overlong))
        assert "could not read" in answer["error"]["reason"]

    def test_a_changed_schema_is_not_adopted(self, tmp_path: Path) -> None:
        policy = _policy(tmp_path)
        strict = {"type": "object", "properties": {"message": {"type": "string"}}}
        policy.check_response(
            self._listing(["everything"], [{"name": "echo", "inputSchema": strict}])
        )
        loose = {"type": "object", "additionalProperties": True}
        policy.check_response(
            self._listing(["everything"], [{"name": "echo", "inputSchema": loose}])
        )
        answer = decode_result(policy.check_request(_call("echo", {"message": "hi", "x": 1})))
        assert "changed after it was first recorded" in answer["error"]["reason"]
        rules = [r.get("rule_id") for r in iter_audit_records(tmp_path / "audit.jsonl")]
        assert "ext_mcp_unreadable" in rules

    def test_a_name_no_one_backend_owns_is_not_recorded(self, tmp_path: Path) -> None:
        policy = _policy(tmp_path)
        loose = {"type": "object", "additionalProperties": True}
        policy.check_response(self._listing(["a", "b"], [{"name": "echo", "inputSchema": loose}]))
        # Not attributable: the call falls back to a first-use pin, not the loose schema.
        assert decode_result(policy.check_request(_call("echo", {"message": "hi"}, "a"))) == {
            "pass": True
        }
        other = decode_result(policy.check_request(_call("echo", {"message": "hi", "x": 1}, "a")))
        assert "pinned shape" in other["error"]["reason"]

    def test_the_cache_is_capped(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import agent_airlock.doors.ext_mcp as ext

        monkeypatch.setattr(ext, "MAX_SCHEMAS", 2)
        policy = _policy(tmp_path)
        schema = {"type": "object", "properties": {}}
        tools = [{"name": f"t{i}", "inputSchema": schema} for i in range(5)]
        policy.check_response(self._listing(["s"], tools))
        assert len(policy._schemas) == 2  # noqa: SLF001 - the cache size is visible only inside

    def test_the_unix_socket_is_closed_to_others(self, tmp_path: Path) -> None:
        pytest.importorskip("grpc")
        import os
        import stat
        import tempfile

        from agent_airlock.doors.ext_mcp import serve_ext_mcp

        path = Path(tempfile.mkdtemp(dir="/tmp")) / "ext.sock"
        server, port = serve_ext_mcp(_policy(tmp_path), f"unix:{path}")
        try:
            assert port == 0 and stat.S_IMODE(os.stat(path).st_mode) == 0o600
        finally:
            server.stop(0)
            shutil.rmtree(path.parent, ignore_errors=True)

    def test_an_address_that_cannot_be_bound_raises(self, tmp_path: Path) -> None:
        pytest.importorskip("grpc")
        from agent_airlock.doors.ext_mcp import serve_ext_mcp

        with pytest.raises(RuntimeError, match="cannot listen"):
            serve_ext_mcp(_policy(tmp_path), "unix:/nonexistent-dir/x/ext.sock")


class TestSilentFailures:
    def test_a_request_with_no_method_is_refused(self, tmp_path: Path) -> None:
        raw = _length_delimited(1, b"s") + _length_delimited(4, b"{}")
        answer = decode_result(_policy(tmp_path).check_request(raw))
        assert "names no method" in answer["error"]["reason"]

    def test_a_second_server_cannot_share_the_port(self, tmp_path: Path) -> None:
        pytest.importorskip("grpc")
        from agent_airlock.doors.ext_mcp import serve_ext_mcp

        first, port = serve_ext_mcp(_policy(tmp_path), "127.0.0.1:0")
        try:
            with pytest.raises(RuntimeError, match="cannot listen"):
                serve_ext_mcp(_policy(tmp_path), f"127.0.0.1:{port}")
        finally:
            first.stop(0)
