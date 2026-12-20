"""``airlock serve`` (0.14.0): every request a client cannot trust is refused before the
engine sees it, and a client reads anything but 200 as deny."""

from __future__ import annotations

import http.client
import json
import os
import signal
import socket
import stat
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOOK_HANDLERS
from agent_airlock.doors.server import (
    DoorServer,
    ServeError,
    ServeOptions,
    install_signals,
    load_tokens,
)
from airlock_hook_client import _UnixConnection

TOKEN = "t" * 40
REQUEST = {"schema": "airlock.check/v1", "tool": {"name": "Read"}, "arguments": {}}


class SlowEngine(DecisionEngine):
    delay = 1.0

    def check(self, request: Any, *, principal: str | None = None) -> Any:
        time.sleep(self.delay)
        return super().check(request, principal=principal)


def _start(door: DoorServer) -> DoorServer:
    threading.Thread(target=door.serve_forever, daemon=True).start()
    return door


@pytest.fixture
def make_door(tmp_path: Path) -> Iterator[Any]:
    doors: list[DoorServer] = []

    def make(
        policy: SecurityPolicy | None = None, engine_class: type = DecisionEngine, **options: Any
    ) -> DoorServer:
        engine = engine_class(
            policy or SecurityPolicy(allowed_tools=["Read"], default_deny=True), state_dir=tmp_path
        )
        options.setdefault("port", 0)
        options.setdefault("tokens", {TOKEN: "alice"})
        door = DoorServer(engine, ServeOptions(**options), hooks=HOOK_HANDLERS)
        doors.append(door)
        return _start(door)

    yield make
    for door in doors:
        door.shutdown()


def _port(door: DoorServer) -> int:
    return int(door.server.server_address[1])  # type: ignore[index]


def _post(
    door: DoorServer,
    body: Any = REQUEST,
    *,
    path: str = "/v1/check",
    token: str | None = TOKEN,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    sent = {"Content-Type": "application/json"}
    if token:
        sent["Authorization"] = f"Bearer {token}"
    sent.update(headers or {})
    connection = http.client.HTTPConnection("127.0.0.1", _port(door), timeout=5)
    connection.request("POST", path, body=data, headers=sent)
    response = connection.getresponse()
    status, payload = response.status, json.loads(response.read() or b"{}")
    connection.close()
    return status, payload


def _raw(door: DoorServer, request: bytes, *, wait: float = 0.0) -> bytes:
    with socket.create_connection(("127.0.0.1", _port(door)), timeout=3) as sock:
        sock.sendall(request)
        if wait:
            time.sleep(wait)
        chunks = []
        try:
            while chunk := sock.recv(65536):
                chunks.append(chunk)
        except (ConnectionResetError, TimeoutError):
            pass
        return b"".join(chunks)


class TestAdmission:
    def test_a_good_request_is_decided(self, make_door: Any) -> None:
        status, verdict = _post(make_door())
        assert status == 200 and verdict["decision"] == "allow"
        assert verdict["policy_digest"] and verdict["input_digest"]

    @pytest.mark.parametrize("token", [None, "x" * 40, TOKEN + "x"])
    def test_a_missing_or_wrong_token_is_401(self, make_door: Any, token: str | None) -> None:
        assert _post(make_door(), token=token)[0] == 401

    def test_the_tokens_principal_is_the_identity(self, make_door: Any) -> None:
        door = make_door(SecurityPolicy(allowed_tools=["*"], require_agent_id=True))
        assert _post(door)[1]["decision"] == "allow"
        door = make_door(SecurityPolicy(require_agent_id=True), tokens={TOKEN: None})
        assert _post(door)[1]["decision"] == "deny"

    def test_a_rebinding_host_is_403(self, make_door: Any) -> None:
        assert _post(make_door(), headers={"Host": "evil.example:80"})[0] == 403

    def test_any_origin_is_403_unless_configured(self, make_door: Any) -> None:
        assert _post(make_door(), headers={"Origin": "http://localhost:3000"})[0] == 403
        door = make_door(allowed_origins=("http://localhost:3000",))
        assert _post(door, headers={"Origin": "http://localhost:3000"})[0] == 200

    def test_a_repeated_host_is_403(self, make_door: Any) -> None:
        door = make_door()
        request = (
            f"POST /v1/check HTTP/1.1\r\nHost: 127.0.0.1:{_port(door)}\r\nHost: evil.example\r\n"
            f"Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n"
            "Content-Length: 2\r\n\r\n{}"
        ).encode()
        assert b" 403 " in _raw(door, request).split(b"\r\n", 1)[0]


class TestBody:
    def _head(self, door: DoorServer, extra: str, body: bytes = b"") -> bytes:
        request = (
            f"POST /v1/check HTTP/1.1\r\nHost: 127.0.0.1:{_port(door)}\r\n"
            f"Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n{extra}\r\n"
        ).encode() + body
        return _raw(door, request).split(b"\r\n", 1)[0]

    def test_no_length_is_411(self, make_door: Any) -> None:
        assert b" 411 " in self._head(make_door(), "")

    def test_chunked_is_411(self, make_door: Any) -> None:
        assert b" 411 " in self._head(make_door(), "Transfer-Encoding: chunked\r\n", b"0\r\n\r\n")

    def test_too_large_is_413(self, make_door: Any) -> None:
        assert b" 413 " in self._head(make_door(), "Content-Length: 2000000\r\n")

    def test_not_json_is_415(self, make_door: Any) -> None:
        assert _post(make_door(), headers={"Content-Type": "text/plain"})[0] == 415

    @pytest.mark.parametrize("body", [b'{"a": 1, "a": 2}', b"[", b'{"schema": "nope"}'])
    def test_unreadable_is_400(self, make_door: Any, body: bytes) -> None:
        assert _post(make_door(), body)[0] == 400

    @pytest.mark.timing
    def test_a_stalled_request_is_dropped(self, make_door: Any) -> None:
        door = make_door(socket_timeout=0.3)
        started = time.monotonic()
        _raw(door, b"POST /v1/check HTTP/1.1\r\nHost: 127", wait=0.1)
        assert time.monotonic() - started < 3


class TestCapacity:
    def test_a_slow_decision_is_503(self, make_door: Any) -> None:
        door = make_door(engine_class=SlowEngine, decision_seconds=0.2)
        assert _post(door)[0] == 503

    def test_past_max_in_flight_is_503(self, make_door: Any) -> None:
        door = make_door(engine_class=SlowEngine, decision_seconds=3, max_in_flight=1)
        results: list[int] = []
        first = threading.Thread(target=lambda: results.append(_post(door)[0]))
        first.start()
        time.sleep(0.3)
        results.append(_post(door)[0])
        first.join()
        assert sorted(results) == [200, 503]


class TestRoutes:
    def test_healthz_needs_no_token(self, make_door: Any) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", _port(make_door()), timeout=5)
        connection.request("GET", "/v1/healthz")
        assert connection.getresponse().status == 200

    def test_contract(self, make_door: Any) -> None:
        door = make_door()
        connection = http.client.HTTPConnection("127.0.0.1", _port(door), timeout=5)
        connection.request("GET", "/v1/contract", headers={"Authorization": f"Bearer {TOKEN}"})
        body = json.loads(connection.getresponse().read())
        assert set(body["schemas"]) == {"check.schema.json", "verdict.schema.json"}
        assert body["policy_digest"] == door.engine.policy_digest()
        assert "claude-code" in body["hosts"]

    def test_a_hook_route_answers_in_the_hosts_shape(self, make_door: Any) -> None:
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "ls"},
        }
        status, answer = _post(make_door(), payload, path="/v1/hooks/claude-code")
        assert status == 200 and answer["exit_code"] == 2 and "Bash" in answer["stderr"]

    def test_unknown_paths_and_methods(self, make_door: Any) -> None:
        door = make_door()
        assert _post(door, path="/v1/hooks/nobody")[0] == 404
        connection = http.client.HTTPConnection("127.0.0.1", _port(door), timeout=5)
        connection.request("PUT", "/v1/check")
        assert connection.getresponse().status == 405


class TestBinding:
    def test_tcp_needs_a_token(self, tmp_path: Path) -> None:
        with pytest.raises(ServeError, match="token"):
            DoorServer(DecisionEngine(SecurityPolicy(), state_dir=tmp_path), ServeOptions(port=0))

    @pytest.mark.parametrize("host", ["0.0.0.0", "::", "10.1.2.3"])
    def test_a_public_or_remote_bind_is_refused(self, tmp_path: Path, host: str) -> None:
        engine = DecisionEngine(SecurityPolicy(), state_dir=tmp_path)
        with pytest.raises(ServeError):
            DoorServer(engine, ServeOptions(host=host, port=0, tokens={TOKEN: None}))

    def test_a_unix_socket_is_owner_only(self, tmp_path: Path) -> None:
        base = Path(tempfile.mkdtemp(dir="/tmp"))
        try:
            path = base / "s" / "airlock.sock"
            door = _start(
                DoorServer(
                    DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path),
                    ServeOptions(socket_path=path),
                )
            )
            try:
                assert stat.S_IMODE(path.stat().st_mode) == 0o600
                assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
                connection = _UnixConnection(str(path), 5)
                body = json.dumps(REQUEST).encode()
                connection.request("POST", "/v1/check", body, {"Content-Type": "application/json"})
                assert connection.getresponse().status == 200
            finally:
                door.shutdown()
            assert not path.exists()
        finally:
            for child in sorted(base.rglob("*"), reverse=True):
                child.rmdir() if child.is_dir() else child.unlink()
            base.rmdir()

    def test_an_open_socket_directory_is_refused(self, tmp_path: Path) -> None:
        base = Path(tempfile.mkdtemp(dir="/tmp"))
        try:
            base.chmod(0o755)
            engine = DecisionEngine(SecurityPolicy(), state_dir=tmp_path)
            with pytest.raises(ServeError, match="0700"):
                DoorServer(engine, ServeOptions(socket_path=base / "a.sock"))
            (base / "b.sock").write_text("x")
            base.chmod(0o700)
            with pytest.raises(ServeError, match="not a socket"):
                DoorServer(engine, ServeOptions(socket_path=base / "b.sock"))
        finally:
            (base / "b.sock").unlink(missing_ok=True)
            base.rmdir()


class TestTokens:
    def test_created_owner_only(self, tmp_path: Path) -> None:
        path = tmp_path / "state" / "serve.token"
        tokens = load_tokens(path, create=True)
        assert len(next(iter(tokens))) >= 32
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    @pytest.mark.parametrize(
        ("text", "mode"), [(TOKEN, 0o644), ("short", 0o600), ("", 0o600), (f"{TOKEN} a b", 0o600)]
    )
    def test_unsafe_or_malformed_is_refused(self, tmp_path: Path, text: str, mode: int) -> None:
        path = tmp_path / "serve.token"
        path.write_text(text)
        path.chmod(mode)
        with pytest.raises(ServeError):
            load_tokens(path)

    def test_principals(self, tmp_path: Path) -> None:
        path = tmp_path / "serve.token"
        path.write_text(f"# ci\n{TOKEN} ci-bot\n{'u' * 40}\n")
        path.chmod(0o600)
        assert load_tokens(path) == {TOKEN: "ci-bot", "u" * 40: None}

    def test_a_symlinked_token_file_is_refused(self, tmp_path: Path) -> None:
        real = tmp_path / "real"
        real.write_text(TOKEN)
        real.chmod(0o600)
        (tmp_path / "link").symlink_to(real)
        with pytest.raises(ServeError):
            load_tokens(tmp_path / "link")


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="POSIX signals")
class TestSignals:
    def test_sighup_reloads(self, tmp_path: Path) -> None:
        reloaded = threading.Event()
        engine = DecisionEngine(SecurityPolicy(), state_dir=tmp_path)
        door = DoorServer(
            engine,
            ServeOptions(port=0, tokens={TOKEN: None}),
            reload=lambda: reloaded.set() or True,
        )
        previous = signal.getsignal(signal.SIGHUP), signal.getsignal(signal.SIGTERM)
        try:
            install_signals(door)
            os.kill(os.getpid(), signal.SIGHUP)
            assert reloaded.wait(3)
        finally:
            signal.signal(signal.SIGHUP, previous[0])
            signal.signal(signal.SIGTERM, previous[1])
            door.server.server_close()


class TestPeerCredentials:
    def test_a_peer_running_as_another_user_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors import server as server_module

        base = Path(tempfile.mkdtemp(dir="/tmp"))
        try:
            path = base / "airlock.sock"
            door = _start(
                DoorServer(
                    DecisionEngine(SecurityPolicy(), state_dir=tmp_path),
                    ServeOptions(socket_path=path),
                )
            )
            try:
                monkeypatch.setattr(server_module, "_peer_uid", lambda _: os.getuid() + 1)
                connection = _UnixConnection(str(path), 5)
                body = json.dumps(REQUEST).encode()
                # Closed before a response: RemoteDisconnected, a reset, or (Linux, while the
                # body is still being sent) a broken pipe, all ConnectionErrors.
                with pytest.raises(ConnectionError):
                    connection.request(
                        "POST", "/v1/check", body, {"Content-Type": "application/json"}
                    )
                    connection.getresponse()
            finally:
                door.shutdown()
        finally:
            for child in base.iterdir():
                child.unlink()
            base.rmdir()

    def test_the_peers_uid_is_read_from_the_socket(self) -> None:
        from agent_airlock.doors.server import _peer_uid

        left, right = socket.socketpair(socket.AF_UNIX)
        try:
            assert _peer_uid(left) in (os.getuid(), None)
        finally:
            left.close()
            right.close()
