"""``airlock graph serve`` pushes the graph over a WebSocket, and checks Host and Origin (0.18.0).

Until 0.18.0 the page polled ``/api/snapshot`` every 5 seconds, the WebSocket "queued for
v0.5.10" never landed, and the server answered any Host and any Origin, so a page whose
name was rebound to 127.0.0.1 could read the audit log's graph. Every test here talks to a
real server on a real socket; the client side of RFC 6455 is written out below.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import struct
import threading
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.graph import websocket as ws
from agent_airlock.graph.server import GraphServeError, GraphServer, serve, serve_in_thread

_KEY = base64.b64encode(b"0123456789abcdef").decode("ascii")


def _record(tool: str, *, blocked: bool = False, agent: str = "agent-A") -> dict[str, Any]:
    return {"tool_name": tool, "agent_id": agent, "blocked": blocked}


@pytest.fixture
def events() -> list[dict[str, Any]]:
    return [_record("fetch_url")]


@pytest.fixture
def server(events: list[dict[str, Any]]) -> Iterator[GraphServer]:
    httpd, _ = serve_in_thread(in_memory=events, stream_poll_seconds=0.05, max_streams=2)
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _port(server: GraphServer) -> int:
    return int(server.server_address[1])


def _origin(server: GraphServer) -> str:
    return f"http://127.0.0.1:{_port(server)}"


class _Client:
    """A minimal RFC 6455 client: masks what it sends, reads what the server sends."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock

    def _exact(self, count: int) -> bytes:
        data = b""
        while len(data) < count:
            chunk = self.sock.recv(count - len(data))
            if not chunk:
                raise ConnectionError("closed")
            data += chunk
        return data

    def read(self) -> tuple[int, bytes]:
        first, second = self._exact(2)
        assert not second & 0x80, "a server frame must not be masked"
        length = second & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", self._exact(2))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._exact(8))
        return first & 0x0F, self._exact(length)

    def read_data(self) -> dict[str, Any]:
        """The next text frame, skipping pings."""
        while True:
            opcode, payload = self.read()
            if opcode == ws.OP_TEXT:
                return dict(json.loads(payload))
            assert opcode == ws.OP_PING, opcode

    def send(self, opcode: int, payload: bytes = b"", *, masked: bool = True) -> None:
        mask = b"\x11\x22\x33\x44"
        header = bytes([0x80 | opcode, (0x80 if masked else 0) | len(payload)])
        body = bytes(b ^ mask[i % 4] for i, b in enumerate(payload)) if masked else payload
        self.sock.sendall(header + (mask if masked else b"") + body)


def _handshake(
    server: GraphServer, **overrides: str | None
) -> tuple[int, dict[str, str], socket.socket]:
    headers: dict[str, str | None] = {
        "Host": f"127.0.0.1:{_port(server)}",
        "Origin": _origin(server),
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Key": _KEY,
        "Sec-WebSocket-Version": "13",
    }
    headers.update(overrides)
    lines = ["GET /api/stream HTTP/1.1"]
    lines += [f"{name}: {value}" for name, value in headers.items() if value is not None]
    sock = socket.create_connection(("127.0.0.1", _port(server)), timeout=5)
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
    raw = b""
    while b"\r\n\r\n" not in raw:
        chunk = sock.recv(1)
        if not chunk:
            break
        raw += chunk
    head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    status = int(head[0].split()[1])
    answer = {k.strip().lower(): v.strip() for k, _, v in (h.partition(":") for h in head[1:])}
    return status, answer, sock


@pytest.fixture
def client(server: GraphServer) -> Iterator[_Client]:
    status, _, sock = _handshake(server)
    assert status == 101
    try:
        yield _Client(sock)
    finally:
        sock.close()


class TestTheFrameHelpers:
    def test_the_accept_key_is_rfc_6455s_worked_example(self) -> None:
        # RFC 6455 section 1.3.
        assert ws.accept_key("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

    @pytest.mark.parametrize(
        ("key", "valid"),
        [
            (_KEY, True),
            (base64.b64encode(b"short").decode(), False),
            ("not base64!!", False),
            ("", False),
            (None, False),
        ],
    )
    def test_a_key_is_16_bytes_of_base64(self, key: str | None, valid: bool) -> None:
        assert ws.key_is_valid(key) is valid

    @pytest.mark.parametrize("size", [0, 125, 126, 65535, 65536])
    def test_each_length_form_round_trips(self, size: int) -> None:
        left, right = socket.socketpair()
        # A frame larger than the socket buffer blocks sendall until the reader reads it.
        sender = threading.Thread(
            target=left.sendall, args=(ws.encode_frame(ws.OP_TEXT, b"x" * size),), daemon=True
        )
        try:
            sender.start()
            assert _Client(right).read() == (ws.OP_TEXT, b"x" * size)
        finally:
            sender.join(timeout=5)
            left.close()
            right.close()


class TestTheStream:
    def test_the_first_frame_is_the_snapshot(self, client: _Client) -> None:
        snapshot = client.read_data()
        assert snapshot["version"] == 1
        assert {(e["src"], e["dst"]) for e in snapshot["edges"]} == {("agent-A", "fetch_url")}

    def test_a_new_record_is_pushed(self, client: _Client, events: list[dict[str, Any]]) -> None:
        client.read_data()
        events.append(_record("delete_file", blocked=True))
        pushed = client.read_data()
        verdicts = {(e["dst"], e["verdict"]) for e in pushed["edges"]}
        assert ("delete_file", "block") in verdicts

    def test_a_line_appended_to_the_log_is_pushed(self, tmp_path: Path) -> None:
        log = tmp_path / "airlock_audit.json"
        log.write_text(json.dumps(_record("fetch_url")) + "\n", encoding="utf-8")
        httpd, _ = serve_in_thread(jsonl_path=log, stream_poll_seconds=0.05)
        try:
            status, _, sock = _handshake(httpd)
            assert status == 101
            stream = _Client(sock)
            assert len(stream.read_data()["edges"]) == 1
            with log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(_record("send_mail", agent="agent-B")) + "\n")
            pushed = stream.read_data()
            assert ("agent-B", "send_mail") in {(e["src"], e["dst"]) for e in pushed["edges"]}
            sock.close()
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_an_unchanged_graph_is_not_sent_again(
        self, client: _Client, server: GraphServer
    ) -> None:
        client.read_data()
        client.sock.settimeout(0.5)
        with pytest.raises(TimeoutError):
            client.read()

    def test_a_ping_is_answered_with_its_payload(self, client: _Client) -> None:
        client.read_data()
        client.send(ws.OP_PING, b"are you there")
        assert client.read() == (ws.OP_PONG, b"are you there")

    def test_a_close_is_echoed(self, client: _Client) -> None:
        client.read_data()
        client.send(ws.OP_CLOSE, struct.pack("!H", ws.CLOSE_NORMAL))
        opcode, payload = client.read()
        assert opcode == ws.OP_CLOSE
        assert struct.unpack("!H", payload[:2])[0] == ws.CLOSE_NORMAL

    def test_the_server_pings_an_idle_client(self, events: list[dict[str, Any]]) -> None:
        httpd, _ = serve_in_thread(in_memory=events, stream_poll_seconds=0.05, ping_seconds=0.1)
        try:
            status, _, sock = _handshake(httpd)
            assert status == 101
            stream = _Client(sock)
            assert stream.read()[0] == ws.OP_TEXT
            assert stream.read()[0] == ws.OP_PING
            sock.close()
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_shutdown_ends_an_open_stream(self, events: list[dict[str, Any]]) -> None:
        httpd, _ = serve_in_thread(in_memory=events, stream_poll_seconds=0.05)
        status, _, sock = _handshake(httpd)
        assert status == 101
        stream = _Client(sock)
        stream.read_data()
        httpd.shutdown()
        httpd.server_close()
        opcode, payload = stream.read()
        assert opcode == ws.OP_CLOSE
        assert struct.unpack("!H", payload[:2])[0] == ws.CLOSE_GOING_AWAY
        sock.close()


def _close_code(stream: _Client) -> int:
    while True:
        opcode, payload = stream.read()
        if opcode == ws.OP_CLOSE:
            return int(struct.unpack("!H", payload[:2])[0])


class TestTheClientMayNotBreakTheProtocol:
    """RFC 6455 5.1, 5.2 and 5.5: each refused frame closes with its section 7.4.1 code."""

    def test_an_unmasked_frame_closes_with_a_protocol_error(self, client: _Client) -> None:
        client.read_data()
        client.send(ws.OP_PING, b"x", masked=False)
        assert _close_code(client) == ws.CLOSE_PROTOCOL_ERROR

    def test_a_message_closes_with_unsupported_data(self, client: _Client) -> None:
        client.read_data()
        client.send(ws.OP_TEXT, b"hello")
        assert _close_code(client) == ws.CLOSE_UNSUPPORTED_DATA

    def test_a_reserved_bit_closes_with_a_protocol_error(self, client: _Client) -> None:
        client.read_data()
        client.sock.sendall(bytes([0x80 | 0x40 | ws.OP_PING, 0x80]) + b"\x00\x00\x00\x00")
        assert _close_code(client) == ws.CLOSE_PROTOCOL_ERROR

    def test_an_unknown_opcode_closes_with_a_protocol_error(self, client: _Client) -> None:
        client.read_data()
        client.send(0x3)
        assert _close_code(client) == ws.CLOSE_PROTOCOL_ERROR

    def test_an_oversized_control_frame_closes_with_a_protocol_error(self, client: _Client) -> None:
        client.read_data()
        client.sock.sendall(bytes([0x80 | ws.OP_PING, 0x80 | 126]) + struct.pack("!H", 200))
        assert _close_code(client) == ws.CLOSE_PROTOCOL_ERROR

    def test_a_fragmented_control_frame_closes_with_a_protocol_error(self, client: _Client) -> None:
        client.read_data()
        client.sock.sendall(bytes([ws.OP_PING, 0x80]) + b"\x00\x00\x00\x00")
        assert _close_code(client) == ws.CLOSE_PROTOCOL_ERROR


class TestTheHandshakeIsChecked:
    def test_the_accept_value_answers_the_key(self, server: GraphServer) -> None:
        status, answer, sock = _handshake(server)
        sock.close()
        assert status == 101
        assert answer["upgrade"].lower() == "websocket"
        assert answer["connection"].lower() == "upgrade"
        assert answer["sec-websocket-accept"] == ws.accept_key(_KEY)

    @pytest.mark.parametrize(
        "origin",
        ["https://evil.example", "http://127.0.0.1:1", "null", None],
        ids=["another-site", "another-port", "null", "missing"],
    )
    def test_an_origin_that_is_not_this_server_is_refused(
        self, server: GraphServer, origin: str | None
    ) -> None:
        """CVE-2026-44211's class: any page could open a loopback WebSocket."""
        status, _, sock = _handshake(server, Origin=origin)
        sock.close()
        assert status == 403

    def test_a_rebound_host_is_refused(self, server: GraphServer) -> None:
        status, _, sock = _handshake(server, Host=f"attacker.example:{_port(server)}")
        sock.close()
        assert status == 403

    def test_an_unsupported_version_is_answered_426(self, server: GraphServer) -> None:
        status, answer, sock = _handshake(server, **{"Sec-WebSocket-Version": "8"})
        sock.close()
        assert status == 426
        assert answer["sec-websocket-version"] == "13"

    @pytest.mark.parametrize(
        "override",
        [
            {"Sec-WebSocket-Key": base64.b64encode(b"short").decode()},
            {"Sec-WebSocket-Key": None},
            {"Upgrade": None},
            {"Connection": "keep-alive"},
        ],
    )
    def test_a_malformed_upgrade_is_answered_400(
        self, server: GraphServer, override: dict[str, str | None]
    ) -> None:
        status, _, sock = _handshake(server, **override)
        sock.close()
        assert status == 400

    def test_a_stream_past_the_cap_is_answered_503(self, server: GraphServer) -> None:
        opened = [_handshake(server) for _ in range(2)]
        try:
            assert [status for status, _, _ in opened] == [101, 101]
            status, _, sock = _handshake(server)
            sock.close()
            assert status == 503
        finally:
            for _, _, sock in opened:
                sock.close()


def _get(server: GraphServer, path: str, headers: list[tuple[str, str]]) -> int:
    import http.client

    conn = http.client.HTTPConnection("127.0.0.1", _port(server), timeout=5)
    try:
        conn.putrequest("GET", path, skip_host=True)
        for name, value in headers:
            conn.putheader(name, value)
        conn.endheaders()
        return conn.getresponse().status
    finally:
        conn.close()


class TestThePlainRoutesCheckHostAndOrigin:
    @pytest.mark.parametrize("path", ["/api/snapshot", "/api/healthz", "/", "/graph.js"])
    def test_a_rebound_host_is_refused(self, server: GraphServer, path: str) -> None:
        """DNS rebinding: the attacker's name resolves to 127.0.0.1 and the page reads it."""
        host = f"attacker.example:{_port(server)}"
        assert _get(server, path, [("Host", host)]) == 403

    @pytest.mark.parametrize("name", ["127.0.0.1", "localhost"])
    def test_this_servers_own_names_are_served(self, server: GraphServer, name: str) -> None:
        assert _get(server, "/api/snapshot", [("Host", f"{name}:{_port(server)}")]) == 200

    def test_another_sites_origin_is_refused(self, server: GraphServer) -> None:
        own = f"127.0.0.1:{_port(server)}"
        assert (
            _get(server, "/api/snapshot", [("Host", own), ("Origin", "https://evil.example")])
            == 403
        )
        assert _get(server, "/api/snapshot", [("Host", own), ("Origin", _origin(server))]) == 200

    def test_a_repeated_host_is_refused(self, server: GraphServer) -> None:
        own = f"127.0.0.1:{_port(server)}"
        assert _get(server, "/api/snapshot", [("Host", own), ("Host", "attacker.example")]) == 403

    def test_a_missing_host_is_refused(self, server: GraphServer) -> None:
        assert _get(server, "/api/snapshot", []) == 403

    def test_an_allowed_host_and_origin_are_served(self, events: list[dict[str, Any]]) -> None:
        httpd, _ = serve_in_thread(
            in_memory=events,
            allowed_hosts=["graph.internal.example"],
            allowed_origins=["https://graph.internal.example"],
        )
        try:
            headers = [
                ("Host", "graph.internal.example"),
                ("Origin", "https://graph.internal.example"),
            ]
            assert _get(httpd, "/api/snapshot", headers) == 200
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_a_write_method_is_refused(self, server: GraphServer) -> None:
        request = urllib.request.Request(
            f"http://127.0.0.1:{_port(server)}/api/snapshot", data=b"{}", method="POST"
        )
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(request, timeout=5)  # noqa: S310 - loopback test server
        assert refused.value.code == 405


class TestTheBindIsLoopbackByDefault:
    @pytest.mark.parametrize("host", ["10.11.12.13", "192.0.2.10", "graph.example"])
    def test_a_non_loopback_address_needs_allow_remote(self, host: str) -> None:
        with pytest.raises(GraphServeError, match="allow-remote"):
            serve(in_memory=[], host=host, port=0)

    @pytest.mark.parametrize("host", ["0.0.0.0", "::"])  # nosec B104 - the refused binds
    def test_every_interface_is_refused_even_with_allow_remote(self, host: str) -> None:
        """No authentication, so an every-interface bind is CVE-2026-23744's shape."""
        with pytest.raises(GraphServeError, match="no authentication"):
            serve(in_memory=[], host=host, port=0, allow_remote=True)

    def test_ipv6_loopback_is_served(self) -> None:
        if not socket.has_ipv6:
            pytest.skip("no IPv6 on this host")
        try:
            httpd, _ = serve_in_thread(in_memory=[], host="::1")
        except OSError:
            pytest.skip("::1 cannot be bound here")
        try:
            port = int(httpd.server_address[1])
            with urllib.request.urlopen(f"http://[::1]:{port}/api/healthz", timeout=5) as r:  # noqa: S310 - http to the test's own local server
                assert r.status == 200
        finally:
            httpd.shutdown()
            httpd.server_close()


class TestTheCli:
    def test_serve_refuses_every_interface(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from agent_airlock.cli.graph import main

        log = tmp_path / "audit.json"
        log.write_text("", encoding="utf-8")
        argv = ["serve", "--audit-log", str(log), "--host", "0.0.0.0", "--allow-remote"]  # nosec B104 - the remote bind the CLI must refuse
        assert main(argv) == 2
        assert "no authentication" in capsys.readouterr().err

    def test_serve_streams_from_the_command_line(self, tmp_path: Path) -> None:
        """The console script's server answers the upgrade and pushes a new line."""
        import subprocess
        import sys

        log = tmp_path / "audit.json"
        log.write_text(json.dumps(_record("fetch_url")) + "\n", encoding="utf-8")
        env = {**os.environ, "AIRLOCK_AUDIT_LOG_PATH": str(log)}
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, test only
            [sys.executable, "-m", "agent_airlock.cli", "graph", "serve", "--port", "0"],
            cwd=tmp_path,
            env=env,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stderr is not None
            line = ""
            deadline = time.monotonic() + 20
            while "serving on" not in line and time.monotonic() < deadline:
                line = proc.stderr.readline()
            port = int(line.strip().rsplit(":", 1)[-1])

            class _Bound:
                server_address = ("127.0.0.1", port)

            status, _, sock = _handshake(_Bound())  # type: ignore[arg-type]
            assert status == 101
            stream = _Client(sock)
            assert len(stream.read_data()["edges"]) == 1
            with log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(_record("send_mail")) + "\n")
            assert len(stream.read_data()["edges"]) == 2
            sock.close()
        finally:
            proc.terminate()
            proc.wait(timeout=10)


@pytest.mark.timing
def test_many_streams_end_when_the_server_stops(events: list[dict[str, Any]]) -> None:
    """No stream thread outlives shutdown()."""
    before = threading.active_count()
    httpd, thread = serve_in_thread(in_memory=events, stream_poll_seconds=0.05)
    sockets = []
    for _ in range(3):
        status, _, sock = _handshake(httpd)
        assert status == 101
        sockets.append(sock)
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)
    deadline = time.monotonic() + 5
    while threading.active_count() > before and time.monotonic() < deadline:
        time.sleep(0.05)
    for sock in sockets:
        sock.close()
    assert threading.active_count() <= before
