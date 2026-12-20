"""``pinned_resolution``: a fetch inside the block connects only to the addresses checked."""

from __future__ import annotations

import socket
import threading
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from agent_airlock.pinned_dns import PinningError, pinned_resolution
from agent_airlock.ssrf_egress_guard import SSRFEgressGuard


@dataclass
class _Decision:
    allowed: bool
    host: str | None
    checked_ips: tuple[str, ...]


class _Hello(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - the name http.server calls
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"pinned")

    def log_message(self, *_args: Any) -> None:
        return


@pytest.fixture
def server() -> Any:
    httpd = HTTPServer(("127.0.0.1", 0), _Hello)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()


class TestPinning:
    def test_the_fetch_connects_to_the_pinned_address(self, server: int) -> None:
        name = "rebind.airlock.invalid"  # resolves nowhere: only the pin can answer
        with pinned_resolution(_Decision(True, name, ("127.0.0.1",))):
            with urllib.request.urlopen(f"http://{name}:{server}/", timeout=5) as response:  # nosec B310 - http to the test's own local server
                assert response.read() == b"pinned"
        with pytest.raises(OSError):
            socket.getaddrinfo(name, server)

    def test_a_second_answer_cannot_replace_the_pin(self) -> None:
        with pinned_resolution(_Decision(True, "localhost", ("192.0.2.7",))):
            answers = {info[4][0] for info in socket.getaddrinfo("localhost", 80)}
        assert answers == {"192.0.2.7"}

    def test_other_hosts_and_other_threads_resolve_as_usual(self) -> None:
        seen: list[set[str]] = []

        def lookup() -> None:
            seen.append({info[4][0] for info in socket.getaddrinfo("localhost", 80)})

        with pinned_resolution(_Decision(True, "localhost", ("192.0.2.7",))):
            thread = threading.Thread(target=lookup)
            thread.start()
            thread.join()
            assert {i[4][0] for i in socket.getaddrinfo("127.0.0.1", 80)} == {"127.0.0.1"}
        assert "192.0.2.7" not in seen[0]

    @pytest.mark.parametrize(
        "decision",
        [
            _Decision(False, "a.test", ("1.2.3.4",)),
            _Decision(True, None, ("1.2.3.4",)),
            _Decision(True, "a.test", ()),
        ],
    )
    def test_a_decision_that_cannot_be_pinned_raises(self, decision: _Decision) -> None:
        with pytest.raises(PinningError), pinned_resolution(decision):
            pass

    def test_it_takes_the_guards_own_decision(self) -> None:
        guard = SSRFEgressGuard(resolver=lambda host: ["93.184.215.14"])
        decision = guard.check_url("https://example.org/x")
        assert decision.allowed
        with pinned_resolution(decision) as ips:
            assert ips == ("93.184.215.14",)
            assert {i[4][0] for i in socket.getaddrinfo("example.org", 443)} == {"93.184.215.14"}


class TestAsyncioAndTheAirgap:
    """Review findings: asyncio's loop lookup ran unpinned in an executor thread, and a
    first pin opened inside an airgap was removed when the airgap closed, for good."""

    def test_an_asyncio_lookup_is_pinned(self) -> None:
        import asyncio

        async def lookup() -> set[str]:
            loop = asyncio.get_running_loop()
            with pinned_resolution(_Decision(True, "pin.airlock.invalid", ("192.0.2.9",))):
                infos = await loop.getaddrinfo("pin.airlock.invalid", 80)
            return {info[4][0] for info in infos}

        assert asyncio.run(lookup()) == {"192.0.2.9"}

    def test_a_pin_opened_inside_an_airgap_survives_the_airgap(self) -> None:
        from agent_airlock.network import NetworkPolicy, network_airgap

        decision = _Decision(True, "pin2.airlock.invalid", ("192.0.2.10",))
        policy = NetworkPolicy(allow_egress=True, block_private_ips=False)
        with network_airgap(policy), pinned_resolution(decision):
            inside = {i[4][0] for i in socket.getaddrinfo("pin2.airlock.invalid", 80)}
        with pinned_resolution(decision):
            after = {i[4][0] for i in socket.getaddrinfo("pin2.airlock.invalid", 80)}
        assert inside == after == {"192.0.2.10"}

    def test_the_airgap_still_checks_a_pinned_answer(self) -> None:
        from agent_airlock.network import NetworkBlockedError, NetworkPolicy, network_airgap

        decision = _Decision(True, "pin3.airlock.invalid", ("10.0.0.5",))
        policy = NetworkPolicy(
            allow_egress=True, allowed_hosts=["pin3.airlock.invalid"], block_private_ips=True
        )
        with pinned_resolution(decision), network_airgap(policy):
            infos = socket.getaddrinfo("pin3.airlock.invalid", 80)
            assert {i[4][0] for i in infos} == {"10.0.0.5"}
            with pytest.raises((NetworkBlockedError, OSError)):
                socket.create_connection(("pin3.airlock.invalid", 80), timeout=1)
