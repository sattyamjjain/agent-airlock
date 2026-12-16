"""The origin guard reads the peer address (1.3.0).

NVD, 2026-12-15, CVE-2026-152634 (CVSS 9.3), Schmitech ORBIT before 2.23.1: "Attackers can
send Host: localhost to bypass MCPHostValidationMiddleware" and reach admin routes
(https://nvd.nist.gov/vuln/detail/CVE-2026-152634). A client picks its own Host.

At 1dc6249 (1.2.1) ``McpOriginHostGuard().check_headers({"Host": "localhost"})`` was
admitted as a loopback host whatever address the request came from: the guard read the
headers only.
"""

from __future__ import annotations

import pytest

from agent_airlock.mcp_spec.mcp_origin_host_guard import (
    McpOriginHostGuard,
    McpOriginHostRebindingError,
    McpOriginHostVerdict,
)


class TestThePeer:
    @pytest.mark.parametrize("peer", ["203.0.113.7", "10.0.0.5", "2001:db8::1", "testclient"])
    def test_a_loopback_host_from_a_remote_peer_is_refused(self, peer: str) -> None:
        decision = McpOriginHostGuard().check_headers({"Host": "localhost"}, peer=peer)
        assert not decision.allowed
        assert decision.verdict == McpOriginHostVerdict.DENY_REMOTE_PEER

    @pytest.mark.parametrize("peer", ["127.0.0.1", "::1", "127.0.0.2", "::ffff:127.0.0.1", "[::1]"])
    def test_a_loopback_peer_is_admitted(self, peer: str) -> None:
        decision = McpOriginHostGuard().check_headers({"Host": "localhost:8080"}, peer=peer)
        assert decision.allowed
        assert decision.verdict == McpOriginHostVerdict.ALLOW_LOOPBACK

    def test_no_peer_keeps_the_old_verdict(self) -> None:
        decision = McpOriginHostGuard().check_headers({"Host": "localhost"})
        assert decision.allowed and decision.verdict == McpOriginHostVerdict.ALLOW_LOOPBACK

    def test_validate_takes_it_too(self) -> None:
        with pytest.raises(McpOriginHostRebindingError):
            McpOriginHostGuard().validate({"Host": "127.0.0.1"}, peer="203.0.113.7")
        McpOriginHostGuard().validate({"Host": "127.0.0.1"}, peer="127.0.0.1")

    def test_an_allowlisted_host_is_judged_as_before(self) -> None:
        guard = McpOriginHostGuard(allowed_hosts=["mcp.example.com"])
        assert guard.check_headers({"Host": "mcp.example.com"}, peer="203.0.113.7").allowed

    def test_a_remote_peer_with_a_remote_host_is_refused_as_before(self) -> None:
        decision = McpOriginHostGuard().check_headers({"Host": "evil.example"}, peer="203.0.113.7")
        assert decision.verdict == McpOriginHostVerdict.DENY_FORBIDDEN_HOST

    def test_the_origin_is_still_checked_for_a_loopback_peer(self) -> None:
        decision = McpOriginHostGuard().check_headers(
            {"Host": "localhost", "Origin": "https://evil.example"}, peer="127.0.0.1"
        )
        assert decision.verdict == McpOriginHostVerdict.DENY_FORBIDDEN_ORIGIN


class TestTheFirstReview:
    """Round 1 of both reviews (2026-12-16), against eb53c56e."""

    def test_an_allowlisted_loopback_host_from_a_remote_peer_is_refused(self) -> None:
        guard = McpOriginHostGuard(allowed_hosts=["localhost", "127.0.0.1", "localhost:8000"])
        decision = guard.check_headers({"Host": "localhost"}, peer="203.0.113.9")
        assert decision.verdict == McpOriginHostVerdict.DENY_REMOTE_PEER
        assert guard.check_headers({"Host": "localhost"}, peer="127.0.0.1").allowed

    def test_the_wildcard_still_admits_everything(self) -> None:
        decision = McpOriginHostGuard(allowed_hosts=["*"]).check_headers(
            {"Host": "localhost"}, peer="203.0.113.9"
        )
        assert decision.verdict == McpOriginHostVerdict.ALLOW_WILDCARD

    def test_the_preset_check_takes_the_peer(self) -> None:
        from agent_airlock.policy_presets import mcp_origin_host_guard_defaults

        check = mcp_origin_host_guard_defaults()["check"]
        with pytest.raises(McpOriginHostRebindingError):
            check({"Host": "localhost"}, peer="203.0.113.9")
        check({"Host": "localhost"}, peer="127.0.0.1")
        check({"Host": "localhost"})


class TestTheSecondReview:
    """Round 2 of the two reviews of the 1.3.0 change (on 004a420a): an allowlisted host
    that names this machine in a spelling ``_is_loopback_host`` did not read skipped the
    peer check."""

    @pytest.mark.parametrize(
        "host",
        [
            "localhost.",
            "app.localhost",
            "foo.localhost:3000",
            "localhost.localdomain",
            "0.0.0.0",
            "0.0.0.0:8000",
            "127.1",
            "2130706433",
            "0x7f000001",
            "ip6-loopback",
            "[::]:80",
            "LOCALHOST.",
        ],
    )
    def test_an_allowlisted_spelling_of_this_machine_reads_the_peer(self, host: str) -> None:
        guard = McpOriginHostGuard(allowed_hosts=[host])
        remote = guard.check_headers({"Host": host}, peer="203.0.113.7")
        assert remote.verdict == McpOriginHostVerdict.DENY_REMOTE_PEER
        assert guard.check_headers({"Host": host}, peer="127.0.0.1").allowed
        assert guard.check_headers({"Host": host}).allowed  # no peer: as before

    @pytest.mark.parametrize("host", ["example.com", "api.example.com:443", "10.0.0.5"])
    def test_another_allowlisted_host_from_a_remote_peer_is_admitted(self, host: str) -> None:
        guard = McpOriginHostGuard(allowed_hosts=[host])
        assert guard.check_headers({"Host": host}, peer="203.0.113.7").allowed
