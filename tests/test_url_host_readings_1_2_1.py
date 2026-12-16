"""1.2.1: addresses a client reaches that the URL checks read as something else.

Found in the 1.2.0 reviews and left for this release: ``SafeURL`` did not decode NAT64's
well-known prefix (``64:ff9b::/96``), so ``https://[64:ff9b::a9fe:a9fe]/`` passed where the
endpoint policy and ``SSRFEgressGuard`` refuse it; ``010.0.0.1`` was read only as
``inet_aton`` and WHATWG read it (8.0.0.1), while Java's ``InetAddress`` (JDK 21 too) connects to
10.0.0.1; and
``SSRFEgressGuard`` (the MCP bridge's address check, and the shell policy's) did not take
WHATWG's reading, so ``0x`` (0.0.0.0) went to the resolver. Each new reading only adds
refusals.
"""

from __future__ import annotations

import ipaddress

import pytest

from agent_airlock._url_host import decimal_ipv4
from agent_airlock.network import EndpointPolicy, NetworkBlockedError, validate_endpoint
from agent_airlock.safe_types import (
    SafeURLValidationError,
    SafeURLValidator,
    _resolved_ip_is_internal,
    _transition_candidates,
    metadata_ip_candidates,
)
from agent_airlock.shell_command_policy import ShellCommandPolicy
from agent_airlock.ssrf_egress_guard import SSRFEgressGuard

SAFE = SafeURLValidator(allowed_schemes=["http", "https"])
ENDPOINTS = EndpointPolicy(resolve_hostnames=False)
SHELL = ShellCommandPolicy(default="allow")


def _public(host: str) -> list[str]:
    return ["93.184.216.34"]


def _nothing(host: str) -> list[str]:
    raise OSError("no such host")


GUARD = SSRFEgressGuard(resolver=_public)


def _safe_refuses(url: str) -> bool:
    try:
        SAFE(url)
    except SafeURLValidationError:
        return True
    return False


def _endpoint_refuses(url: str) -> bool:
    try:
        validate_endpoint(url, ENDPOINTS)
    except NetworkBlockedError:
        return True
    return False


class TestNat64:
    @pytest.mark.parametrize(
        "host",
        ["[64:ff9b::7f00:1]", "[64:ff9b::a9fe:a9fe]", "[64:ff9b::a00:1]", "[64:ff9b::c0a8:101]"],
    )
    def test_safeurl_refuses_an_internal_address_it_carries(self, host: str) -> None:
        assert _safe_refuses(f"https://{host}/")

    def test_the_metadata_address_is_named_as_such(self) -> None:
        with pytest.raises(SafeURLValidationError) as raised:
            SAFE("https://[64:ff9b::a9fe:a9fe]/latest/meta-data/")
        assert raised.value.reason == "metadata_url"

    def test_a_public_address_it_carries_passes(self) -> None:
        assert not _safe_refuses("https://[64:ff9b::808:808]/")

    def test_the_embedded_address_is_a_candidate(self) -> None:
        assert ipaddress.IPv4Address("127.0.0.1") in _transition_candidates("64:ff9b::7f00:1")

    @pytest.mark.parametrize(
        ("answer", "reason"),
        [
            ("64:ff9b::7f00:1", "loopback"),
            ("64:ff9b::a00:1", "private"),
            ("::ffff:10.0.0.1", "private"),
        ],
    )
    def test_a_resolved_answer_carrying_an_internal_address_is_internal(
        self, answer: str, reason: str
    ) -> None:
        """A DNS64 resolver answers an IPv4-only name with a NAT64 address."""
        assert _resolved_ip_is_internal(answer) == reason
        guarded = SafeURLValidator(dns_rebinding_guard=True, resolver=lambda host: [answer])
        with pytest.raises(SafeURLValidationError):
            guarded("https://example.com/")

    def test_a_resolved_public_answer_is_not(self) -> None:
        assert _resolved_ip_is_internal("64:ff9b::808:808") is None


class TestLeadingZeros:
    @pytest.mark.parametrize(
        "host", ["010.0.0.1", "010.0.0.01", "0172.016.0.1", "0192.0168.1.1", "010.1"]
    )
    def test_every_check_refuses_the_decimal_reading(self, host: str) -> None:
        url = f"http://{host}/"
        assert _safe_refuses(url)
        assert _endpoint_refuses(url)
        assert not GUARD.check_url(url).allowed
        assert SHELL.decide(f"curl {url}").verdict == "deny"

    @pytest.mark.parametrize(
        ("host", "address"),
        [
            ("010.0.0.1", "10.0.0.1"),
            ("0127.0.0.01", "127.0.0.1"),
            ("010.1", "10.0.0.1"),
            ("0169.254.169.254", "169.254.169.254"),
            ("10.0.0.1", None),  # no leading zero: every reader already agrees
            ("08.8.8.8", "8.8.8.8"),
            ("0256.0.0.1", None),
            ("01.2.3.4.5", None),
            ("0x10.0.0.1", None),
            ("０10.0.0.1", None),  # not ASCII digits
        ],
    )
    def test_the_decimal_reading(self, host: str, address: str | None) -> None:
        reading = decimal_ipv4(host)
        assert (None if reading is None else str(ipaddress.IPv4Address(reading))) == address

    def test_a_reading_that_is_public_changes_nothing(self) -> None:
        """``08.8.8.8`` is no address to inet_aton: it still goes to the resolver."""
        assert GUARD.check_url("http://08.8.8.8/").allowed
        assert not SSRFEgressGuard(resolver=_nothing).check_url("http://08.8.8.8/").allowed


class TestWhatwgInTheGuard:
    @pytest.mark.parametrize("host", ["0x", "0x.0x.0x.0x", "0x.0", "0X"])
    def test_the_guard_refuses_what_whatwg_reads_as_zero(self, host: str) -> None:
        decision = GUARD.check_url(f"http://{host}/")
        assert not decision.allowed and decision.verdict.value == "deny_unspecified"

    def test_the_shell_check_reads_it_too(self) -> None:
        assert SHELL.decide("curl http://0x:6379/").verdict == "deny"


class TestPublicAddressesStillPass:
    @pytest.mark.parametrize("host", ["8.8.8.8", "93.184.216.34", "example.com"])
    def test_admitted(self, host: str) -> None:
        url = f"https://{host}/"
        assert not _safe_refuses(url)
        assert not _endpoint_refuses(url)
        assert GUARD.check_url(url).allowed


class TestTheFailOpenReview:
    """Round 1 of the fail-open review of this change (2026-12-15), against 1fa4622f."""

    @pytest.mark.parametrize(
        "host", ["02130706433", "0002130706433", "02852039166", "03232235777", "00167772161"]
    )
    def test_a_long_leading_zero_number_is_read_as_java_reads_it(self, host: str) -> None:
        url = f"http://{host}/"
        assert _safe_refuses(url)
        assert _endpoint_refuses(url)
        assert not GUARD.check_url(url).allowed
        assert not SSRFEgressGuard(resolver=_nothing).check_url(url).allowed
        assert SHELL.decide(f"curl {url}").verdict == "deny"

    def test_the_shell_judges_every_reading_not_only_an_allowed_first(self) -> None:
        policy = ShellCommandPolicy(default="allow", allow_internal_hosts=("10.0.0.8",))
        assert policy.decide("java -jar fetch.jar http://10.0.0.010/").verdict == "deny"

    def test_an_unparseable_bracketed_host_is_unreadable(self) -> None:
        assert SHELL.decide("curl http://[::ffff:010.0.0.1]/").verdict == "deny"

    @pytest.mark.parametrize(
        "host", ["%30x7f.1", "0x7f。1", "０ｘ７ｆ．０．０．１", "127。0。0。1"]
    )
    def test_the_guard_reads_the_host_a_client_folds(self, host: str) -> None:
        assert not GUARD.check_url(f"http://{host}/").allowed

    @pytest.mark.parametrize("host", ["a\x00b", "\ud800x"])
    def test_an_unreadable_host_is_refused_not_raised(self, host: str) -> None:
        decision = GUARD.check_url(f"http://{host}/")
        assert not decision.allowed and decision.verdict.value == "deny_malformed_authority"

    @pytest.mark.parametrize(
        "answers", [[], ["0177.0.0.1"], ["127.1"], [2130706433], [b"10.0.0.1"]]
    )
    def test_an_answer_the_rebinding_check_cannot_read_is_refused(self, answers: list) -> None:
        guarded = SafeURLValidator(dns_rebinding_guard=True, resolver=lambda host: answers)
        with pytest.raises(SafeURLValidationError):
            guarded("https://example.com/")

    @pytest.mark.parametrize(
        "host",
        [
            "100.64.0.1",
            "100.127.255.254",
            "224.0.0.1",
            "[ff02::1]",
            "[64:ff9b::6440:1]",
            "[64:ff9b::e000:1]",
        ],
    )
    def test_safeurl_counts_the_shared_space_and_multicast(self, host: str) -> None:
        assert _safe_refuses(f"https://{host}/")
        guarded = SafeURLValidator(dns_rebinding_guard=True, resolver=lambda h: [host.strip("[]")])
        with pytest.raises(SafeURLValidationError):
            guarded("https://example.com/")


class TestTheBypassReview:
    """Round 1 of the bug and bypass review of this change (2026-12-15), against 1fa4622f
    and the fail-open round's fixes."""

    def test_an_allowed_nat64_address_exempts_no_plain_address(self) -> None:
        """Regression in 1fa4622f: metadata_ip_candidates, which the airgap's
        allowed_private_ips expands, decoded NAT64, so the NAT64 form of 127.0.0.1 exempted
        127.0.0.1 itself. The decoding now serves the deny checks only."""
        from agent_airlock.network import NetworkPolicy
        from tests.test_endpoint_policy_0_10_29 import _airgapped, _connect, _listener

        assert metadata_ip_candidates("64:ff9b::7f00:1") == {
            ipaddress.ip_address("64:ff9b::7f00:1")
        }
        policy = NetworkPolicy(block_private_ips=True, allowed_private_ips=["64:ff9b::7f00:1"])
        with _listener() as port:
            assert _airgapped(policy, lambda: _connect("127.0.0.1", port)) == "refused"

    @pytest.mark.parametrize(
        ("settings", "host"),
        [
            ({"block_private_ips": False}, "[64:ff9b:1::a9fe:a9fe]"),
            ({"block_private_ips": False}, "[64:ff9b:1:0:a9:fea9:fe00:0]"),
            ({"block_private_ips": False}, "[64:ff9b:1:a9fe:a9:fe00::]"),
            ({}, "[::ffff:0:a9fe:a9fe]"),
            ({}, "[::ffff:0:7f00:1]"),
        ],
    )
    def test_local_use_nat64_and_siit_addresses(self, settings: dict, host: str) -> None:
        validator = SafeURLValidator(allowed_schemes=["http", "https"], **settings)
        with pytest.raises(SafeURLValidationError):
            validator(f"http://{host}/")

    def test_the_cimd_guard_reads_every_literal(self) -> None:
        from agent_airlock.mcp.cimd import CIMDGuard

        guard = CIMDGuard()
        for host in ("010.0.0.1", "00000000010.0.0.1", "0x"):
            decision = guard._check_host_addresses(f"https://{host}/client.json", host)
            assert decision is not None and not decision.allowed, host

    def test_the_guard_s_allowlist_covers_every_reading(self) -> None:
        guard = SSRFEgressGuard(allow_internal_hosts=["10.0.0.1"], resolver=_public)
        assert guard.check_url("http://010.0.0.1/").allowed

    def test_an_unreadable_answer_never_raises(self) -> None:
        assert _resolved_ip_is_internal("\x00") is None  # no ValueError
        guarded = SafeURLValidator(dns_rebinding_guard=True, resolver=lambda host: ["\x00"])
        with pytest.raises(SafeURLValidationError):
            guarded("https://example.com/")

    @pytest.mark.parametrize(
        "line",
        [
            "curl http://169.254.169.254​/",
            "wget http://169.254.169.254​/",
            "curl http://127.0.0.1­/",
            "curl http://10.0.0.1⁠/",
            "curl http://0xa9fea9fe​/",
        ],
    )
    def test_the_shell_reads_the_host_idna_reads(self, line: str) -> None:
        assert SHELL.decide(line).verdict == "deny"


class TestTheSecondRound:
    """Round 2 of both reviews of this change (2026-12-15), against ba170eae."""

    @pytest.mark.parametrize(
        "answers",
        [["127.1"], ["0177.0.0.1"], ["2130706433"], ["010.0.0.1"], [], "127.0.0.1", [2130706433]],
    )
    def test_resolve_and_pin_never_pins_an_unchecked_answer(self, answers: object) -> None:
        validator = SafeURLValidator(resolver=lambda host: answers)
        with pytest.raises(SafeURLValidationError):
            validator.resolve_and_pin("https://example.com/")

    @pytest.mark.parametrize(
        ("settings", "answer"),
        [
            ({}, "::ffff:0:a9fe:a9fe"),
            ({}, "::ffff:0:7f00:1"),
            ({}, "::ffff:0:a00:1"),
            ({"allow_private_ips": True}, "64:ff9b::a9fe:a9fe"),
            ({"allow_private_ips": True}, "64:ff9b:1::a9fe:a9fe"),
        ],
    )
    def test_endpoint_policy_reads_a_translated_answer(self, settings: dict, answer: str) -> None:
        policy = EndpointPolicy(resolver=lambda host: [answer], **settings)
        with pytest.raises(NetworkBlockedError):
            validate_endpoint("https://example.com/", policy)

    def test_the_airgap_reads_a_translated_target(self) -> None:
        from agent_airlock.network import NetworkPolicy, _internal_address_kind

        assert _internal_address_kind("::ffff:0:a9fe:a9fe", NetworkPolicy(block_private_ips=True))

    @pytest.mark.parametrize(
        "answers", [[], ["not-an-address"], ["10.0.0.1%x"], ["010.0.0.1"], ["0177.0.0.1"]]
    )
    def test_cimd_refuses_an_answer_it_cannot_check(self, answers: list) -> None:
        from agent_airlock.mcp.cimd import CIMDGuard

        decision = CIMDGuard(resolver=lambda host: answers)._check_host_addresses(
            "https://example.com/client.json", "example.com"
        )
        assert decision is not None and not decision.allowed, answers

    @pytest.mark.parametrize("host", ["a\x00b", "a\ud800"])
    def test_cimd_refuses_an_unreadable_host(self, host: str) -> None:
        from agent_airlock.mcp.cimd import CIMDGuard

        guard = CIMDGuard(resolver=lambda h: ["93.184.216.34"])
        decision = guard._check_host_addresses(f"https://{host}/client.json", host)
        assert decision is not None and not decision.allowed

    @pytest.mark.parametrize("bind", ["100.64.0.5", "224.0.0.1"])
    def test_the_lan_guard_counts_the_shared_space_and_multicast(self, bind: str) -> None:
        from agent_airlock.mcp_spec.lan_unauth_rce_guard import LANUnauthRCEGuard

        verdict = LANUnauthRCEGuard().inspect_server({"bind_address": bind, "auth_headers": {}})
        assert verdict.action == "block"

    @pytest.mark.parametrize(
        "line",
        [
            "curl http://\ud800.1/",
            "curl http://169.254.169.254\udcff/",
            "wget http://127.0.0.1\udc80:8080/",
        ],
    )
    def test_the_shell_refuses_a_host_with_a_lone_surrogate(self, line: str) -> None:
        """Regression in ba170eae: the literal reader stopped raising on a surrogate, and the
        shell's host check had relied on that to call the host unreadable."""
        assert SHELL.decide(line).verdict == "deny"

    @pytest.mark.parametrize("answer", ["127.0.0.1%lo0", "169.254.169.254%0", "10.0.0.1%25"])
    def test_a_zoned_ipv4_answer_is_refused(self, answer: str) -> None:
        guarded = SafeURLValidator(dns_rebinding_guard=True, resolver=lambda host: [answer])
        with pytest.raises(SafeURLValidationError):
            guarded("https://example.com/")


class TestTheThirdRound:
    """Round 3, the last, of both reviews (2026-12-15), against f276a22d. These fixes came
    after it and were not reviewed again."""

    @pytest.mark.parametrize("target", ["010.0.0.1", "0000000000127.0.0.1", "0169.254.169.254"])
    def test_the_airgap_reads_a_leading_zero_target_as_decimal(self, target: str) -> None:
        from agent_airlock.network import NetworkPolicy, _internal_address_kind

        assert _internal_address_kind(target, NetworkPolicy(block_private_ips=True))

    @pytest.mark.parametrize("address", ["64:ff9b::a00:1", "::ffff:0:a00:1"])
    def test_an_allowlisted_translated_address_is_still_admitted(self, address: str) -> None:
        """Regression in f276a22d: main admitted the address the operator listed."""
        from agent_airlock.network import NetworkPolicy, _internal_address_kind

        policy = NetworkPolicy(block_private_ips=True, allowed_private_ips=[address])
        assert _internal_address_kind(address, policy) is None
        assert _internal_address_kind("10.0.0.1", policy)

    def test_an_allowlisted_octal_reading_does_not_exempt_the_decimal_one(self) -> None:
        from agent_airlock.network import NetworkPolicy, _internal_address_kind

        policy = NetworkPolicy(block_private_ips=True, allowed_private_ips=["8.0.0.1"])
        assert _internal_address_kind("010.0.0.1", policy)

    def test_the_lan_guard_reads_a_mapped_shared_address(self) -> None:
        from agent_airlock.mcp_spec.lan_unauth_rce_guard import LANUnauthRCEGuard

        verdict = LANUnauthRCEGuard().inspect_server(
            {"bind_address": "::ffff:100.64.0.5", "auth_headers": {}}
        )
        assert verdict.action == "block"

    @pytest.mark.parametrize(
        ("answer", "settings"),
        [
            ("fd00:ec2::254%eth0", {"allow_private_ips": True}),
            ("010.0.0.1", {}),
            ("93.184.216.34\t127.0.0.1", {}),
            ("93.184.216.34 127.0.0.1", {"deny_on_resolution_failure": False}),
            ("127.0.0.1%lo0", {"deny_on_resolution_failure": False}),
        ],
    )
    def test_endpoint_policy_reads_answers_canonically(self, answer: str, settings: dict) -> None:
        policy = EndpointPolicy(resolver=lambda host: [answer], **settings)
        with pytest.raises(NetworkBlockedError):
            validate_endpoint("https://example.com/", policy)

    @pytest.mark.parametrize("answer", ["93.184.216.34", "2606:4700::1111%eth0"])
    def test_a_public_answer_still_passes(self, answer: str) -> None:
        validate_endpoint("https://example.com/", EndpointPolicy(resolver=lambda host: [answer]))

    @pytest.mark.parametrize("answer", ["93.184.216.34\t127.0.0.1", "8.8.8.8 10.0.0.1"])
    def test_cimd_refuses_an_answer_with_trailing_text(self, answer: str) -> None:
        from agent_airlock.mcp.cimd import CIMDGuard

        decision = CIMDGuard(resolver=lambda host: [answer])._check_host_addresses(
            "https://example.com/client.json", "example.com"
        )
        assert decision is not None and not decision.allowed

    def test_the_shell_reads_a_surrogate_in_an_ipv6_zone(self) -> None:
        assert SHELL.decide("curl http://[2606:4700::1111%25\ud800]/").verdict == "deny"
        assert SHELL.decide("curl http://[2606:4700::1111]/").verdict == "allow"
