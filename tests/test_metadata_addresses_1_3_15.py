"""The other addresses where clouds hand out credentials (v1.3.15).

``SSRFEgressGuard(allow_internal_hosts=[name])`` refuses a listed name that resolves to a
cloud metadata address: the allowlist is for private ranges. Until 1.3.15 the list held
AWS's, GCP's, Azure's and Alibaba Cloud's instance metadata addresses alone, so a listed name
answering with an ECS task's credentials address, the EKS Pod Identity Agent's or another
cloud's was admitted, and so was one answering with an IPv6 form that carries a listed
address. ``EndpointPolicy(allow_private_ips=True)`` and
``SafeURLValidator(block_private_ips=False)`` read the same list. ai-jail fixed the same class
as GHSA-g9fx-fm25-7pqp. https://github.com/advisories/GHSA-g9fx-fm25-7pqp

No test opens a socket; resolvers are stubs.
"""

from __future__ import annotations

from typing import Any

import pytest

from agent_airlock.network import (
    EndpointPolicy,
    NetworkBlockedError,
    NetworkPolicy,
    _internal_address_kind,
    validate_endpoint,
)
from agent_airlock.safe_types import SafeURLValidationError, SafeURLValidator
from agent_airlock.shell_command_policy import ShellCommandPolicy
from agent_airlock.ssrf_egress_guard import SSRFEgressGuard, SSRFEgressVerdict

V = SSRFEgressVerdict

ADDED = [
    "169.254.170.2",
    "169.254.170.23",
    "fd00:ec2::23",
    "fd20:ce::254",
    "fd00:a9fe:a9fe::1",
    "fd00:c1::a9fe:a9fe",
    "169.254.42.42",
    "fd00:42::42",
    "fe80::a9fe:a9fe",
]
LISTED = ["169.254.169.254", "169.254.169.253", "100.100.100.200", "fd00:ec2::254"]
#: Forms of a listed address a resolver may answer with: IPv4-mapped, NAT64, with a zone.
CARRIED = [
    "::ffff:169.254.169.254",
    "::ffff:169.254.170.2",
    "::ffff:169.254.170.23",
    "::ffff:169.254.42.42",
    "64:ff9b::a9fe:a9fe",
    "2002:a9fe:a9fe::1",
    "::ffff:0:169.254.170.2",
    "64:ff9b::a9fe:aa02",
    "fe80::a9fe:a9fe%eth0",
    "fd00:ec2::254%eth0",
]


def _host(address: str) -> str:
    return f"[{address}]" if ":" in address else address


class TestAListedNameThatResolvesToOne:
    @pytest.mark.parametrize("address", [*LISTED, *ADDED, *CARRIED])
    def test_the_guard_refuses_it(self, address: str) -> None:
        guard = SSRFEgressGuard(
            allow_internal_hosts=["intranet.corp"], resolver=lambda host: [address]
        )
        decision = guard.check_url("https://intranet.corp/x")
        assert decision.verdict is V.DENY_METADATA
        assert decision.allowed is False

    def test_one_such_answer_among_several_refuses_it(self) -> None:
        guard = SSRFEgressGuard(
            allow_internal_hosts=["intranet.corp"],
            resolver=lambda host: ["10.1.2.3", "169.254.170.2"],
        )
        assert guard.check_url("https://intranet.corp/x").verdict is V.DENY_METADATA

    @pytest.mark.parametrize(
        "address",
        ["10.1.2.3", "192.168.1.4", "169.254.1.1", "169.254.170.3", "fd00::5", "fe80::1"],
    )
    def test_another_private_answer_still_passes(self, address: str) -> None:
        guard = SSRFEgressGuard(
            allow_internal_hosts=["intranet.corp"], resolver=lambda host: [address]
        )
        decision = guard.check_url("https://intranet.corp/x")
        assert decision.verdict is V.ALLOW_HOST_ALLOWLISTED
        assert decision.checked_ips == (address,)

    @pytest.mark.parametrize("address", ["169.254.169.254", *ADDED])
    def test_the_operator_may_list_the_address_beside_the_name(self, address: str) -> None:
        guard = SSRFEgressGuard(
            allow_internal_hosts=["creds.corp", address], resolver=lambda host: [address]
        )
        assert guard.check_url("https://creds.corp/x").verdict is V.ALLOW_HOST_ALLOWLISTED

    def test_a_zone_does_not_undo_the_listing(self) -> None:
        guard = SSRFEgressGuard(
            allow_internal_hosts=["creds.corp", "fe80::a9fe:a9fe"],
            resolver=lambda host: ["fe80::a9fe:a9fe%en0"],
        )
        assert guard.check_url("https://creds.corp/x").verdict is V.ALLOW_HOST_ALLOWLISTED

    @pytest.mark.parametrize("listed", [["intranet.corp"], []])
    @pytest.mark.parametrize("answers", [["93.184.216.34", ""], ["", "93.184.216.34", " "]])
    def test_a_blank_answer_is_skipped(self, answers: list[str], listed: list[str]) -> None:
        guard = SSRFEgressGuard(allow_internal_hosts=listed, resolver=lambda host: answers)
        decision = guard.check_url("https://intranet.corp/x")
        assert decision.allowed is True
        assert decision.checked_ips == ("93.184.216.34",)

    @pytest.mark.parametrize("address", ADDED)
    def test_the_airgap_refuses_it_unless_listed(self, address: str) -> None:
        other = NetworkPolicy(block_private_ips=True, allowed_private_ips=["10.1.2.3"])
        assert _internal_address_kind(address, other) == "cloud metadata"
        listed = NetworkPolicy(block_private_ips=True, allowed_private_ips=[address])
        assert _internal_address_kind(address, listed) is None

    @pytest.mark.parametrize("listed", [["intranet.corp"], []])
    @pytest.mark.parametrize(
        "answers",
        [
            ["169.254.170.2%eth0"],
            ["169.254.170.2:80"],
            ["8.8.8.8", "169.254.170.2%eth0"],
            ["8.8.8.8 169.254.170.2"],
            ["8.8.8.010"],
            "8.8.8.8",
            None,
            [None],
        ],
    )
    @pytest.mark.parametrize("deny_on_failure", [True, False])
    def test_an_answer_it_cannot_read_is_refused(
        self, answers: Any, listed: list[str], deny_on_failure: bool
    ) -> None:
        guard = SSRFEgressGuard(
            allow_internal_hosts=listed,
            resolver=lambda host: answers,
            deny_on_resolution_failure=deny_on_failure,
        )
        assert guard.check_url("https://intranet.corp/x").verdict is V.DENY_UNRESOLVABLE

    @pytest.mark.parametrize("address", [*LISTED, *ADDED, *CARRIED, "010.1.2.3"])
    def test_safeurls_rebinding_guard_refuses_it_with_private_allowed(self, address: str) -> None:
        validator = SafeURLValidator(
            block_private_ips=False, dns_rebinding_guard=True, resolver=lambda host: [address]
        )
        with pytest.raises(SafeURLValidationError) as caught:
            validator("https://intranet.corp/x")
        assert caught.value.reason == "dns_rebinding"

    def test_safeurls_rebinding_guard_still_admits_a_private_answer(self) -> None:
        validator = SafeURLValidator(
            block_private_ips=False, dns_rebinding_guard=True, resolver=lambda host: ["10.1.2.3"]
        )
        assert validator("https://intranet.corp/x")

    @pytest.mark.parametrize("address", [*ADDED, *CARRIED])
    def test_an_endpoint_policy_that_allows_private_answers_refuses_it(self, address: str) -> None:
        policy = EndpointPolicy(allow_private_ips=True, resolver=lambda host: [address])
        with pytest.raises(NetworkBlockedError) as caught:
            validate_endpoint("https://intranet.corp/x", policy)
        assert caught.value.details["reason"] == "metadata_url"

    def test_an_endpoint_policy_still_admits_another_private_answer(self) -> None:
        policy = EndpointPolicy(allow_private_ips=True, resolver=lambda host: ["10.1.2.3"])
        validate_endpoint("https://intranet.corp/x", policy)


class TestTheAddressWrittenAsALiteral:
    @pytest.mark.parametrize("address", ADDED)
    def test_the_operator_may_still_list_it(self, address: str) -> None:
        guard = SSRFEgressGuard(allow_internal_hosts=[address])
        url = f"https://{_host(address)}/x"
        assert guard.check_url(url).verdict is V.ALLOW_HOST_ALLOWLISTED
        unlisted = SSRFEgressGuard().check_url(url)
        assert unlisted.allowed is False
        if ":" not in address:
            assert unlisted.verdict is V.DENY_METADATA

    @pytest.mark.parametrize("address", [*ADDED, "::ffff:169.254.170.2", "::ffff:169.254.42.42"])
    def test_safeurl_refuses_it_with_private_addresses_allowed(self, address: str) -> None:
        validator = SafeURLValidator(block_private_ips=False)
        with pytest.raises(SafeURLValidationError):
            validator(f"https://{_host(address)}/x")

    def test_safeurl_still_admits_another_private_address(self) -> None:
        assert SafeURLValidator(block_private_ips=False)("https://10.1.2.3/x")

    @pytest.mark.parametrize("address", ADDED)
    def test_the_shell_policy_names_it(self, address: str) -> None:
        decision = ShellCommandPolicy(default="allow").decide(f"curl http://{_host(address)}/")
        assert decision.verdict == "deny"
        assert decision.rule == "url cloud-metadata"
