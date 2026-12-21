"""``@Airlock`` holds a tool's DNS lookups to the addresses a bound ``SSRFEgressGuard`` checked.

Until 1.4.0 the guard bound to a policy checked a URL's addresses at step 2.78, and the tool
then resolved the name again when it fetched: a rebinding DNS server could hand it another
address the check never saw, unless the tool wrapped its fetch in ``pinned_resolution``
itself. Now an enforcing binding's allow carries ``pins`` and the tool runs inside them.

Every name here ends in ``.invalid`` (RFC 6761), so the system resolver answers none of them:
an answer inside the tool can only come from the pin, and a lookup that is not pinned fails.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Iterator
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.guards import GuardBinding, GuardCall, GuardResult
from agent_airlock.network import NetworkPolicy
from agent_airlock.pinned_dns import pinned_hosts
from agent_airlock.ssrf_egress_guard import SSRFEgressGuard

PUBLIC = "93.184.215.14"
OTHER = "93.184.215.15"


def _guard(answers: dict[str, list[str]]) -> SSRFEgressGuard:
    return SSRFEgressGuard(resolver=lambda host: answers.get(host, []))


def _policy(*guards: Any, shadow: bool = False, **kwargs: Any) -> SecurityPolicy:
    bindings = tuple(
        GuardBinding(guard, id=f"ssrf{i}", mode="shadow" if shadow else "enforce")
        for i, guard in enumerate(guards)
    )
    return SecurityPolicy(allowed_tools=["*"], guards=bindings, **kwargs)


def _lookup(host: str) -> set[str] | str:
    """The addresses a lookup of ``host`` gives, or ``failed: <error>`` (an airgap's refusal
    included, so the tool goes on to return)."""
    try:
        infos = socket.getaddrinfo(host, 80, type=socket.SOCK_STREAM)
    except Exception as exc:  # noqa: BLE001 - any failure is what the test reads
        return f"failed: {type(exc).__name__}"
    return {str(info[4][0]) for info in infos}


class TestTheToolRunsInsideThePin:
    def test_a_lookup_in_the_tool_returns_the_checked_address(self) -> None:
        seen: list[Any] = []

        @Airlock(policy=_policy(_guard({"pin.airlock.invalid": [PUBLIC]})))
        def fetch(url: str) -> str:
            seen.append(_lookup("pin.airlock.invalid"))
            return "ok"

        assert fetch(url="http://pin.airlock.invalid/x") == "ok"
        assert seen == [{PUBLIC}]
        assert str(_lookup("pin.airlock.invalid")).startswith("failed")  # not after the call

    def test_a_name_spelled_another_way_is_pinned_too(self) -> None:
        seen: list[Any] = []
        guard = _guard({"pin.airlock.invalid": [PUBLIC], "bücher.airlock.invalid": [PUBLIC]})

        @Airlock(policy=_policy(guard))
        def fetch(first: str, second: str) -> str:
            seen.append(_lookup("PIN.AIRLOCK.INVALID."))
            seen.append(_lookup("xn--bcher-kva.airlock.invalid"))
            return "ok"

        assert fetch(first="http://pin.airlock.invalid/", second="http://bücher.airlock.invalid/")
        assert seen == [{PUBLIC}, {PUBLIC}]

    def test_an_async_tool_is_pinned_through_the_loop_lookup(self) -> None:
        @Airlock(policy=_policy(_guard({"apin.airlock.invalid": [PUBLIC]})))
        async def fetch(url: str) -> bool:
            infos = await asyncio.get_running_loop().getaddrinfo("apin.airlock.invalid", 80)
            return {info[4][0] for info in infos} == {PUBLIC}

        assert asyncio.run(fetch(url="https://apin.airlock.invalid/")) is True

    def test_a_deferred_result_runs_inside_the_pin(self) -> None:
        @Airlock(policy=_policy(_guard({"gpin.airlock.invalid": [PUBLIC]})))
        def fetch(url: str) -> Iterator[bool]:
            yield _lookup("gpin.airlock.invalid") == {PUBLIC}

        stream = fetch(url="http://gpin.airlock.invalid/")
        assert list(stream) == [True]  # the body runs after the call returned

    def test_the_airgap_still_applies_beneath_the_pin(self) -> None:
        seen: list[Any] = []
        config = AirlockConfig(
            network_policy=NetworkPolicy(allow_egress=True, allowed_hosts=["npin.airlock.invalid"])
        )

        @Airlock(policy=_policy(_guard({"npin.airlock.invalid": [PUBLIC]})), config=config)
        def fetch(url: str) -> str:
            seen.append(_lookup("npin.airlock.invalid"))
            seen.append(_lookup("other.airlock.invalid"))
            return "ok"

        assert fetch(url="http://npin.airlock.invalid/") == "ok"
        assert seen[0] == {PUBLIC}
        assert str(seen[1]).startswith("failed")  # the airgap's allowlist still refuses it


class TestWhatIsNotPinned:
    def test_two_guards_keep_only_what_both_checked(self) -> None:
        seen: list[Any] = []
        first = _guard({"two.airlock.invalid": [PUBLIC, OTHER]})
        second = _guard({"two.airlock.invalid": [OTHER]})

        @Airlock(policy=_policy(first, second))
        def fetch(url: str) -> str:
            seen.append(_lookup("two.airlock.invalid"))
            return "ok"

        assert fetch(url="http://two.airlock.invalid/") == "ok"
        assert seen == [{OTHER}]

    def test_two_guards_with_no_address_in_common_leave_the_lookup_failing(self) -> None:
        seen: list[Any] = []
        first = _guard({"apart.airlock.invalid": [PUBLIC]})
        second = _guard({"apart.airlock.invalid": [OTHER]})

        @Airlock(policy=_policy(first, second))
        def fetch(url: str) -> str:
            seen.append(_lookup("apart.airlock.invalid"))
            return "ok"

        assert fetch(url="http://apart.airlock.invalid/") == "ok"
        assert str(seen[0]).startswith("failed")

    def test_a_shadow_binding_changes_no_lookup(self) -> None:
        seen: list[Any] = []

        @Airlock(policy=_policy(_guard({"shadow.airlock.invalid": [PUBLIC]}), shadow=True))
        def fetch(url: str) -> str:
            seen.append(_lookup("shadow.airlock.invalid"))
            return "ok"

        assert fetch(url="http://shadow.airlock.invalid/") == "ok"
        assert str(seen[0]).startswith("failed")

    def test_a_shadow_mode_policy_changes_no_lookup(self) -> None:
        seen: list[Any] = []
        policy = _policy(_guard({"spol.airlock.invalid": [PUBLIC]}), enforcement="shadow")

        @Airlock(policy=policy)
        def fetch(url: str) -> str:
            seen.append(_lookup("spol.airlock.invalid"))
            return "ok"

        assert fetch(url="http://spol.airlock.invalid/") == "ok"
        assert str(seen[0]).startswith("failed")

    def test_a_refused_url_never_runs_the_tool(self) -> None:
        ran: list[str] = []

        @Airlock(policy=_policy(_guard({"meta.airlock.invalid": ["169.254.169.254"]})))
        def fetch(url: str) -> str:
            ran.append(url)
            return "ok"

        result = fetch(url="http://meta.airlock.invalid/")
        assert isinstance(result, dict) and result["success"] is False
        assert ran == []


class TestTheGuardAndTheResult:
    def test_check_lists_each_checked_host(self) -> None:
        guard = _guard({"a.airlock.invalid": [PUBLIC], "b.airlock.invalid": [OTHER]})
        decision = guard.check(
            {"first": "http://a.airlock.invalid/", "rest": ["https://b.airlock.invalid/"]}
        )
        assert decision.allowed
        assert dict(decision.pins) == {
            "a.airlock.invalid": (PUBLIC,),
            "b.airlock.invalid": (OTHER,),
        }
        assert guard.check({"note": "no url here"}).pins == ()

    def test_the_adapter_carries_the_pins(self) -> None:
        binding = GuardBinding(_guard({"c.airlock.invalid": [PUBLIC]}), id="ssrf")
        call = GuardCall(
            tool="fetch",
            arguments={"url": "http://c.airlock.invalid/"},
            agent_id=None,
            session_id=None,
            metadata={},
            roles={},
        )
        result = binding.check(call)
        assert result.allowed and result.pins == (("c.airlock.invalid", (PUBLIC,)),)

    def test_pins_accept_a_mapping(self) -> None:
        result = GuardResult(allowed=True, pins={"h.airlock.invalid": [PUBLIC]})
        assert result.pins == (("h.airlock.invalid", (PUBLIC,)),)

    @pytest.mark.parametrize(
        "pins",
        [
            "h.airlock.invalid",
            [("h.airlock.invalid",)],
            [("", (PUBLIC,))],
            [("h.airlock.invalid", PUBLIC)],
            [("h.airlock.invalid", (PUBLIC, 7))],
            [("h.airlock.invalid", ("",))],
        ],
    )
    def test_malformed_pins_are_refused(self, pins: Any) -> None:
        with pytest.raises(TypeError):
            GuardResult(allowed=True, pins=pins)

    def test_a_host_pinned_to_nothing_fails_its_lookup(self) -> None:
        with pinned_hosts({"none.airlock.invalid": ()}):
            assert str(_lookup("none.airlock.invalid")).startswith("failed")
            assert _lookup("127.0.0.1") == {"127.0.0.1"}


@pytest.fixture
def rebinding_dns(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """A DNS server that answers each name in the returned map with its address, beneath
    the pin wrappers (``pinned_dns._saved``): a lookup the pin does not catch reaches it."""
    from agent_airlock import pinned_dns

    pinned_dns._install()
    answers: dict[str, str] = {}
    real_getaddrinfo = pinned_dns._saved["getaddrinfo"]
    real_byname = pinned_dns._saved.get("gethostbyname", socket.gethostbyname)

    def getaddrinfo(host: Any, port: Any, family: int = 0, type: int = 0, *rest: Any) -> Any:
        name = host.decode() if isinstance(host, bytes) else host
        if name in answers:
            return real_getaddrinfo(answers[name], port, family, type, *rest)
        return real_getaddrinfo(host, port, family, type, *rest)

    def gethostbyname(host: Any) -> Any:
        return answers.get(host) or real_byname(host)

    monkeypatch.setitem(pinned_dns._saved, "getaddrinfo", getaddrinfo)
    monkeypatch.setitem(pinned_dns._saved, "gethostbyname", gethostbyname)
    return answers


class TestTheFirstReviews:
    """Regression tests for the two independent reviews of this change (round 1)."""

    def test_an_allow_that_checked_no_address_pins_the_host_to_nothing(
        self, rebinding_dns: dict[str, str]
    ) -> None:
        rebinding_dns["unres.airlock.invalid"] = "127.0.0.1"
        guard = SSRFEgressGuard(resolver=lambda host: [], deny_on_resolution_failure=False)
        seen: list[Any] = []

        @Airlock(policy=_policy(guard))
        def fetch(url: str) -> str:
            seen.append(_lookup("unres.airlock.invalid"))
            return "ok"

        assert fetch(url="http://unres.airlock.invalid/") == "ok"
        assert str(seen[0]).startswith("failed")

    def test_an_allowlisted_name_that_did_not_resolve_is_pinned_to_nothing(
        self, rebinding_dns: dict[str, str]
    ) -> None:
        rebinding_dns["intra.airlock.invalid"] = "169.254.169.254"

        def unreachable(host: str) -> list[str]:
            raise OSError("no answer")

        guard = SSRFEgressGuard(
            resolver=unreachable, allow_internal_hosts=["intra.airlock.invalid"]
        )
        seen: list[Any] = []

        @Airlock(policy=_policy(guard))
        def fetch(url: str) -> str:
            seen.append(_lookup("intra.airlock.invalid"))
            return "ok"

        assert fetch(url="http://intra.airlock.invalid/") == "ok"
        assert str(seen[0]).startswith("failed")

    def test_a_shape_read_value_admitted_unresolved_is_pinned_to_nothing(
        self, rebinding_dns: dict[str, str]
    ) -> None:
        rebinding_dns["shape.airlock.invalid"] = "127.0.0.1"
        seen: list[Any] = []

        @Airlock(policy=_policy(_guard({})))
        def fetch(url: str) -> str:
            seen.append(_lookup("shape.airlock.invalid"))
            return "ok"

        assert fetch(url="shape.airlock.invalid") == "ok"
        assert str(seen[0]).startswith("failed")

    def test_the_name_a_uts46_client_looks_up_is_pinned(self) -> None:
        import pydantic

        url = "http://straßeΣ1.airlock.invalid/"
        client_host = pydantic.TypeAdapter(pydantic.HttpUrl).validate_python(url).host
        assert client_host is not None and client_host.startswith("xn--")
        seen: list[Any] = []

        @Airlock(policy=_policy(SSRFEgressGuard(resolver=lambda host: [PUBLIC])))
        def fetch(url: str) -> str:
            seen.append(_lookup(client_host))
            return "ok"

        assert fetch(url=url) == "ok"
        assert seen == [{PUBLIC}]

    def test_gethostbyname_answers_from_the_pin(self, rebinding_dns: dict[str, str]) -> None:
        rebinding_dns["byname.airlock.invalid"] = "127.0.0.1"
        seen: list[Any] = []

        @Airlock(policy=_policy(_guard({"byname.airlock.invalid": [PUBLIC, "2606:2800::1"]})))
        def fetch(url: str) -> str:
            seen.append(socket.gethostbyname("byname.airlock.invalid"))
            seen.append(socket.gethostbyname_ex("byname.airlock.invalid")[2])
            return "ok"

        assert fetch(url="http://byname.airlock.invalid/") == "ok"
        assert seen == [PUBLIC, [PUBLIC]]

    def test_a_socket_connected_by_name_gets_the_pinned_address(self) -> None:
        import threading

        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        accepted: list[Any] = []
        thread = threading.Thread(target=lambda: accepted.append(listener.accept()))
        thread.start()
        try:
            with pinned_hosts({"conn.airlock.invalid": ["127.0.0.1"]}):
                client = socket.socket()
                client.settimeout(5)
                client.connect(("conn.airlock.invalid", port))
                client.close()
            thread.join(5)
            assert accepted
            with pinned_hosts({"nowhere.airlock.invalid": ()}):
                with pytest.raises(OSError), socket.socket() as other:
                    other.connect(("nowhere.airlock.invalid", port))
        finally:
            for conn, _ in accepted:
                conn.close()
            listener.close()

    def test_one_guard_reading_a_round_robin_name_twice_keeps_both_answers(self) -> None:
        answers = iter([[PUBLIC], [OTHER]])
        guard = SSRFEgressGuard(resolver=lambda host: next(answers))
        seen: list[Any] = []

        @Airlock(policy=_policy(guard))
        def fetch(first: str, second: str) -> str:
            seen.append(_lookup("rr.airlock.invalid"))
            return "ok"

        assert fetch(first="http://rr.airlock.invalid/a", second="http://rr.airlock.invalid/b")
        assert seen == [{PUBLIC, OTHER}]

    def test_a_nested_call_keeps_only_what_both_checked(self) -> None:
        seen: list[Any] = []

        @Airlock(policy=_policy(_guard({"nest.airlock.invalid": [OTHER]})))
        def inner(url: str) -> str:
            seen.append(_lookup("nest.airlock.invalid"))
            return "inner"

        @Airlock(policy=_policy(_guard({"nest.airlock.invalid": [PUBLIC]})))
        def outer(url: str) -> str:
            return str(inner(url=url))

        assert outer(url="http://nest.airlock.invalid/") == "inner"
        assert str(seen[0]).startswith("failed")

    def test_pins_hold_when_the_module_can_no_longer_be_imported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys

        @Airlock(policy=_policy(_guard({"exit.airlock.invalid": [PUBLIC]})))
        def fetch(url: str) -> Iterator[bool]:
            yield _lookup("exit.airlock.invalid") == {PUBLIC}  # a bool: output is masked

        stream = fetch(url="http://exit.airlock.invalid/")
        # A stream resumed while the interpreter exits: imports fail from here on.
        monkeypatch.setitem(sys.modules, "agent_airlock.pinned_dns", None)
        assert list(stream) == [True]

    def test_the_install_lock_can_be_entered_again(self) -> None:
        from agent_airlock import pinned_dns

        assert pinned_dns._INSTALL.acquire(blocking=False)
        try:
            again = pinned_dns._INSTALL.acquire(blocking=False)
            if again:
                pinned_dns._INSTALL.release()
            assert again
        finally:
            pinned_dns._INSTALL.release()

    @pytest.mark.parametrize(
        "pins",
        [
            [("http://h.airlock.invalid/", (PUBLIC,))],
            [("h.airlock.invalid:80", (PUBLIC,))],
            [("user@h.airlock.invalid", (PUBLIC,))],
            [("h.airlock.invalid", ("not-an-address",))],
            [("h.airlock.invalid", ("93.184.215.14:80",))],
        ],
    )
    def test_a_pin_that_could_never_match_is_refused(self, pins: Any) -> None:
        with pytest.raises(TypeError):
            GuardResult(allowed=True, pins=pins)

    @pytest.mark.parametrize(
        "pins",
        [
            {"h.airlock.invalid": PUBLIC},
            [("h.airlock.invalid", [PUBLIC])],
            {"http://h.airlock.invalid": [PUBLIC]},
        ],
    )
    def test_pinned_hosts_refuses_what_it_cannot_pin(self, pins: Any) -> None:
        from agent_airlock.pinned_dns import PinningError

        with pytest.raises(PinningError), pinned_hosts(pins):
            pass

    def test_ip_literal_and_bracketed_hosts_still_pin(self) -> None:
        assert GuardResult(allowed=True, pins={"2606:2800::1": ["2606:2800::1"]}).pins
        assert GuardResult(allowed=True, pins={"[2606:2800::1]": ["2606:2800::1"]}).pins
        assert GuardResult(allowed=True, pins={"fe80::1%en0": []}).pins == (("fe80::1%en0", ()),)
