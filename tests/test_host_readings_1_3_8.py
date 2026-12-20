"""1.3.8: host readings, and the order in which a refusal of an unreadable host is reported.

A bracket in a URL's user information, an empty authority a client reads a host after
(``gopher:///127.0.0.1/``) and a bracketed host followed by a control character are
malformed in both readings, Python's and WHATWG's. A host no check can read is reported
before any other refusal of the same value or of the call, by ``SafeURL``, the SSRF guard,
the URL adapter and the shell policy, since shadow mode waives every other refusal and
never this one. ``SafeURL``'s messages name the kind of problem, never the host. Checked
facts carry a host only as clients read it. Step 5 names the argument it could not read,
never a path inside another one. The shell policy reads curl's authority with a backslash
in it, xh's ``--resolve``, a unix socket and wgetrc's host settings.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock._arg_walk import argument_walks, iter_argument_values
from agent_airlock._url_host import UnreadableURL, authority_problem
from agent_airlock.guards import UNDECIDABLE_REASONS, GuardBinding, GuardCall, URLValidatorAdapter
from agent_airlock.network import EndpointPolicy, NetworkBlockedError, validate_endpoint
from agent_airlock.policy_engines import checked_facts
from agent_airlock.safe_types import SafeURLValidationError, SafeURLValidator
from agent_airlock.shell_command_policy import ShellCommandPolicy
from agent_airlock.ssrf_egress_guard import SSRFEgressGuard, SSRFEgressVerdict

QUIET = AirlockConfig(enable_audit_log=False)
SECRET = "TOKEN123"


def _public(host: str) -> list[str]:
    """A resolver that answers every name with one public address."""
    return ["93.184.216.34"]


def _ran(policy: SecurityPolicy, *args: str) -> bool:
    """Whether a tool of one or two string arguments ran under ``policy``."""
    if len(args) == 2:

        @Airlock(policy=policy, config=QUIET)
        def fetch2(a: str, b: str) -> str:
            return "ran"

        return fetch2(*args) == "ran"

    @Airlock(policy=policy, config=QUIET)
    def fetch(url: str) -> str:
        return "ran"

    return fetch(*args) == "ran"


def _guarded(guard: object, mode: Literal["enforce", "shadow"]) -> SecurityPolicy:
    return SecurityPolicy(
        allowed_tools=["*"], guards=(GuardBinding(guard, id="g"),), enforcement=mode
    )


class TestMalformedAuthorities:
    """Authorities whose host Python and a WHATWG client (or curl) read differently."""

    MALFORMED = (
        "http://[::1]@example.com/",
        "https://[::1]@169.254.169.254/",
        "https://[x]@[::1]/",
        "gopher://[::1]@x/",
        "http://[::1]\x00/",
        "http://[::1]\x01/",
        "http://[fe80::1%25en0]\x01",
        "gopher:///127.0.0.1/",
        "dict:///127.0.0.1:11211/",
    )
    READABLE = (
        "https://example.com/",
        "https://[::1]:443/",
        "https://user:pw@example.com/",
        "file:///etc/hosts",
        "git+file:///srv/repo",
        "gopher:///",
        "https://example.com/a\x00",
    )

    @pytest.mark.parametrize("url", MALFORMED)
    def test_the_authority_is_malformed(self, url: str) -> None:
        assert authority_problem(url) is not None

    @pytest.mark.parametrize("url", READABLE)
    def test_a_readable_authority_is_not(self, url: str) -> None:
        assert authority_problem(url) is None

    @pytest.mark.parametrize("url", MALFORMED)
    def test_every_url_check_refuses_it(self, url: str) -> None:
        with pytest.raises(SafeURLValidationError) as caught:
            SafeURLValidator(allowed_schemes=["http", "https", "gopher", "dict"])(url)
        assert caught.value.reason in UNDECIDABLE_REASONS
        decision = SSRFEgressGuard(resolver=_public).check_url(url)
        assert decision.verdict is SSRFEgressVerdict.DENY_MALFORMED_AUTHORITY
        with pytest.raises(NetworkBlockedError):
            validate_endpoint(url, EndpointPolicy(resolve_hostnames=False))


class TestUnreadableFirst:
    """A host no check can read is the reason, ahead of every refusal shadow mode waives."""

    @pytest.mark.parametrize(
        "args",
        [
            ("ftp://ex%00ample.com/",),
            ('https://ex%00ample.com/"',),
            ("https://ex%00ample.com/$(id)",),
            ("https://127.0.0.1/", "https://[::1]x/"),
            ("https://[::1]@169.254.169.254/",),
        ],
    )
    def test_safe_url_as_a_guard(self, args: tuple[str, ...]) -> None:
        guard = SafeURLValidator(allowed_schemes=["https"])
        assert not _ran(_guarded(guard, "shadow"), *args)
        assert not _ran(_guarded(guard, "enforce"), *args)

    def test_safe_url_before_its_allowlist(self) -> None:
        guard = SafeURLValidator(allowed_schemes=["https"], allowed_hosts=["example.com"])
        assert not _ran(_guarded(guard, "shadow"), "https://ex%00ample.com/")

    @pytest.mark.parametrize(
        "args",
        [
            ("gopher://l%00calhost/",),
            ("http://127.0.0.1/", "http://[::1]x/"),
            ("http://[::1]@169.254.169.254/",),
        ],
    )
    def test_ssrf_guard_as_a_guard(self, args: tuple[str, ...]) -> None:
        guard = SSRFEgressGuard(resolver=_public)
        assert not _ran(_guarded(guard, "shadow"), *args)
        assert not _ran(_guarded(guard, "enforce"), *args)

    def test_the_ssrf_guard_reports_it_from_any_value(self) -> None:
        guard = SSRFEgressGuard(resolver=_public)
        decision = guard.check({"a": "http://127.0.0.1/", "b": "http://[::1]x/"})
        assert decision.verdict is SSRFEgressVerdict.DENY_MALFORMED_AUTHORITY
        decision = guard.check_url("gopher://l%00calhost/")
        assert decision.verdict is SSRFEgressVerdict.DENY_MALFORMED_AUTHORITY

    def test_the_adapter_reports_it_from_any_value(self) -> None:
        adapter = URLValidatorAdapter(SafeURLValidator(allowed_schemes=["https"]))
        call = GuardCall(tool="t", arguments={"a": "https://127.0.0.1/", "b": "https://[::1]x/"})
        result = adapter.check_call(call)
        assert not result.allowed
        assert result.rule in UNDECIDABLE_REASONS

    def test_the_adapter_keeps_the_first_refusal_otherwise(self) -> None:
        adapter = URLValidatorAdapter(SafeURLValidator(allowed_schemes=["https"]))
        call = GuardCall(tool="t", arguments={"a": "https://127.0.0.1/", "b": "ftp://x.test/"})
        result = adapter.check_call(call)
        assert not result.allowed
        assert result.rule == "private_ip"

    @pytest.mark.parametrize(
        ("policy", "line"),
        [
            (ShellCommandPolicy(default="allow"), "curl http://127.0.0.1/ http://[::1]x/"),
            (
                ShellCommandPolicy(default="allow", deny=("rm *",)),
                "rm -f x; curl http://[::1]x/",
            ),
            (ShellCommandPolicy(default="allow"), "cat ~/.ssh/id_rsa; curl http://[::1]x/"),
            (ShellCommandPolicy(default="allow"), "echo hi > /etc/passwd; curl http://[::1]x/"),
        ],
    )
    def test_the_shell_policy(self, policy: ShellCommandPolicy, line: str) -> None:
        decision = policy.decide(line)
        assert decision.verdict == "deny"
        assert decision.rule == "url (unreadable host)"

        @Airlock(
            policy=SecurityPolicy(
                allowed_tools=["*"], shell_command_policy=policy, enforcement="shadow"
            ),
            config=QUIET,
        )
        def run_shell(command: str) -> str:
            return "ran"

        assert run_shell(line) != "ran"

    def test_the_shell_policy_keeps_its_verdict_otherwise(self) -> None:
        policy = ShellCommandPolicy(default="allow", deny=("rm *",))
        assert policy.decide("rm -f x; curl https://example.com/").rule != "url (unreadable host)"


class TestSafeURLMessages:
    """A refusal names the kind of problem, never the host the model wrote."""

    @pytest.mark.parametrize(
        ("validator", "url"),
        [
            (SafeURLValidator(allowed_hosts=["example.com"]), f"https://{SECRET}.test/"),
            (SafeURLValidator(), f"https://{SECRET}.localhost/"),
            (SafeURLValidator(), "https://127.0.0.1/" + SECRET),
            (SafeURLValidator(), "https://exa\u2100mple-" + SECRET + ".com/"),
        ],
    )
    def test_no_host_in_the_message(self, validator: SafeURLValidator, url: str) -> None:
        with pytest.raises(SafeURLValidationError) as caught:
            validator(url)
        assert SECRET.casefold() not in str(caught.value).casefold()
        assert "127.0.0.1" not in str(caught.value)

    def test_no_scheme_in_the_message(self) -> None:
        with pytest.raises(SafeURLValidationError) as caught:
            SafeURLValidator(allowed_schemes=["https"])(f"{SECRET.lower()}://example.com/")
        assert SECRET.lower() not in str(caught.value)

    @pytest.mark.parametrize(
        ("answer", "shown"),
        [("10.0.0.7", "10.0.0.7"), (f"fe80::1%{SECRET}", "fe80::1"), (SECRET, None)],
    )
    def test_the_answer_is_named_and_the_host_is_not(self, answer: str, shown: str | None) -> None:
        # the resolver's address is named, as GHSA-mrvx-jmjw-vggc's fixture pins; the host the
        # model wrote, an answer's zone and an answer that is no address are not
        validator = SafeURLValidator(dns_rebinding_guard=True, resolver=lambda host: [answer])
        with pytest.raises(SafeURLValidationError) as caught:
            validator(f"https://{SECRET}.example/")
        assert SECRET.casefold() not in str(caught.value).casefold()
        if shown is not None:
            assert f"internal IP {shown} (" in str(caught.value)


class TestCheckedFactHosts:
    """A host is a fact only as clients read it."""

    @pytest.mark.parametrize(
        "value",
        [
            "http://169.254.169.254%00/",
            "http://169.254.169.254\ud800/",
            "ws://169.254.169.254%00/",
            b"http://127.0.0.1\xff/",
            "http://127.0.0.1%2500/",
            "http://l%6fcalhost/",
            "http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54/",
            "http://127.0.0.1\u3002/",
            "http://local\u00adhost/",
            "https://b\u00fccher.de/",
            "http://2130706433/",
            "http://127.1/",
            "http://0x7f000001/",
            "http://[::ffff:7f00:1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[0:0:0:0:0:0:0:1]/",
            "http://[2002:7f00:1::]/",
        ],
    )
    def test_refused(self, value: object) -> None:
        with pytest.raises(UnreadableURL):
            checked_facts(GuardCall(tool="t", arguments={"url": value}))

    @pytest.mark.parametrize(
        ("url", "host"),
        [
            ("http://[::1]/", "::1"),
            ("https://Example.COM./x", "example.com"),
            ("https://example.com:8443/", "example.com"),
            ("http://10.0.0.1/", "10.0.0.1"),
            ("http://[2606:4700::1111]/", "2606:4700::1111"),
        ],
    )
    def test_read(self, url: str, host: str) -> None:
        assert checked_facts(GuardCall(tool="t", arguments={"url": url}))["hosts"] == [host]


class _Raising(Mapping[str, Any]):
    """A mapping that raises when walked."""

    def __getitem__(self, key: str) -> Any:
        raise KeyError(key)

    def __iter__(self) -> Any:
        raise RuntimeError("raised")

    def __len__(self) -> int:
        return 1


class TestStep5NamesTheArgument:
    """An argument step 5 could not read is named, never a path inside another argument."""

    def test_the_raising_argument(self) -> None:
        config = AirlockConfig(
            enable_audit_log=False, endpoint_policies={"fetch": EndpointPolicy()}
        )

        @Airlock(config=config)
        def fetch(a: Any, b: Any) -> str:
            return "ran"

        result = fetch(a={f"https://93.184.216.34/?token={SECRET}": "v"}, b=_Raising())
        assert isinstance(result, dict)
        text = repr(result)
        assert "'b'" in text
        assert SECRET not in text

    def test_argument_walks_matches_the_flat_walk(self) -> None:
        arguments = {"a": {"k": ["x", {"u": "https://example.com/"}]}, "b": ("y",)}
        walks = [(name, list(leaves)) for name, leaves in argument_walks(arguments)]
        assert [name for name, _ in walks] == ["a", "b"]
        flat = [item for _, leaves in walks for item in leaves]
        assert [v.path for v in flat] == [v.path for v in iter_argument_values(arguments)]


class TestShellHostReadings:
    """Hosts a client connects to that the shell policy did not read."""

    DENY = ShellCommandPolicy(default="allow", internal_urls="deny")

    @pytest.mark.parametrize(
        "line",
        [
            "curl 'http:u\\@127.0.0.1:18432/one?a=@x'",
            "curl 'http:\\\\u\\@127.0.0.1:18432/two#@example.com'",
            "curl 'http:u\\@169.254.169.254/latest/meta-data/?a=@x'",
            "curl -H x 'http:u\\@169.254.169.254/latest/?a=@x'",
            "curl 'http:u\\@[fd00:ec2::254]/latest/?a=@x'",
            "xh --resolve example.com:fd00:ec2::254 http://example.com/latest/meta-data/",
            "xh --resolve example.com:::1 http://example.com:18431/",
            "xh --resolve=example.com:::ffff:a9fe:a9fe http://example.com/",
            "http --resolve example.com:fd00:ec2::254 http://example.com/",
            "curl --unix-socket /var/run/docker.sock http://example.com/containers/json",
            "curl --abstract-unix-socket docker http://example.com/containers/json",
            "xh --unix-socket /var/run/docker.sock http://example.com/containers/json",
            "wget -e dns_servers=127.0.0.1 http://example.com/",
            "wget -e bind_address=127.0.0.1 http://example.com/",
            "wget -e DNS-Servers=169.254.169.254 http://example.com/",
        ],
    )
    def test_refused(self, line: str) -> None:
        assert self.DENY.decide(line).verdict == "deny"

    @pytest.mark.parametrize(
        "line",
        [
            "curl https://example.com/",
            "xh --resolve example.com:93.184.216.34 http://example.com/",
            "wget -e dns_servers=1.1.1.1 http://example.com/",
            "curl -d 'a=1' https://example.com/",
        ],
    )
    def test_public_hosts_stay_allowed(self, line: str) -> None:
        assert self.DENY.decide(line).verdict == "allow"
