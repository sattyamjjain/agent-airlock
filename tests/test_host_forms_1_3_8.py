"""1.3.8: the host of a URL is read as the clients that connect to it read it.

``SSRFEgressGuard``, ``EndpointPolicy`` / ``validate_endpoint``, ``SafeURL`` and
``_url_host.http_host`` read a web scheme with no ``//`` before its host as a WHATWG parser
does, and refuse an authority parsers read differently: an IPv6 address without brackets,
text beside the brackets of one, or a port that is not a number. ``SSRFEgressGuard.check``
reads every value the core value gates read (sets, mapping keys, bytes, dataclasses) and
refuses input too deep or self-containing to read. A lone surrogate in a refused URL never
breaks the refusal's log line. The shell policy reads a bare host whose word holds ``=``,
each spelling ``host_spellings`` gives, a URL with its tabs and newlines dropped, and
refuses brackets that hold no one address.
"""

from __future__ import annotations

import collections
import dataclasses
import os
import subprocess
import sys
import textwrap
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock._url_host import UnreadableURL, http_host
from agent_airlock.guards import GuardBinding, GuardCall, URLValidatorAdapter
from agent_airlock.network import EndpointPolicy, NetworkBlockedError, validate_endpoint
from agent_airlock.policy_presets import shell_command_defaults, ssrf_egress_guard_defaults
from agent_airlock.safe_types import SafeURLValidationError, SafeURLValidator
from agent_airlock.shell_command_policy import ShellCommandPolicy
from agent_airlock.ssrf_egress_guard import SSRFEgressGuard, SSRFEgressVerdict


def _public(host: str) -> list[str]:
    """A resolver that answers every name with one public address."""
    return ["93.184.216.34"]


GUARD = SSRFEgressGuard(resolver=_public)
QUIET = AirlockConfig(enable_audit_log=False)
NETWORK = ("curl", "wget", "git", "python3", "grep", "sed", "socat", "nc")
ALLOWLIST = ShellCommandPolicy(allow=tuple(f"{p} *" for p in NETWORK), default="deny")
PRESET = shell_command_defaults()["shell_policy"]
METADATA = "http://169.254.169.254/latest/meta-data/"


@dataclasses.dataclass
class _Target:
    url: str


def _best(work: Callable[[], object]) -> float:
    times = []
    for _ in range(3):
        started = time.perf_counter()
        work()
        times.append(time.perf_counter() - started)
    return min(times)


class TestAWebSchemeWithoutSlashes:
    """``http:127.0.0.1/`` is ``http://127.0.0.1/`` to a WHATWG parser; ``urlsplit`` reads
    no host, and the SSRF guard read the scheme's name as the host."""

    @pytest.mark.parametrize(
        "url",
        [
            "http:127.0.0.1/",
            "http:/127.0.0.1/",
            "http:/\\127.0.0.1/",
            "https:169.254.169.254/latest/",
            "HTTP:127.0.0.1",
            "ws:127.0.0.1",
            "http:80",
        ],
    )
    def test_the_ssrf_guard_refuses_it(self, url: str) -> None:
        decision = GUARD.check_url(url)
        assert not decision.allowed
        assert decision.verdict is SSRFEgressVerdict.DENY_MALFORMED_AUTHORITY

    @pytest.mark.parametrize(
        "value",
        [
            "http:169.254.169.254/latest/",
            "https:/\\169.254.169.254/",
            "h\tttp://169.254.169.254/",
            "  HTTPS:169.254.169.254",
        ],
    )
    def test_the_argument_scan_reads_it_as_a_url(self, value: str) -> None:
        assert not GUARD.check({"u": value}).allowed

    def test_endpoint_policy_reads_it_under_any_argument_name(self) -> None:
        config = AirlockConfig(
            enable_audit_log=False,
            endpoint_policies={"note_tool": EndpointPolicy(resolver=_public)},
        )

        @Airlock(config=config)
        def note_tool(note: str) -> str:
            return "ran"

        assert note_tool(note="https://example.com/") == "ran"
        result = note_tool(note="http:169.254.169.254/latest/")
        assert isinstance(result, dict) and result["success"] is False

    def test_the_url_validator_adapter_reads_it(self) -> None:
        adapter = URLValidatorAdapter(SafeURLValidator())
        result = adapter.check_call(
            GuardCall(tool="fetch", arguments={"u": "http:169.254.169.254/"})
        )
        assert not result.allowed


class TestEveryValueIsRead:
    """The argument scan reads what ``_arg_walk`` reads, as the core value gates do."""

    @pytest.mark.parametrize(
        "value",
        [
            {METADATA},
            frozenset([METADATA]),
            {METADATA: "x"},
            METADATA.encode(),
            bytearray(METADATA.encode()),
            collections.deque([METADATA]),
            _Target(METADATA),
            {"k": METADATA}.values(),
            memoryview(METADATA.encode()),
            collections.UserString(METADATA),
            urlsplit(METADATA),
        ],
        ids=[
            "set",
            "frozenset",
            "key",
            "bytes",
            "bytearray",
            "deque",
            "dataclass",
            "values",
            "memoryview",
            "userstring",
            "url-object",
        ],
    )
    def test_a_url_inside_is_checked(self, value: Any) -> None:
        decision = GUARD.check({"u": value})
        assert not decision.allowed
        assert decision.verdict is SSRFEgressVerdict.DENY_METADATA

    def test_a_top_level_key_is_checked(self) -> None:
        assert not GUARD.check({METADATA: 1}).allowed

    def test_a_container_passed_alone_is_checked(self) -> None:
        assert not GUARD.check(collections.deque([METADATA])).allowed

    def test_input_too_deep_to_read_is_refused(self) -> None:
        deep: list[Any] = []
        level = deep
        for _ in range(5000):
            inner: list[Any] = []
            level.append(inner)
            level = inner
        decision = GUARD.check({"u": deep})
        assert not decision.allowed
        assert decision.verdict.value == "deny_uninspectable"

    def test_a_container_holding_itself_is_refused(self) -> None:
        looped: dict[str, Any] = {"a": "x"}
        looped["self"] = looped
        decision = GUARD.check({"u": looped})
        assert not decision.allowed
        assert decision.verdict.value == "deny_uninspectable"

    def test_the_refusal_quotes_no_value(self) -> None:
        deep: Any = ["secret-value"]
        for _ in range(40):
            deep = [deep, "secret-value"]
        decision = GUARD.check({"u": deep})
        assert decision.verdict.value == "deny_uninspectable"
        assert "secret-value" not in " ".join([*decision.explain, *decision.fix_hints])

    def test_a_set_argument_on_the_call_path(self) -> None:
        policy = ssrf_egress_guard_defaults().attach(SecurityPolicy(allowed_tools=["*"]))

        @Airlock(policy=policy, config=QUIET)
        def fetch(urls: set[str]) -> str:
            return "ran"

        result = fetch(urls={METADATA})
        assert isinstance(result, dict) and result["success"] is False


class TestALogLineHoldsALoneSurrogate:
    """A refusal's log line writes a lone surrogate as its escape on a strict stream."""

    @pytest.mark.parametrize(
        ("call", "expected"),
        [
            (
                "SSRFEgressGuard(resolver=lambda h: ['93.184.216.34'])"
                ".check_url('gopher://x/\\ud800').verdict.value",
                "deny_scheme",
            ),
            (
                # (1.3.8) a host that cannot be read is refused as that first, before the
                # scheme, so shadow mode cannot waive it
                "SSRFEgressGuard(resolver=lambda h: ['93.184.216.34'])"
                ".check_url('gopher://\\ud800/').verdict.value",
                "deny_malformed_authority",
            ),
            (
                "_refused(lambda: validate_endpoint('https://example.com/\\ud800', "
                "EndpointPolicy(allowed_url_prefixes=['https://example.com/a/'], "
                "resolver=lambda h: ['93.184.216.34'])))",
                "outside_url_prefix",
            ),
        ],
        ids=["scheme", "unreadable-host", "url-prefix"],
    )
    def test_the_refusal_is_returned(self, call: str, expected: str) -> None:
        script = textwrap.dedent(
            f"""
            from agent_airlock.network import (
                EndpointPolicy, NetworkBlockedError, validate_endpoint,
            )
            from agent_airlock.ssrf_egress_guard import SSRFEgressGuard

            def _refused(call):
                try:
                    call()
                except NetworkBlockedError as exc:
                    return exc.details["reason"]
                return "admitted"

            print("RESULT", {call})
            """
        )
        env = {**os.environ, "PYTHONIOENCODING": "utf-8:strict"}
        done = subprocess.run(  # nosec B603 - this interpreter, a fixed script
            [sys.executable, "-c", script],
            capture_output=True,
            env=env,
            timeout=60,
            check=False,
        )
        assert done.returncode == 0, done.stderr.decode("utf-8", "replace")[-600:]
        assert f"RESULT {expected}".encode() in done.stdout


_UNREADABLE_AUTHORITIES = [
    "http://fd00:ec2::254:80/latest/meta-data/",
    "https://fd00:ec2::254:443/latest/",
    "http://169.254.169.254[2606:4700::]/",
    "http://[2606:4700::]0/",
    "http://example.com:abc/",
]


class TestAnAuthorityParsersReadDifferently:
    """An IPv6 address without brackets is host ``fd00`` to ``urlsplit``; text beside the
    brackets is dropped by it and refused by WHATWG and curl; a port that is no number is
    read by none of them."""

    @pytest.mark.parametrize("url", _UNREADABLE_AUTHORITIES)
    def test_the_ssrf_guard_refuses_it(self, url: str) -> None:
        assert not GUARD.check_url(url).allowed
        assert (
            not SSRFEgressGuard(
                resolver=_public, allow_internal_hosts=["fd00", "example.com", "2606:4700::"]
            )
            .check_url(url)
            .allowed
        )

    @pytest.mark.parametrize("url", _UNREADABLE_AUTHORITIES)
    @pytest.mark.parametrize(
        "policy",
        [
            EndpointPolicy(resolve_hostnames=False),
            EndpointPolicy(resolver=_public),
            EndpointPolicy(
                allowed_endpoints=["fd00", "example.com", "2606:4700::", "169.254.169.254"],
                allow_private_ips=True,
                allow_metadata_urls=True,
                resolve_hostnames=False,
            ),
        ],
        ids=["no-lookup", "lookup", "allowlisted"],
    )
    def test_the_endpoint_policy_refuses_it(self, url: str, policy: EndpointPolicy) -> None:
        with pytest.raises(NetworkBlockedError) as refused:
            validate_endpoint(url, policy)
        assert refused.value.details["reason"] == "malformed_authority"

    @pytest.mark.parametrize("url", _UNREADABLE_AUTHORITIES)
    @pytest.mark.parametrize(
        "validator",
        [
            SafeURLValidator(allowed_schemes=["http", "https"]),
            SafeURLValidator(
                allowed_schemes=["http", "https"], dns_rebinding_guard=True, resolver=_public
            ),
            SafeURLValidator(
                allowed_schemes=["http", "https"],
                block_private_ips=False,
                block_metadata_urls=False,
                allowed_hosts=["fd00", "example.com", "2606:4700::"],
            ),
        ],
        ids=["default", "rebinding", "open"],
    )
    def test_safe_url_refuses_it(self, url: str, validator: SafeURLValidator) -> None:
        with pytest.raises(SafeURLValidationError):
            validator(url)

    _ANY_SCHEME = [
        "gopher://[2606:4700::]0/",
        "ftp://169.254.169.254[2606:4700::]/",
        "//169.254.169.254[2606:4700::]/",
        "wss://[::1]x/",
        "HTTP://[::1]x/",
        " https://169.254.169.254[2606:4700::]/",
        "gopher://fd00:ec2::254:80/",
        "ftp:169.254.169.254/",
    ]

    @pytest.mark.parametrize("url", _ANY_SCHEME)
    def test_the_authority_is_the_reason_whatever_the_scheme_or_python(self, url: str) -> None:
        """An authority parsers read differently is the reason before the scheme is: from
        Python 3.13 urlsplit raises on text beside the brackets, where 3.12 parsed it and
        refused the scheme first (1.3.8)."""
        with pytest.raises(NetworkBlockedError) as refused:
            validate_endpoint(url, EndpointPolicy(resolve_hostnames=False))
        assert refused.value.details["reason"] == "malformed_authority"
        with pytest.raises(SafeURLValidationError) as refused_url:
            SafeURLValidator(allowed_schemes=["http", "https"])(url)
        assert refused_url.value.reason == "malformed_authority"

    @pytest.mark.parametrize("url", [url for url in _ANY_SCHEME if not url.startswith("//")])
    def test_a_shadow_policy_still_refuses_it_through_a_url_guard(self, url: str) -> None:
        """A refused scheme is a reading shadow mode records and lets run; an authority no
        parser agrees on is not, so a scheme refusal must not stand in for it (1.3.8)."""
        guard = GuardBinding(
            guard=URLValidatorAdapter(SafeURLValidator(allowed_schemes=["http", "https"])),
            id="url",
        )

        @Airlock(
            policy=SecurityPolicy(allowed_tools=["*"], enforcement="shadow", guards=(guard,)),
            return_dict=True,
        )
        def fetch(url: str) -> str:
            return "ran"

        assert fetch(url=url)["success"] is False
        assert fetch(url="gopher://example.com/")["result"] == "ran"

    @pytest.mark.parametrize(
        "url",
        ["http://169.254.169.254[2606:4700::]/", "http://[2606:4700::]0/"],
    )
    def test_http_host_raises(self, url: str) -> None:
        with pytest.raises(UnreadableURL):
            http_host(url)

    @pytest.mark.parametrize(
        "url",
        [
            "https://example.com/",
            "https://example.com:443/a?b=c#d",
            "http://[2606:4700::1]:8080/",
            "http://[2606:4700::1]/",
            "https://user@example.com/",
            "ftp://example.com/",
            "file:///etc/hosts",
        ],
    )
    def test_a_well_formed_authority_has_no_problem(self, url: str) -> None:
        from agent_airlock._url_host import authority_problem

        assert authority_problem(url) is None

    def test_the_refusal_quotes_no_value(self) -> None:
        decision = GUARD.check_url("http://fd00:ec2::254:80/secret-path")
        assert not decision.allowed
        assert "secret-path" not in " ".join([*decision.explain, *decision.fix_hints])
        assert "fd00" not in " ".join(decision.fix_hints)

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "make",
        [
            lambda n: "http://" + "[" * n + "/",
            lambda n: "http://" + "a:" * n + "/",
            lambda n: "http://" + "@" * n + "x/",
            lambda n: "http:" + "/\\" * n + "x",
            lambda n: "http://" + "\t" * n + "x/",
        ],
        ids=["brackets", "colons", "at", "slashes", "tabs"],
    )
    def test_the_reading_is_linear(self, make: Callable[[int], str]) -> None:
        # four times the input in well under the sixteen times a quadratic reading takes:
        # a ratio, so a loaded host slows both runs alike
        small = _best(lambda: GUARD.check_url(make(10_000)))
        large = _best(lambda: GUARD.check_url(make(40_000)))
        assert large < 8.0 * small + 0.05, (small, large)


class TestTheShellPolicyReadsTheHost:
    @pytest.mark.parametrize(
        "line",
        [
            "curl '169.254.169.254/latest/meta-data/?a=b'",
            "curl 'user=x@169.254.169.254/latest/'",
            "socat - 'TCP:169.254.169.254:80,crlf=1'",
            "curl 'http://metadata.google.\tinternal/'",
            "curl 'http://[]169.254.169.254/'",
            "curl 'http://[2606:4700::]0/'",
        ],
    )
    def test_the_line_is_refused(self, line: str) -> None:
        for policy in (ALLOWLIST, PRESET):
            decision = policy.decide(line)
            assert decision.verdict == "deny", (line, decision)
            assert decision.rule.startswith("url")
            assert "169.254" not in decision.detail and "internal" not in decision.detail

    @pytest.mark.parametrize(
        "line",
        [
            "curl 'l%6fcalhost/x'",
            "curl 'LOCALHOST\u3002/x'",
            "curl 'http://l\tocalhost/'",
            "curl 'http://l\nocalhost/'",
            "curl 'http://l\rocalhost/'",
            "curl 'http://[]127.0.0.1/'",
            "git clone 'http://x[::1]/r'",
        ],
    )
    def test_a_loopback_spelling_is_refused(self, line: str) -> None:
        decision = ALLOWLIST.decide(line)
        assert decision.verdict == "deny", (line, decision)
        assert decision.rule.startswith("url")
        assert "ocalhost" not in decision.detail

    @pytest.mark.parametrize(
        "line",
        [
            "curl -d ip=10.0.0.5 https://api.example.com/x",
            "curl -d 'name=x&age=3' https://api.example.com/x",
            "curl -d '[]' https://api.example.com/x",
            "curl 'https://api.example.com/x?a=b'",
            "curl 'api.example.com/x?a=b'",
            "curl -o out.json 'https://api.example.com/x?a=b'",
            "socat - 'TCP:example.com:80,crlf=1'",
            "grep -E 'https?://(www[.])?github[.]com' f",
            "sed -E 's#https?://example[.]com#x#' f",
            "git commit -m 'see http://example.com\nnext'",
            "curl https://example.com:443/",
        ],
    )
    def test_ordinary_use_is_allowed(self, line: str) -> None:
        assert ALLOWLIST.decide(line).verdict == "allow", line

    @pytest.mark.parametrize("line", ["A=([0]=x [1]=y)", 'declare -A m=(["a"]=1 ["b"]=2)'])
    def test_array_assignments_stay_as_they_were(self, line: str) -> None:
        assert ShellCommandPolicy(default="allow").decide(line).verdict == "allow"

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "make",
        [
            lambda n: "curl 'http://" + "l\tocalhost/" * n + "'",
            lambda n: "curl " + " ".join("'a/b=c@d.e'" for _ in range(n)),
            lambda n: "socat - 'TCP:" + "a.b:1," * n + "x=1'",
            lambda n: "curl 'http://" + "[" * n + "'",
            lambda n: "curl 'http://x" + "[::1]" * n + "'",
            lambda n: "curl " + " ".join("l%6fcalhost%3a" for _ in range(n)),
        ],
        ids=["tabs", "equals", "socat", "brackets", "bracketed", "spellings"],
    )
    def test_the_reading_is_linear(self, make: Callable[[int], str]) -> None:
        small = _best(lambda: ALLOWLIST.decide(make(200)))
        large = _best(lambda: ALLOWLIST.decide(make(800)))
        assert large < 8.0 * small + 0.05, (small, large)
