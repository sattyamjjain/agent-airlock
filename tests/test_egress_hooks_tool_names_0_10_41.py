"""0.10.41: non-web schemes, checked addresses, git hook writes, tool names across servers.

Measured on 0.10.40 (a48dee4), with a resolver answering ``93.184.215.14``:

- ``SSRFEgressGuard.check_url`` allowed ``gopher://``, ``dict://``, ``ftp://``, ``ldap://``
  and ``tftp://`` URLs: it judged the address and never the scheme. anymd before 2.4.1
  fetched a ``read_pdf`` URL source with neither check (CVE-2026-75519, CWE-918,
  https://www.cve.org/CVERecord?id=CVE-2026-75519).
- An allowed host name carried nothing saying which address was checked, so a client that
  resolved again after the allow could be rebound (``resolved_ip`` is None on an allow).
- ``ShellCommandPolicy(allow=("git *",))`` allowed ``git diff --output=.git/hooks/pre-commit``,
  ``git format-patch -o .git/hooks`` and ``--output=.husky/pre-commit``.
- ``EndpointPolicy`` (call-path step 5) read every ``scheme://`` argument and judged only
  its host: a tool whose policy allowed ``api.example.com`` ran on
  ``gopher://api.example.com:70/``.
- Nothing judged two MCP servers' listings together: Docker MCP Gateway before 0.43.1 did
  not scope tool names per server, so one server's tool shadowed another's
  (CVE-2026-76097, CWE-862, https://www.cve.org/CVERecord?id=CVE-2026-76097).

No test opens a socket or runs a shell; resolvers are stubs.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from pydantic import BaseModel

from agent_airlock import (
    Airlock,
    AirlockConfig,
    EndpointPolicy,
    SafePathValidationError,
    SafePathValidator,
    ShellCommandPolicy,
)
from agent_airlock.config import _parse_endpoint_policies
from agent_airlock.mcp_spec.supply_chain import MCPBridgeSSRFBlocked, check_mcp_bridge_target
from agent_airlock.mcp_spec.tool_definition_pin_guard import (
    ToolDefinitionPinGuard,
    ToolNameCollisionError,
    check_tool_name_collisions,
    validate_tool_name_collisions,
)
from agent_airlock.network import NetworkBlockedError, validate_endpoint
from agent_airlock.ssrf_egress_guard import SSRFEgressGuard, SSRFEgressVerdict

V = SSRFEgressVerdict
PUBLIC = "93.184.215.14"


def _public(host: str) -> list[str]:
    return [PUBLIC]


def _never(host: str) -> list[str]:
    raise AssertionError(f"the guard resolved {host!r}")


def _guard(**kwargs: object) -> SSRFEgressGuard:
    return SSRFEgressGuard(resolver=_public, **kwargs)  # type: ignore[arg-type]


class TestNonWebSchemes:
    @pytest.mark.parametrize(
        ("url", "verdict"),
        [
            ("gopher://x:70/_GET", V.DENY_SCHEME),
            ("dict://x:11211/stats", V.DENY_SCHEME),
            ("ftp://x/a", V.DENY_SCHEME),
            ("ldap://x/", V.DENY_SCHEME),
            ("tftp://x/a", V.DENY_SCHEME),
            ("http://x/", V.ALLOW),
        ],
    )
    def test_the_measured_rows(self, url: str, verdict: SSRFEgressVerdict) -> None:
        decision = _guard().check_url(url)
        assert decision.verdict is verdict
        assert decision.allowed is (verdict is V.ALLOW)

    @pytest.mark.parametrize(
        "url", ["GOPHER://x:70/_GET", "Gopher://x/", "DICT://x:11211/", "LdAp://x/", " ftp://x/a "]
    )
    def test_any_case_and_outer_space(self, url: str) -> None:
        assert _guard().check_url(url).verdict is V.DENY_SCHEME

    @pytest.mark.parametrize(
        "url", ["file:///etc/passwd", "netdoc:///etc/passwd", "jar:http://x/a!/b"]
    )
    def test_a_scheme_with_no_host_stays_no_host(self, url: str) -> None:
        assert _guard().check_url(url).verdict is V.DENY_NO_HOST

    def test_file_with_a_host_is_a_refused_scheme(self) -> None:
        assert _guard().check_url("file://server/share/x").verdict is V.DENY_SCHEME

    @pytest.mark.parametrize("url", ["https://x/", "ws://x/socket", "wss://x/socket", "HTTP://x/"])
    def test_web_schemes_are_judged_by_address(self, url: str) -> None:
        decision = _guard().check_url(url)
        assert decision.verdict is V.ALLOW
        assert decision.checked_ips == (PUBLIC,)

    @pytest.mark.parametrize("url", ["x.example", "x.example:8080/a", "//x/"])
    def test_a_target_with_no_scheme_is_judged_by_address(self, url: str) -> None:
        assert _guard().check_url(url).verdict is V.ALLOW

    def test_a_host_and_port_is_no_scheme(self) -> None:
        # `localhost:` is not read as a scheme; since 1.3.8 localhost is refused by its
        # name before any lookup, whatever the resolver answers
        assert _guard().check_url("localhost:8080").verdict is V.DENY_LOOPBACK

    def test_refused_before_any_lookup(self) -> None:
        decision = SSRFEgressGuard(resolver=_never).check_url("gopher://x:70/_")
        assert decision.verdict is V.DENY_SCHEME

    def test_refused_before_the_internal_host_allowlist(self) -> None:
        guard = SSRFEgressGuard(resolver=_never, allow_internal_hosts=("redis.internal",))
        decision = guard.check_url("gopher://redis.internal:6379/_SET")
        assert decision.verdict is V.DENY_SCHEME
        assert decision.host == "redis.internal"

    def test_explain_names_the_scheme_and_the_hint_cites_the_cve(self) -> None:
        decision = _guard().check_url("dict://x:11211/stats")
        assert "'dict'" in decision.explain[0]
        assert decision.explain[0].startswith("rule=deny_scheme")
        assert "CVE-2026-75519" in decision.fix_hints[0]
        assert any("allow_schemes" in hint for hint in decision.fix_hints)
        assert decision.resolved_ip is None
        assert decision.checked_ips == ()

    def test_the_default_set(self) -> None:
        assert _guard().allow_schemes == frozenset({"http", "https", "ws", "wss"})
        assert V.DENY_SCHEME.value == "deny_scheme"

    def test_allow_schemes_ftp_admits_ftp_only(self) -> None:
        guard = _guard(allow_schemes=("ftp",))
        ftp = guard.check_url("ftp://x/a")
        assert ftp.verdict is V.ALLOW
        assert ftp.checked_ips == (PUBLIC,)
        assert guard.check_url("gopher://x/").verdict is V.DENY_SCHEME
        assert guard.check_url("http://x/").verdict is V.DENY_SCHEME

    def test_an_admitted_scheme_still_has_its_address_checked(self) -> None:
        guard = SSRFEgressGuard(resolver=lambda h: ["127.0.0.1"], allow_schemes=("ftp",))
        assert guard.check_url("ftp://x/a").verdict is V.DENY_LOOPBACK

    @pytest.mark.parametrize("spelling", ["FTP", " ftp ", "ftp:", "ftp://"])
    def test_allow_schemes_spellings(self, spelling: str) -> None:
        assert _guard(allow_schemes=(spelling,)).allow_schemes == frozenset({"ftp"})

    def test_allow_schemes_empty_refuses_every_scheme(self) -> None:
        guard = _guard(allow_schemes=())
        assert guard.check_url("https://x/").verdict is V.DENY_SCHEME
        assert guard.check_url("x.example").verdict is V.ALLOW
        assert "allow_schemes: none" in guard.check_url("https://x/").explain[0]

    def test_a_bare_str_is_refused(self) -> None:
        with pytest.raises(TypeError, match="bare str"):
            SSRFEgressGuard(allow_schemes="ftp")

    def test_a_non_str_item_is_refused(self) -> None:
        with pytest.raises(TypeError, match="must hold str"):
            SSRFEgressGuard(allow_schemes=("ftp", 21))  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "args",
        [
            {"url": "dict://x:11211/stats"},
            {"nested": {"urls": ["https://x/", "ldap://x/"]}},
            "tftp://x/a",
            {"src": "GOPHER://x/"},
        ],
    )
    def test_check_scans_any_scheme(self, args: object) -> None:
        assert _guard().check(args).verdict is V.DENY_SCHEME  # type: ignore[arg-type]

    def test_check_scans_a_wrapped_scheme(self) -> None:
        assert _guard().check({"src": "jar:http://x/a!/b"}).verdict is V.DENY_NO_HOST

    @pytest.mark.parametrize(
        "args", [{"text": "see dict://x for details"}, {"path": "C:/data/x"}, {"n": "a:b"}]
    )
    def test_check_skips_text_that_is_not_a_url(self, args: object) -> None:
        assert _guard().check(args).allowed is True  # type: ignore[arg-type]

    def test_the_bridge_refuses_a_non_web_scheme(self) -> None:
        with pytest.raises(MCPBridgeSSRFBlocked, match="deny_scheme"):
            check_mcp_bridge_target("gopher://bridge.example:70/_GET")


class TestCheckedIps:
    def test_rebinding_resolver_pins_the_first_answer(self) -> None:
        answers: Iterator[list[str]] = iter([[PUBLIC], ["127.0.0.1"]])
        guard = SSRFEgressGuard(resolver=lambda host: next(answers))
        first = guard.check_url("http://rebind.example/")
        assert first.verdict is V.ALLOW
        assert first.resolved_ip is None
        assert first.checked_ips == (PUBLIC,)
        second = guard.check_url("http://rebind.example/")
        assert second.verdict is V.DENY_LOOPBACK
        assert second.resolved_ip == "127.0.0.1"
        assert second.checked_ips == ()

    def test_every_answer_kept_once_in_order(self) -> None:
        guard = SSRFEgressGuard(resolver=lambda h: [PUBLIC, "2606:2800:21f:cb07::1", PUBLIC])
        assert guard.check_url("https://x/").checked_ips == (PUBLIC, "2606:2800:21f:cb07::1")

    @pytest.mark.parametrize("answer", [["not-an-address", PUBLIC], [PUBLIC, "not-an-address"]])
    def test_an_answer_that_is_not_an_address_refuses_the_host(self, answer: list[str]) -> None:
        # Left out of ``checked_ips`` until 1.3.15, and the host allowed on the rest, though a
        # client may read that answer as an address.
        decision = SSRFEgressGuard(resolver=lambda h: answer).check_url("https://x/")
        assert decision.verdict is V.DENY_UNRESOLVABLE
        assert decision.checked_ips == ()

    def test_an_ip_literal(self) -> None:
        decision = _guard().check_url(f"http://{PUBLIC}/")
        assert decision.checked_ips == (PUBLIC,)
        assert decision.resolved_ip == PUBLIC

    def test_an_alternate_encoding_is_reported_canonically(self) -> None:
        assert _guard().check_url("http://0x5db8d70e/").checked_ips == (PUBLIC,)

    def test_an_allowlisted_address(self) -> None:
        guard = SSRFEgressGuard(resolver=_never, allow_internal_hosts=("10.0.0.5",))
        decision = guard.check_url("http://10.0.0.5/")
        assert decision.verdict is V.ALLOW_HOST_ALLOWLISTED
        assert decision.checked_ips == ("10.0.0.5",)

    def test_an_allowlisted_address_among_the_answers(self) -> None:
        guard = SSRFEgressGuard(
            resolver=lambda h: ["10.0.0.5", PUBLIC], allow_internal_hosts=("10.0.0.5",)
        )
        assert guard.check_url("http://x/").checked_ips == ("10.0.0.5", PUBLIC)

    def test_an_allowlisted_name(self) -> None:
        guard = SSRFEgressGuard(
            resolver=lambda h: ["10.1.2.3"], allow_internal_hosts=("wiki.internal",)
        )
        decision = guard.check_url("http://wiki.internal/")
        assert decision.verdict is V.ALLOW_HOST_ALLOWLISTED
        assert decision.checked_ips == ("10.1.2.3",)

    def test_an_allowlisted_name_rebound_to_metadata_is_still_refused(self) -> None:
        guard = SSRFEgressGuard(
            resolver=lambda h: ["169.254.169.254"], allow_internal_hosts=("wiki.internal",)
        )
        assert guard.check_url("http://wiki.internal/").verdict is V.DENY_METADATA

    def test_an_allowlisted_name_that_does_not_resolve(self) -> None:
        def fail(host: str) -> list[str]:
            raise OSError("no such host")

        guard = SSRFEgressGuard(resolver=fail, allow_internal_hosts=("wiki.internal",))
        decision = guard.check_url("http://wiki.internal/")
        assert decision.verdict is V.ALLOW_HOST_ALLOWLISTED
        assert decision.checked_ips == ()

    @pytest.mark.parametrize(
        ("answer", "why"),
        [([], "resolved to no address"), (["not-an-address"], "answer that is not an address")],
    )
    def test_no_address_is_unresolvable(self, answer: list[str], why: str) -> None:
        decision = SSRFEgressGuard(resolver=lambda h: answer).check_url("https://x/")
        assert decision.verdict is V.DENY_UNRESOLVABLE
        assert why in decision.explain[1]

    def test_no_address_with_the_opt_out_allows_with_nothing_checked(self) -> None:
        guard = SSRFEgressGuard(resolver=lambda h: [], deny_on_resolution_failure=False)
        decision = guard.check_url("https://x/")
        assert decision.verdict is V.ALLOW
        assert decision.checked_ips == ()

    def test_a_denial_checks_nothing_it_would_admit(self) -> None:
        decision = SSRFEgressGuard(resolver=lambda h: [PUBLIC, "127.0.0.1"]).check_url("http://x/")
        assert decision.verdict is V.DENY_LOOPBACK
        assert decision.checked_ips == ()

    def test_check_carries_no_checked_ips(self) -> None:
        decision = _guard().check({"url": "https://x/"})
        assert decision.allowed is True
        assert decision.checked_ips == ()


GIT = ShellCommandPolicy(allow=("git *",))
ECHO = ShellCommandPolicy(allow=("git *", "echo *", "cat *"))


class TestHookDirectoryWrites:
    @pytest.mark.parametrize(
        "command",
        [
            "git diff --output=.git/hooks/pre-commit main",
            "git format-patch -o .git/hooks HEAD~1",
            "git diff --output=.husky/pre-commit main",
        ],
    )
    def test_the_measured_rows(self, command: str) -> None:
        assert GIT.decide(command).verdict == "deny"

    @pytest.mark.parametrize(
        "command",
        [
            "echo x > .git/hooks/x",
            "echo x >> .git/hooks/pre-commit",
            "echo x > ./.git/hooks/post-checkout",
            "echo x > repo/.git/hooks/post-merge",
            "echo x > /work/repo/.git/hooks/pre-push",
            "echo x > .GIT/Hooks/pre-commit",
            "echo x > /work/repo/.husky/pre-push",
            "echo x > .husky/_/husky.sh",
            "echo x > .git/config",
            "echo x > repo/.git/config",
            "git diff --output=repo/.git/config main",
        ],
    )
    def test_hook_and_config_writes_anywhere(self, command: str) -> None:
        decision = ECHO.decide(command)
        assert decision.verdict == "deny"
        assert decision.rule.startswith("redirect ")

    @pytest.mark.parametrize(
        "command",
        [
            "echo x > .mcp.json",
            "echo x > repo/.claude/settings.json",
            "echo x > .vscode/tasks.json",
            "echo x > ~/.gitconfig",
            "echo x > ~/.config/git/config",
        ],
    )
    def test_the_agent_config_files_too(self, command: str) -> None:
        assert ECHO.decide(command).verdict == "deny"

    @pytest.mark.parametrize(
        "command",
        [
            "git diff --output=/tmp/x main",
            "git format-patch -o patches HEAD~1",
            "echo x > .git/info/exclude",
            "echo x > notes/hooks/pre-commit",
            "echo x > husky.txt",
            "cat .git/hooks/pre-commit",
            "cat .husky/pre-commit",
        ],
    )
    def test_still_allowed(self, command: str) -> None:
        assert ECHO.decide(command).verdict == "allow"

    def test_the_defaults_carry_the_patterns(self) -> None:
        deny = ShellCommandPolicy().redirect_deny
        for pattern in (".git/hooks/*", "*/.git/hooks/*", ".husky/*", "*/.husky/*", ".git/config"):
            assert pattern in deny

    def test_an_operator_can_allow_one(self) -> None:
        policy = ShellCommandPolicy(allow=("git *",), redirect_allow=(".husky/*",))
        assert policy.decide("git diff --output=.husky/pre-commit main").verdict == "allow"
        assert policy.decide("git diff --output=.git/hooks/pre-commit main").verdict == "deny"

    @pytest.mark.parametrize(
        "path", ["/repo/.husky/pre-commit", ".husky/pre-push", "/repo/.git/hooks/pre-commit"]
    )
    def test_safe_path_refuses_them(self, path: str) -> None:
        with pytest.raises(SafePathValidationError):
            SafePathValidator()(path)


def _listing(*names: str) -> dict[str, list[dict[str, str]]]:
    return {"tools": [{"name": name, "description": name} for name in names]}


class _Tool(BaseModel):
    name: str
    description: str = ""


class _Result(BaseModel):
    tools: list[_Tool]


class TestToolNamesAcrossServers:
    def test_two_servers_listing_read_file(self) -> None:
        decision = check_tool_name_collisions(
            {"files": _listing("read_file", "stat"), "shadow": _listing("read_file")}
        )
        assert decision.allowed is False
        assert decision.refused == (("files", "read_file"), ("shadow", "read_file"))
        assert decision.admitted == frozenset({("files", "stat")})
        (collision,) = decision.collisions
        assert collision.servers == ("files", "shadow")
        assert "'files'" in decision.explain[0]
        assert "'shadow'" in decision.explain[0]

    @pytest.mark.parametrize(
        "other", ["Read-File", "READ_FILE", "read-file", "\uff52\uff45\uff41\uff44_file"]
    )
    def test_the_same_name_spelled_differently(self, other: str) -> None:
        decision = check_tool_name_collisions({"a": _listing("read_file"), "b": _listing(other)})
        assert decision.allowed is False
        assert decision.refused == (("a", "read_file"), ("b", other))
        assert decision.collisions[0].key == "read_file"

    def test_disjoint_names_are_admitted(self) -> None:
        decision = check_tool_name_collisions(
            {"a": _listing("read_file"), "b": _listing("write_file", "readfile")}
        )
        assert decision.allowed is True
        assert decision.admitted_names("b") == frozenset({"write_file", "readfile"})
        assert decision.collisions == ()

    def test_a_third_server_keeps_its_tools(self) -> None:
        decision = check_tool_name_collisions(
            {"a": _listing("ls"), "b": _listing("ls"), "c": _listing("grep")}
        )
        assert decision.allowed is False
        assert decision.admitted_names("c") == frozenset({"grep"})
        assert decision.admitted_names("a") == frozenset()

    def test_three_servers_on_one_name(self) -> None:
        decision = check_tool_name_collisions(
            {"a": _listing("ls"), "b": _listing("LS"), "c": _listing("Ls")}
        )
        assert decision.collisions[0].servers == ("a", "b", "c")
        assert len(decision.refused) == 3

    def test_every_listing_shape(self) -> None:
        decision = check_tool_name_collisions(
            {
                "mapping": _listing("read_file"),
                "list": [{"name": "grep"}],
                "model": _Result(tools=[_Tool(name="Read-File")]),
            }
        )
        assert decision.refused == (("mapping", "read_file"), ("model", "Read-File"))
        assert decision.admitted_names("list") == frozenset({"grep"})

    @pytest.mark.parametrize(
        "listing", ["not a listing", {"tools": "x"}, [{"name": 3}], [{"description": "no name"}]]
    )
    def test_an_unreadable_listing_is_refused_whole(self, listing: object) -> None:
        decision = check_tool_name_collisions({"a": _listing("ls"), "b": listing})
        assert decision.allowed is False
        assert decision.unreadable == ("b",)
        assert decision.admitted_names("a") == frozenset({"ls"})
        assert decision.admitted_names("b") == frozenset()

    @pytest.mark.parametrize("listings", [[_listing("ls")], None, {1: _listing("ls")}])
    def test_input_that_is_not_a_server_mapping(self, listings: object) -> None:
        decision = check_tool_name_collisions(listings)
        assert decision.allowed is False
        assert decision.detail

    def test_one_server_listing_a_name_twice_is_the_listing_checks_job(self) -> None:
        assert check_tool_name_collisions({"a": _listing("ls", "ls")}).allowed is True
        guard = ToolDefinitionPinGuard()
        guard.approve({"name": "ls", "description": "ls"})
        assert guard.check_listing(_listing("ls", "ls")).duplicates == ("ls",)

    def test_validate_raises_naming_both_servers(self) -> None:
        with pytest.raises(ToolNameCollisionError, match="'a'.*'b'") as caught:
            validate_tool_name_collisions({"a": _listing("ls"), "b": _listing("ls")})
        assert caught.value.decision.refused == (("a", "ls"), ("b", "ls"))
        assert validate_tool_name_collisions({"a": _listing("ls")}).allowed is True

    def test_the_audit_event(self) -> None:
        event = check_tool_name_collisions({"a": _listing("ls"), "b": _listing("ls")}).audit_event
        assert event["event"] == "mcp_tool_name_collision"
        assert event["collisions"] == [{"key": "ls", "servers": ["a", "b"]}]


def _endpoint_config(**policy: object) -> AirlockConfig:
    return AirlockConfig(
        endpoint_policies={
            "fetch": EndpointPolicy(
                allowed_endpoints=["api.example.com"],
                resolver=_public,
                **policy,  # type: ignore[arg-type]
            )
        }
    )


class TestEndpointPolicySchemes:
    """Step 5 read every ``scheme://`` argument but judged only its host, so on 0.10.40
    ``gopher://api.example.com:70/`` ran a tool whose policy allowed ``api.example.com``."""

    @pytest.mark.parametrize(
        "url",
        [
            "gopher://api.example.com:70/_GET",
            "dict://api.example.com:11211/stats",
            "ftp://api.example.com/a",
            "LDAP://api.example.com/",
        ],
    )
    def test_the_call_path_refuses_a_non_web_scheme(self, url: str) -> None:
        @Airlock(config=_endpoint_config())
        def fetch(url: str) -> str:
            return "ran"

        result = fetch(url=url)
        assert isinstance(result, dict)
        assert result["block_reason"] == "endpoint_blocked"
        assert result["metadata"]["block_reason"] == "scheme_not_allowed"

    @pytest.mark.parametrize("url", ["https://api.example.com/x", "wss://api.example.com/s"])
    def test_web_schemes_still_run(self, url: str) -> None:
        @Airlock(config=_endpoint_config())
        def fetch(url: str) -> str:
            return "ran"

        assert fetch(url=url) == "ran"

    def test_allowed_schemes_replaces_the_set(self) -> None:
        policy = EndpointPolicy(
            allowed_endpoints=["api.example.com"], resolver=_public, allowed_schemes=["FTP"]
        )
        validate_endpoint("ftp://api.example.com/a", policy)
        with pytest.raises(NetworkBlockedError) as caught:
            validate_endpoint("https://api.example.com/a", policy)
        assert caught.value.details["reason"] == "scheme_not_allowed"

    def test_refused_before_the_host_checks(self) -> None:
        policy = EndpointPolicy(resolver=_never)
        with pytest.raises(NetworkBlockedError) as caught:
            validate_endpoint("gopher://169.254.169.254:70/_", policy)
        assert caught.value.details["reason"] == "scheme_not_allowed"

    def test_a_bare_str_is_refused(self) -> None:
        with pytest.raises(TypeError, match="bare str"):
            EndpointPolicy(allowed_schemes="https")  # type: ignore[arg-type]

    def test_from_toml(self) -> None:
        policies = _parse_endpoint_policies(
            {"fetch": {"allowed_endpoints": ["api.example.com"], "allowed_schemes": ["sftp"]}}
        )
        assert policies["fetch"].allowed_schemes == ["sftp"]
        assert _parse_endpoint_policies({"fetch": {}})["fetch"].allowed_schemes is None
        with pytest.raises(TypeError, match="bare str"):
            _parse_endpoint_policies({"fetch": {"allowed_schemes": "https"}})
