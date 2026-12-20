"""1.2.0: SafeURL and EndpointPolicy deny lists read a host the way a client connects to it.

Measured at ce71675 (1.1.0 plus examples; pip install -e, Python 3.13, 2026-12-15 03:10-03:15
UTC). ``SafeURLValidator()`` refused ``https://127.0.0.1/``, ``https://localhost/``,
``https://metadata.google.internal/`` and ``https://[::ffff:10.0.0.1]/``, and allowed:

- ``https://2130706433/``, ``https://127.1/``, ``https://0x7f.1/``, ``https://0177.0.0.1/``,
  ``https://0x7f000001/``, ``https://10.1/``, ``https://167772161/`` and ``https://0/``.
  ``socket.getaddrinfo`` maps the first five to 127.0.0.1, ``10.1`` and ``167772161`` to
  10.0.0.1 and ``0`` to 0.0.0.0. Only the metadata check decoded these forms
  (``metadata_ip_candidates``); the private check read a canonical literal alone.
- ``https://localhost./``, ``https://ｌｏｃａｌｈｏｓｔ/``, ``https://metadata.google.internal./``,
  ``https://ｍｅｔａｄａｔａ.google.internal/`` and ``https://ｍｅｔａｄａｔａ。google。internal/``.
  The ``idna`` codec maps the fullwidth names to ``localhost`` and
  ``metadata.google.internal``.

``SafeURLValidator(extra_blocked_hosts=["internal.corp.example"])`` refused the name and
``Internal.Corp.Example`` and allowed ``internal.corp.example.``, ``ｉｎｔｅｒｎａｌ.corp.example``,
``internal。corp。example`` and ``x.internal.corp.example.``.
``EndpointPolicy(blocked_patterns=["evil.example.com"])`` with a stub resolver refused the
name and its trailing-dot form (V0.10.36) and allowed ``ｅｖｉｌ.example.com``,
``evil。example。com`` and ``https://ｍｅｔａｄａｔａ.google.internal/``.

The same class, block rules that match only a host's canonical spelling, is CVE-2026-151921
in BaaRai ARTEX (NVD, 2026-12-14): https://nvd.nist.gov/vuln/detail/CVE-2026-151921

Since 1.2.0 the deny checks read every spelling ``_url_host.host_spellings`` gives (lower
case, trailing dots dropped, NFKC and case folding, IDNA's dots, the characters IDNA maps to
nothing, the percent-decoded host), the private check decodes each as ``inet_aton`` does,
and ``*.localhost`` (RFC 6761) is localhost. The review of the work order's list added the
soft hyphen, zero-width padding, percent-encoding and ``*.localhost`` rows. Allowlists still
match the host as written. No test here opens a socket or resolves a name.
"""

from __future__ import annotations

import time

import pytest

from agent_airlock._url_host import DOTS, host_spellings
from agent_airlock.mcp_spec.supply_chain import MCPBridgeSSRFBlocked, check_mcp_bridge_target
from agent_airlock.network import EndpointPolicy, NetworkBlockedError, validate_endpoint
from agent_airlock.safe_types import SafeURLValidationError, SafeURLValidator

PUBLIC = "93.184.216.34"


def _public(host: str) -> list[str]:
    """A resolver that answers a public address for every name."""
    return [PUBLIC]


def _refusal(validator: SafeURLValidator, url: str) -> str | None:
    try:
        validator(url)
    except SafeURLValidationError as exc:
        return exc.reason
    return None


def _endpoint_refusal(policy: EndpointPolicy, url: str) -> str | None:
    try:
        validate_endpoint(url, policy)
    except NetworkBlockedError as exc:
        return str(exc.details.get("reason"))
    return None


NUMERIC_PRIVATE = [
    "https://2130706433/",
    "https://127.1/",
    "https://0x7f.1/",
    "https://0177.0.0.1/",
    "https://0x7f000001/",
    "https://10.1/",
    "https://167772161/",
    "https://0/",
    "https://１２７.０.０.１/",
    "https://%31%32%37.0.0.1/",
]

LOCALHOST_SPELLINGS = [
    "https://localhost./",
    "https://LOCALHOST./",
    "https://ｌｏｃａｌｈｏｓｔ/",
    "https://local­host/",
    "https://local​host/",
    "https://%6c%6fcalhost/",
    "https://x.localhost/",
    "https://localhost。/",
]

METADATA_SPELLINGS = [
    "https://metadata.google.internal./",
    "https://ｍｅｔａｄａｔａ.google.internal/",
    "https://ｍｅｔａｄａｔａ。google。internal/",
    "https://metadata．google．internal/",
    "https://metadata｡google｡internal/",
    "https://metadata.aliyuncs.com./",
    "https://metadata./",
]


class TestSafeURLReadsEveryAddress:
    @pytest.mark.parametrize("url", NUMERIC_PRIVATE)
    def test_a_private_address_in_another_form_is_refused(self, url: str) -> None:
        assert _refusal(SafeURLValidator(), url) == "private_ip"

    @pytest.mark.parametrize(
        "url",
        ["https://example.com/", "https://8.8.8.8/", "https://134744072/", "https://1.1/"],
    )
    def test_a_public_address_in_any_form_still_passes(self, url: str) -> None:
        """``134744072`` is 8.8.8.8 and ``1.1`` is 1.0.0.1."""
        assert _refusal(SafeURLValidator(), url) is None

    def test_block_private_ips_false_still_admits_them(self) -> None:
        validator = SafeURLValidator(block_private_ips=False)
        assert _refusal(validator, "https://2130706433/") is None


class TestSafeURLReadsEveryName:
    @pytest.mark.parametrize("url", LOCALHOST_SPELLINGS)
    def test_localhost_in_any_spelling_is_refused(self, url: str) -> None:
        assert _refusal(SafeURLValidator(), url) == "localhost"

    @pytest.mark.parametrize("url", METADATA_SPELLINGS)
    def test_a_metadata_name_in_any_spelling_is_refused(self, url: str) -> None:
        assert _refusal(SafeURLValidator(), url) == "metadata_url"

    @pytest.mark.parametrize(
        "url",
        [
            "https://example.com/",
            "https://example.com./",
            "https://ｅｘａｍｐｌｅ.com/",
            "https://straße.de/",
            "https://localhost.example.com/",
            "https://notlocalhost/",
            "https://metadata-proxy.example.com/",
        ],
    )
    def test_other_names_still_pass(self, url: str) -> None:
        assert _refusal(SafeURLValidator(), url) is None

    def test_zero_width_padding_of_any_length_is_read(self) -> None:
        """No cap on the folding: Python's ``idna`` codec drops every zero-width character
        before it checks a label's length, so a cap would be a bypass one past it."""
        url = "https://local" + "​" * 5000 + "host/"
        assert _refusal(SafeURLValidator(), url) == "localhost"


class TestExtraBlockedHosts:
    @pytest.mark.parametrize(
        "url",
        [
            "https://internal.corp.example/",
            "https://Internal.Corp.Example/",
            "https://internal.corp.example./",
            "https://ｉｎｔｅｒｎａｌ.corp.example/",
            "https://internal。corp。example/",
            "https://x.internal.corp.example./",
        ],
    )
    def test_every_spelling_is_refused(self, url: str) -> None:
        validator = SafeURLValidator(extra_blocked_hosts=["internal.corp.example"])
        assert _refusal(validator, url) == "metadata_url"

    def test_an_entry_is_folded_the_same_way(self) -> None:
        validator = SafeURLValidator(extra_blocked_hosts=["Internal.Corp.Example."])
        assert _refusal(validator, "https://internal.corp.example/") == "metadata_url"

    def test_a_neighbour_still_passes(self) -> None:
        validator = SafeURLValidator(extra_blocked_hosts=["internal.corp.example"])
        assert _refusal(validator, "https://internal.corp.example.com/") is None


class TestAllowlistsMatchAsWritten:
    def test_safeurl_allowed_hosts(self) -> None:
        validator = SafeURLValidator(allowed_hosts=["api.company.com"])
        assert _refusal(validator, "https://api.company.com/") is None
        assert _refusal(validator, "https://api.company.com./") == "host_not_allowed"
        assert _refusal(validator, "https://ａｐｉ.company.com/") == "host_not_allowed"

    def test_endpoint_allowed_endpoints(self) -> None:
        policy = EndpointPolicy(allowed_endpoints=["api.company.com"], resolver=_public)
        assert _endpoint_refusal(policy, "https://api.company.com/") is None
        assert _endpoint_refusal(policy, "https://ａｐｉ.company.com/") == "not_in_allowlist"


class TestEndpointPolicy:
    @pytest.mark.parametrize(
        "url",
        [
            "https://evil.example.com/",
            "https://evil.example.com./",
            "https://ｅｖｉｌ.example.com/",
            "https://evil。example。com/",
            "https://e­vil.example.com/",
            "https://%65vil.example.com/",
        ],
    )
    def test_a_blocked_pattern_meets_every_spelling(self, url: str) -> None:
        policy = EndpointPolicy(blocked_patterns=["evil.example.com"], resolver=_public)
        assert _endpoint_refusal(policy, url) == "blocked_pattern"

    def test_a_pattern_is_folded_too(self) -> None:
        policy = EndpointPolicy(blocked_patterns=["*.Evil.Example."], resolver=_public)
        assert _endpoint_refusal(policy, "https://a.evil.example/") == "blocked_pattern"

    @pytest.mark.parametrize("url", METADATA_SPELLINGS)
    def test_a_metadata_name_in_any_spelling_is_refused(self, url: str) -> None:
        assert _endpoint_refusal(EndpointPolicy(resolver=_public), url) == "metadata_url"

    @pytest.mark.parametrize("url", ["https://ｌｏｃａｌｈｏｓｔ/", "https://x.localhost/"])
    def test_localhost_in_any_spelling_is_refused(self, url: str) -> None:
        assert _endpoint_refusal(EndpointPolicy(resolver=_public), url) == "localhost"

    @pytest.mark.parametrize("url", ["https://１２７.０.０.１/", "https://%31%30.1/"])
    def test_a_folded_private_address_is_refused(self, url: str) -> None:
        assert _endpoint_refusal(EndpointPolicy(resolver=_public), url) == "private_ip"

    def test_a_clean_host_still_passes(self) -> None:
        policy = EndpointPolicy(blocked_patterns=["evil.example.com"], resolver=_public)
        assert _endpoint_refusal(policy, "https://good.example.com/") is None
        assert _endpoint_refusal(policy, "https://ｇｏｏｄ.example.com/") is None


class TestTheBridgeMetadataNames:
    @pytest.mark.parametrize(
        "url",
        ["https://metadata.google.internal./", "https://ｍｅｔａｄａｔａ.google.internal/"],
    )
    def test_refused_before_any_lookup(self, url: str) -> None:
        with pytest.raises(MCPBridgeSSRFBlocked) as caught:
            check_mcp_bridge_target(url)
        assert "cloud metadata" in caught.value.reason


class TestHostSpellings:
    def test_the_spellings(self) -> None:
        assert host_spellings("localhost.") == {"localhost"}
        assert host_spellings("Example.COM") == {"example.com"}
        assert "localhost" in host_spellings("ｌｏｃａｌｈｏｓｔ")
        assert "localhost" in host_spellings("%6c%6fcalhost")
        assert "metadata.google.internal" in host_spellings("ｍｅｔａｄａｔａ｡google｡internal")
        # A host that folds to nothing keeps "" as its spelling, which the checks refuse.
        assert host_spellings(".") == {""}
        assert host_spellings("") == {""}

    def test_one_dots_table(self) -> None:
        """``shell_command_policy`` reads the same table (one source)."""
        from agent_airlock import shell_command_policy

        assert shell_command_policy._DOTS is DOTS

    @pytest.mark.timing
    def test_linear_time(self) -> None:
        """Best of three runs, at four times the input: linear is about 4x. Coverage slows
        both sizes alike."""

        def best(padding: int) -> float:
            host = "ｌｏｃａｌ" + "\u200b" * padding + "ｈｏｓｔ"
            runs = []
            for _ in range(3):
                start = time.perf_counter()
                assert "localhost" in host_spellings(host)
                runs.append(time.perf_counter() - start)
            return min(runs)

        small, large = best(100_000), best(400_000)
        assert large < 5.0
        assert large < max(small * 10, 0.5)


class TestTheFailOpenReview:
    """Round 1 of the fail-open review of this change (2026-12-15)."""

    UNREADABLE = ["http://a%00b/p", "https://%00:8443/", "http://127.0.0.1%00/p", "http://\ud800/p"]

    @pytest.mark.parametrize("url", [*UNREADABLE, "http://./", "http://../"])
    @pytest.mark.parametrize(
        "settings",
        [{}, {"block_metadata_urls": False, "block_private_ips": False}],
    )
    def test_safeurl_refuses_a_host_it_cannot_read(self, url: str, settings: dict) -> None:
        """``%00`` decoded to a NUL made ``inet_aton`` raise a plain ``ValueError`` out of
        the check; a lone surrogate raised ``UnicodeEncodeError``."""
        validator = SafeURLValidator(allowed_schemes=["http", "https"], **settings)
        assert _refusal(validator, url) == "unreadable_host"

    @pytest.mark.parametrize("url", [*UNREADABLE, "gopher://\ud800/p", "http://./"])
    @pytest.mark.parametrize(
        "settings",
        [{}, {"allow_private_ips": True, "allow_metadata_urls": True}],
    )
    def test_endpoint_policy_refuses_a_host_it_cannot_read(self, url: str, settings: dict) -> None:
        policy = EndpointPolicy(resolver=_public, **settings)
        assert _endpoint_refusal(policy, url) in ("unreadable_host", "scheme_not_allowed")

    def test_through_airlock_a_refusal_and_an_audit_record(self, tmp_path) -> None:
        import json

        from agent_airlock import Airlock, AirlockConfig

        log = tmp_path / "audit.json"
        config = AirlockConfig(
            audit_log_path=str(log),
            endpoint_policies={
                "fetch": EndpointPolicy(
                    resolve_hostnames=False, allowed_endpoints=["api.example.com"]
                )
            },
        )

        @Airlock(config=config)
        def fetch(url: str) -> str:
            return "ran"

        for url in ["http://a%00b/p", "http://\ud800/p", "gopher://\ud800/p"]:
            result = fetch(url=url)
            assert isinstance(result, dict) and result["success"] is False, url
            assert result["block_reason"] == "endpoint_blocked"
        records = [
            json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")
        ]
        assert [record["blocked"] for record in records] == [True, True, True]

    @pytest.mark.parametrize(
        "char",
        sorted(
            {chr(code) for code in __import__("stringprep").b1_set}
            | {"ㅤ", "ﾠ", "ᅟ", "ᅠ", "឴", "឵", "᠏", "\U000e0041"}
        ),
    )
    def test_every_character_idna_drops_is_dropped(self, char: str) -> None:
        """RFC 3454 table B.1 (U+1806 was missing) and the default-ignorable code points
        UTS #46 drops (the Hangul fillers)."""
        assert _refusal(SafeURLValidator(), f"https://local{char}host/") == "localhost"
        assert _refusal(SafeURLValidator(), f"https://127.0.0{char}.1/") == "private_ip"
        policy = EndpointPolicy(blocked_patterns=["evil.com"], resolver=_public)
        assert _endpoint_refusal(policy, f"https://evil{char}.com/") == "blocked_pattern"

    @pytest.mark.parametrize("url", ["https://0x/", "https://0x.0x.0x.0x/", "https://0X/"])
    def test_whatwg_reads_a_bare_0x_as_zero(self, url: str) -> None:
        """Node's ``fetch`` connects ``http://0x/`` to 0.0.0.0; ``inet_aton`` reads nothing."""
        assert _refusal(SafeURLValidator(), url) == "private_ip"
        assert _endpoint_refusal(EndpointPolicy(resolver=_public), url) == "private_ip"

    @pytest.mark.parametrize(
        ("entry", "url"),
        [("", "https://evil.org./p"), (".", "https://x.y../p"), ("..", "https://x.y.../p")],
    )
    def test_an_entry_that_folds_to_nothing_keeps_its_old_matches(
        self, entry: str, url: str
    ) -> None:
        """A release only adds refusals: the comparison as written stays."""
        validator = SafeURLValidator(extra_blocked_hosts=[entry])
        assert _refusal(validator, url) == "metadata_url"

    @pytest.mark.parametrize(
        ("pattern", "url"), [("*.", "https://evil.com./p"), ("*..", "https://x.y../p")]
    )
    def test_a_pattern_that_folds_to_nothing_keeps_its_old_matches(
        self, pattern: str, url: str
    ) -> None:
        policy = EndpointPolicy(blocked_patterns=[pattern], resolver=_public)
        assert _endpoint_refusal(policy, url) == "blocked_pattern"

    def test_a_resolver_that_cannot_encode_the_name_is_a_refusal(self) -> None:
        def raising(host: str) -> list[str]:
            raise UnicodeError("label too long")

        validator = SafeURLValidator(dns_rebinding_guard=True, resolver=raising)
        assert _refusal(validator, "https://example.com/") == "dns_rebinding"
        with pytest.raises(SafeURLValidationError) as caught:
            validator.resolve_and_pin("https://example.com/")
        assert caught.value.reason == "dns_rebinding"


class TestTheBypassReview:
    """Round 1 of the bypass review of this change (2026-12-15)."""

    @pytest.mark.parametrize(
        "url",
        [
            "https://0x.0x/",
            "https://127.0x/",
            "https://127.0.0.0x/",
            "https://127.0x.0x.1/",
            "https://0x7f.0x.0x.1/",
        ],
    )
    def test_whatwg_ipv4_forms_on_every_platform(self, url: str) -> None:
        """Node's ``fetch`` connects each to 127.0.0.x or 0.0.0.0; glibc's ``inet_aton``
        reads none of them and macOS's only some, so the WHATWG reading is the one that
        decides on both."""
        assert _refusal(SafeURLValidator(), url) == "private_ip"
        assert _endpoint_refusal(EndpointPolicy(resolver=_public), url) == "private_ip"

    @pytest.mark.parametrize("char", ["\ua7f1", "\u209d", "\u0378"])
    def test_a_code_point_this_python_does_not_assign_is_unreadable(self, char: str) -> None:
        """idna 3.20 maps U+A7F1 to ``s``; Unicode 16 (Python 3.14) does not assign it."""
        import unicodedata

        if unicodedata.category(char) != "Cn":
            pytest.skip(f"this interpreter's Unicode data assigns U+{ord(char):04X}")
        assert _refusal(SafeURLValidator(), f"https://localho{char}t/") == "unreadable_host"
        policy = EndpointPolicy(resolver=_public)
        assert _endpoint_refusal(policy, f"https://localho{char}t/") == "unreadable_host"

    @pytest.mark.parametrize(
        "url",
        [
            "https://1572395042/",
            "https://0x5db8d822/",
            "https://93.12113954/",
            "https://[::ffff:93.184.216.34]/",
        ],
    )
    def test_an_address_entry_meets_every_form_of_its_address(self, url: str) -> None:
        validator = SafeURLValidator(extra_blocked_hosts=["93.184.216.34"])
        assert _refusal(validator, url) == "metadata_url"
        policy = EndpointPolicy(blocked_patterns=["93.184.216.34"], resolver=_public)
        assert _endpoint_refusal(policy, url) == "blocked_pattern"

    def test_an_address_pattern_with_private_ips_allowed(self) -> None:
        policy = EndpointPolicy(
            allow_private_ips=True, blocked_patterns=["10.0.0.5"], resolver=_public
        )
        assert _endpoint_refusal(policy, "https://10.5/") == "blocked_pattern"
        assert _endpoint_refusal(policy, "https://10.6/") is None

    @pytest.mark.parametrize(
        "url", ["https://[fd00:ec2::254%25eth0]/", "https://[fd00:ec2::254%251]/"]
    )
    def test_a_zone_id_does_not_hide_the_metadata_address(self, url: str) -> None:
        assert _refusal(SafeURLValidator(block_private_ips=False), url) == "metadata_url"
        policy = EndpointPolicy(allow_private_ips=True, resolver=_public)
        assert _endpoint_refusal(policy, url) == "metadata_url"

    @pytest.mark.parametrize(
        ("entry", "url"),
        [
            ("bücher.example", "https://xn--bcher-kva.example/"),
            ("xn--bcher-kva.example", "https://bücher.example/"),
        ],
    )
    def test_an_idn_entry_meets_the_other_form(self, entry: str, url: str) -> None:
        assert _refusal(SafeURLValidator(extra_blocked_hosts=[entry]), url) == "metadata_url"
        policy = EndpointPolicy(blocked_patterns=[entry], resolver=_public)
        assert _endpoint_refusal(policy, url) == "blocked_pattern"

    @pytest.mark.parametrize(
        "url", ["https://bücher.example/", "https://xn--bcher-kva.example/", "https://ü.de/"]
    )
    def test_an_idn_still_passes(self, url: str) -> None:
        assert _refusal(SafeURLValidator(), url) is None
        assert _endpoint_refusal(EndpointPolicy(resolver=_public), url) is None


class TestTheSecondRound:
    """Round 2 of both reviews of this change (2026-12-15)."""

    @pytest.mark.parametrize(
        "url", ["http://" + "1" * 4301 + "/p", "http://1.1.1." + "1" * 4400 + "/p"]
    )
    def test_a_long_decimal_part_never_raises(self, url: str) -> None:
        """``int()`` refuses a decimal string over 4,300 digits; eleven digits already
        pass 2**32, which WHATWG refuses, so the parser stops there."""
        validator = SafeURLValidator(allowed_schemes=["http", "https"])
        assert _refusal(validator, url) is None
        policy = EndpointPolicy(resolve_hostnames=False, allowed_endpoints=["api.example.com"])
        assert _endpoint_refusal(policy, url) == "not_in_allowlist"

    @pytest.mark.parametrize("url", ["http://%2e/", "http://%2e%2e/", "http://­/", "http://​​/"])
    def test_a_host_that_folds_to_nothing_is_unreadable(self, url: str) -> None:
        validator = SafeURLValidator(allowed_schemes=["http", "https"])
        assert _refusal(validator, url) == "unreadable_host"
        assert _endpoint_refusal(EndpointPolicy(resolver=_public), url) == "unreadable_host"

    @pytest.mark.parametrize(
        ("entry", "url"),
        [
            ("xn--fa-hia.de", "https://faß.de/"),
            ("faß.de", "https://xn--fa-hia.de/"),
            ("FAß.de", "https://xn--fa-hia.de/"),
            ("xn--nxasmm1c.example", "https://βόλος.example/"),
            ("βόλος.example", "https://xn--nxasmm1c.example/"),
            ("xn--1-zhc.example", "https://א1.example/"),
            ("א1.example", "https://xn--1-zhc.example/"),
        ],
    )
    def test_the_nontransitional_form_meets_its_entry(self, entry: str, url: str) -> None:
        """IDNA2003 (Python's codec) reads ß as ss and refuses a right-to-left label ending
        in a digit; browsers and UTS #46 clients connect to the label punycoded as written."""
        assert _refusal(SafeURLValidator(extra_blocked_hosts=[entry]), url) == "metadata_url"
        policy = EndpointPolicy(blocked_patterns=[entry], resolver=_public)
        assert _endpoint_refusal(policy, url) == "blocked_pattern"

    @pytest.mark.parametrize(
        "url", ["https://faß.de/", "https://xn--fa-hia.de/", "https://βόλος.example/"]
    )
    def test_those_names_still_pass_without_an_entry(self, url: str) -> None:
        assert _refusal(SafeURLValidator(), url) is None

    def test_an_a_label_is_read_as_written_whatever_it_decodes_to(self) -> None:
        """A client connects to the ASCII name as written, so a label that decodes to a code
        point this Python does not assign is not refused (it was, through the decoded form)."""
        label = "xn--" + "͸".encode("punycode").decode("ascii")
        assert _refusal(SafeURLValidator(), f"https://{label}.example/") is None
        assert (
            _endpoint_refusal(EndpointPolicy(resolver=_public), f"https://{label}.example/") is None
        )

    def test_the_bridge_refuses_a_host_it_cannot_read(self) -> None:
        """``SSRFEgressGuard`` raised ``UnicodeEncodeError`` on a lone surrogate (on main too)."""
        with pytest.raises(MCPBridgeSSRFBlocked):
            check_mcp_bridge_target("http://\ud800/p")


class TestTheThirdRound:
    """Round 3, the last, of the bypass review (2026-12-15): an IDN deny entry whose name
    mixes a deviation character (ß, final ς) with one UTS #46 maps past lower-casing."""

    @pytest.mark.parametrize(
        ("entry", "url"),
        [
            ("xn--mxaq1a.example", "https://ᾳς.example/"),
            ("ᾳς.example", "https://xn--mxaq1a.example/"),
            ("xn--uxast.gr", "https://ῳς.gr/"),
            ("ῳς.gr", "https://xn--uxast.gr/"),
            ("xn--a-qfa30t.example", "https://aͅß.example/"),
            ("aͅß.example", "https://xn--a-qfa30t.example/"),
        ],
    )
    def test_the_uts46_form_meets_its_entry(self, entry: str, url: str) -> None:
        """Node and ``idna.encode(uts46=True)`` give ``ᾳς.example`` as
        ``xn--mxaq1a.example`` (``αις``): ᾳ maps to αι, and ς stays."""
        assert _refusal(SafeURLValidator(extra_blocked_hosts=[entry]), url) == "metadata_url"
        policy = EndpointPolicy(blocked_patterns=[entry], resolver=_public)
        assert _endpoint_refusal(policy, url) == "blocked_pattern"

    @pytest.mark.parametrize(
        "url",
        ["https://ᾳς.example/", "https://münchen.de/", "https://日本語.jp/", "https://пример.рф/"],
    )
    def test_real_names_still_pass(self, url: str) -> None:
        assert _refusal(SafeURLValidator(), url) is None
        assert _endpoint_refusal(EndpointPolicy(resolver=_public), url) is None
