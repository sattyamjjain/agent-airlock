"""Property tests for ``ShellCommandPolicy.decide``: the shell command rules and, under
``allow=["curl *", "wget *"]``, the internal-URL check (``internal_urls="deny"``).

1. ``decide`` and ``evaluate`` return a decision for any value: any text (control
   characters, NUL, unicode, lone surrogates, shell syntax), argv lists, non-string and
   nested values, under an open policy, a curl-and-wget allow list and the shipped preset.
2. ``decide`` stays linear: n and 4n repetitions of the worst-looking shapes.
3. A value it cannot read (not a line, not an argv list of strings) is refused, and so is a
   URL whose host it cannot read (a curl glob, a backslash or control character in it).
4. Admit implies the reference agrees: a ``curl`` or ``wget`` of a URL the policy allows
   names no address the standard library reads as internal, and no loopback or metadata
   name (the reference is ``fuzz/_references.py``'s, IETF-reserved space
   included, since the shell check states it).
"""

from __future__ import annotations

import shlex
import unicodedata
from collections.abc import Callable
from urllib.parse import unquote

import pytest
from fuzz._references import reference_finding
from hypothesis import example, given, settings
from hypothesis import strategies as st

from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import ShellCommandDecision, ShellCommandPolicy
from tests.fuzz.test_pbt_url_guards import (
    JSONISH,
    NAMES,
    URLS,
    assert_linear,
    hosts,
    join_url,
    strict_log_sink,
    url_parts,
    with_spellings,
)

OPEN = ShellCommandPolicy(default="allow")
CURL = ShellCommandPolicy(allow=("curl *", "wget *"), default="deny")
PRESET = shell_command_defaults()["shell_policy"]
POLICIES = (OPEN, CURL, PRESET)
VERDICTS = frozenset({"allow", "ask", "deny"})


def decided(policy: ShellCommandPolicy, command: object) -> ShellCommandDecision:
    decision = policy.decide(command)
    assert isinstance(decision, ShellCommandDecision)
    assert decision.verdict in VERDICTS
    return decision


# ---- 1. nothing escapes ---------------------------------------------------------------- #

_SHELL = list("ab01 \t\n$(){}[]<>|&;'\"\\`=*?~#%@:/.-!^,")
_LEADS = st.sampled_from(
    ["", "curl ", "wget -q ", "bash -c '", "sh -c ", "X=", "echo $(", "env ", "curl -x ", "cat <"]
)
#: Shell-shaped text: a program then words of shell syntax, or any characters at all.
SHELL_TEXT = st.builds(
    lambda lead, body: lead + body,
    _LEADS,
    st.one_of(
        st.text(st.sampled_from(_SHELL), max_size=48),
        st.text(st.characters(exclude_categories=()), max_size=48),
    ),
)
ARGV = st.lists(st.one_of(SHELL_TEXT, URLS), min_size=1, max_size=6)


class TestNothingEscapes:
    @given(command=st.one_of(SHELL_TEXT, ARGV, URLS.map(lambda url: f"curl {url}")))
    def test_decide_answers_any_line_or_argv(self, command: str | list[str]) -> None:
        with strict_log_sink():
            for policy in POLICIES:
                decided(policy, command)

    @given(value=st.one_of(JSONISH, st.binary(max_size=40), st.sets(st.text(max_size=5))))
    def test_decide_answers_any_value(self, value: object) -> None:
        with strict_log_sink():
            for policy in POLICIES:
                decided(policy, value)

    @given(
        arguments=st.dictionaries(
            st.sampled_from(["command", "cmd", "args", "other"]),
            st.one_of(SHELL_TEXT, ARGV, JSONISH),
            max_size=3,
        )
    )
    def test_evaluate_answers_any_mapping(self, arguments: dict[str, object]) -> None:
        with strict_log_sink():
            for policy in POLICIES:
                decision = policy.evaluate(arguments)
                assert decision is None or decision.verdict in VERDICTS


# ---- 2. linear time -------------------------------------------------------------------- #

SHAPES: dict[str, Callable[[int], str]] = {
    "many-urls": lambda n: "curl " + " ".join(["http://example.com/"] * n),
    "many-bare-hosts": lambda n: "curl " + " ".join(["example.com:80"] * n),
    "scheme-separators": lambda n: "curl " + "a:/" * n,
    "long-host": lambda n: "curl http://" + "a." * n + "com/",
    "bare-dots": lambda n: "curl " + "1." * n,
    "headers": lambda n: "curl " + "-H x " * n + "http://example.com/",
    "percent-escapes": lambda n: "curl 'http://" + "%31" * n + "/'",
    "bare-percent-escapes": lambda n: "curl '" + "%31" * n + "/'",
    "userinfo": lambda n: "curl 'http://" + "a@" * n + "x/'",
    "equals": lambda n: "curl '" + "a=" * n + "'",
    "chain": lambda n: "; ".join(["curl http://example.com/"] * n),
    "pipe": lambda n: " | ".join(["curl http://example.com/"] * n),
    "proxy": lambda n: "curl -x " + "a:" * n + "1 http://example.com/",
    "brackets": lambda n: "curl 'http://" + "[" * n + "'",
    "ipv6-groups": lambda n: "curl 'http://[" + "1:" * n + "]/'",
    "dollars": lambda n: "curl http://$X" + "$X" * n,
    "assignments": lambda n: "".join(f"X{i}=http://example.com/; " for i in range(n)) + "curl $X0",
    "dev-tcp": lambda n: "cat < /dev/tcp/" + "a." * n + "/80",
    "one-slash": lambda n: "curl " + "http:/x " * n,
    "fullwidth-digits": lambda n: "curl http://" + "\uff11" * n + "/",
    "nested-substitution": lambda n: "curl " + "$(" * n + "x" + ")" * n,
    "quotes": lambda n: "curl " + "'a'\"b\"" * n,
    "glob-brackets": lambda n: "cat " + "[1]" * n,
    "glob-stars": lambda n: "cat " + "*/" * n,
}


class TestLinearTime:
    @pytest.mark.parametrize("shape", sorted(SHAPES))
    def test_worst_shapes_stay_linear(self, shape: str) -> None:
        assert_linear(CURL.decide, SHAPES[shape])

    @settings(max_examples=3)
    @given(unit=st.text(st.sampled_from(_SHELL), min_size=1, max_size=3))
    def test_a_drawn_unit_repeated_stays_linear(self, unit: str) -> None:
        assert_linear(CURL.decide, lambda n: "curl " + unit * n)


# ---- 3. unreadable input is refused ---------------------------------------------------- #

#: Values that are neither a line nor an argv list of strings.
UNREADABLE = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(),
    st.floats(),
    st.binary(max_size=8).map(bytearray),
    st.binary(max_size=8).map(lambda raw: memoryview(raw)),
    st.dictionaries(st.text(max_size=4), st.text(max_size=4), max_size=3),
    st.sets(st.text(max_size=4), max_size=3),
    st.just([]),
    st.lists(st.one_of(st.none(), st.integers(), st.lists(st.text(max_size=3))), min_size=1).map(
        lambda items: ["ls", *items]
    ),
    st.text(" \t\n", max_size=4),
)


class TestUnreadableInputIsRefused:
    @given(value=UNREADABLE)
    def test_a_value_that_is_not_a_line_or_argv_is_refused(self, value: object) -> None:
        assert decided(OPEN, value).verdict == "deny"

    def test_a_value_too_deep_or_holding_itself_is_refused(self) -> None:
        deep: object = "ls"
        for _ in range(5000):
            deep = [deep]
        itself: list[object] = ["ls"]
        itself.append(itself)
        assert decided(OPEN, deep).verdict == "deny"
        assert decided(OPEN, itself).verdict == "deny"

    @given(
        parts=url_parts(),
        char=st.sampled_from(["\\", "\x00", "{", "}", "@"]),
        at=st.integers(0, 40),
        program=st.sampled_from(["curl", "wget"]),
    )
    def test_a_host_it_cannot_read_is_not_allowed(
        self, parts: tuple[str, str, str, str, str], char: str, at: int, program: str
    ) -> None:
        self._assert_not_allowed(parts, char, at, program, inside=True)

    @given(
        parts=url_parts(),
        char=st.sampled_from(["[", "]"]),
        at=st.integers(0, 40),
        program=st.sampled_from(["curl", "wget"]),
    )
    def test_a_bracket_anywhere_in_the_host_is_not_allowed(
        self, parts: tuple[str, str, str, str, str], char: str, at: int, program: str
    ) -> None:
        self._assert_not_allowed(parts, char, at, program, inside=False)

    @given(
        parts=url_parts(),
        char=st.sampled_from(["\t", "\n", "\r"]),
        at=st.integers(0, 40),
        program=st.sampled_from(["curl", "wget"]),
    )
    @example(parts=("http", "", "0100.100.100.0xc8", "", "/"), char="\t", at=6, program="curl")
    def test_a_tab_or_line_break_in_the_host_never_loosens_the_verdict(
        self, parts: tuple[str, str, str, str, str], char: str, at: int, program: str
    ) -> None:
        """WHATWG parsers and Python's ``urlsplit`` remove a tab, CR or LF before they read
        a URL, and curl refuses one outright, so the policy reads the host without it. The
        URL with it is never allowed where the URL without it is not, nor where the
        reference reads either as internal. (``0100.100.100.0xc8`` is 64.100.100.200 to
        curl, ``inet_aton`` and macOS's resolver alike: a public address.)"""
        scheme, user, host, port, tail = parts
        cut = min(max(at, 0), len(host))
        url = join_url((scheme, user, host[:cut] + char + host[cut:], port, tail))
        plain = join_url(parts)
        for word in (f"{program} {shlex.quote(url)}", [program, url]):
            verdict = decided(CURL, word).verdict
            if verdict != "allow":
                continue
            without = decided(CURL, f"{program} {shlex.quote(plain)}").verdict
            assert without == "allow", url
            assert reference_finding(url) is None and reference_finding(plain) is None, url

    @staticmethod
    def _assert_not_allowed(
        parts: tuple[str, str, str, str, str], char: str, at: int, program: str, *, inside: bool
    ) -> None:
        """``char`` put into the host leaves a URL curl or wget may not be allowed to fetch:
        one with no readable host, or one the reference reads as internal. A backslash has a
        reading (a WHATWG parser takes it as ``/``), which the reference holds. ``inside``
        keeps ``char`` within an IPv6 literal's brackets; the other test puts it anywhere."""
        scheme, user, host, port, tail = parts
        low, high = (1, len(host) - 1) if inside and host.startswith("[") else (0, len(host))
        cut = min(max(at, low), high)
        url = join_url((scheme, user, host[:cut] + char + host[cut:], port, tail))
        if reference_finding(url) is not None or char in "{}[]\x00":
            assert decided(CURL, f"{program} {shlex.quote(url)}").verdict != "allow", url
            assert decided(CURL, [program, url]).verdict != "allow", url

    @given(inner=hosts(), outer=st.sampled_from(["example.com", "93.184.216.34"]))
    def test_a_curl_glob_holding_an_internal_host_is_not_allowed(
        self, inner: str, outer: str
    ) -> None:
        url = f"http://{{{inner},{outer}}}/"
        if reference_finding(f"http://{inner}/") is not None:
            assert decided(CURL, f"curl {shlex.quote(url)}").verdict != "allow", url


# ---- 4. admit implies the reference agrees --------------------------------------------- #


class TestAdmitImpliesTheReferenceAgrees:
    @with_spellings
    @given(url=URLS)
    def test_a_url_curl_or_wget_is_allowed_to_fetch(self, url: str) -> None:
        commands: tuple[str | list[str], ...] = (
            f"curl {shlex.quote(url)}",
            f"wget -q -O- {shlex.quote(url)}",
            f"curl -s {url}",
            ["curl", "-s", url],
        )
        for command in commands:
            # the word the program gets, once the shell has removed its quoting
            word = command[-1] if isinstance(command, list) else shlex.split(command)[-1]
            if decided(CURL, command).verdict == "allow":
                assert reference_finding(word) is None, command

    @given(
        parts=url_parts(),
        program=st.sampled_from(["curl", "wget", "curl -s"]),
        quoted=st.booleans(),
    )
    @example(parts=("http", "user@", "1", "", ""), program="curl", quoted=False)
    @example(parts=("http", "user@", "127.1", "", ""), program="curl", quoted=False)
    @example(parts=("http", "", "0%31", "", ""), program="curl", quoted=False)
    def test_a_bare_host_curl_or_wget_is_allowed_to_fetch(
        self, parts: tuple[str, str, str, str, str], program: str, quoted: bool
    ) -> None:
        target = join_url(parts).split("://", 1)[1]
        host = unicodedata.normalize("NFKC", unquote(target.rsplit("@", 1)[-1]))
        if host.isascii() and host.isdigit() and len(host) <= 8 and 0 < int(host) < 2**24:
            # A nonzero number under 2**24 in at most eight digits, with no port or path, is
            # not read as a host (``_host_shaped``), after a user name and in any spelling
            # too: ``curl user@1`` and ``curl 0%31`` are ``curl 1``, the address 0.0.0.1,
            # which nothing answers (deep profile, 2026-12-20).
            return
        command = f"{program} {shlex.quote(target) if quoted else target}"
        word = shlex.split(command)[-1]
        if decided(CURL, command).verdict == "allow":
            assert reference_finding(word, bare=True) is None, command

    @pytest.mark.parametrize("name", NAMES[:-2])
    def test_the_loopback_and_metadata_names_are_never_allowed(self, name: str) -> None:
        assert decided(CURL, f"curl http://{name}/").verdict != "allow"
        assert decided(CURL, ["wget", f"https://{name}:443/x"]).verdict != "allow"

    @pytest.mark.parametrize(
        "command",
        [
            "curl https://93.184.216.34/",
            "curl 'https://example.com/x?a=b'",
            "wget -q -O- https://example.com/",
        ],
    )
    def test_a_public_url_is_allowed(self, command: str) -> None:
        """The admit branch of the property above is reached."""
        assert decided(CURL, command).verdict == "allow"
