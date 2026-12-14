"""A full npm packument over 32 MiB (1.1.0).

The release-age lookup read at most 32 MiB of a registry answer. vite's full packument was
39,064,262 bytes on 2026-12-13 (GET https://registry.npmjs.org/vite), so every vite version
was an unknown publish time and the guard the preset builds refused ``npm install vite@...``
as ``DENY_RELEASE_AGE_UNKNOWN``. That included 8.3.7, a fixed release for CVE-2026-140097,
which CISA added to its Known Exploited Vulnerabilities catalog on 2026-12-11.

https://nvd.nist.gov/vuln/detail/CVE-2026-140097

The lookup now reads up to 128 MiB, and an answer over that is refused with its size in the
reason. No test here touches the network: the registry and OSV answer from stubs, the bodies
are built in memory, and ``urllib.request.urlopen`` raises if anything reaches it.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from agent_airlock.mcp_spec import malware_lookup, release_age
from agent_airlock.mcp_spec.oidc_publish_window_guard import (
    OIDCPublishWindowGuard,
    OIDCPublishWindowVerdict,
)
from agent_airlock.mcp_spec.release_age import (
    DOCUMENT_TOO_LARGE,
    ReleaseTimeUnavailableError,
    registry_release_time_lookup,
)

V = OIDCPublishWindowVerdict
MIB = 1024 * 1024
LIMIT = 128 * MIB
CLOCK = datetime(2026, 12, 13, 3, 16, tzinfo=UTC)
VITE_URL = "https://registry.npmjs.org/vite"

#: What npm listed for these versions on 2026-12-13 (GET https://registry.npmjs.org/vite,
#: 39,064,262 bytes): each one's publish time and the manifest tables the guard reads.
TIMES = {"8.3.7": "2026-11-09T10:25:29.212Z", "8.4.2": "2026-12-08T08:02:45.290Z"}
_PEERS = {
    "tsx": "^4.8.1",
    "jiti": ">=1.21.0",
    "less": "^4.0.0",
    "sass": "^1.70.0",
    "yaml": "^2.4.2",
    "stylus": ">=0.54.8",
    "terser": "^5.16.0",
    "esbuild": "^0.27.0 || ^0.28.0",
    "sugarss": "^5.0.0",
    "@types/node": "^20.19.0 || >=22.12.0",
    "sass-embedded": "^1.70.0",
}
MANIFESTS = {
    "8.3.7": {
        "dependencies": {
            "postcss": "^8.5.32",
            "rolldown": "~1.2.18",
            "picomatch": "^4.0.7",
            "tinyglobby": "^0.2.17",
            "lightningcss": "^1.33.0",
        },
        "optionalDependencies": {"fsevents": "~2.3.3"},
        "peerDependencies": {**_PEERS, "@vitejs/devtools": "^0.7.1 || ^0.8.0"},
    },
    "8.4.2": {
        "dependencies": {
            "postcss": "^8.5.34",
            "rolldown": "~1.4.0",
            "picomatch": "^4.0.7",
            "tinyglobby": "^0.2.17",
            "lightningcss": "^1.33.0",
        },
        "optionalDependencies": {
            "fsevents": "~2.3.3",
            "napi-windows-process-start-time": "^0.1.0",
        },
        "peerDependencies": {**_PEERS, "@vitejs/devtools": "^0.7.1 || ^0.8.0 || ^0.9.0"},
    },
}


def _packument(size: int) -> bytes:
    """A vite packument of at least ``size`` bytes: the versions above, each with its
    manifest, and a ``readme`` padded to the size, as npm's full document carries one."""
    document: dict[str, Any] = {
        "name": "vite",
        "dist-tags": {"latest": "8.4.2"},
        "time": {"created": "2020-04-21T05:05:15.476Z", **TIMES},
        "versions": {
            version: {"name": "vite", "version": version, **tables}
            for version, tables in MANIFESTS.items()
        },
        "readme": "",
    }
    shell = len(json.dumps(document).encode())
    document["readme"] = "v" * max(0, size - shell)
    body = json.dumps(document).encode()
    assert len(body) >= size
    return body


class _Registry:
    """npm answering one body for vite; records every URL asked."""

    def __init__(self, body: bytes) -> None:
        self.body = body
        self.asked: list[str] = []

    def __call__(self, url: str, timeout: float) -> bytes:
        self.asked.append(url)
        if url != VITE_URL:
            raise LookupError(f"no registry answer recorded for {url}")
        return self.body


def _no_advisory(url: str, body: bytes, timeout: float) -> bytes:
    """OSV knowing of no malware and no advisory for any version."""
    assert url == malware_lookup.OSV_QUERY_URL
    return b"{}"


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Nothing in this module may open a connection."""

    def refuse(*args: object, **kwargs: object) -> object:
        raise AssertionError("a test in this module reached urllib.request.urlopen")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    yield


@pytest.fixture
def preset_guard(monkeypatch: pytest.MonkeyPatch) -> Callable[[bytes], OIDCPublishWindowGuard]:
    """The guard ``npm_oidc_publish_window_guard_defaults(installs_from="npm")`` builds, its
    own registry and OSV lookups built as the preset builds them, answering from stubs."""
    real_registry = release_age.registry_release_time_lookup
    real_osv = malware_lookup.osv_malware_lookup

    def build(body: bytes) -> OIDCPublishWindowGuard:
        from agent_airlock.policy_presets import (
            _OIDC_GUARD_ARGS,
            npm_oidc_publish_window_guard_defaults,
        )

        registry = _Registry(body)
        monkeypatch.setattr(
            release_age,
            "registry_release_time_lookup",
            lambda **kwargs: real_registry(**{**kwargs, "opener": registry}),
        )
        monkeypatch.setattr(
            malware_lookup,
            "osv_malware_lookup",
            lambda **kwargs: real_osv(**{**kwargs, "opener": _no_advisory}),
        )
        config = npm_oidc_publish_window_guard_defaults(installs_from="npm")
        assert isinstance(config["release_time_lookup"], release_age.RegistryLookup)
        return OIDCPublishWindowGuard(
            **{name: config[name] for name in _OIDC_GUARD_ARGS}, clock=lambda: CLOCK
        )

    return build


@pytest.fixture(scope="module")
def forty_mib() -> bytes:
    return _packument(40 * MIB)


class TestAPackumentOverThirtyTwoMib:
    def test_the_lookup_reads_its_publish_time(self, forty_mib: bytes) -> None:
        assert len(forty_mib) > 39_064_262 > 32 * MIB
        registry = _Registry(forty_mib)
        lookup = registry_release_time_lookup(opener=registry)
        assert lookup("npm", "vite", "8.3.7") == datetime(2026, 11, 9, 10, 25, 29, 212000, UTC)
        assert registry.asked == [VITE_URL]

    def test_the_preset_allows_the_fixed_release(
        self, preset_guard: Callable[[bytes], OIDCPublishWindowGuard], forty_mib: bytes
    ) -> None:
        guard = preset_guard(forty_mib)
        decision = guard.evaluate({"command": ["npm", "install", "vite@8.3.7"]})
        assert decision.allowed, decision.detail
        assert decision.verdict is V.ALLOW
        assert not any("could not be read" in note for note in decision.notes)

    def test_the_preset_still_refuses_a_version_under_seven_days_old(
        self, preset_guard: Callable[[bytes], OIDCPublishWindowGuard], forty_mib: bytes
    ) -> None:
        # vite's latest, 8.4.2, was under five days old at the clock: the age check reads it.
        decision = preset_guard(forty_mib).evaluate({"command": ["npm", "install", "vite"]})
        assert decision.verdict is V.DENY_RELEASE_TOO_NEW
        assert "vite" in decision.detail


class TestAnAnswerOverTheLimit:
    def test_the_lookup_raises_naming_the_limit(self) -> None:
        lookup = registry_release_time_lookup(opener=_Registry(b" " * (LIMIT + 1)))
        with pytest.raises(ReleaseTimeUnavailableError) as caught:
            lookup("npm", "vite", "8.3.7")
        assert caught.value.reason == "registry document over 134217728 bytes"
        assert caught.value.reason == DOCUMENT_TOO_LARGE
        assert "134217728" in str(caught.value)

    def test_a_body_at_the_limit_is_read(self) -> None:
        body = _packument(0)
        body += b" " * (LIMIT - len(body))  # JSON allows trailing whitespace
        assert len(body) == LIMIT
        lookup = registry_release_time_lookup(opener=_Registry(body))
        assert lookup("npm", "vite", "8.3.7") is not None

    def test_the_refusal_and_the_note_say_why(
        self, preset_guard: Callable[[bytes], OIDCPublishWindowGuard]
    ) -> None:
        guard = preset_guard(b" " * (LIMIT + 1))
        decision = guard.evaluate({"command": ["npm", "install", "vite@8.3.7"]})
        assert decision.verdict is V.DENY_RELEASE_AGE_UNKNOWN
        assert (
            "its publish time could not be read from the npm registry "
            "(registry document over 134217728 bytes)"
        ) in decision.detail
        assert decision.notes == (
            "dependency check unavailable for vite@8.3.7: the registry's answer could not be "
            "read (registry document over 134217728 bytes)",
        )

    def test_the_stock_opener_reads_one_byte_past_the_limit_at_most(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[int] = []

        class _Response:
            def __enter__(self) -> _Response:
                return self

            def __exit__(self, *exc: object) -> None:
                return None

            def read(self, amount: int) -> bytes:
                asked.append(amount)
                return b"{}"

        monkeypatch.setattr(urllib.request, "urlopen", lambda request, timeout: _Response())
        assert release_age._default_opener(VITE_URL, 3.0) == b"{}"
        assert asked == [LIMIT + 1]


class TestTheReasonShown:
    """A lookup's reason reaches the refusal, its notes and the log only in plain words
    (the second fail-open review of 1.1.0): a custom lookup may put a URL there."""

    @staticmethod
    def _guard(reason: str) -> OIDCPublishWindowGuard:
        def lookup(kind: str, name: str, version: str | None) -> datetime:
            raise ReleaseTimeUnavailableError(kind, name, version, reason)

        return OIDCPublishWindowGuard(
            installs_from="npm",
            min_release_age=timedelta(days=7),
            release_time_lookup=lookup,
            clock=lambda: CLOCK,
        )

    def test_a_url_in_a_custom_reason_is_not_shown(self) -> None:
        secret = "GET https://ci:PLACEHOLDER_TOKEN@registry.internal/left-pad failed: 503"
        decision = self._guard(secret).evaluate({"package": "left-pad@1.3.0"})
        assert decision.verdict is V.DENY_RELEASE_AGE_UNKNOWN
        assert "PLACEHOLDER_TOKEN" not in decision.detail
        assert "(ReleaseTimeUnavailableError)" in decision.detail

    @pytest.mark.parametrize("reason", ["URLError", "TimeoutError", DOCUMENT_TOO_LARGE])
    def test_a_shipped_reason_or_class_name_is_shown(self, reason: str) -> None:
        decision = self._guard(reason).evaluate({"package": "left-pad@1.3.0"})
        assert f"({reason})" in decision.detail

    @pytest.mark.parametrize(
        "reason", ["down", "ghp_PLACEHOLDER0000000000000000000000000000", "token=PLACEHOLDER"]
    )
    def test_any_other_words_are_replaced_by_the_class_name(self, reason: str) -> None:
        decision = self._guard(reason).evaluate({"package": "left-pad@1.3.0"})
        assert reason not in decision.detail
        assert "(ReleaseTimeUnavailableError)" in decision.detail
