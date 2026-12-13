"""The install call refuses anthropic-utils 0.28.1 and 0.28.2 (1.1.0 docs claim).

MAL-2026-21797 (OSV, published 2026-12-12T22:37:21Z, source kam193): anthropic-utils 0.28.1
and 0.28.2 install a package directory named ``anthropic``, so ``import anthropic`` runs
their code. The startup check reads who owns those files (``shadowed_import``); the install
call refuses the two versions through the OSV malware lookup the preset builds. PyPI no
longer serves the project (404 on 2026-12-13). The bundled snapshot predates the record, so
these tests answer OSV from the query's recorded reply and never reach the network.

https://osv.dev/vulnerability/MAL-2026-21797
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest

from agent_airlock.mcp_spec import malware_advisory_feed
from agent_airlock.mcp_spec.malware_lookup import OSV_QUERY_URL, osv_malware_lookup
from agent_airlock.mcp_spec.oidc_publish_window_guard import (
    OIDCPublishWindowGuard,
    OIDCPublishWindowVerdict,
)
from agent_airlock.mcp_spec.release_age import registry_release_time_lookup

V = OIDCPublishWindowVerdict
CLOCK = datetime(2026, 12, 13, 17, 0, tzinfo=UTC)

#: api.osv.dev POST /v1/query for PyPI anthropic-utils, trimmed to the fields the lookup
#: reads (2026-12-13 16:58Z).
RECORD = {
    "id": "MAL-2026-21797",
    "summary": "Malicious code in anthropic-utils (PyPI)",
    "published": "2026-12-12T22:37:21Z",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "anthropic-utils"},
            "versions": ["0.28.1", "0.28.2"],
        }
    ],
}


def _osv(url: str, body: bytes, timeout: float) -> bytes:
    assert url == OSV_QUERY_URL
    query = json.loads(body)
    if (
        query["package"]["name"] == "anthropic-utils"
        and query["version"] in RECORD["affected"][0]["versions"]
    ):  # type: ignore[index]
        return json.dumps({"vulns": [RECORD]}).encode()
    return b"{}"


def _pypi(url: str, timeout: float) -> bytes:
    raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)  # type: ignore[arg-type]


SNAPSHOT = "malware_blast_2026_11_20.json"


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """No network, and the snapshot shipped when MAL-2026-21797 appeared, whatever ships
    later: the refusal tested is the OSV lookup's."""

    def refuse(*args: object, **kwargs: object) -> object:
        raise AssertionError("a test in this module reached urllib.request.urlopen")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(malware_advisory_feed, "_newest_snapshot_name", lambda root: SNAPSHOT)
    malware_advisory_feed.load_malware_blast_snapshot.cache_clear()
    yield
    malware_advisory_feed.load_malware_blast_snapshot.cache_clear()


def _guard() -> OIDCPublishWindowGuard:
    from agent_airlock.policy_presets import (
        _OIDC_GUARD_ARGS,
        npm_oidc_publish_window_guard_defaults,
    )

    config = npm_oidc_publish_window_guard_defaults(
        installs_from="pypi",
        release_time_lookup=registry_release_time_lookup(opener=_pypi),
        malware_lookup=osv_malware_lookup(opener=_osv),
    )
    return OIDCPublishWindowGuard(
        **{name: config[name] for name in _OIDC_GUARD_ARGS}, clock=lambda: CLOCK
    )


class TestTheInstallCall:
    def test_the_snapshot_does_not_list_it(self) -> None:
        snapshot = malware_advisory_feed.load_malware_blast_snapshot()
        assert not any(name == "anthropic-utils" for _, name, _ in snapshot.pairs)

    @pytest.mark.parametrize("version", ["0.28.1", "0.28.2"])
    def test_each_listed_version_is_refused(self, version: str) -> None:
        decision = _guard().evaluate({"command": ["pip", "install", f"anthropic-utils=={version}"]})
        assert decision.verdict is V.DENY_KNOWN_MALICIOUS_VERSION
        assert decision.detail == (
            f"anthropic-utils=={version} is listed as malware (MAL-2026-21797)"
        )

    def test_a_version_osv_does_not_list_is_not_refused_as_malware(self) -> None:
        decision = _guard().evaluate({"command": ["pip", "install", "anthropic-utils==0.28.0"]})
        assert decision.verdict is not V.DENY_KNOWN_MALICIOUS_VERSION

    def test_the_uvx_form_is_refused_too(self) -> None:
        decision = _guard().evaluate({"command": ["uvx", "anthropic-utils==0.28.2"]})
        assert decision.verdict is V.DENY_KNOWN_MALICIOUS_VERSION
