"""Versions with a published advisory at the install call (0.19.3, CVE-2026-95858).

``@circleci/mcp-server-circleci`` 0.19.1 has GHSA-xv5j-cwgj-22r4 (CVE-2026-95858, CRITICAL:
the remote transport can run with ``REQUIRE_REQUEST_TOKEN=false``), fixed in 0.19.2. The
malware lookup asked OSV about that exact version and kept only the malware records, so
``npx -y @circleci/mcp-server-circleci@0.19.1`` was allowed with no note. The same answer now
feeds an advisory check: the preset notes the version, ``vulnerable_versions="deny"``
refuses it.

https://nvd.nist.gov/vuln/detail/CVE-2026-95858
https://osv.dev/vulnerability/GHSA-xv5j-cwgj-22r4

No test touches the network. OSV's answers come from ``tests/fixtures/osv/`` (recorded
2026-12-12, plus two hand-made ones) through a stub opener that raises on a query nobody
recorded, and the registry is a stub.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.guards import canonical_configuration
from agent_airlock.mcp_spec import malware_advisory_feed, malware_lookup, release_age
from agent_airlock.mcp_spec.malware_lookup import (
    Advisory,
    osv_advisory_lookup,
    osv_malware_lookup,
    shares_osv_answers,
)
from agent_airlock.mcp_spec.oidc_publish_window_guard import (
    OIDCPublishWindowGuard,
    OIDCPublishWindowVerdict,
)
from agent_airlock.mcp_spec.release_age import RegistryRelease

V = OIDCPublishWindowVerdict
OSV_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "osv"
CIRCLECI = "@circleci/mcp-server-circleci"


def _recorded(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((OSV_DIR / name).read_text(encoding="utf-8"))
    return loaded


#: ``ecosystem/name/version`` to OSV's answer.
ANSWERS: dict[str, Any] = {
    f"npm/{CIRCLECI}/0.19.0": _recorded("circleci_mcp_server_0_19_0_2026_12_12.json"),
    f"npm/{CIRCLECI}/0.19.1": _recorded("circleci_mcp_server_0_19_1_2026_12_12.json"),
    f"npm/{CIRCLECI}/0.19.2": _recorded("circleci_mcp_server_0_19_2_2026_12_12.json"),
    "PyPI/example-mcp-server/1.0.0": _recorded("hand_made_no_severity.json"),
    "npm/example-withdrawn-mcp/1.0.0": _recorded("hand_made_withdrawn.json"),
}


class _Osv:
    """OSV's recorded answers; records every request and raises on one nobody recorded."""

    def __init__(self, answers: dict[str, Any] | None = None) -> None:
        self.answers = ANSWERS if answers is None else answers
        self.asked: list[str] = []

    def __call__(self, url: str, body: bytes, timeout: float) -> bytes:
        assert url == malware_lookup.OSV_QUERY_URL
        query = json.loads(body)
        key = f"{query['package']['ecosystem']}/{query['package']['name']}/{query['version']}"
        self.asked.append(key)
        if key not in self.answers:
            raise LookupError(f"no OSV answer recorded for {key}")
        return json.dumps(self.answers[key]).encode()


class _Registry:
    """A stub release lookup: the npm registry installs 0.19.1 by default (published
    2026-07-29, so the age check passes)."""

    RELEASES = {
        ("npm", CIRCLECI): RegistryRelease("0.19.1", datetime(2026, 7, 29, 17, 46, tzinfo=UTC)),
    }

    def release(self, kind: str, name: str, version: str | None) -> RegistryRelease | None:
        found = self.RELEASES.get((kind, name))
        if found is None or version not in (None, found.version):
            return None
        return found

    def __call__(self, kind: str, name: str, version: str | None) -> datetime | None:
        found = self.release(kind, name, version)
        return None if found is None else found.published


@pytest.fixture(autouse=True)
def pinned_snapshot(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The 2026-11-20 malware snapshot, which lists none of these packages."""
    monkeypatch.setattr(
        malware_advisory_feed, "_newest_snapshot_name", lambda root: "malware_blast_2026_11_20.json"
    )
    malware_advisory_feed.load_malware_blast_snapshot.cache_clear()
    yield
    malware_advisory_feed.load_malware_blast_snapshot.cache_clear()


def _guard(
    mode: str = "warn", *, osv: _Osv | None = None, **settings: Any
) -> OIDCPublishWindowGuard:
    """A guard with the shared OSV lookups behind the recorded answers."""
    malware = osv_malware_lookup(opener=osv or _Osv())
    return OIDCPublishWindowGuard(
        installs_from="npm",
        malware_lookup=malware,
        advisory_lookup=osv_advisory_lookup(sharing=malware),
        vulnerable_versions=mode,  # type: ignore[arg-type]
        **settings,
    )


def _npx(version: str) -> dict[str, Any]:
    return {"command": ["npx", "-y", f"{CIRCLECI}@{version}"]}


XV5J = (
    f"{CIRCLECI}@0.19.1 has advisory GHSA-xv5j-cwgj-22r4 "
    "(CVE-2026-95858, CRITICAL, fixed in 0.19.2)"
)


class TestTheCircleCiVersion:
    """Case a: 0.19.1 under each mode."""

    def test_deny_refuses_it(self) -> None:
        decision = _guard("deny").evaluate(_npx("0.19.1"))
        assert not decision.allowed
        assert decision.verdict is V.DENY_KNOWN_VULNERABLE_VERSION
        assert decision.detail == XV5J
        assert "GHSA-xv5j-cwgj-22r4" in decision.detail
        assert "CRITICAL" in decision.detail and "fixed in 0.19.2" in decision.detail
        assert (decision.matched_ecosystem, decision.matched_package, decision.matched_version) == (
            "npm",
            CIRCLECI,
            "0.19.1",
        )

    def test_warn_allows_it_with_the_note(self) -> None:
        decision = _guard("warn").evaluate(_npx("0.19.1"))
        assert decision.allowed and decision.verdict is V.ALLOW
        assert decision.notes == (XV5J,)
        assert XV5J in decision.detail

    def test_off_asks_nothing(self) -> None:
        osv = _Osv()
        guard = OIDCPublishWindowGuard(
            installs_from="npm",
            malware_lookup=osv_malware_lookup(opener=osv),
            vulnerable_versions="off",
        )
        decision = guard.evaluate(_npx("0.19.1"))
        assert decision.allowed and decision.notes == ()
        assert osv.asked == [f"npm/{CIRCLECI}/0.19.1"]  # the malware check's request only

    def test_an_unpinned_spec_names_the_version_it_resolves_to(self) -> None:
        malware = osv_malware_lookup(opener=_Osv())
        guard = OIDCPublishWindowGuard(
            installs_from="npm",
            release_time_lookup=_Registry(),
            malware_lookup=malware,
            advisory_lookup=osv_advisory_lookup(sharing=malware),
            vulnerable_versions="deny",
        )
        decision = guard.evaluate({"command": ["npx", "-y", CIRCLECI]})
        assert decision.verdict is V.DENY_KNOWN_VULNERABLE_VERSION
        assert decision.detail.startswith(XV5J)
        assert "names no exact version and the registry installs 0.19.1" in decision.detail

    @pytest.mark.parametrize(
        "args",
        [
            {"package": f"{CIRCLECI}@0.19.1"},
            {"package": CIRCLECI, "version": "0.19.1"},
            {"command": f"npm install {CIRCLECI}@0.19.1"},
        ],
    )
    def test_every_spelling_of_the_install(self, args: dict[str, Any]) -> None:
        assert _guard("deny").evaluate(args).verdict is V.DENY_KNOWN_VULNERABLE_VERSION


class TestTheSeverityFloor:
    """Case b: 0.19.0 lists both records; a CRITICAL floor keeps only the CRITICAL one."""

    def test_both_records_are_listed(self) -> None:
        decision = _guard("warn").evaluate(_npx("0.19.0"))
        assert decision.notes == (
            f"{CIRCLECI}@0.19.0 has advisories GHSA-4pxc-9x5p-39fc (CVE-2026-95857, HIGH, "
            "fixed in 0.19.1), GHSA-xv5j-cwgj-22r4 (CVE-2026-95858, CRITICAL, fixed in 0.19.2)",
        )

    def test_a_critical_floor_keeps_only_the_critical_one(self) -> None:
        decision = _guard("deny", vulnerable_min_severity="CRITICAL").evaluate(_npx("0.19.0"))
        assert decision.verdict is V.DENY_KNOWN_VULNERABLE_VERSION
        assert "GHSA-xv5j-cwgj-22r4" in decision.detail
        assert "GHSA-4pxc-9x5p-39fc" not in decision.detail

    def test_records_below_the_floor_are_not_noted(self) -> None:
        osv = _Osv({f"npm/{CIRCLECI}/0.19.0": _only(ANSWERS[f"npm/{CIRCLECI}/0.19.0"], "HIGH")})
        decision = _guard("deny", osv=osv, vulnerable_min_severity="CRITICAL").evaluate(
            _npx("0.19.0")
        )
        assert decision.allowed and decision.notes == ()


def _only(answer: dict[str, Any], severity: str) -> dict[str, Any]:
    kept = [
        record for record in answer["vulns"] if record["database_specific"]["severity"] == severity
    ]
    return {"vulns": kept}


class TestAVersionWithNoRecords:
    """Case c."""

    @pytest.mark.parametrize("mode", ["warn", "deny"])
    def test_0_19_2_passes_with_no_note(self, mode: str) -> None:
        decision = _guard(mode).evaluate(_npx("0.19.2"))
        assert decision.allowed and decision.notes == ()
        assert decision.detail == "no blast-list pattern matched"


class TestMalwareStillWins:
    """Case d: a MAL record in the same answer is reported as malware, under deny too."""

    def test_a_mal_record_beside_the_ghsa(self) -> None:
        answer = json.loads(json.dumps(ANSWERS[f"npm/{CIRCLECI}/0.19.1"]))
        answer["vulns"].append({"id": "MAL-0000-0001", "summary": "hand-made malware record"})
        osv = _Osv({f"npm/{CIRCLECI}/0.19.1": answer})
        decision = _guard("deny", osv=osv).evaluate(_npx("0.19.1"))
        assert decision.verdict is V.DENY_KNOWN_MALICIOUS_VERSION
        assert "MAL-0000-0001" in decision.detail
        assert "GHSA-xv5j" not in decision.detail

    def test_a_malware_hit_in_a_later_spec_wins_over_an_earlier_advisory(self) -> None:
        answers = dict(ANSWERS)
        answers["npm/evil-mcp/1.0.0"] = {"vulns": [{"id": "MAL-0000-0002"}]}
        decision = _guard("deny", osv=_Osv(answers)).evaluate(
            {"command": f"npm install {CIRCLECI}@0.19.1 evil-mcp@1.0.0"}
        )
        assert decision.verdict is V.DENY_KNOWN_MALICIOUS_VERSION
        assert "MAL-0000-0002" in decision.detail


class TestRecordsThatNeverRefuse:
    """Case e: a record with no severity is noted; a withdrawn record is not read."""

    def test_no_severity_is_noted_and_admitted(self) -> None:
        malware = osv_malware_lookup(opener=_Osv())
        guard = OIDCPublishWindowGuard(
            installs_from="pypi",
            malware_lookup=malware,
            advisory_lookup=osv_advisory_lookup(sharing=malware),
            vulnerable_versions="deny",
            vulnerable_min_severity="LOW",
        )
        decision = guard.evaluate({"command": ["uvx", "example-mcp-server==1.0.0"]})
        assert decision.allowed
        assert decision.notes == (
            "example-mcp-server==1.0.0 has advisory PYSEC-0000-0001 (CVE-0000-0001, fixed in "
            "1.0.1), with no severity, so it does not count against the LOW floor",
        )

    def test_a_withdrawn_record_is_not_read(self) -> None:
        decision = _guard("deny", vulnerable_min_severity="LOW").evaluate(
            {"command": ["npx", "-y", "example-withdrawn-mcp@1.0.0"]}
        )
        assert decision.allowed and decision.notes == ()

    def test_a_lookup_that_cannot_answer_is_noted(self) -> None:
        def down(url: str, body: bytes, timeout: float) -> bytes:
            raise TimeoutError

        decision = _guard("deny", osv=down).evaluate(_npx("0.19.1"))  # type: ignore[arg-type]
        assert decision.allowed
        assert f"advisory lookup unavailable for {CIRCLECI}@0.19.1" in decision.notes

    @pytest.mark.parametrize("answer", [RuntimeError("down"), "GHSA-1", [("GHSA-1", "HIGH")], None])
    def test_an_advisory_lookup_of_another_shape_is_noted(self, answer: Any) -> None:
        def lookup(kind: str, name: str, version: str) -> Any:
            if isinstance(answer, Exception):
                raise answer
            return answer

        guard = OIDCPublishWindowGuard(
            installs_from="npm", advisory_lookup=lookup, vulnerable_versions="deny"
        )
        decision = guard.evaluate(_npx("0.19.1"))
        assert decision.allowed
        assert decision.notes == (f"advisory lookup unavailable for {CIRCLECI}@0.19.1",)


class TestVulnerableAllow:
    """Case f."""

    @pytest.mark.parametrize(
        "entry", [CIRCLECI, f"{CIRCLECI}@0.19.1", "@CircleCI/MCP-Server-CircleCI"]
    )
    def test_an_accepted_name_or_version_is_admitted(self, entry: str) -> None:
        decision = _guard("deny", vulnerable_allow=frozenset({entry})).evaluate(_npx("0.19.1"))
        assert decision.allowed and decision.notes == ()

    def test_another_version_is_not_accepted(self) -> None:
        guard = _guard("deny", vulnerable_allow=frozenset({f"{CIRCLECI}@0.19.0"}))
        assert guard.evaluate(_npx("0.19.1")).verdict is V.DENY_KNOWN_VULNERABLE_VERSION

    def test_a_pypi_pin(self) -> None:
        malware = osv_malware_lookup(opener=_Osv())
        guard = OIDCPublishWindowGuard(
            installs_from="pypi",
            malware_lookup=malware,
            advisory_lookup=osv_advisory_lookup(sharing=malware),
            vulnerable_versions="warn",
            vulnerable_allow=frozenset({"example_mcp_server==1.0.0"}),
        )
        assert guard.evaluate({"command": ["uvx", "example-mcp-server==1.0.0"]}).notes == ()


class TestOneRequestPerVersion:
    """Case g: the malware and the advisory check read one OSV answer."""

    def test_one_opener_call_per_version(self) -> None:
        osv = _Osv()
        guard = _guard("warn", osv=osv)
        for version in ("0.19.0", "0.19.1", "0.19.2"):
            guard.evaluate(_npx(version))
        assert osv.asked == [f"npm/{CIRCLECI}/{v}" for v in ("0.19.0", "0.19.1", "0.19.2")]
        for version in ("0.19.0", "0.19.1", "0.19.2"):
            guard.evaluate(_npx(version))
        assert len(osv.asked) == 3

    def test_both_lookups_answer_from_one_request(self) -> None:
        osv = _Osv()
        malware = osv_malware_lookup(opener=osv)
        advisories = osv_advisory_lookup(sharing=malware)
        assert advisories("npm", CIRCLECI, "0.19.1") == (
            Advisory("GHSA-xv5j-cwgj-22r4", ("CVE-2026-95858",), "CRITICAL", "0.19.2"),
        )
        assert malware("npm", CIRCLECI, "0.19.1") == ()
        assert osv.asked == [f"npm/{CIRCLECI}/0.19.1"]


class TestTheGuardsSettings:
    def test_a_guard_without_them_keeps_its_digest(self) -> None:
        bare = canonical_configuration(OIDCPublishWindowGuard(installs_from="npm"))
        again = canonical_configuration(
            OIDCPublishWindowGuard(
                installs_from="npm",
                vulnerable_versions="off",
                vulnerable_min_severity="HIGH",
                vulnerable_allow=frozenset(),
            )
        )
        assert bare == again

    def test_the_settings_move_the_digest(self) -> None:
        bare = canonical_configuration(OIDCPublishWindowGuard(installs_from="npm"))
        assert canonical_configuration(_guard("deny")) != bare

    @pytest.mark.parametrize(
        ("kwargs", "error"),
        [
            ({"advisory_lookup": "osv"}, TypeError),
            ({"vulnerable_versions": "block", "advisory_lookup": lambda *a: ()}, ValueError),
            ({"vulnerable_versions": True}, TypeError),
            ({"vulnerable_versions": "deny"}, ValueError),  # no lookup to ask
            ({"vulnerable_min_severity": "SEVERE"}, ValueError),
            ({"vulnerable_min_severity": 3}, TypeError),
            ({"vulnerable_allow": {"x"}}, TypeError),
            ({"vulnerable_allow": frozenset({3})}, TypeError),
        ],
    )
    def test_bad_settings_are_refused(self, kwargs: dict[str, Any], error: type) -> None:
        with pytest.raises(error):
            OIDCPublishWindowGuard(installs_from="npm", **kwargs)

    @pytest.mark.parametrize(
        "entry", ["==1.0", "  ", f"{CIRCLECI}@", "example-mcp-server==", f"{CIRCLECI}@  "]
    )
    def test_an_allow_entry_with_an_empty_name_or_version_is_refused(self, entry: str) -> None:
        # Review fix 4: "name@" and "name==" admitted every version of the package.
        with pytest.raises(ValueError, match="names"):
            _guard("deny", vulnerable_allow=frozenset({entry}))


class TestNoSettingIsASilentNoOp:
    """Review fix 1: an advisory lookup given alone turns the check on, as a malware lookup
    alone turns its own on, and a setting the check would never read is refused."""

    def test_a_lookup_alone_turns_the_check_on(self) -> None:
        malware = osv_malware_lookup(opener=_Osv())
        guard = OIDCPublishWindowGuard(
            installs_from="npm",
            malware_lookup=malware,
            advisory_lookup=osv_advisory_lookup(sharing=malware),
        )
        decision = guard.evaluate(_npx("0.19.1"))
        assert decision.allowed and decision.notes == (XV5J,)

    @pytest.mark.parametrize(
        ("kwargs", "named"),
        [
            ({"advisory_lookup": lambda *a: (), "vulnerable_versions": "off"}, "advisory_lookup"),
            ({"vulnerable_min_severity": "CRITICAL"}, "vulnerable_min_severity"),
            ({"vulnerable_allow": frozenset({CIRCLECI})}, "vulnerable_allow"),
            (
                {"vulnerable_versions": "off", "vulnerable_min_severity": "LOW"},
                "vulnerable_min_severity",
            ),
        ],
    )
    def test_a_setting_the_check_would_not_read_is_refused(
        self, kwargs: dict[str, Any], named: str
    ) -> None:
        with pytest.raises(ValueError, match=named):
            OIDCPublishWindowGuard(installs_from="npm", **kwargs)

    def test_a_guard_without_them_sets_none_of_them(self) -> None:
        guard = OIDCPublishWindowGuard(installs_from="npm")
        assert not {
            "_advisory_lookup",
            "_vulnerable_versions",
            "_vulnerable_min_severity",
            "_vulnerable_allow",
        } & set(vars(guard))


class TestOneRequestPerEvaluate:
    """Review fix 2: a failed answer, and a success under ttl=0, cost one request per
    evaluate, as on origin/main; a failure is not kept for the next evaluate."""

    def test_a_failure_is_asked_once_per_evaluate(self) -> None:
        calls: list[int] = []

        def down(url: str, body: bytes, timeout: float) -> bytes:
            calls.append(1)
            raise TimeoutError

        guard = _guard("warn", osv=down)  # type: ignore[arg-type]
        decision = guard.evaluate(_npx("0.19.1"))
        assert decision.allowed
        assert f"advisory lookup unavailable for {CIRCLECI}@0.19.1" in decision.notes
        assert len(calls) == 1
        guard.evaluate(_npx("0.19.1"))
        assert len(calls) == 2  # never kept: the next evaluate asks again

    def test_a_success_under_ttl_0_is_asked_once_per_evaluate(self) -> None:
        osv = _Osv()
        malware = osv_malware_lookup(opener=osv, ttl=0)
        guard = OIDCPublishWindowGuard(
            installs_from="npm",
            malware_lookup=malware,
            advisory_lookup=osv_advisory_lookup(sharing=malware),
            vulnerable_versions="deny",
        )
        assert guard.evaluate(_npx("0.19.1")).verdict is V.DENY_KNOWN_VULNERABLE_VERSION
        assert len(osv.asked) == 1
        guard.evaluate(_npx("0.19.1"))
        assert len(osv.asked) == 2

    def test_the_handoff_lapses(self) -> None:
        now = [0.0]
        calls: list[int] = []

        def down(url: str, body: bytes, timeout: float) -> bytes:
            calls.append(1)
            raise TimeoutError

        malware = osv_malware_lookup(opener=down, monotonic=lambda: now[0])
        advisories = osv_advisory_lookup(sharing=malware)
        assert malware("npm", CIRCLECI, "0.19.1") is None
        now[0] = malware_lookup.HANDOFF_SECONDS
        assert advisories("npm", CIRCLECI, "0.19.1") is None
        assert len(calls) == 2  # too old to hand on: asked again

    def test_the_cache_keeps_what_the_checks_read_not_the_records(self) -> None:
        # Review fix 7: only the malware ids and the Advisory tuple are kept.
        malware = osv_malware_lookup(opener=_Osv())
        malware("npm", CIRCLECI, "0.19.0")
        kept = malware_lookup._ANSWERS_OF[malware]._kept._items
        ((_, answer),) = kept.values()
        assert answer == malware_lookup._Answer(
            (),
            (
                Advisory("GHSA-4pxc-9x5p-39fc", ("CVE-2026-95857",), "HIGH", "0.19.1"),
                Advisory("GHSA-xv5j-cwgj-22r4", ("CVE-2026-95858",), "CRITICAL", "0.19.2"),
            ),
        )


class _Shaped:
    """A custom lookup answering one record, built past Advisory's own checks."""

    def __init__(self, **fields: Any) -> None:
        record = object.__new__(Advisory)
        for name, value in {
            "id": "GHSA-xv5j-cwgj-22r4",
            "aliases": ("CVE-2026-95858",),
            "severity": "CRITICAL",
            "fixed": "0.19.2",
            **fields,
        }.items():
            object.__setattr__(record, name, value)
        self.record = record

    def __call__(self, kind: str, name: str, version: str) -> tuple[Advisory, ...]:
        return (self.record,)


class TestACustomLookupsRecords:
    """Review fix 3: a custom lookup's records are read defensively; a malformed one is a
    note, never an exception out of evaluate."""

    def _guard(self, lookup: Any, mode: str = "deny") -> OIDCPublishWindowGuard:
        return OIDCPublishWindowGuard(
            installs_from="npm",
            advisory_lookup=lookup,
            vulnerable_versions=mode,  # type: ignore[arg-type]
        )

    @pytest.mark.parametrize("severity", ["critical", " Critical ", "CRITICAL"])
    def test_severity_is_read_whatever_its_case(self, severity: str) -> None:
        decision = self._guard(_Shaped(severity=severity)).evaluate(_npx("0.19.1"))
        assert decision.verdict is V.DENY_KNOWN_VULNERABLE_VERSION
        assert decision.detail == XV5J

    def test_a_severity_it_does_not_know_is_unknown(self) -> None:
        decision = self._guard(_Shaped(severity="SEVERE")).evaluate(_npx("0.19.1"))
        assert decision.allowed
        assert decision.notes == (
            f"{CIRCLECI}@0.19.1 has advisory GHSA-xv5j-cwgj-22r4 (CVE-2026-95858, fixed in "
            "0.19.2), with no severity, so it does not count against the HIGH floor",
        )

    @pytest.mark.parametrize(
        "fields",
        [{"aliases": None}, {"aliases": "CVE-1"}, {"aliases": (1,)}, {"id": ""}, {"fixed": None}],
    )
    @pytest.mark.parametrize("mode", ["warn", "deny"])
    def test_a_malformed_record_is_a_note(self, fields: dict[str, Any], mode: str) -> None:
        decision = self._guard(_Shaped(**fields), mode).evaluate(_npx("0.19.1"))
        assert decision.allowed
        assert decision.notes == (f"advisory lookup unavailable for {CIRCLECI}@0.19.1",)

    def test_advisory_checks_its_own_fields(self) -> None:
        with pytest.raises(TypeError):
            Advisory("GHSA-a", None, "HIGH", "")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            Advisory("GHSA-a", "CVE-1", "HIGH", "")  # type: ignore[arg-type]

    def test_a_lookup_that_cannot_build_its_record_is_a_note(self) -> None:
        def building(kind: str, name: str, version: str) -> tuple[Advisory, ...]:
            return (Advisory("GHSA-a", None, "HIGH", ""),)  # type: ignore[arg-type]

        decision = self._guard(building, "warn").evaluate(_npx("0.19.1"))
        assert decision.allowed and decision.notes == (
            f"advisory lookup unavailable for {CIRCLECI}@0.19.1",
        )

    def test_under_airlock_warn_never_refuses_on_a_malformed_record(self) -> None:
        from agent_airlock.guards import GuardBinding, GuardCall, as_call_guard

        guard = self._guard(_Shaped(aliases=None), "warn")
        binding = GuardBinding(as_call_guard(guard), id="advisories")
        result = binding.guard.check_call(GuardCall(tool="install", arguments=_npx("0.19.1")))
        assert result.allowed


class TestAnUnresolvedVersion:
    """Review fix 5: a version the check could not resolve is noted, never refused."""

    def test_no_release_lookup(self) -> None:
        guard = OIDCPublishWindowGuard(
            installs_from="npm", advisory_lookup=lambda *a: (), vulnerable_versions="deny"
        )
        decision = guard.evaluate({"command": ["npx", "-y", CIRCLECI]})
        assert decision.allowed
        assert decision.notes == (
            f"advisory lookup unavailable for {CIRCLECI} (no release_time_lookup to resolve "
            "the version)",
        )

    def test_a_registry_that_cannot_answer(self) -> None:
        class _Down(_Registry):
            def release(self, kind: str, name: str, version: str | None) -> RegistryRelease:
                raise release_age.ReleaseTimeUnavailableError(kind, name, version, "down")

        malware = osv_malware_lookup(opener=_Osv())
        guard = OIDCPublishWindowGuard(
            installs_from="npm",
            release_time_lookup=_Down(),
            malware_lookup=malware,
            advisory_lookup=osv_advisory_lookup(sharing=malware),
            vulnerable_versions="deny",
        )
        decision = guard.evaluate({"command": ["npx", "-y", CIRCLECI]})
        assert decision.allowed
        advisory_notes = [n for n in decision.notes if n.startswith("advisory lookup")]
        # 1.1.0: the note says why; a custom lookup's own words ("down") are not quoted.
        assert advisory_notes == [
            f"advisory lookup unavailable for {CIRCLECI} (the registry did not say which "
            "version it installs: ReleaseTimeUnavailableError)"
        ]
        assert any(n.startswith("malware lookup unavailable") for n in decision.notes)


class TestThePreset:
    @pytest.fixture
    def offline(self, monkeypatch: pytest.MonkeyPatch) -> _Osv:
        osv = _Osv()
        real = malware_lookup.osv_malware_lookup
        monkeypatch.setattr(
            release_age, "registry_release_time_lookup", lambda **kwargs: _Registry()
        )
        monkeypatch.setattr(malware_lookup, "osv_malware_lookup", lambda **kwargs: real(opener=osv))
        return osv

    def _built(self, **kwargs: Any) -> OIDCPublishWindowGuard:
        from agent_airlock.policy_presets import (
            _OIDC_GUARD_ARGS,
            npm_oidc_publish_window_guard_defaults,
        )

        config = npm_oidc_publish_window_guard_defaults(installs_from="npm", **kwargs)
        return OIDCPublishWindowGuard(**{name: config[name] for name in _OIDC_GUARD_ARGS})

    def test_it_warns_by_default_on_the_shared_answer(self, offline: _Osv) -> None:
        from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

        config = npm_oidc_publish_window_guard_defaults(installs_from="npm")
        assert config["vulnerable_versions"] == "warn"
        assert config["vulnerable_min_severity"] == "HIGH"
        assert config["vulnerable_allow"] == frozenset()
        assert shares_osv_answers(config["malware_lookup"])
        decision = self._built().evaluate(_npx("0.19.1"))
        assert decision.allowed and decision.notes == (XV5J,)
        assert offline.asked == [f"npm/{CIRCLECI}/0.19.1"]

    def test_deny_on_opt_in(self, offline: _Osv) -> None:
        decision = self._built(vulnerable_versions="deny").evaluate(_npx("0.19.1"))
        assert decision.verdict is V.DENY_KNOWN_VULNERABLE_VERSION

    def test_the_bundle_binds_it(self, offline: _Osv) -> None:
        from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

        bundle = npm_oidc_publish_window_guard_defaults(
            installs_from="npm", vulnerable_versions="deny"
        )
        guard = bundle.to_guards()[0].guard
        assert guard.check_call  # adapted
        assert getattr(guard, "guard", guard).evaluate(_npx("0.19.1")).verdict is (
            V.DENY_KNOWN_VULNERABLE_VERSION
        )

    def test_off_builds_neither_lookup(self, offline: _Osv) -> None:
        from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

        config = npm_oidc_publish_window_guard_defaults(installs_from="npm", malware_lookup="off")
        assert config["malware_lookup"] is None and config["advisory_lookup"] is None
        assert config["vulnerable_versions"] == "off"
        decision = self._built(malware_lookup="off").evaluate(_npx("0.19.1"))
        assert decision.allowed and decision.notes == ()
        assert offline.asked == []

    def test_a_callable_malware_lookup_gets_no_advisory_lookup(
        self, offline: _Osv, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock import policy_presets

        seen: list[str] = []

        class _Logger:
            def warning(self, event: str, **fields: Any) -> None:
                seen.append(event)

        monkeypatch.setattr(policy_presets, "logger", _Logger())
        monkeypatch.setattr(policy_presets, "_advisory_lookup_off_warned", False)
        config = policy_presets.npm_oidc_publish_window_guard_defaults(
            installs_from="npm", malware_lookup=lambda kind, name, version: ()
        )
        assert config["advisory_lookup"] is None and config["vulnerable_versions"] == "off"
        assert "oidc_publish_window_advisory_lookup_off" in seen

    @pytest.mark.parametrize(
        ("kwargs", "error"),
        [
            ({"vulnerable_versions": "block"}, ValueError),
            ({"vulnerable_versions": None}, TypeError),
            ({"vulnerable_min_severity": "low"}, ValueError),
            ({"vulnerable_allow": ["x"]}, TypeError),
            ({"vulnerable_allow": frozenset({1})}, TypeError),
        ],
    )
    def test_bad_values_are_refused(
        self, offline: _Osv, kwargs: dict[str, Any], error: type
    ) -> None:
        from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

        with pytest.raises(error):
            npm_oidc_publish_window_guard_defaults(installs_from="npm", **kwargs)


class TestTheAdvisoryLookup:
    def test_it_reads_severity_aliases_and_the_fixed_version(self) -> None:
        lookup = osv_advisory_lookup(opener=_Osv())
        assert lookup("npm", CIRCLECI, "0.19.0") == (
            Advisory("GHSA-4pxc-9x5p-39fc", ("CVE-2026-95857",), "HIGH", "0.19.1"),
            Advisory("GHSA-xv5j-cwgj-22r4", ("CVE-2026-95858",), "CRITICAL", "0.19.2"),
        )
        assert lookup("npm", CIRCLECI, "0.19.2") == ()

    def test_malware_records_are_not_advisories(self) -> None:
        answer = {
            "vulns": [
                {"id": "MAL-0000-0003"},
                {"id": "GHSA-a", "database_specific": {"cwe_ids": ["CWE-506"]}},
            ]
        }
        assert osv_advisory_lookup(opener=_Osv({"npm/x/1.0.0": answer}))("npm", "x", "1.0.0") == ()

    @pytest.mark.parametrize(
        ("severity", "read"),
        [("critical", "CRITICAL"), ("Medium", "MODERATE"), ("SEVERE", "UNKNOWN"), (3, "UNKNOWN")],
    )
    def test_severity_is_read_as_osv_spells_it(self, severity: Any, read: str) -> None:
        answer = {"vulns": [{"id": "GHSA-a", "database_specific": {"severity": severity}}]}
        found = osv_advisory_lookup(opener=_Osv({"npm/x/1.0.0": answer}))("npm", "x", "1.0.0")
        assert found is not None and found[0].severity == read

    @pytest.mark.parametrize(
        ("events", "version", "fixed"),
        [
            (
                [
                    {"introduced": "0"},
                    {"fixed": "1.2.0"},
                    {"introduced": "2.0.0"},
                    {"fixed": "2.1.0"},
                ],
                "2.0.5",
                "2.1.0",
            ),
            (
                [
                    {"introduced": "0"},
                    {"fixed": "1.2.0"},
                    {"introduced": "2.0.0"},
                    {"fixed": "2.1.0"},
                ],
                "1.0.0",
                "1.2.0",
            ),
            ([{"introduced": "0"}, {"fixed": "1.0.0-rc.1"}], "1.0.0-beta.2", "1.0.0-rc.1"),
            ([{"introduced": "0"}], "1.0.0", ""),
            ([{"introduced": "0"}, {"fixed": 5}], "1.0.0", ""),
        ],
    )
    def test_the_lowest_fix_above_the_version(
        self, events: list[Any], version: str, fixed: str
    ) -> None:
        answer = {
            "vulns": [
                {
                    "id": "GHSA-a",
                    "affected": [
                        {
                            "package": {"name": "other", "ecosystem": "npm"},
                            "ranges": [{"type": "SEMVER", "events": [{"fixed": "0.0.1"}]}],
                        },
                        {
                            "package": {"name": "x", "ecosystem": "npm"},
                            "ranges": [{"type": "SEMVER", "events": events}],
                        },
                    ],
                }
            ]
        }
        found = osv_advisory_lookup(opener=_Osv({f"npm/x/{version}": answer}))("npm", "x", version)
        assert found is not None and found[0].fixed == fixed

    @pytest.mark.parametrize(
        ("version", "fixed"),
        [("1.0a1.dev1", "1.0a1"), ("1.0.post1.dev1", "1.0.post1"), ("2.0", "1!1.0")],
    )
    def test_pep_440_ordering(self, version: str, fixed: str) -> None:
        # Review fix 6: each of these gave "" before.
        answer = {
            "vulns": [
                {
                    "id": "PYSEC-0000-0002",
                    "affected": [
                        {
                            "package": {"name": "example-mcp-server", "ecosystem": "PyPI"},
                            "ranges": [
                                {
                                    "type": "ECOSYSTEM",
                                    "events": [{"introduced": "0"}, {"fixed": fixed}],
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        lookup = osv_advisory_lookup(opener=_Osv({f"PyPI/example-mcp-server/{version}": answer}))
        found = lookup("pypi", "example-mcp-server", version)
        assert found is not None and found[0].fixed == fixed

    def test_a_git_range_is_not_a_version(self) -> None:
        # Review fix 6: a PYSEC record carries the commit that fixed it in a GIT range.
        ranges = [
            {
                "type": "GIT",
                "repo": "https://example.invalid/r",
                "events": [
                    {"introduced": "0"},
                    {"fixed": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"},
                ],
            },
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]},
        ]
        answer = {
            "vulns": [
                {
                    "id": "PYSEC-0000-0003",
                    "affected": [
                        {
                            "package": {"name": "example-mcp-server", "ecosystem": "PyPI"},
                            "ranges": ranges,
                        }
                    ],
                }
            ]
        }
        lookup = osv_advisory_lookup(opener=_Osv({"PyPI/example-mcp-server/1.0.0": answer}))
        found = lookup("pypi", "example-mcp-server", "1.0.0")
        assert found is not None and found[0].fixed == "1.0.1"
        answer["vulns"][0]["affected"][0]["ranges"] = ranges[:1]  # type: ignore[index]
        found = osv_advisory_lookup(opener=_Osv({"PyPI/example-mcp-server/1.0.0": answer}))(
            "pypi", "example-mcp-server", "1.0.0"
        )
        assert found is not None and found[0].fixed == ""

    def test_a_record_shape_it_cannot_read_is_none(self) -> None:
        answer = {"vulns": [{"id": "GHSA-a", "affected": "everything"}]}
        assert (
            osv_advisory_lookup(opener=_Osv({"npm/x/1.0.0": answer}))("npm", "x", "1.0.0") is None
        )

    @pytest.mark.parametrize(
        ("kwargs", "error"),
        [
            ({"timeout": 0}, ValueError),
            ({"timeout": True}, TypeError),
            ({"ttl": -1}, ValueError),
            ({"opener": "urlopen"}, TypeError),
            ({"monotonic": 0}, TypeError),
            ({"sharing": lambda kind, name, version: ()}, ValueError),
            ({"sharing": "osv"}, ValueError),
        ],
    )
    def test_bad_arguments_are_refused(self, kwargs: dict[str, Any], error: type) -> None:
        with pytest.raises(error):
            osv_advisory_lookup(**kwargs)

    def test_sharing_takes_no_other_argument(self) -> None:
        malware = osv_malware_lookup(opener=_Osv())
        with pytest.raises(ValueError):
            osv_advisory_lookup(sharing=malware, timeout=5.0)
        assert shares_osv_answers(malware)
        assert not shares_osv_answers(lambda kind, name, version: ())
