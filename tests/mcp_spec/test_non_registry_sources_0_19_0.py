"""Non-registry sources and dependencies at the install call (0.19.0).

A spec that installs from a URL off the npm registry, a git repository or a PEP 508 direct
reference is refused (``deny_non_registry_source``), and so is an npm version whose manifest
names such a dependency (``deny_non_registry_dependency``): no list, release age or malware
lookup can judge what such a source serves. The three packages are the ones OSV names:

- MAL-2026-21623, ``connect-express-redis`` 1.0.1 (npm ``latest``), a ``git+https``
  dependency carrying a token. The recorded packument replaces it with the fake ``x-token``.
- MAL-2026-21564, ``furukotest`` 4.7.0 (``latest``), ``uttr`` from ``https://aiinvaders.art``.
- MAL-2026-21130, ``demo-pkg-e2e`` 1.0.0, ``demo-pkg-core`` from a ``.tgz`` URL.

Each row is judged as it read before its advisory: the malware lookup knows nothing, so the
dependency check is what refuses. Nothing here touches the network: the registry answers from
``tests/fixtures/malware/non_registry_packuments_2026_12_11.json`` (npm, 2026-12-11) and
lodash from the 0.19.0 malware-lookup fixture, through a stub opener.

https://osv.dev/vulnerability/MAL-2026-21623
https://osv.dev/vulnerability/MAL-2026-21564
https://osv.dev/vulnerability/MAL-2026-21130
"""

from __future__ import annotations

import copy
import json
import time
import urllib.error
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.guards import canonical_configuration
from agent_airlock.mcp_spec import malware_advisory_feed
from agent_airlock.mcp_spec import oidc_publish_window_guard as module
from agent_airlock.mcp_spec.oidc_publish_window_guard import (
    OIDCPublishWindowGuard,
    _source_of,
)
from agent_airlock.mcp_spec.oidc_publish_window_guard import (
    OIDCPublishWindowVerdict as V,
)
from agent_airlock.mcp_spec.release_age import (
    RegistryRelease,
    parse_release_time,
    registry_release_time_lookup,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "malware"
RECORDED = json.loads((FIXTURES / "non_registry_packuments_2026_12_11.json").read_text())
LODASH = json.loads((FIXTURES / "malware_lookup_2026_12_11.json").read_text())["npm"]["lodash"]
SNAPSHOT = "malware_blast_2026_11_20.json"
NPM = "https://registry.npmjs.org/"
#: Past every row's seven days, demo-pkg-e2e's (published 2026-12-03T15:16Z) included.
CLOCK = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
TOKEN_URL = "git+https://***@github.com/antti-vii/reflect-metadata.git"


def _packuments(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    documents = {**copy.deepcopy(RECORDED["npm"]), "lodash": copy.deepcopy(LODASH)}
    documents.update(extra or {})
    return documents


def _opener(documents: dict[str, Any]) -> Callable[[str, float], bytes]:
    def answer(url: str, timeout: float) -> bytes:
        if url.startswith(NPM):
            name = url[len(NPM) :].replace("%2f", "/").replace("%2F", "/")
            if name in documents:
                return json.dumps(documents[name]).encode()
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)  # type: ignore[arg-type]

    return answer


def _made_up(name: str, version: str, dependencies: dict[str, str]) -> dict[str, Any]:
    """A packument of one version published on 2026-09-01, for the rows no package shows."""
    return {
        "name": name,
        "dist-tags": {"latest": version},
        "time": {version: "2026-09-01T00:00:00.000Z"},
        "versions": {version: {"name": name, "version": version, "dependencies": dependencies}},
    }


@pytest.fixture(autouse=True)
def snapshot_2026_11_20(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The 2026-11-20 snapshot, which lists none of these, whatever ships later."""
    monkeypatch.setattr(malware_advisory_feed, "_newest_snapshot_name", lambda root: SNAPSHOT)
    malware_advisory_feed.load_malware_blast_snapshot.cache_clear()
    yield
    malware_advisory_feed.load_malware_blast_snapshot.cache_clear()


def _guard(
    *,
    documents: dict[str, Any] | None = None,
    opener: Callable[[str, float], bytes] | None = None,
    at: datetime = CLOCK,
    installs_from: str = "npm",
    **preset: Any,
) -> OIDCPublishWindowGuard:
    """The preset's guard, its registry answering from the recorded packuments and a
    malware lookup that knows of no advisory."""
    from agent_airlock.policy_presets import (
        _OIDC_GUARD_ARGS,
        npm_oidc_publish_window_guard_defaults,
    )

    config = npm_oidc_publish_window_guard_defaults(
        installs_from=installs_from,
        release_time_lookup=registry_release_time_lookup(
            opener=opener or _opener(documents or _packuments())
        ),
        malware_lookup=lambda kind, name, version: (),
        **preset,
    )
    return OIDCPublishWindowGuard(
        **{name: config[name] for name in _OIDC_GUARD_ARGS}, clock=lambda: at
    )


class _Recorder:
    """Stands in for the guard module's logger: every event and its fields."""

    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    def _record(self, event: str, **fields: Any) -> None:
        self.events.append((event, fields))

    warning = info = error = debug = _record

    def text(self) -> str:
        return json.dumps(self.events, default=str)


@pytest.fixture
def logged(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    recorder = _Recorder()
    monkeypatch.setattr(module, "logger", recorder)
    return recorder


class TestTheRecordedPackuments:
    def test_the_token_is_not_in_the_fixture(self) -> None:
        text = (FIXTURES / "non_registry_packuments_2026_12_11.json").read_text()
        assert "git+https://x-token@github.com/antti-vii/reflect-metadata.git" in text
        assert text.count("@github.com") == text.count("x-token@github.com")

    def test_the_rows_resolve_as_npm_said(self) -> None:
        lookup = registry_release_time_lookup(opener=_opener(_packuments()))
        published = parse_release_time("2026-10-15T07:29:35.642Z")
        assert published is not None
        assert lookup.release("npm", "connect-express-redis", None) == RegistryRelease(
            "1.0.1",
            published,
            (
                (
                    "reflect-metadata",
                    "git+https://x-token@github.com/antti-vii/reflect-metadata.git",
                ),
                ("redis", ">=5"),
                ("express-session", ">=1"),
            ),
            (
                (
                    "1.0.0",
                    "reflect-metadata",
                    "git+https://x-token@github.com/antti-vii/reflect-metadata.git",
                ),
            ),
        )
        old = lookup.release("npm", "furukotest", "4.6.5")
        assert old is not None and old.dependencies == ()
        # Every release's URL specs, once each, from the first release that names them.
        assert old.listed_sources == (("4.6.9", "uttr", "https://aiinvaders.art/uttr.tar"),)


class TestTheContextRows:
    """WO rows measured on 0.18.0, where all of them were admitted."""

    @pytest.mark.parametrize(
        "command",
        [
            "npm install connect-express-redis@1.0.1",
            "npm install furukotest@4.7.0",
            "npm install furukotest",
        ],
    )
    def test_a_url_or_git_dependency_is_refused(self, command: str, logged: _Recorder) -> None:
        decision = _guard().evaluate({"command": command})
        assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY
        assert "x-token" not in decision.detail
        assert "x-token" not in logged.text()

    def test_the_explain_line_names_the_dependency_its_spec_and_the_version(
        self, logged: _Recorder
    ) -> None:
        decision = _guard().evaluate({"command": "npm install connect-express-redis"})
        assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY
        assert decision.matched_package == "connect-express-redis"
        assert decision.matched_version == "1.0.1"
        assert "connect-express-redis@1.0.1" in decision.detail
        assert "'reflect-metadata'" in decision.detail
        assert TOKEN_URL in decision.detail
        assert "which installs from a git repository on github.com: " in decision.detail
        assert "x-token" not in decision.detail
        assert "x-token" not in logged.text()
        assert TOKEN_URL in logged.text()

    def test_latest_names_the_version_it_resolved(self) -> None:
        decision = _guard().evaluate({"package": "furukotest"})
        assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY
        assert decision.matched_version == "4.7.0"
        assert "'uttr'" in decision.detail
        assert "https://aiinvaders.art/uttr.tar" in decision.detail

    def test_the_version_before_the_dependency_is_admitted(self) -> None:
        assert _guard().evaluate({"command": "npm install furukotest@4.6.5"}).allowed

    def test_demo_pkg_e2e_is_refused_for_its_dependency_once_old_enough(self) -> None:
        decision = _guard().evaluate({"command": "npm install demo-pkg-e2e@1.0.0"})
        assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY
        assert "'demo-pkg-core'" in decision.detail
        assert "pkg.sl4x0.xyz" in decision.detail

    def test_demo_pkg_e2e_reports_its_dependency_before_its_age(self) -> None:
        young = datetime(2026, 12, 5, tzinfo=UTC)
        decision = _guard(at=young).evaluate({"command": "npm install demo-pkg-e2e@1.0.0"})
        assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY

    @pytest.mark.parametrize(
        "args",
        [
            {"command": "npm install https://aiinvaders.art/uttr.tar"},
            {"package": "https://aiinvaders.art/uttr.tar"},
            {"command": "npm install github:someone/somepkg#v1"},
            {"package": "github:someone/somepkg#v1"},
            {"command": "pip install git+https://example.invalid/a/b.git"},
            {"argv": ["pip", "install", "b @ https://example.invalid/b-1.0-py3-none-any.whl"]},
            {"argv": ["pip", "install", "b[extra] @ git+https://example.invalid/b.git"]},
        ],
    )
    def test_a_url_git_or_direct_reference_source_is_refused(self, args: dict[str, Any]) -> None:
        decision = _guard().evaluate(args)
        assert decision.verdict is V.DENY_NON_REGISTRY_SOURCE

    def test_the_same_url_from_an_allowed_host_is_admitted(self) -> None:
        guard = _guard(allowed_source_hosts=frozenset({"aiinvaders.art"}))
        assert guard.evaluate({"command": "npm install https://aiinvaders.art/uttr.tar"}).allowed

    def test_lodash_4_17_21_is_admitted(self) -> None:
        assert _guard().evaluate({"command": "npm install lodash@4.17.21"}).allowed


class TestTheSourceRule:
    @pytest.mark.parametrize(
        ("spec", "what", "host"),
        [
            ("https://aiinvaders.art/uttr.tar", "a URL", "aiinvaders.art"),
            ("HTTP://Pkg.Example.Test./x.tgz", "a URL", "pkg.example.test"),
            ("git+https://x-token@github.com/a/b.git", "a git repository", "github.com"),
            (
                "git+ssh://git@gitlab.example.test/a/b.git",
                "a git repository",
                "gitlab.example.test",
            ),
            ("git+ssh://git@example.test:a/b.git", "a git repository", "example.test"),
            ("git://example.test/a/b.git", "a git repository", "example.test"),
            ("git@example.test:a/b.git", "a git repository", "example.test"),
            ("github:someone/somepkg#v1", "a git repository", "github.com"),
            ("gitlab:someone/somepkg", "a git repository", "gitlab.com"),
            ("bitbucket:someone/somepkg", "a git repository", "bitbucket.org"),
            ("gist:11081aaa281", "a git repository", "gist.github.com"),
            ("someone/somepkg", "a git repository", "github.com"),
            ("someone/somepkg#semver:^1", "a git repository", "github.com"),
            ("x@github:someone/x", "a git repository", "github.com"),
            ("x@https://example.test/x.tgz", "a URL", "example.test"),
            ("@scope/x@git+https://example.test/x.git", "a git repository", "example.test"),
            ("x@npm:y@github:someone/y", "a git repository", "github.com"),
            ("b @ https://example.test/b.whl", "a PEP 508 direct reference", "example.test"),
            # An npm alias after the source hides nothing (review of 0.19.0).
            ("x@https://evil.test/x.tgz?a=@npm:y", "a URL", "evil.test"),
            ("https://evil.test/p@npm:y", "a URL", "evil.test"),
            ("git+https://evil.test/r.git#@npm:y", "a git repository", "evil.test"),
            # A scheme with no "//" is a URL on a host no allowlist names.
            ("https:evil.test/x.tgz", "a URL", ""),
            ("http:/evil.test/x.tgz", "a URL", ""),
            ("https:\\\\evil.test\\x.tgz", "a URL", ""),
            ("ftp://evil.test/x.tgz", "a URL", "evil.test"),
            ("data:,x", "a URL", ""),
            # Version control past git+ and the four shorthands.
            ("ssh://git@evil.test/o/r.git", "a version-control repository", "evil.test"),
            ("sourcehut:~user/repo", "a git repository", "git.sr.ht"),
            ("svn+https://evil.test/r", "a version-control repository", "evil.test"),
            ("hg+https://evil.test/r", "a version-control repository", "evil.test"),
            ("bzr+https://evil.test/r", "a version-control repository", "evil.test"),
            ("hg+ssh://evil.test/r", "a version-control repository", "evil.test"),
            ("jsr:@std/path", "another package registry", "npm.jsr.io"),
            # A path that names another machine is fetched over the network.
            ("\\\\evil.test\\share\\x.tgz", "a network share", "evil.test"),
            ("//evil.test/share/x.tgz", "a network share", "evil.test"),
            ("file://evil.test/share/x.tgz", "a network share", "evil.test"),
        ],
    )
    def test_what_installs_from_outside_a_registry(self, spec: str, what: str, host: str) -> None:
        source = _source_of(spec)
        assert source is not None
        assert (source.what, source.host) == (what, host)

    @pytest.mark.parametrize(
        "spec",
        [
            "lodash",
            "lodash@4.17.21",
            "lodash@^4.17.0",
            "lodash@latest",
            "@scope/pkg",
            "@scope/pkg@1.2.3",
            "x@npm:lodash@4.17.21",
            "npm:lodash@4",
            "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
            "./vendor/x",
            "../x",
            "~/x",
            "/opt/x",
            "file:../x",
            "link:../x",
            "workspace:*",
            "x@workspace:^",
            "x@file:../x",
            "git+file:///srv/x.git",
            "C:\\pkgs\\x.tgz",
            "c:x.tgz",
            "x-1.0.0.tgz",
            "file:///srv/x.tgz",
            "file://localhost/srv/x.tgz",
            "catalog:",
            "x@catalog:react18",
            "exec:./generate.js",
            "",
        ],
    )
    def test_registry_specs_and_local_paths_are_not_sources(self, spec: str) -> None:
        assert _source_of(spec) is None

    @pytest.mark.parametrize("spec", ["requests==2.31.0", "requests>=2", "requests[socks]~=2.31"])
    def test_pypi_requirements_are_not_sources(self, spec: str) -> None:
        assert _source_of(spec, pypi=True) is None

    @pytest.mark.parametrize(
        "spec",
        [
            "pkg @ hg+https://evil.test/r",
            "pkg @ svn+https://evil.test/r",
            "pkg @ https:evil.test/x",
        ],
    )
    def test_pip_version_control_and_bare_schemes_are_refused(self, spec: str) -> None:
        source = _source_of(spec, pypi=True)
        assert source is not None and source.what == "a PEP 508 direct reference"
        decision = _guard(installs_from="pypi").evaluate({"package": spec})
        assert decision.verdict is V.DENY_NON_REGISTRY_SOURCE

    @pytest.mark.parametrize(
        "spec",
        ["a@" * 1200 + "x", "npm:" * 1100 + "x", "a@npm:" * 700 + "x"],
        ids=["name-at", "npm-prefix", "alias"],
    )
    def test_a_spec_nested_past_reading_is_refused_not_raised(self, spec: str) -> None:
        source = _source_of(spec)
        assert source is not None and source.host == ""
        decision = _guard().evaluate({"package": spec})
        assert not decision.allowed

    def test_pip_reads_a_slash_as_a_directory_not_a_repository(self) -> None:
        assert _source_of("dist/pkg", pypi=True) is None
        assert _source_of("dist/pkg") is not None  # npm's GitHub shorthand

    @pytest.mark.parametrize(
        "spec",
        [
            "https://evil.test\\@aiinvaders.art/uttr.tar",
            "https://evil.test%5c@aiinvaders.art/uttr.tar",
            "https://aiinvaders.art\t/uttr.tar",
            "git+https://evil.test\\@aiinvaders.art/a.git",
        ],
    )
    def test_a_host_two_parsers_read_differently_is_never_allowed(self, spec: str) -> None:
        source = _source_of(spec)
        assert source is not None and source.host == ""
        guard = _guard(allowed_source_hosts=frozenset({"aiinvaders.art", "evil.test"}))
        assert guard.evaluate({"package": spec}).verdict is V.DENY_NON_REGISTRY_SOURCE

    def test_user_information_and_the_query_are_withheld(self) -> None:
        source = _source_of("https://user:tok@example.test/x.tgz?sig=secret#frag")
        assert source is not None
        assert "tok" not in source.shown and "secret" not in source.shown
        assert source.shown == "https://***@example.test/x.tgz?***#frag"

    def test_a_password_holding_at_is_withheld_whole(self) -> None:
        source = _source_of("https://user:p@ss-word@evil.test/x.tgz")
        assert source is not None and source.host == "evil.test"
        assert source.shown == "https://***@evil.test/x.tgz"

    def test_the_user_of_an_scp_spec_is_withheld(self) -> None:
        source = _source_of("ghp_secret@github.com:someone/x.git")
        assert source is not None and source.host == "github.com"
        assert "ghp_secret" not in source.shown
        assert source.shown == "***@github.com:someone/x.git"

    def test_a_git_version_field_is_refused(self) -> None:
        decision = _guard().evaluate({"package": "somepkg", "version": "github:someone/x"})
        assert decision.verdict is V.DENY_NON_REGISTRY_SOURCE

    def test_a_local_package_argument_is_admitted_as_before(self) -> None:
        for spec in ("./vendor/x", "file:../x", "~/x"):
            assert _guard().evaluate({"package": spec}).allowed, spec

    def test_an_allowed_host_admits_git_too(self) -> None:
        guard = _guard(allowed_source_hosts=frozenset({"git.yourco.test"}))
        assert guard.evaluate({"package": "git+https://git.yourco.test/a/b.git"}).allowed
        refused = guard.evaluate({"package": "git+https://git.other.test/a/b.git"})
        assert refused.verdict is V.DENY_NON_REGISTRY_SOURCE

    def test_the_lists_still_come_first(self) -> None:
        guard = _guard(blast_list=frozenset({("npm", "somepkg", "1.0.0")}))
        decision = guard.evaluate({"package": "somepkg@1.0.0", "version": "github:a/b"})
        assert decision.verdict is V.DENY_BLAST_LIST_PAIR


class TestTheDependencyRule:
    def test_a_local_dependency_is_admitted(self) -> None:
        documents = _packuments({"local-dep": _made_up("local-dep", "1.0.0", {"x": "file:../x"})})
        assert _guard(documents=documents).evaluate({"package": "local-dep@1.0.0"}).allowed

    @pytest.mark.parametrize("table", ["optionalDependencies", "peerDependencies"])
    def test_each_table_is_read(self, table: str) -> None:
        made = _made_up("tables", "1.0.0", {})
        made["versions"]["1.0.0"][table] = {"x": "https://example.test/x.tgz"}
        decision = _guard(documents=_packuments({"tables": made})).evaluate(
            {"package": "tables@1.0.0"}
        )
        assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY

    def test_an_allowed_host_admits_the_dependency(self) -> None:
        guard = _guard(allowed_source_hosts=frozenset({"github.com"}))
        assert guard.evaluate({"package": "connect-express-redis@1.0.1"}).allowed

    def test_a_range_is_refused_by_the_default_versions_dependency(self) -> None:
        decision = _guard().evaluate({"package": "furukotest", "version": "<4.7.0"})
        assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY
        assert decision.matched_version == "4.7.0"
        assert "names a range or tag, and furukotest@4.7.0 is the registry's default" in (
            decision.detail
        )

    @staticmethod
    def _two_releases() -> dict[str, Any]:
        """``ranged``: 2.0.0, the default, with no dependency; 1.0.0 with a git one."""
        made = _made_up("ranged", "2.0.0", {})
        made["time"]["1.0.0"] = "2026-08-01T00:00:00.000Z"
        made["versions"]["1.0.0"] = {
            "name": "ranged",
            "version": "1.0.0",
            "dependencies": {"helper": "git+https://x-token@git.example.test/h.git"},
        }
        return _packuments({"ranged": made})

    def test_a_range_another_release_could_fill_follows_unknown_release_age(self) -> None:
        # The guard does not resolve ranges: ^1 may install 1.0.0, whose manifest names a
        # git dependency, though the default version (2.0.0) names none.
        documents = self._two_releases()
        refused = _guard(documents=documents).evaluate({"package": "ranged@^1"})
        assert refused.verdict is V.DENY_NON_REGISTRY_DEPENDENCY
        assert refused.notes and "ranged@1.0.0, a release the registry lists" in refused.notes[0]
        assert "x-token" not in refused.detail and "x-token" not in refused.notes[0]
        noted = _guard(documents=documents, unknown_release_age="allow").evaluate(
            {"package": "ranged@^1"}
        )
        assert noted.allowed and "names a range or tag" in noted.notes[0]

    def test_an_exact_or_default_version_is_judged_by_its_own_manifest(self) -> None:
        documents = self._two_releases()
        for spec in ("ranged@2.0.0", "ranged", "ranged@latest"):
            decision = _guard(documents=documents).evaluate({"package": spec})
            assert decision.allowed and not decision.notes, spec
        exact = _guard(documents=documents).evaluate({"package": "ranged@1.0.0"})
        assert exact.verdict is V.DENY_NON_REGISTRY_DEPENDENCY

    def test_a_range_of_a_package_with_no_such_release_is_admitted(self) -> None:
        decision = _guard().evaluate({"command": "npm install lodash@^4.17.0"})
        # The malware lookup's own range note (0.19.0) stays; no dependency note joins it.
        assert decision.allowed
        assert not [note for note in decision.notes if "dependency check" in note]

    def test_a_range_over_a_listed_manifest_of_another_shape_is_unknown(self) -> None:
        made = _made_up("odd", "2.0.0", {})
        made["time"]["0.1.0"] = "2011-01-01T00:00:00.000Z"
        made["versions"]["0.1.0"] = {"name": "odd", "dependencies": ["a", "b"]}
        decision = _guard(documents=_packuments({"odd": made})).evaluate({"package": "odd@^0.1"})
        assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY
        assert "a manifest of another shape" in decision.notes[0]
        assert (
            _guard(documents=_packuments({"odd": made})).evaluate({"package": "odd@2.0.0"}).allowed
        )

    def test_pypi_dependencies_are_never_read(self) -> None:
        class Lookup:
            def __call__(self, kind: str, name: str, version: str | None) -> datetime | None:
                release = self.release(kind, name, version)
                return None if release is None else release.published

            def release(self, kind: str, name: str, version: str | None) -> RegistryRelease:
                return RegistryRelease(
                    version or "1.0", datetime(2026, 1, 1, tzinfo=UTC), (("x", "https://e.test"),)
                )

        guard = OIDCPublishWindowGuard(
            installs_from="pypi",
            min_release_age=timedelta(days=7),
            release_time_lookup=Lookup(),
            refuse_non_registry_dependencies=True,
            clock=lambda: CLOCK,
        )
        assert guard.evaluate({"package": "requests==2.31.0"}).allowed

    def test_one_request_serves_the_age_check_and_the_dependencies(self) -> None:
        asked: list[str] = []
        documents = _packuments()
        inner = _opener(documents)

        def counting(url: str, timeout: float) -> bytes:
            asked.append(url)
            return inner(url, timeout)

        _guard(opener=counting).evaluate({"command": "npm install furukotest"})
        assert asked == [f"{NPM}furukotest"]

    @pytest.mark.timing
    def test_a_2000_dependency_manifest_stays_inside_the_lookup_timeout(self) -> None:
        dependencies = {f"dep-{index}": "^1.0.0" for index in range(1999)}
        dependencies["last"] = "git+https://example.test/last.git"
        documents = _packuments({"many": _made_up("many", "1.0.0", dependencies)})
        guard = _guard(documents=documents)
        best = float("inf")
        for _ in range(5):
            started = time.perf_counter()
            decision = guard.evaluate({"package": "many@1.0.0"})
            best = min(best, time.perf_counter() - started)
            assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY
            assert "'last'" in decision.detail
        # The lookup's own per-request timeout (3 s) is the budget the call already has.
        assert best < 1.0


def _offline(url: str, timeout: float) -> bytes:
    raise urllib.error.URLError(f"offline ({url}, {timeout} s)")


class TestAManifestThatCannotBeRead:
    _offline = staticmethod(_offline)

    def test_deny_keeps_the_age_refusal_and_records_the_note(self) -> None:
        decision = _guard(opener=self._offline).evaluate({"package": "furukotest@4.7.0"})
        assert decision.verdict is V.DENY_RELEASE_AGE_UNKNOWN
        # 1.1.0: the note says why the answer could not be read.
        assert decision.notes == (
            "dependency check unavailable for furukotest@4.7.0: the registry's answer could "
            "not be read (URLError)",
        )

    def test_deny_without_the_age_check_refuses_it(self) -> None:
        guard = OIDCPublishWindowGuard(
            installs_from="npm",
            release_time_lookup=registry_release_time_lookup(opener=self._offline),
            refuse_non_registry_dependencies=True,
            unknown_release_age="deny",
        )
        decision = guard.evaluate({"package": "furukotest@4.7.0"})
        assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY
        assert "dependency check unavailable" in decision.detail

    def test_allow_admits_it_with_the_note(self) -> None:
        decision = _guard(opener=self._offline, unknown_release_age="allow").evaluate(
            {"package": "furukotest@4.7.0"}
        )
        assert decision.allowed
        assert (
            "dependency check unavailable for furukotest@4.7.0: the registry's answer could "
            "not be read (URLError)"
        ) in decision.notes

    def test_a_removed_version_has_no_manifest_to_read(self) -> None:
        made = _made_up("gone", "1.0.0", {})
        made["time"]["1.0.1"] = "2026-09-02T00:00:00.000Z"  # its time stays, its manifest went
        decision = _guard(documents=_packuments({"gone": made})).evaluate({"package": "gone@1.0.1"})
        assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY
        assert "no manifest" in decision.detail

    @pytest.mark.parametrize(
        "manifest",
        [
            {"dependencies": ["x"]},
            {"dependencies": {"x": 1}},
            {"peerDependencies": "x"},
        ],
    )
    def test_a_manifest_of_another_shape_is_unread_not_empty(self, manifest: Any) -> None:
        made = _made_up("odd", "1.0.0", {})
        made["versions"]["1.0.0"] = {"name": "odd", "version": "1.0.0", **manifest}
        decision = _guard(documents=_packuments({"odd": made})).evaluate({"package": "odd@1.0.0"})
        assert decision.verdict is V.DENY_NON_REGISTRY_DEPENDENCY
        assert "dependency check unavailable" in decision.detail

    def test_a_lookup_of_another_shape_is_unread(self) -> None:
        class Odd:
            def __call__(self, kind: str, name: str, version: str | None) -> datetime:
                return datetime(2026, 1, 1, tzinfo=UTC)

            def release(self, kind: str, name: str, version: str | None) -> RegistryRelease:
                return RegistryRelease("1.0.0", datetime(2026, 1, 1, tzinfo=UTC), [("x", "y")])  # type: ignore[arg-type]

        guard = OIDCPublishWindowGuard(
            installs_from="npm",
            release_time_lookup=Odd(),
            refuse_non_registry_dependencies=True,
            unknown_release_age="deny",
        )
        assert guard.evaluate({"package": "x@1.0.0"}).verdict is V.DENY_NON_REGISTRY_DEPENDENCY


class TestThePreset:
    def test_both_checks_are_on_by_default(self) -> None:
        from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

        config = npm_oidc_publish_window_guard_defaults(installs_from="npm")
        assert config["refuse_non_registry_sources"] is True
        assert config["refuse_non_registry_dependencies"] is True
        assert config["allowed_source_hosts"] == frozenset()

    def test_a_lookup_of_your_own_leaves_the_dependency_check_off(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock import policy_presets

        events: list[str] = []
        monkeypatch.setattr(policy_presets, "_dependency_check_off_warned", False)
        monkeypatch.setattr(
            policy_presets.logger, "warning", lambda event, **fields: events.append(event)
        )
        config = policy_presets.npm_oidc_publish_window_guard_defaults(
            installs_from="npm",
            release_time_lookup=lambda kind, name, version: datetime(2026, 1, 1, tzinfo=UTC),
            malware_lookup="off",
        )
        assert config["refuse_non_registry_dependencies"] is False
        assert config["refuse_non_registry_sources"] is True
        assert "oidc_publish_window_dependency_check_off" in events

    def test_no_age_check_leaves_the_dependency_check_off(self) -> None:
        from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

        config = npm_oidc_publish_window_guard_defaults(
            installs_from="npm", min_release_age_hours=None, malware_lookup="off"
        )
        assert config["refuse_non_registry_dependencies"] is False

    def test_the_bundle_guard_refuses_a_url(self) -> None:
        from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

        bundle = npm_oidc_publish_window_guard_defaults(
            installs_from="npm", min_release_age_hours=None, malware_lookup="off"
        )
        (binding,) = bundle.to_guards()
        adapted = binding.guard.guard  # type: ignore[attr-defined]
        decision = adapted.evaluate({"package": "https://aiinvaders.art/uttr.tar"})
        assert decision.verdict is V.DENY_NON_REGISTRY_SOURCE

    @pytest.mark.parametrize(
        ("kwargs", "error"),
        [
            ({"refuse_non_registry_sources": "yes"}, TypeError),
            ({"refuse_non_registry_dependencies": 1}, TypeError),
            ({"allowed_source_hosts": {"a.test"}}, TypeError),
            ({"allowed_source_hosts": frozenset({1})}, TypeError),
        ],
    )
    def test_bad_settings_are_refused(self, kwargs: dict[str, Any], error: type) -> None:
        from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

        with pytest.raises(error):
            npm_oidc_publish_window_guard_defaults(installs_from="npm", **kwargs)

    @pytest.mark.parametrize("host", ["git.yourco.test:443", "*.yourco.test", "a/b", " "])
    def test_a_host_that_is_not_a_name_is_refused_even_with_no_guard_built(self, host: str) -> None:
        # installs_from=None with the malware feed on builds no guard: the preset checks it.
        from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

        with pytest.raises(ValueError, match="host names"):
            npm_oidc_publish_window_guard_defaults(allowed_source_hosts=frozenset({host}))


class TestTheGuardsSettings:
    def test_a_guard_without_them_keeps_its_digest(self) -> None:
        guard = OIDCPublishWindowGuard()
        assert not {
            "_refuse_non_registry_sources",
            "_refuse_non_registry_dependencies",
            "_allowed_source_hosts",
        } & set(vars(guard))
        # Recorded from feat/malware-lookup (the 0.19.0 base, before these settings existed)
        # with the 2026-11-20 snapshot pinned: an existing digest does not move.
        assert canonical_configuration(guard)["settings_sha256"] == (
            "be26fe417d48a37722aa9b3d9db69c7536a4a7e4db6e7072a76b0ab2be9e00a1"
        )
        configured = OIDCPublishWindowGuard(installs_from="npm", unknown_release_age="allow")
        assert canonical_configuration(configured)["settings_sha256"] == (
            "15001af602c99665ebbd9167c903ead305b40f59748553179c31c5608c749f3c"
        )

    def test_each_setting_moves_the_digest(self) -> None:
        plain = canonical_configuration(OIDCPublishWindowGuard())
        lookup = registry_release_time_lookup(opener=_opener({}))
        settings: tuple[dict[str, Any], ...] = (
            {"refuse_non_registry_sources": True},
            {"refuse_non_registry_dependencies": True, "release_time_lookup": lookup},
            {"allowed_source_hosts": frozenset({"a.test"})},
        )
        for kwargs in settings:
            assert canonical_configuration(OIDCPublishWindowGuard(**kwargs)) != plain, kwargs

    def test_hosts_are_folded(self) -> None:
        guard = OIDCPublishWindowGuard(
            refuse_non_registry_sources=True, allowed_source_hosts=frozenset({"Git.YourCo.Test."})
        )
        assert guard.evaluate({"package": "git+https://git.yourco.test/a/b.git"}).allowed

    @pytest.mark.parametrize(
        ("kwargs", "error"),
        [
            ({"refuse_non_registry_sources": 1}, TypeError),
            ({"refuse_non_registry_dependencies": True}, ValueError),  # no lookup to read
            ({"allowed_source_hosts": ["a.test"]}, TypeError),
            ({"allowed_source_hosts": frozenset({1})}, TypeError),
            ({"allowed_source_hosts": frozenset({""})}, ValueError),
            ({"allowed_source_hosts": frozenset({"a.test/x"})}, ValueError),
            ({"allowed_source_hosts": frozenset({"u@a.test"})}, ValueError),
            ({"allowed_source_hosts": frozenset({"a.test:8080"})}, ValueError),
            ({"allowed_source_hosts": frozenset({"*.a.test"})}, ValueError),
            ({"allowed_source_hosts": frozenset({"a .test"})}, ValueError),
        ],
    )
    def test_bad_settings_are_refused(self, kwargs: dict[str, Any], error: type) -> None:
        with pytest.raises(error):
            OIDCPublishWindowGuard(**kwargs)
