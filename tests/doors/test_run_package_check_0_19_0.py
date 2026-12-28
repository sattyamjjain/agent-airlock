"""``airlock run`` checks the package a launcher fetches before it starts it (0.19.0).

``npx -y gate-local-mcp@1.19.2`` (MAL-2026-21078) passed the stdio command guard: ``npx`` is
an allowed launcher and nothing in the argv is a metacharacter. The launch now runs the
publish-window guard over the command first.

https://osv.dev/vulnerability/MAL-2026-21078
https://osv.dev/vulnerability/MAL-2026-21162

No test touches the network: the registry and OSV factories the preset calls are replaced
with a stub release lookup and OSV's recorded answers, and nothing is started.
"""

from __future__ import annotations

import argparse
import contextvars
import json
import os
import threading
import time
import unicodedata
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.cli import run as run_cli
from agent_airlock.mcp_spec import malware_advisory_feed, malware_lookup, release_age
from agent_airlock.mcp_spec.release_age import RegistryRelease, parse_release_time

FIXTURE: dict[str, Any] = json.loads(
    (
        Path(__file__).resolve().parents[1]
        / "fixtures"
        / "malware"
        / "malware_lookup_2026_12_11.json"
    ).read_text(encoding="utf-8")
)
_REAL_OSV = malware_lookup.osv_malware_lookup

#: What a terminal acts on rather than shows (``_log.UNPRINTED_CATEGORIES``).
_ACTED_ON = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

#: Set around a launch to see where the release suggestion is asked.
_CALLER: contextvars.ContextVar[str] = contextvars.ContextVar("_CALLER", default="none")


def _published(text: str) -> datetime:
    when = parse_release_time(text)
    assert when is not None
    return when


class _StubRegistry:
    """A stub release lookup: the version each registry installs and when it was published.

    gate-local-mcp's answer is the recorded packument's; the other two are stubs (PyPI no
    longer serves pearlrunner, and server-everything is given an old release on purpose).
    """

    RELEASES = {
        ("npm", "gate-local-mcp"): RegistryRelease(
            "1.19.2", _published(FIXTURE["npm"]["gate-local-mcp"]["time"]["1.19.2"])
        ),
        ("pypi", "pearlrunner"): RegistryRelease("0.1.0", datetime(2026, 1, 1, tzinfo=UTC)),
        ("npm", "@modelcontextprotocol/server-everything"): RegistryRelease(
            "2.4.1", datetime(2026, 1, 1, tzinfo=UTC)
        ),
    }

    def release(self, kind: str, name: str, version: str | None) -> RegistryRelease | None:
        found = self.RELEASES.get((kind, name))
        if found is None or version not in (None, found.version):
            return None
        return found

    def __call__(self, kind: str, name: str, version: str | None) -> datetime | None:
        found = self.release(kind, name, version)
        return None if found is None else found.published


def _recorded_osv(url: str, body: bytes, timeout: float) -> bytes:
    query = json.loads(body)
    key = f"{query['package']['ecosystem']}/{query['package']['name']}/{query['version']}"
    return json.dumps(FIXTURE["osv"][key]).encode()


@pytest.fixture(autouse=True)
def pinned_snapshot(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The 2026-11-20 malware snapshot, which lists none of these packages: the lookup has to
    find them, whatever a later snapshot holds."""
    monkeypatch.setattr(
        malware_advisory_feed, "_newest_snapshot_name", lambda root: "malware_blast_2026_11_20.json"
    )
    malware_advisory_feed.load_malware_blast_snapshot.cache_clear()
    yield
    malware_advisory_feed.load_malware_blast_snapshot.cache_clear()


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """The preset's registry and OSV factories, answered from the stubs above."""
    monkeypatch.setattr(
        release_age, "registry_release_time_lookup", lambda **kwargs: _StubRegistry()
    )
    monkeypatch.setattr(
        malware_lookup,
        "osv_malware_lookup",
        lambda **kwargs: _REAL_OSV(opener=_recorded_osv),
    )


def _policy(tmp_path: Path, text: str = "schema_version = 1\n") -> Path:
    path = tmp_path / "policy.toml"
    path.write_text(text)
    os.chmod(path, 0o600)
    return path


def _run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *argv: str, policy: str | None = None
) -> int:
    monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
    path = _policy(tmp_path, policy) if policy else _policy(tmp_path)
    return run_cli.main(["--policy", str(path), *argv])


def _args(*command: str, **flags: Any) -> argparse.Namespace:
    return run_cli._parser().parse_args([*(f"--{k.replace('_', '-')}" for k in flags), *command])


class TestTheLaunchesThatAreRefused:
    @pytest.mark.parametrize(
        ("command", "advisory"),
        [
            (["npx", "-y", "gate-local-mcp@1.19.2"], "MAL-2026-21078"),
            (["npx", "-y", "gate-local-mcp"], "MAL-2026-21078"),
            (["uvx", "pearlrunner"], "MAL-2026-21162"),
            (["pipx", "run", "pearlrunner"], "MAL-2026-21162"),
            (["uv", "tool", "run", "pearlrunner"], "MAL-2026-21162"),
            (["/usr/local/bin/npx", "-y", "gate-local-mcp@1.19.2"], "MAL-2026-21078"),
        ],
    )
    def test_the_server_is_not_started(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        command: list[str],
        advisory: str,
    ) -> None:
        started: list[Any] = []
        monkeypatch.setattr(run_cli.subprocess, "Popen", lambda *a, **k: started.append(a))
        assert _run(tmp_path, monkeypatch, "--", *command) == 2
        err = capsys.readouterr().err
        assert "the server command is refused (deny_known_malicious_version)" in err
        assert advisory in err
        assert started == []

    def test_the_image_command_under_container(self) -> None:
        args = _args("--", "npx", "-y", "gate-local-mcp@1.19.2")
        args.container = "node:22"
        refusal = run_cli._package_refusal(args, None, run_cli._server_command(args))
        assert refusal is not None and "MAL-2026-21078" in refusal

    def test_a_check_that_cannot_run_refuses(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def broken(**kwargs: Any) -> Any:
            raise RuntimeError("no preset")

        from agent_airlock import policy_presets

        monkeypatch.setattr(policy_presets, "npm_oidc_publish_window_guard_defaults", broken)
        args = _args("--", "npx", "-y", "gate-local-mcp@1.19.2")
        refusal = run_cli._package_refusal(args, None, run_cli._server_command(args))
        assert refusal == (
            "the server command is refused (package_check_error): RuntimeError: no preset"
        )


class TestTheLaunchesThatStart:
    def test_a_clean_package(self) -> None:
        args = _args("--", "npx", "-y", "@modelcontextprotocol/server-everything")
        assert run_cli._package_refusal(args, None, run_cli._server_command(args)) is None

    @pytest.mark.parametrize(
        "command",
        [["python3", "server.py"], ["node", "server.js"], ["uv", "run", "server.py"], []],
    )
    def test_a_command_that_fetches_nothing_is_not_checked(self, command: list[str]) -> None:
        assert run_cli._package_refusal(_args(), None, command) is None

    def test_no_package_check_skips_it(self) -> None:
        args = _args("--", "npx", "-y", "gate-local-mcp@1.19.2", no_package_check=True)
        assert args.no_package_check is True
        assert run_cli._package_refusal(args, None, run_cli._server_command(args)) is None


class TestAGuardThePolicyBinds:
    def test_it_decides_instead_of_the_preset(self, tmp_path: Path) -> None:
        from agent_airlock.policy_file import PolicyFile

        policy = PolicyFile(
            _policy(
                tmp_path,
                "schema_version = 1\n\n[[guards]]\n"
                'preset = "npm_oidc_publish_window_guard_defaults"\n'
                'args = { installs_from = "npm", malware_lookup = "off" }\n',
            )
        )(None)
        args = _args("--", "npx", "-y", "gate-local-mcp@1.19.2")
        # The policy's guard has no malware lookup, so the package passes.
        assert run_cli._package_refusal(args, policy, run_cli._server_command(args)) is None

    def test_a_shadow_binding_only_logs(self, tmp_path: Path) -> None:
        from agent_airlock.policy_file import PolicyFile

        policy = PolicyFile(
            _policy(
                tmp_path,
                "schema_version = 1\n\n[[guards]]\n"
                'preset = "npm_oidc_publish_window_guard_defaults"\n'
                'args = { installs_from = "npm" }\nmode = "shadow"\n',
            )
        )(None)
        args = _args("--", "npx", "-y", "gate-local-mcp@1.19.2")
        assert run_cli._package_refusal(args, policy, run_cli._server_command(args)) is None


class TestTheLaunchesTheInstallReaderSees:
    """The review (0.19.0): a five-name table missed ``npm exec``, ``pnpm dlx``, ``bun x``,
    ``env npx`` and ``NPX.CMD``; the launch is now read as the guard reads a command."""

    @pytest.mark.parametrize(
        "command",
        [
            ["npm", "exec", "--yes", "gate-local-mcp@1.19.2"],
            ["pnpm", "dlx", "gate-local-mcp@1.19.2"],
            ["bun", "x", "gate-local-mcp@1.19.2"],
            ["/usr/bin/env", "npx", "-y", "gate-local-mcp@1.19.2"],
            ["NPX.CMD", "-y", "gate-local-mcp@1.19.2"],
            ["C:\\Program Files\\nodejs\\npx.cmd", "-y", "gate-local-mcp@1.19.2"],
            ["npx.", "-y", "gate-local-mcp@1.19.2"],
        ],
    )
    def test_refused(self, command: list[str]) -> None:
        refusal = run_cli._package_refusal(_args(), None, command)
        assert refusal is not None and "MAL-2026-21078" in refusal

    @pytest.mark.parametrize(
        "command",
        [["node", "-e", "1"], ["python", "-c", "print(1)"], ["npx-wrapper", "x"]],
    )
    def test_nothing_to_install(self, command: list[str]) -> None:
        assert run_cli._package_refusal(_args(), None, command) is None


class TestEveryBoundGuardDecides:
    def _policy(self, tmp_path: Path, *bindings: str) -> Any:
        from agent_airlock.policy_file import PolicyFile

        text = "schema_version = 1\n" + "".join(
            '\n[[guards]]\npreset = "npm_oidc_publish_window_guard_defaults"\n' + b
            for b in bindings
        )
        return PolicyFile(_policy(tmp_path, text))(None)

    def test_a_second_enforcing_guard_refuses(self) -> None:
        # A policy file binds one guard per preset, so build two bindings by hand.
        from agent_airlock.guards import GuardBinding
        from agent_airlock.policy import SecurityPolicy
        from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

        def bound(binding_id: str, **kwargs: Any) -> GuardBinding:
            guard = npm_oidc_publish_window_guard_defaults(installs_from="npm", **kwargs)
            return GuardBinding(guard.to_guards()[0].guard, id=binding_id)

        policy = SecurityPolicy(
            guards=(bound("no-lookup", malware_lookup="off"), bound("with-lookup"))
        )
        args = _args("--", "npx", "-y", "gate-local-mcp@1.19.2")
        refusal = run_cli._package_refusal(args, policy, run_cli._server_command(args))
        assert refusal is not None and "MAL-2026-21078" in refusal

    def test_a_tool_scoped_binding_still_decides_the_launch(self, tmp_path: Path) -> None:
        policy = self._policy(
            tmp_path, 'tools = ["install_package"]\nargs = { installs_from = "npm" }\n'
        )
        args = _args("--", "npx", "-y", "gate-local-mcp@1.19.2")
        assert run_cli._package_refusal(args, policy, run_cli._server_command(args))

    def test_a_guard_without_a_lookup_is_logged(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen: list[tuple[str, dict[str, Any]]] = []

        class _Logger:
            def warning(self, event: str, **fields: Any) -> None:
                seen.append((event, fields))

        monkeypatch.setattr(run_cli, "logger", _Logger())
        policy = self._policy(
            tmp_path, 'args = { installs_from = "npm", malware_lookup = "off" }\n'
        )
        args = _args("--", "npx", "-y", "gate-local-mcp@1.19.2")
        assert run_cli._package_refusal(args, policy, run_cli._server_command(args)) is None
        partial = [f for e, f in seen if e == "run_package_check_partial"]
        assert partial and partial[0]["malware_lookup"] is False


def _days_ago(days: float) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class TestATooNewReleaseSaysWhatToDo:
    """A release-age refusal names the newest stable release old enough to pin, and the flag
    that skips the check. ``@modelcontextprotocol/server-filesystem`` 2.5.0 was refused on
    2026-12-25 at 6 d 20 h old with only "the policy requires 7 d" to go on.

    The registry is a real ``RegistryLookup`` over a stub opener whose times are relative to
    now, so the test does not age; OSV answers that it lists nothing.
    """

    NPM = "https://registry.npmjs.org/young-mcp-server"
    PYPI = "https://pypi.org/pypi/young-py-server/json"

    @pytest.fixture(autouse=True)
    def registry(self, monkeypatch: pytest.MonkeyPatch) -> list[str]:
        versions = {
            "1.0.0": 30,
            "1.1.0": 10,
            "1.2.0-beta.1": 9,
            "1.1.5": 8,
            "2.0.0": 1,
        }
        npm = {
            "dist-tags": {"latest": "2.0.0"},
            "time": {v: _days_ago(d) for v, d in versions.items()},
            "versions": {
                v: {"name": "young-mcp-server", "version": v}
                | ({"deprecated": "broken"} if v == "1.1.5" else {})
                for v in versions
            },
        }
        pypi_files = {
            "1.4.0": [{"upload_time_iso_8601": _days_ago(12), "yanked": False}],
            "1.5.0rc1": [{"upload_time_iso_8601": _days_ago(11), "yanked": False}],
            "1.5.0": [{"upload_time_iso_8601": _days_ago(2), "yanked": False}],
        }
        bodies = {
            self.NPM: npm,
            self.PYPI: {
                "info": {"version": "1.5.0"},
                "urls": pypi_files["1.5.0"],
                "releases": pypi_files,
            },
            **{
                f"https://pypi.org/pypi/young-py-server/{version}/json": {
                    "info": {"version": version},
                    "urls": files,
                }
                for version, files in pypi_files.items()
            },
        }
        seen: list[str] = []

        def opener(url: str, timeout: float) -> bytes:
            seen.append(url)
            return json.dumps(bodies[url]).encode()

        monkeypatch.setattr(
            release_age,
            "registry_release_time_lookup",
            lambda **kwargs: release_age.RegistryLookup(opener, 3.0),
        )
        monkeypatch.setattr(
            malware_lookup,
            "osv_malware_lookup",
            lambda **kwargs: _REAL_OSV(opener=lambda url, body, timeout: b"{}"),
        )
        return seen

    def _refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any, *command: str
    ) -> list[str]:
        started: list[Any] = []
        monkeypatch.setattr(run_cli.subprocess, "Popen", lambda *a, **k: started.append(a))
        assert _run(tmp_path, monkeypatch, "--", *command) == 2
        assert started == []
        lines = capsys.readouterr().err.splitlines()
        said = [line for line in lines if line.startswith("airlock run: ")]
        assert said, lines
        return said

    def test_it_names_the_newest_release_old_enough_and_the_flag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
    ) -> None:
        said = self._refused(tmp_path, monkeypatch, capsys, "npx", "-y", "young-mcp-server")
        assert said[0].startswith(
            "airlock run: the server command is refused (deny_release_too_new): young-mcp-server"
        )
        assert said[0].endswith("the policy requires 7 d")
        assert "is young-mcp-server@1.1.0 (published " in said[1]
        assert said[1].endswith(
            "pin that version in the server command, and it is checked as usual"
        )
        assert "release_age_allow" in said[2] and "--no-package-check" in said[2]
        assert len(said) == 3

    def test_an_exact_young_version_gets_the_same_advice(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
    ) -> None:
        said = self._refused(tmp_path, monkeypatch, capsys, "npx", "-y", "young-mcp-server@2.0.0")
        assert "young-mcp-server@1.1.0" in said[1]

    def test_a_pypi_launch_names_the_version_whatever_the_launcher(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
    ) -> None:
        said = self._refused(tmp_path, monkeypatch, capsys, "uvx", "young-py-server")
        assert "(deny_release_too_new)" in said[0]
        # uvx spells a pin name@version and pipx name==version: the line names both parts.
        assert "is young-py-server 1.4.0 (published " in said[1]

    @pytest.mark.parametrize("spec", ["young-py-server==1.4.0", "young-py-server@1.4.0"])
    def test_the_named_pypi_release_starts_once_pinned(self, spec: str) -> None:
        args = _args("--", "uvx", spec)
        assert run_cli._package_refusal(args, None, run_cli._server_command(args)) is None

    def test_the_named_release_starts_once_pinned(self, tmp_path: Path) -> None:
        args = _args("--", "npx", "-y", "young-mcp-server@1.1.0")
        assert run_cli._package_refusal(args, None, run_cli._server_command(args)) is None

    def test_a_lookup_that_cannot_name_one_still_names_the_flag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
    ) -> None:
        class _NoSuggestion(_StubRegistry):
            RELEASES = {
                ("npm", "young-mcp-server"): RegistryRelease(
                    "2.0.0", datetime.now(UTC) - timedelta(days=1)
                )
            }

        monkeypatch.setattr(
            release_age, "registry_release_time_lookup", lambda **kwargs: _NoSuggestion()
        )
        said = self._refused(tmp_path, monkeypatch, capsys, "npx", "-y", "young-mcp-server")
        assert "(deny_release_too_new)" in said[0]
        assert "--no-package-check" in said[1] and len(said) == 2

    def test_a_suggestion_that_raises_leaves_the_refusal_as_it_was(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
    ) -> None:
        def broken(self: Any, *args: Any) -> Any:
            raise RuntimeError("no")

        monkeypatch.setattr(release_age.RegistryLookup, "newest_before", broken)
        said = self._refused(tmp_path, monkeypatch, capsys, "npx", "-y", "young-mcp-server")
        assert "(deny_release_too_new)" in said[0]
        assert "--no-package-check" in said[1] and len(said) == 2

    def _two_guards(self, first: dict[str, Any]) -> Any:
        from agent_airlock.guards import GuardBinding
        from agent_airlock.policy import SecurityPolicy
        from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

        def bound(binding_id: str, **kwargs: Any) -> GuardBinding:
            guard = npm_oidc_publish_window_guard_defaults(installs_from="npm", **kwargs)
            return GuardBinding(guard.to_guards()[0].guard, id=binding_id)

        return SecurityPolicy(guards=(bound("first", **first), bound("second")))

    def _counted(self, monkeypatch: pytest.MonkeyPatch) -> list[str]:
        asked: list[str] = []
        original = release_age.RegistryLookup.newest_before

        def counting(self: Any, kind: str, name: str, before: datetime) -> Any:
            asked.append(name)
            return original(self, kind, name, before)

        monkeypatch.setattr(release_age.RegistryLookup, "newest_before", counting)
        return asked

    def test_two_refusing_guards_ask_for_one_suggestion(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = self._counted(monkeypatch)
        args = _args("--", "npx", "-y", "young-mcp-server")
        refusal = run_cli._package_refusal(
            args, self._two_guards({}), run_cli._server_command(args)
        )
        assert refusal is not None and refusal.count("young-mcp-server@1.1.0") == 1
        assert asked == ["young-mcp-server"]

    def test_a_first_refusal_of_another_kind_asks_for_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = self._counted(monkeypatch)
        policy = self._two_guards({"blast_list": frozenset({("npm", "young-mcp-server", "2.0.0")})})
        args = _args("--", "npx", "-y", "young-mcp-server")
        refusal = run_cli._package_refusal(args, policy, run_cli._server_command(args))
        assert refusal is not None and "(deny_release_too_new)" not in refusal
        assert "\n" not in refusal and asked == []

    @pytest.mark.timing
    def test_a_slow_registry_leaves_the_suggestion_out_in_time(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
    ) -> None:
        def stalled(self: Any, *args: Any) -> Any:
            time.sleep(5)
            return None

        monkeypatch.setattr(release_age.RegistryLookup, "newest_before", stalled)
        monkeypatch.setattr(run_cli, "_HINT_SECONDS", 0.2)
        started = time.monotonic()
        said = self._refused(tmp_path, monkeypatch, capsys, "npx", "-y", "young-mcp-server")
        assert time.monotonic() - started < 3
        assert "(deny_release_too_new)" in said[0]
        assert "--no-package-check" in said[1] and len(said) == 2

    @pytest.mark.parametrize(
        ("spoof", "shown"),
        [
            (
                "git+https://h.test/x\n\x1b[2K\rairlock run: the server command is allowed",
                "\\x0a\\x1b[2K\\x0dairlock run: the server command is allowed",
            ),
            # No space, quote, '=' or line break: structlog's console renderer printed this
            # one as it was in the guard's own warning (the second review of 0f03bb16).
            (
                "git+https://h.test/x\x1b[2K\x1bEairlock\x1b[Crun:\x1b[Callowed\x0b\u2028\u202e",
                "\\x1b[2K\\x1bEairlock\\x1b[Crun:\\x1b[Callowed\\x0b\\u2028\\u202e",
            ),
        ],
    )
    def test_registry_text_in_a_refusal_prints_escaped(
        self,
        spoof: str,
        shown: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: Any,
    ) -> None:
        # A dependency spec is quoted in its refusal and in the guard's warning log; a
        # packument chooses it.
        bodies = {
            "dist-tags": {"latest": "1.0.0"},
            "time": {"1.0.0": _days_ago(30)},
            "versions": {"1.0.0": {"version": "1.0.0", "dependencies": {"x": spoof}}},
        }

        def opener(url: str, timeout: float) -> bytes:
            return json.dumps(bodies).encode()

        monkeypatch.setattr(
            release_age,
            "registry_release_time_lookup",
            lambda **kwargs: release_age.RegistryLookup(opener, 3.0),
        )
        started: list[Any] = []
        monkeypatch.setattr(run_cli.subprocess, "Popen", lambda *a, **k: started.append(a))
        assert _run(tmp_path, monkeypatch, "--", "npx", "-y", "spoof-deps") == 2
        assert started == []
        err = capsys.readouterr().err
        said = [line for line in err.split("\n") if line.startswith("airlock run: ")]
        assert len(said) == 1, said
        assert shown in said[0]
        # Nothing on stderr, the log lines included, is a character a terminal acts on.
        acted_on = {
            char for char in err if char != "\n" and unicodedata.category(char) in _ACTED_ON
        }
        assert acted_on == set(), acted_on
        assert any(shown in line for line in err.split("\n") if "dependency" in line), err

    def test_a_line_break_in_the_command_prints_on_one_line(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
    ) -> None:
        # The stdio guard quotes the program it refuses; the second review of 0f03bb16 had
        # that line break start a line of its own.
        started: list[Any] = []
        monkeypatch.setattr(run_cli.subprocess, "Popen", lambda *a, **k: started.append(a))
        forged = "/nonexistent/prog\nairlock run: the server command is allowed"
        assert _run(tmp_path, monkeypatch, "--", forged) == 2
        assert started == []
        said = [line for line in capsys.readouterr().err.split("\n") if "airlock run: " in line]
        assert len(said) == 1, said
        assert said[0].startswith("airlock run: ") and "\\x0aairlock run: " in said[0]

    @pytest.mark.parametrize("where", ["_installs", "_package_guards"])
    def test_a_package_check_error_is_escaped_where_it_is_made(
        self, where: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Its line breaks are the ones main() prints as lines.
        from agent_airlock.shell_command_policy import _Unanalyzable

        error = (_Unanalyzable if where == "_installs" else ValueError)(
            "x\nairlock run: the server command is allowed\x1b[2K"
        )

        def raising(*args: Any) -> Any:
            raise error

        if where == "_installs":
            monkeypatch.setattr(run_cli, "_installs", raising)
        else:
            monkeypatch.setattr(run_cli, "_package_guards", raising)
        # The guards are built for a command that installs a package; an unreadable line
        # refuses after the installed check, here of a program no package owns.
        command = (
            [str(Path("/nonexistent") / "young-mcp-server")]
            if where == "_installs"
            else ["npx", "-y", "young-mcp-server"]
        )
        refusal = run_cli._package_refusal(_args(*command), None, command)
        assert refusal is not None and "(package_check_error)" in refusal
        assert "\n" not in refusal and "\x1b" not in refusal
        assert "x\\x0aairlock run: the server command is allowed\\x1b[2K" in refusal

    def test_the_suggestion_is_asked_in_the_callers_context(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registry: list[str]
    ) -> None:
        # The request leaves the check's thread; a ContextVar set around it still applies.
        seen: list[object] = []
        real = release_age.RegistryLookup.newest_before

        def newest_before(self: Any, kind: str, name: str, before: Any) -> Any:
            seen.append(_CALLER.get())
            return real(self, kind, name, before)

        monkeypatch.setattr(release_age.RegistryLookup, "newest_before", newest_before)
        monkeypatch.setattr(run_cli.subprocess, "Popen", lambda *a, **k: None)
        token = _CALLER.set("the caller's")
        try:
            assert _run(tmp_path, monkeypatch, "--", "npx", "-y", "young-mcp-server") == 2
        finally:
            _CALLER.reset(token)
        assert seen == ["the caller's"]

    def test_an_interrupt_while_it_waits_keeps_the_refusal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
    ) -> None:
        # A ^C (or a host's SIGINT) during the wait for the suggestion printed a traceback
        # and no reason (the third review). The refusal is decided; only the pin is lost.
        class Interrupted(threading.Thread):
            def join(self, timeout: float | None = None) -> None:
                raise KeyboardInterrupt

        class Threading:
            Thread = Interrupted

            def __getattr__(self, name: str) -> Any:
                return getattr(threading, name)

        monkeypatch.setattr(run_cli, "threading", Threading())
        try:
            said = self._refused(tmp_path, monkeypatch, capsys, "npx", "-y", "young-mcp-server")
        except KeyboardInterrupt:
            pytest.fail("the interrupt reached the run, and no refusal was printed")
        assert "(deny_release_too_new)" in said[0]
        assert "--no-package-check" in said[-1]
        assert len(said) == 2

    def test_no_suggestion_is_asked_under_an_airgap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
    ) -> None:
        # Past the wait the request outlived the caller's airgap, and once the last airgap
        # in the process closed its connect went unchecked (the third review).
        from agent_airlock.network import NetworkPolicy, network_airgap

        asked: list[object] = []
        monkeypatch.setattr(
            release_age.RegistryLookup,
            "newest_before",
            lambda self, *args: asked.append(args),
        )
        with network_airgap(NetworkPolicy(allow_egress=True)):
            said = self._refused(tmp_path, monkeypatch, capsys, "npx", "-y", "young-mcp-server")
        assert asked == []
        assert "(deny_release_too_new)" in said[0]
        assert len(said) == 2 and "--no-package-check" in said[1]

    @pytest.mark.parametrize(
        ("text", "shown"),
        [
            (
                "plain text, unchanged: @scope/name 1.2.3",
                "plain text, unchanged: @scope/name 1.2.3",
            ),
            ("a\x1b[31mb", "a\\x1b[31mb"),
            ("a\r\nb\x7f\x85", "a\\x0d\\x0ab\\x7f\\x85"),
            ("\u202eevil", "\\u202eevil"),
            ("\u2028\u2029", "\\u2028\\u2029"),
            ("\udc80", "\\udc80"),
            ("\U000e0001", "\\U000e0001"),
        ],
    )
    def test_printable_escapes_what_a_terminal_would_act_on(self, text: str, shown: str) -> None:
        assert run_cli._printable(text) == shown
        assert run_cli._printable(shown) == shown

    def test_another_refusal_carries_no_advice(self) -> None:
        args = _args("--", "npx", "-y", "gate-local-mcp@1.19.2")
        with pytest.MonkeyPatch.context() as patched:
            patched.setattr(
                release_age, "registry_release_time_lookup", lambda **kwargs: _StubRegistry()
            )
            patched.setattr(
                malware_lookup,
                "osv_malware_lookup",
                lambda **kwargs: _REAL_OSV(opener=_recorded_osv),
            )
            refusal = run_cli._package_refusal(args, None, run_cli._server_command(args))
        assert refusal is not None and "MAL-2026-21078" in refusal
        assert "\n" not in refusal and "--no-package-check" not in refusal
