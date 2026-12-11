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
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.cli import run as run_cli
from agent_airlock.mcp_spec import malware_lookup, release_age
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


class TestTheLauncherNames:
    @pytest.mark.parametrize(
        ("argv0", "registry"),
        [
            ("npx", "npm"),
            ("NPX.CMD", "npm"),
            ("C:\\Program Files\\nodejs\\npx.cmd", "npm"),
            ("bunx", "npm"),
            ("uvx.exe", "pypi"),
            ("pipx", "pypi"),
            ("node", None),
            ("npx-wrapper", None),
        ],
    )
    def test_by_basename(self, argv0: str, registry: str | None) -> None:
        assert run_cli._launcher_registry([argv0, "x"]) == registry
