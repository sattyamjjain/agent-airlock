"""``airlock run`` reports a server version with a published advisory (0.19.3, CVE-2026-95858).

``airlock run -- npx -y @circleci/mcp-server-circleci@0.19.1`` started the server with no
word: OSV lists GHSA-xv5j-cwgj-22r4 (CRITICAL, fixed in 0.19.2) for that version, and the
launch check kept only malware records. The preset's guard now notes the advisory, and a
policy that binds the guard with ``vulnerable_versions = "deny"`` refuses the launch.

https://nvd.nist.gov/vuln/detail/CVE-2026-95858
https://osv.dev/vulnerability/GHSA-xv5j-cwgj-22r4

No test touches the network: the preset's registry and OSV factories are replaced with a
stub release lookup and OSV's answers recorded on 2026-12-12 (``tests/fixtures/osv/``), and
nothing is started.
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
from agent_airlock.mcp_spec import malware_advisory_feed, malware_lookup, release_age
from agent_airlock.mcp_spec.release_age import RegistryRelease

CIRCLECI = "@circleci/mcp-server-circleci"
OSV_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "osv"
_REAL_OSV = malware_lookup.osv_malware_lookup
ASKED: list[str] = []


def _recorded_osv(url: str, body: bytes, timeout: float) -> bytes:
    query = json.loads(body)
    assert query["package"] == {"name": CIRCLECI, "ecosystem": "npm"}
    version = query["version"].replace(".", "_")
    ASKED.append(query["version"])
    return (OSV_DIR / f"circleci_mcp_server_{version}_2026_12_12.json").read_bytes()


class _StubRegistry:
    """0.19.1 and 0.19.2 at their npm publish times (2026-07-29, 2026-08-05)."""

    RELEASES = {
        "0.19.1": datetime(2026, 7, 29, 17, 46, tzinfo=UTC),
        "0.19.2": datetime(2026, 8, 5, 21, 32, tzinfo=UTC),
    }

    def release(self, kind: str, name: str, version: str | None) -> RegistryRelease | None:
        if (kind, name) != ("npm", CIRCLECI) or version not in self.RELEASES:
            return None
        return RegistryRelease(version, self.RELEASES[version])

    def __call__(self, kind: str, name: str, version: str | None) -> datetime | None:
        found = self.release(kind, name, version)
        return None if found is None else found.published


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """The preset's registry and OSV factories, answered from the stubs above."""
    ASKED.clear()
    monkeypatch.setattr(
        release_age, "registry_release_time_lookup", lambda **kwargs: _StubRegistry()
    )
    monkeypatch.setattr(
        malware_lookup, "osv_malware_lookup", lambda **kwargs: _REAL_OSV(opener=_recorded_osv)
    )
    monkeypatch.setattr(
        malware_advisory_feed, "_newest_snapshot_name", lambda root: "malware_blast_2026_11_20.json"
    )
    malware_advisory_feed.load_malware_blast_snapshot.cache_clear()


@pytest.fixture
def logged(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, Any]]]:
    seen: list[tuple[str, dict[str, Any]]] = []

    class _Logger:
        def warning(self, event: str, **fields: Any) -> None:
            seen.append((event, fields))

        def debug(self, event: str, **fields: Any) -> None:
            seen.append((event, fields))

        def info(self, event: str, **fields: Any) -> None:
            seen.append((event, fields))

    monkeypatch.setattr(run_cli, "logger", _Logger())
    return seen


def _policy_file(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "policy.toml"
    path.write_text(text)
    os.chmod(path, 0o600)
    return path


DENY_POLICY = (
    "schema_version = 1\n\n[[guards]]\n"
    'preset = "npm_oidc_publish_window_guard_defaults"\n'
    'args = { installs_from = "npm", vulnerable_versions = "deny" }\n'
)


def _args(*command: str, **flags: Any) -> argparse.Namespace:
    return run_cli._parser().parse_args([*(f"--{k.replace('_', '-')}" for k in flags), *command])


class TestAPolicyThatDenies:
    def test_the_launch_is_refused_and_nothing_starts(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        started: list[Any] = []
        monkeypatch.setattr(run_cli.subprocess, "Popen", lambda *a, **k: started.append(a))
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
        path = _policy_file(tmp_path, DENY_POLICY)
        status = run_cli.main(["--policy", str(path), "--", "npx", "-y", f"{CIRCLECI}@0.19.1"])
        assert status == 2
        err = capsys.readouterr().err
        assert "the server command is refused (deny_known_vulnerable_version)" in err
        assert "GHSA-xv5j-cwgj-22r4" in err and "fixed in 0.19.2" in err
        assert started == []

    def test_the_fixed_version_starts(self, tmp_path: Path) -> None:
        from agent_airlock.policy_file import PolicyFile

        policy = PolicyFile(_policy_file(tmp_path, DENY_POLICY))(None)
        args = _args("--", "npx", "-y", f"{CIRCLECI}@0.19.2")
        assert run_cli._package_refusal(args, policy, run_cli._server_command(args)) is None

    def test_a_shadow_binding_only_logs(
        self, tmp_path: Path, logged: list[tuple[str, dict[str, Any]]]
    ) -> None:
        from agent_airlock.policy_file import PolicyFile

        policy = PolicyFile(_policy_file(tmp_path, DENY_POLICY + 'mode = "shadow"\n'))(None)
        args = _args("--", "npx", "-y", f"{CIRCLECI}@0.19.1")
        assert run_cli._package_refusal(args, policy, run_cli._server_command(args)) is None
        shadow = [f for e, f in logged if e == "run_package_check_shadow"]
        assert shadow and "deny_known_vulnerable_version" in shadow[0]["refusal"]


class TestThePresetDefault:
    def test_the_launch_starts_with_a_note(self, logged: list[tuple[str, dict[str, Any]]]) -> None:
        args = _args("--", "npx", "-y", f"{CIRCLECI}@0.19.1")
        assert run_cli._package_refusal(args, None, run_cli._server_command(args)) is None
        notes = [f for e, f in logged if e == "run_package_check_note"]
        assert notes == [
            {
                "guard": "preset",
                "note": f"{CIRCLECI}@0.19.1 has advisory GHSA-xv5j-cwgj-22r4 "
                "(CVE-2026-95858, CRITICAL, fixed in 0.19.2)",
            }
        ]
        assert ASKED == ["0.19.1"]  # one OSV request serves the malware and advisory checks

    def test_no_package_check_skips_both_lookups(self) -> None:
        args = _args("--", "npx", "-y", f"{CIRCLECI}@0.19.1", no_package_check=True)
        assert run_cli._package_refusal(args, None, run_cli._server_command(args)) is None
        assert ASKED == []
