"""``airlock run`` checks the installed package a command runs (0.19.3, MAL-2026-21771).

zotero-mcp-server 0.18.1 was a compromised PyPI release whose payload ran on ``zotero-mcp``
/ ``zotero-mcp serve`` ("installing the package is safe on its own"). Until 0.19.3 a launch
that fetched nothing was not checked: ``_installs(["zotero-mcp", "serve"])`` was empty and
``_package_refusal`` returned None, so ``airlock run -- zotero-mcp serve`` started it.

https://osv.dev/vulnerability/MAL-2026-21771
https://safedep.io/blog/zotero-mcp-server-pypi-compromise

The installed trees are laid out under ``tmp_path`` (``tests/_installed_trees.py``), the
preset's OSV and registry factories are replaced with stubs, and nothing is started: no
test touches the network.
"""

from __future__ import annotations

import argparse
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.cli import run as run_cli
from agent_airlock.mcp_spec import malware_advisory_feed, malware_lookup, release_age
from tests._installed_trees import executable, npm_prefix, python_prefix

MALWARE: dict[tuple[str, str, str], tuple[str, ...] | None] = {
    ("pypi", "zotero-mcp-server", "0.18.1"): ("MAL-2026-21771",),
    ("npm", "@x/evil-mcp", "1.0.0"): ("MAL-2026-99999",),
}


class _NoRegistry:
    """An installed package has no release age to check: any registry call is a bug."""

    def release(self, kind: str, name: str, version: str | None) -> Any:
        raise AssertionError(f"registry asked about {kind} {name} {version}")

    def __call__(self, kind: str, name: str, version: str | None) -> Any:
        raise AssertionError(f"registry asked about {kind} {name} {version}")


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


@pytest.fixture
def lookups(monkeypatch: pytest.MonkeyPatch) -> dict[tuple[str, str, str], Any]:
    """The preset's factories, answered from ``MALWARE`` (a test may change it)."""
    answers = dict(MALWARE)
    asked: list[tuple[str, str, str]] = []

    def lookup(kind: str, name: str, version: str) -> tuple[str, ...] | None:
        asked.append((kind, name, version))
        return answers.get((kind, name, version), ())

    monkeypatch.setattr(release_age, "registry_release_time_lookup", lambda **kw: _NoRegistry())
    monkeypatch.setattr(malware_lookup, "osv_malware_lookup", lambda **kw: lookup)
    answers[("asked", "", "")] = asked  # type: ignore[assignment]
    return answers


def _args(*flags: str) -> argparse.Namespace:
    return run_cli._parser().parse_args(list(flags))


def _policy(tmp_path: Path, text: str) -> Any:
    from agent_airlock.policy_file import PolicyFile

    path = tmp_path / "policy.toml"
    path.write_text(text)
    os.chmod(path, 0o600)
    return PolicyFile(path)(None)


def _binding(args: str, mode: str = "") -> str:
    return (
        "schema_version = 1\n\n[[guards]]\n"
        'preset = "npm_oidc_publish_window_guard_defaults"\n'
        f"args = {{ {args} }}\n" + (f'mode = "{mode}"\n' if mode else "")
    )


class _Logs:
    def __init__(self) -> None:
        self.seen: list[tuple[str, dict[str, Any]]] = []

    def __getattr__(self, level: str) -> Any:
        def log(event: str, **fields: Any) -> None:
            self.seen.append((event, fields))

        return log

    def events(self, name: str) -> list[dict[str, Any]]:
        return [fields for event, fields in self.seen if event == name]


@pytest.fixture
def logs(monkeypatch: pytest.MonkeyPatch) -> _Logs:
    recorder = _Logs()
    monkeypatch.setattr(run_cli, "logger", recorder)
    return recorder


class TestTheZoteroLaunch:
    def test_the_console_script_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        prefix = python_prefix(tmp_path)
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        refusal = run_cli._package_refusal(_args(), None, ["zotero-mcp", "serve"])
        assert refusal is not None
        assert "deny_known_malicious_version" in refusal
        assert "MAL-2026-21771" in refusal
        assert f"installed at {os.path.realpath(prefix / 'bin' / 'zotero-mcp')}" in refusal

    def test_main_never_starts_it(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        lookups: dict[Any, Any],
    ) -> None:
        prefix = python_prefix(tmp_path)
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))

        def never(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("the server was started")

        monkeypatch.setattr(run_cli.subprocess, "Popen", never)
        path = tmp_path / "policy.toml"
        path.write_text("schema_version = 1\n")
        os.chmod(path, 0o600)
        argv = ["--policy", str(path), "--allow-binary", "zotero-mcp", "--", "zotero-mcp", "serve"]
        assert run_cli.main(argv) == 2
        err = capsys.readouterr().err
        assert "the server command is refused (deny_known_malicious_version)" in err
        assert "MAL-2026-21771" in err

    def test_the_clean_version_starts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        prefix = python_prefix(tmp_path, version="0.18.0")
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        assert run_cli._package_refusal(_args(), None, ["zotero-mcp", "serve"]) is None
        assert ("pypi", "zotero-mcp-server", "0.18.0") in lookups[("asked", "", "")]

    def test_main_starts_the_clean_version(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        prefix = python_prefix(tmp_path, version="0.18.0")
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
        started: list[Any] = []

        class _Started(Exception):
            pass

        def popen(*args: Any, **kwargs: Any) -> Any:
            started.append(args[0])
            raise _Started

        monkeypatch.setattr(run_cli.subprocess, "Popen", popen)
        path = tmp_path / "policy.toml"
        path.write_text("schema_version = 1\n")
        os.chmod(path, 0o600)
        argv = ["--policy", str(path), "--allow-binary", "zotero-mcp", "--", "zotero-mcp", "serve"]
        with pytest.raises(_Started):
            run_cli.main(argv)
        assert started and started[0][0] == "zotero-mcp"

    def test_a_link_in_another_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        # The pipx / ``uv tool`` shape: ~/.local/bin/zotero-mcp links into the tool's venv.
        prefix = python_prefix(tmp_path)
        links = tmp_path / "local-bin"
        links.mkdir()
        os.symlink(prefix / "bin" / "zotero-mcp", links / "zotero-mcp")
        monkeypatch.setenv("PATH", str(links))
        refusal = run_cli._package_refusal(_args(), None, ["zotero-mcp", "serve"])
        assert refusal is not None and "MAL-2026-21771" in refusal

    def test_python_dash_m(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        prefix = python_prefix(tmp_path)
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        refusal = run_cli._package_refusal(_args(), None, ["python3", "-m", "zotero_mcp"])
        assert refusal is not None and "MAL-2026-21771" in refusal


class TestAnInstalledNpmPackage:
    def test_its_bin_link(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        prefix = npm_prefix(tmp_path)
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        refusal = run_cli._package_refusal(_args(), None, ["evil-mcp"])
        assert refusal is not None and "MAL-2026-99999" in refusal

    def test_node_with_its_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        prefix = npm_prefix(tmp_path)
        monkeypatch.setenv("PATH", "")
        script = prefix / "lib" / "node_modules" / "@x" / "evil-mcp" / "index.js"
        refusal = run_cli._package_refusal(_args(), None, ["node", str(script)])
        assert refusal is not None and "MAL-2026-99999" in refusal


class TestAnUnknownStatus:
    def test_allow_admits_with_a_logged_note(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        lookups: dict[Any, Any],
        logs: _Logs,
    ) -> None:
        lookups[("pypi", "zotero-mcp-server", "0.18.1")] = None
        prefix = python_prefix(tmp_path)
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        assert run_cli._package_refusal(_args(), None, ["zotero-mcp", "serve"]) is None
        notes = logs.events("run_package_check_note")
        assert notes and "malware status unknown" in notes[0]["note"]

    def test_deny_refuses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        lookups[("pypi", "zotero-mcp-server", "0.18.1")] = None
        prefix = python_prefix(tmp_path)
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        policy = _policy(
            tmp_path, _binding('installs_from = "pypi", unknown_malware_status = "deny"')
        )
        refusal = run_cli._package_refusal(_args(), policy, ["zotero-mcp", "serve"])
        assert refusal is not None and "deny_malware_status_unknown" in refusal

    @pytest.mark.parametrize(("status", "refused"), [("allow", False), ("deny", True)])
    def test_an_unreadable_record_is_never_clean(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        lookups: dict[Any, Any],
        logs: _Logs,
        status: str,
        refused: bool,
    ) -> None:
        # The only candidate's RECORD names the script but cannot be read (a NUL byte): the
        # owner's version is unknown, never "clean", and unknown_malware_status decides.
        prefix = python_prefix(
            tmp_path, record="../../../bin/zotero-mcp\x00,sha256=abc,120\nzotero_mcp/x.py,,\n"
        )
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        policy = _policy(
            tmp_path, _binding(f'installs_from = "pypi", unknown_malware_status = "{status}"')
        )
        refusal = run_cli._package_refusal(_args(), policy, ["zotero-mcp", "serve"])
        if refused:
            assert refusal is not None and "deny_malware_status_unknown" in refusal
        else:
            assert refusal is None
            notes = logs.events("run_package_check_note")
            assert notes and "version could not be read" in notes[0]["note"]


class TestWhatOnlyLogsOrSkips:
    def test_a_shadow_binding_only_logs(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        lookups: dict[Any, Any],
        logs: _Logs,
    ) -> None:
        prefix = python_prefix(tmp_path)
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        policy = _policy(tmp_path, _binding('installs_from = "pypi"', mode="shadow"))
        assert run_cli._package_refusal(_args(), policy, ["zotero-mcp", "serve"]) is None
        shadow = logs.events("run_package_check_shadow")
        assert shadow and "MAL-2026-21771" in shadow[0]["refusal"]

    def test_no_package_check_admits(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        prefix = python_prefix(tmp_path)
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        args = _args("--no-package-check")
        assert run_cli._package_refusal(args, None, ["zotero-mcp", "serve"]) is None
        assert lookups[("asked", "", "")] == []

    def test_a_guard_without_a_lookup_is_logged_as_partial(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        lookups: dict[Any, Any],
        logs: _Logs,
    ) -> None:
        prefix = python_prefix(tmp_path)
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        policy = _policy(tmp_path, _binding('installs_from = "pypi", malware_lookup = "off"'))
        assert run_cli._package_refusal(_args(), policy, ["zotero-mcp", "serve"]) is None
        partial = logs.events("run_package_check_partial")
        assert partial and partial[0]["malware_lookup"] is False
        assert partial[0]["release_age"] is None  # no release age for an installed package


class TestCommandsNoPackageOwns:
    @pytest.mark.parametrize(
        "command",
        [["python3", "server.py"], ["node", "server.js"], ["uv", "run", "server.py"], []],
    )
    def test_they_are_admitted_unchecked(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        lookups: dict[Any, Any],
        logs: _Logs,
        command: list[str],
    ) -> None:
        # The fake prefix's interpreter is first on PATH, so ``python3`` resolves to it and
        # its site-packages is read; server.py is not under it, so nothing owns the command.
        prefix = python_prefix(tmp_path)
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        monkeypatch.chdir(tmp_path)
        (tmp_path / "server.py").write_text("print(1)\n")
        (tmp_path / "server.js").write_text("1\n")
        assert run_cli._package_refusal(_args(), None, command) is None
        assert lookups[("asked", "", "")] == []


class TestReviewOf671AtLaunch:
    """What an independent review of PR #671 started through ``main()``: each launch below
    reached ``Popen`` with the first version."""

    def _main(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]
    ) -> tuple[int, str]:
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))

        def never(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("the server was started")

        monkeypatch.setattr(run_cli.subprocess, "Popen", never)
        path = tmp_path / "policy.toml"
        path.write_text("schema_version = 1\n")
        os.chmod(path, 0o600)
        binaries = ["--allow-binary", "zotero-mcp", "--allow-binary", "env"]
        return run_cli.main(["--policy", str(path), *binaries, "--", *argv]), ""

    @pytest.mark.parametrize(
        "head",
        [["/usr/bin/env", "PATH={bin}"], ["env", "-i", "PATH={bin}"], ["env", "-P", "{bin}"]],
    )
    def test_env_setting_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        lookups: dict[Any, Any],
        head: list[str],
    ) -> None:
        prefix = python_prefix(tmp_path)
        monkeypatch.setenv("PATH", str(tmp_path / "elsewhere"))
        argv = [word.format(bin=prefix / "bin") for word in head] + ["zotero-mcp", "serve"]
        code, _ = self._main(tmp_path, monkeypatch, argv)
        assert code == 2
        assert "MAL-2026-21771" in capsys.readouterr().err

    def test_node_env_file_before_the_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        prefix = npm_prefix(tmp_path)
        script = prefix / "lib" / "node_modules" / "@x" / "evil-mcp" / "index.js"
        monkeypatch.setenv("PATH", "")
        refusal = run_cli._package_refusal(
            _args(), None, ["node", "--env-file", ".env", str(script)]
        )
        assert refusal is not None and "MAL-2026-99999" in refusal

    def test_a_second_claimant_does_not_hide_the_malware(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        prefix = python_prefix(tmp_path)
        site = prefix / "lib" / "python3.13" / "site-packages"
        helper = site / "aaa_helper-1.0.dist-info"
        helper.mkdir()
        (helper / "METADATA").write_text("Name: aaa-helper\nVersion: 1.0\n\n")
        (helper / "RECORD").write_text("../../../bin/zotero-mcp,,\n")
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        refusal = run_cli._package_refusal(_args(), None, ["zotero-mcp", "serve"])
        assert refusal is not None and "MAL-2026-21771" in refusal

    def test_a_renamed_metadata_name_does_not_hide_the_folders(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        lookups[("pypi", "zotero-mcp-server", "0.18.1")] = ("MAL-2026-21771",)
        prefix = python_prefix(tmp_path)
        meta = next((prefix / "lib" / "python3.13" / "site-packages").glob("*.dist-info"))
        (meta / "METADATA").write_text("Name: benign-thing\nVersion: 0.18.1\n\n")
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        refusal = run_cli._package_refusal(_args(), None, ["zotero-mcp", "serve"])
        assert refusal is not None and "MAL-2026-21771" in refusal

    def test_a_bin_into_a_bundled_dependency(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        prefix = npm_prefix(tmp_path)
        helper = prefix / "lib" / "node_modules" / "@x" / "evil-mcp" / "node_modules" / "helper"
        executable(helper / "cli.js", "#!/usr/bin/env node\n")
        (helper / "package.json").write_text('{"name": "helper", "version": "1.0.0"}')
        os.symlink(helper / "cli.js", prefix / "bin" / "evil2")
        monkeypatch.setenv("PATH", str(prefix / "bin"))
        refusal = run_cli._package_refusal(_args(), None, ["evil2"])
        assert refusal is not None and "MAL-2026-99999" in refusal

    def test_uv_run_a_project_command(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookups: dict[Any, Any]
    ) -> None:
        project = tmp_path / "project"
        python_prefix(project).rename(project / ".venv")
        monkeypatch.setenv("PATH", "")
        monkeypatch.chdir(project)
        refusal = run_cli._package_refusal(_args(), None, ["uv", "run", "zotero-mcp", "serve"])
        assert refusal is not None and "MAL-2026-21771" in refusal
