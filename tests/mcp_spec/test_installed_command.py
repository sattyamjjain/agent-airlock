"""``installed_owner`` and ``OIDCPublishWindowGuard.judge_installed`` (0.19.3, MAL-2026-21771).

zotero-mcp-server 0.18.1 was a compromised PyPI release whose payload ran when its console
script did (``zotero-mcp serve``): https://osv.dev/vulnerability/MAL-2026-21771. These
tests lay out installed packages under ``tmp_path`` (a venv-shaped prefix, a Windows
``Lib/site-packages`` one, an egg-info install, a ``node_modules`` tree) and resolve
commands against them. Nothing is imported from the fake packages, nothing is started, and
no test touches the network.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agent_airlock.mcp_spec import installed_command
from agent_airlock.mcp_spec.installed_command import InstalledOwner, installed_owner
from agent_airlock.mcp_spec.oidc_publish_window_guard import (
    OIDCPublishWindowGuard,
    OIDCPublishWindowVerdict,
)
from tests._installed_trees import executable as _executable
from tests._installed_trees import npm_prefix, python_prefix
from tests._installed_trees import path_env as _env


class TestAPythonConsoleScript:
    def test_its_distribution_and_version(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        owner = installed_owner(["zotero-mcp", "serve"], env=_env(prefix / "bin"))
        assert owner is not None
        assert (owner.kind, owner.name, owner.version) == ("pypi", "zotero-mcp-server", "0.18.1")
        assert owner.path == os.path.realpath(prefix / "bin" / "zotero-mcp")
        assert "zotero_mcp_server-0.18.1.dist-info" in owner.how

    def test_a_symlink_elsewhere_on_path(self, tmp_path: Path) -> None:
        # pipx and ``uv tool`` put a link in ~/.local/bin pointing into the tool's venv.
        prefix = python_prefix(tmp_path)
        links = tmp_path / "local-bin"
        links.mkdir()
        os.symlink(prefix / "bin" / "zotero-mcp", links / "zotero-mcp")
        owner = installed_owner(["zotero-mcp", "serve"], env=_env(links))
        assert owner is not None and owner.version == "0.18.1"

    def test_through_env_and_sudo(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        env = _env(prefix / "bin")
        for argv in (["env", "A=1", "zotero-mcp", "serve"], ["sudo", "-u", "svc", "zotero-mcp"]):
            owner = installed_owner(argv, env=env)
            assert owner is not None and owner.name == "zotero-mcp-server", argv

    def test_an_absolute_path(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        owner = installed_owner([str(prefix / "bin" / "zotero-mcp"), "serve"], env={"PATH": ""})
        assert owner is not None and owner.version == "0.18.1"

    def test_the_env_shebang(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        script = prefix / "bin" / "zotero-mcp"
        script.write_text("#!/usr/bin/env python3\nimport zotero_mcp\n")
        owner = installed_owner(["zotero-mcp"], env=_env(prefix / "bin"))
        assert owner is not None and owner.version == "0.18.1"

    def test_pips_launcher_for_a_long_interpreter_path(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        python = prefix / "bin" / "python3"
        (prefix / "bin" / "zotero-mcp").write_text(
            f"#!/bin/sh\n'''exec' \"{python}\" \"$0\" \"$@\"\n' '''\nimport zotero_mcp\n"
        )
        owner = installed_owner(["zotero-mcp"], env=_env(prefix / "bin"))
        assert owner is not None and owner.version == "0.18.1"

    def test_the_windows_layout(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path, windows=True)
        owner = installed_owner(["zotero-mcp"], env=_env(prefix / "Scripts"))
        assert owner is not None
        assert (owner.name, owner.version) == ("zotero-mcp-server", "0.18.1")

    def test_an_egg_info_install(self, tmp_path: Path) -> None:
        prefix = tmp_path / "eggenv"
        python = _executable(prefix / "bin" / "python3", "stand-in\n")
        site = prefix / "lib" / "python3.13" / "site-packages"
        egg = site / "zotero_mcp_server-0.18.1-py3.13.egg-info"
        egg.mkdir(parents=True)
        (egg / "PKG-INFO").write_text("Name: zotero-mcp-server\nVersion: 0.18.1\n\n")
        (egg / "installed-files.txt").write_text("../../../../bin/zotero-mcp\nPKG-INFO\n")
        _executable(prefix / "bin" / "zotero-mcp", f"#!{python}\nimport zotero_mcp\n")
        owner = installed_owner(["zotero-mcp"], env=_env(prefix / "bin"))
        assert owner is not None and owner.version == "0.18.1"

    def test_the_name_comes_from_metadata_not_the_folder(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        meta = next((prefix / "lib" / "python3.13" / "site-packages").glob("*.dist-info"))
        (meta / "METADATA").write_text("Name: Zotero.MCP_Server\nVersion: 0.18.1\n\n")
        owner = installed_owner(["zotero-mcp"], env=_env(prefix / "bin"))
        assert owner is not None and owner.name == "Zotero.MCP_Server"


class TestPythonDashM:
    def test_the_module_owner(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        owner = installed_owner(["python3", "-m", "zotero_mcp", "serve"], env=_env(prefix / "bin"))
        assert owner is not None
        assert (owner.name, owner.version) == ("zotero-mcp-server", "0.18.1")
        assert owner.path.endswith(os.path.join("zotero_mcp", "__init__.py"))

    @pytest.mark.parametrize(
        "argv",
        [
            ["python3", "-Bm", "zotero_mcp"],
            ["python3", "-mzotero_mcp"],
            ["python3", "-X", "dev", "-m", "zotero_mcp"],
            ["env", "PYTHONPATH=x", "python3", "-m", "zotero_mcp"],
            ["timeout", "60", "python3", "-m", "zotero_mcp"],
        ],
    )
    def test_its_spellings(self, tmp_path: Path, argv: list[str]) -> None:
        prefix = python_prefix(tmp_path)
        owner = installed_owner(argv, env=_env(prefix / "bin"))
        assert owner is not None and owner.version == "0.18.1", argv

    def test_a_file_under_site_packages(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        module = prefix / "lib" / "python3.13" / "site-packages" / "zotero_mcp" / "__init__.py"
        owner = installed_owner(["python3", str(module)], env=_env(prefix / "bin"))
        assert owner is not None and owner.version == "0.18.1"

    def test_another_programs_python_argument_is_not_read_as_its_own(self, tmp_path: Path) -> None:
        # ``zotero-mcp --interpreter python3 -m json`` runs zotero-mcp, whatever it is given.
        prefix = python_prefix(tmp_path)
        argv = ["zotero-mcp", "--interpreter", "python3", "-m", "json"]
        owner = installed_owner(argv, env=_env(prefix / "bin"))
        assert owner is not None and owner.name == "zotero-mcp-server"


class TestNpm:
    def test_a_global_bin_link(self, tmp_path: Path) -> None:
        prefix = npm_prefix(tmp_path)
        owner = installed_owner(["evil-mcp"], env=_env(prefix / "bin"))
        assert owner is not None
        assert (owner.kind, owner.name, owner.version) == ("npm", "@x/evil-mcp", "1.0.0")

    def test_node_with_the_file(self, tmp_path: Path) -> None:
        prefix = npm_prefix(tmp_path)
        script = prefix / "lib" / "node_modules" / "@x" / "evil-mcp" / "index.js"
        owner = installed_owner(["node", "--no-warnings", str(script)], env={"PATH": ""})
        assert owner is not None and owner.name == "@x/evil-mcp"

    def test_the_nearest_node_modules_decides(self, tmp_path: Path) -> None:
        root = tmp_path / "app" / "node_modules" / "outer"
        inner = root / "node_modules" / "inner"
        _executable(inner / "cli.js", "#!/usr/bin/env node\n")
        (inner / "package.json").write_text('{"name": "inner", "version": "2.0.0"}')
        (root / "package.json").write_text('{"name": "outer", "version": "1.0.0"}')
        owner = installed_owner(["node", str(inner / "cli.js")], env={"PATH": ""})
        assert owner is not None and (owner.name, owner.version) == ("inner", "2.0.0")

    def test_an_unreadable_manifest_is_an_unknown_version(self, tmp_path: Path) -> None:
        prefix = npm_prefix(tmp_path, manifest="{not json")
        owner = installed_owner(["evil-mcp"], env=_env(prefix / "bin"))
        assert owner is not None
        assert owner.kind == "npm" and owner.version == ""


class TestNoOwner:
    @pytest.mark.parametrize(
        "argv",
        [
            ["python3", "server.py"],
            ["python3", "-c", "print(1)"],
            ["node", "server.js"],
            ["node", "-e", "1"],
            ["no-such-program"],
            [],
            [""],
        ],
    )
    def test_a_command_no_package_owns(self, tmp_path: Path, argv: list[str]) -> None:
        prefix = python_prefix(tmp_path)
        (tmp_path / "server.py").write_text("print(1)\n")
        (tmp_path / "server.js").write_text("1\n")
        assert installed_owner(argv, env=_env(prefix / "bin")) is None

    def test_a_script_outside_any_package(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        _executable(tmp_path / "tools" / "serve", f"#!{prefix / 'bin' / 'python3'}\nprint(1)\n")
        assert installed_owner(["serve"], env=_env(tmp_path / "tools")) is None

    def test_a_binary_is_not_read(self, tmp_path: Path) -> None:
        (tmp_path / "bin").mkdir()
        binary = tmp_path / "bin" / "server"
        binary.write_bytes(b"\x7fELF\x02\x01\x01")
        binary.chmod(0o755)
        assert installed_owner(["server"], env=_env(tmp_path / "bin")) is None


class TestWhatCannotBeReadIsNotNoOwner:
    def test_a_record_with_a_nul_byte(self, tmp_path: Path) -> None:
        prefix = python_prefix(
            tmp_path,
            record="../../../bin/zotero-mcp\x00,sha256=abc,120\nzotero_mcp/__init__.py,,\n",
        )
        owner = installed_owner(["zotero-mcp"], env=_env(prefix / "bin"))
        assert owner is not None and owner.version == ""
        assert "cannot be read" in owner.how

    def test_a_record_over_the_size_bound(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        prefix = python_prefix(tmp_path)
        monkeypatch.setattr(installed_command, "MAX_FILE_BYTES", 16)
        owner = installed_owner(["zotero-mcp"], env=_env(prefix / "bin"))
        assert owner is not None and owner.version == ""
        assert "size bound" in owner.how

    def test_more_file_lists_than_the_bound(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        prefix = python_prefix(tmp_path)
        site = prefix / "lib" / "python3.13" / "site-packages"
        for index in range(5):
            other = site / f"aaa{index}-1.0.dist-info"  # sorted before the owner
            other.mkdir()
            (other / "RECORD").write_text("aaa/__init__.py,,\n")
        monkeypatch.setattr(installed_command, "MAX_FILE_LISTS", 3)
        owner = installed_owner(["zotero-mcp"], env=_env(prefix / "bin"))
        assert owner is not None and owner.version == ""
        assert "more than 3 file lists" in owner.how

    def test_an_error_while_reading(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        def broken(self: object, argv: list[str]) -> InstalledOwner | None:
            raise RuntimeError("boom")

        monkeypatch.setattr(installed_command._Reader, "owner", broken)
        owner = installed_owner(["zotero-mcp"], env={"PATH": ""})
        assert owner is not None and owner.version == ""
        assert "RuntimeError" in owner.how


def _stub(answers: dict[tuple[str, str, str], tuple[str, ...] | None]) -> object:
    def lookup(kind: str, name: str, version: str) -> tuple[str, ...] | None:
        return answers.get((kind, name, version), ())

    return lookup


class TestJudgeInstalled:
    MAL = {("pypi", "zotero-mcp-server", "0.18.1"): ("MAL-2026-21771",)}

    def test_a_listed_version_is_refused(self) -> None:
        guard = OIDCPublishWindowGuard(malware_lookup=_stub(self.MAL))
        decision = guard.judge_installed(
            "pypi", "zotero-mcp-server", "0.18.1", path="/venv/bin/zotero-mcp"
        )
        assert decision.verdict is OIDCPublishWindowVerdict.DENY_KNOWN_MALICIOUS_VERSION
        assert "MAL-2026-21771" in decision.detail
        assert "installed at /venv/bin/zotero-mcp" in decision.detail
        assert (decision.matched_package, decision.matched_version) == (
            "zotero-mcp-server",
            "0.18.1",
        )

    def test_the_name_is_normalised_before_the_lookup(self) -> None:
        guard = OIDCPublishWindowGuard(malware_lookup=_stub(self.MAL))
        decision = guard.judge_installed("pypi", "Zotero_MCP.Server", "0.18.1")
        assert not decision.allowed

    def test_a_clean_version_is_admitted_with_no_note(self) -> None:
        guard = OIDCPublishWindowGuard(malware_lookup=_stub(self.MAL))
        decision = guard.judge_installed("pypi", "zotero-mcp-server", "0.18.0")
        assert decision.allowed and decision.notes == ()

    def test_no_release_age_is_checked(self) -> None:
        def never(kind: str, name: str, version: str | None) -> object:
            raise AssertionError("an installed package has no release age to check")

        from datetime import timedelta

        guard = OIDCPublishWindowGuard(
            malware_lookup=_stub(self.MAL),
            min_release_age=timedelta(days=7),
            release_time_lookup=never,
        )
        assert guard.judge_installed("pypi", "zotero-mcp-server", "0.18.0").allowed

    def test_a_blast_list_pair(self) -> None:
        guard = OIDCPublishWindowGuard(blast_list=frozenset({("pypi", "evil-pkg", "1.0.0")}))
        decision = guard.judge_installed("pypi", "evil_pkg", "1.0")
        assert decision.verdict is OIDCPublishWindowVerdict.DENY_KNOWN_MALICIOUS_VERSION

    def test_a_pair_in_the_other_ecosystem_does_not_match(self) -> None:
        guard = OIDCPublishWindowGuard(blast_list=frozenset({("npm", "evil-pkg", "1.0.0")}))
        assert guard.judge_installed("pypi", "evil-pkg", "1.0.0").allowed

    def test_a_blocked_package_whatever_its_version(self) -> None:
        guard = OIDCPublishWindowGuard(
            blocked_packages=frozenset({("npm", "@x/evil-mcp")}), installs_from="any"
        )
        for version in ("1.0.0", ""):
            decision = guard.judge_installed("npm", "@x/evil-mcp", version)
            assert decision.verdict is OIDCPublishWindowVerdict.DENY_KNOWN_MALICIOUS_VERSION

    @pytest.mark.parametrize("version", ["0.18.1", ""])
    def test_an_unknown_status_is_a_note_under_allow(self, version: str) -> None:
        lookup = _stub({("pypi", "zotero-mcp-server", "0.18.1"): None})
        guard = OIDCPublishWindowGuard(malware_lookup=lookup, malware_snapshot_as_of="2026-12-11")
        decision = guard.judge_installed("pypi", "zotero-mcp-server", version, path="/p")
        assert decision.allowed
        assert len(decision.notes) == 1 and "malware status unknown" in decision.notes[0]
        assert "snapshot as of 2026-12-11" in decision.notes[0]

    @pytest.mark.parametrize("version", ["0.18.1", ""])
    def test_an_unknown_status_is_refused_under_deny(self, version: str) -> None:
        lookup = _stub({("pypi", "zotero-mcp-server", "0.18.1"): None})
        guard = OIDCPublishWindowGuard(malware_lookup=lookup, unknown_malware_status="deny")
        decision = guard.judge_installed("pypi", "zotero-mcp-server", version)
        assert decision.verdict is OIDCPublishWindowVerdict.DENY_MALWARE_STATUS_UNKNOWN

    def test_a_lookup_that_raises_is_an_unknown_status(self) -> None:
        def broken(kind: str, name: str, version: str) -> tuple[str, ...]:
            raise OSError("offline")

        guard = OIDCPublishWindowGuard(malware_lookup=broken, unknown_malware_status="deny")
        decision = guard.judge_installed("pypi", "zotero-mcp-server", "0.18.1")
        assert decision.verdict is OIDCPublishWindowVerdict.DENY_MALWARE_STATUS_UNKNOWN

    def test_without_a_lookup_only_the_lists_apply(self) -> None:
        guard = OIDCPublishWindowGuard()
        decision = guard.judge_installed("pypi", "zotero-mcp-server", "0.18.1")
        assert decision.allowed and decision.notes == ()

    @pytest.mark.parametrize(
        ("kind", "name", "version"),
        [("cargo", "x", "1"), ("pypi", None, "1"), ("npm", "x", 1)],
    )
    def test_an_unreadable_request_is_refused(
        self, kind: object, name: object, version: object
    ) -> None:
        decision = OIDCPublishWindowGuard().judge_installed(kind, name, version)  # type: ignore[arg-type]
        assert decision.verdict is OIDCPublishWindowVerdict.DENY_UNINSPECTABLE
