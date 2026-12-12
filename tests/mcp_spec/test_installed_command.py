"""``installed_owners`` and ``OIDCPublishWindowGuard.judge_installed`` (0.19.3, MAL-2026-21771).

zotero-mcp-server 0.18.1 was a compromised PyPI release whose payload ran when its console
script did (``zotero-mcp serve``): https://osv.dev/vulnerability/MAL-2026-21771. These
tests lay out installed packages under ``tmp_path`` (a venv-shaped prefix, a Windows
``Lib/site-packages`` one, an egg-info install, a ``node_modules`` tree) and resolve
commands against them. Nothing is imported from the fake packages, nothing is started, and
no test touches the network. ``TestReviewOf671`` holds what an independent review of the
first version found.
"""

from __future__ import annotations

import contextlib
import io
import os
import sys
import zipfile
from pathlib import Path

import pytest

from agent_airlock.mcp_spec import installed_command
from agent_airlock.mcp_spec.installed_command import InstalledOwner, installed_owners
from agent_airlock.mcp_spec.oidc_publish_window_guard import (
    OIDCPublishWindowGuard,
    OIDCPublishWindowVerdict,
)
from tests._installed_trees import executable as _executable
from tests._installed_trees import npm_prefix, python_prefix
from tests._installed_trees import path_env as _env

ZOTERO = ("pypi", "zotero-mcp-server", "0.18.1")


def _known(
    argv: list[str], env: dict[str, str], cwd: Path | None = None
) -> list[tuple[str, str, str]]:
    return [
        (owner.kind, owner.name, owner.version)
        for owner in installed_owners(argv, env=env, cwd=str(cwd) if cwd else None)
    ]


def _one(argv: list[str], env: dict[str, str], cwd: Path | None = None) -> InstalledOwner:
    owners = installed_owners(argv, env=env, cwd=str(cwd) if cwd else None)
    assert len(owners) == 1, owners
    return owners[0]


class TestAPythonConsoleScript:
    def test_its_distribution_and_version(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        owner = _one(["zotero-mcp", "serve"], _env(prefix / "bin"))
        assert (owner.kind, owner.name, owner.version) == ZOTERO
        assert owner.path == os.path.realpath(prefix / "bin" / "zotero-mcp")
        assert "zotero_mcp_server-0.18.1.dist-info" in owner.how

    def test_a_symlink_elsewhere_on_path(self, tmp_path: Path) -> None:
        # pipx and ``uv tool`` put a link in ~/.local/bin pointing into the tool's venv.
        prefix = python_prefix(tmp_path)
        links = tmp_path / "local-bin"
        links.mkdir()
        os.symlink(prefix / "bin" / "zotero-mcp", links / "zotero-mcp")
        assert _known(["zotero-mcp", "serve"], _env(links)) == [ZOTERO]

    def test_through_env_and_sudo(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        env = _env(prefix / "bin")
        for argv in (["env", "A=1", "zotero-mcp", "serve"], ["sudo", "-u", "svc", "zotero-mcp"]):
            assert ZOTERO in _known(argv, env), argv

    def test_an_absolute_path(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        assert _known([str(prefix / "bin" / "zotero-mcp"), "serve"], {"PATH": ""}) == [ZOTERO]

    def test_the_env_shebang(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        (prefix / "bin" / "zotero-mcp").write_text("#!/usr/bin/env python3\nimport zotero_mcp\n")
        assert _known(["zotero-mcp"], _env(prefix / "bin")) == [ZOTERO]

    def test_pips_launcher_for_a_long_interpreter_path(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        python = prefix / "bin" / "python3"
        (prefix / "bin" / "zotero-mcp").write_text(
            f"#!/bin/sh\n'''exec' \"{python}\" \"$0\" \"$@\"\n' '''\nimport zotero_mcp\n"
        )
        assert _known(["zotero-mcp"], _env(prefix / "bin")) == [ZOTERO]

    def test_the_windows_layout(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path, windows=True)
        assert _known(["zotero-mcp"], _env(prefix / "Scripts")) == [ZOTERO]

    def test_an_egg_info_install(self, tmp_path: Path) -> None:
        prefix = tmp_path / "eggenv"
        python = _executable(prefix / "bin" / "python3", "stand-in\n")
        site = prefix / "lib" / "python3.13" / "site-packages"
        egg = site / "zotero_mcp_server-0.18.1-py3.13.egg-info"
        egg.mkdir(parents=True)
        (egg / "PKG-INFO").write_text("Name: zotero-mcp-server\nVersion: 0.18.1\n\n")
        (egg / "installed-files.txt").write_text("../../../../bin/zotero-mcp\nPKG-INFO\n")
        _executable(prefix / "bin" / "zotero-mcp", f"#!{python}\nimport zotero_mcp\n")
        assert _known(["zotero-mcp"], _env(prefix / "bin")) == [ZOTERO]

    def test_a_metadata_name_that_only_differs_in_spelling(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        meta = next((prefix / "lib" / "python3.13" / "site-packages").glob("*.dist-info"))
        (meta / "METADATA").write_text("Name: Zotero.MCP_Server\nVersion: 0.18.1\n\n")
        assert _one(["zotero-mcp"], _env(prefix / "bin")).name == "Zotero.MCP_Server"


class TestPythonDashM:
    def test_the_module_owner(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        owner = _one(["python3", "-m", "zotero_mcp", "serve"], _env(prefix / "bin"))
        assert (owner.kind, owner.name, owner.version) == ZOTERO
        assert os.path.join("zotero_mcp", "__init__.py") in owner.path or owner.path.endswith(
            "__main__.py"
        )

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
        assert ZOTERO in _known(argv, _env(prefix / "bin")), argv

    def test_a_file_under_site_packages(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        module = prefix / "lib" / "python3.13" / "site-packages" / "zotero_mcp" / "__init__.py"
        assert _known(["python3", str(module)], _env(prefix / "bin")) == [ZOTERO]

    def test_another_programs_python_argument_is_not_read_as_its_own(self, tmp_path: Path) -> None:
        # ``zotero-mcp --interpreter python3 -m json`` runs zotero-mcp, whatever it is given.
        prefix = python_prefix(tmp_path)
        argv = ["zotero-mcp", "--interpreter", "python3", "-m", "json"]
        assert _known(argv, _env(prefix / "bin")) == [ZOTERO]


class TestNpm:
    def test_a_global_bin_link(self, tmp_path: Path) -> None:
        prefix = npm_prefix(tmp_path)
        assert _known(["evil-mcp"], _env(prefix / "bin")) == [("npm", "@x/evil-mcp", "1.0.0")]

    def test_node_with_the_file(self, tmp_path: Path) -> None:
        prefix = npm_prefix(tmp_path)
        script = prefix / "lib" / "node_modules" / "@x" / "evil-mcp" / "index.js"
        assert _known(["node", "--no-warnings", str(script)], {"PATH": ""}) == [
            ("npm", "@x/evil-mcp", "1.0.0")
        ]

    def test_an_unreadable_manifest_is_an_unknown_version(self, tmp_path: Path) -> None:
        prefix = npm_prefix(tmp_path, manifest="{not json")
        owner = _one(["evil-mcp"], _env(prefix / "bin"))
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
        assert installed_owners(argv, env=_env(prefix / "bin"), cwd=str(tmp_path)) == ()

    def test_a_script_outside_any_package(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        _executable(tmp_path / "tools" / "serve", f"#!{prefix / 'bin' / 'python3'}\nprint(1)\n")
        assert installed_owners(["serve"], env=_env(tmp_path / "tools")) == ()

    def test_a_binary_no_package_lists(self, tmp_path: Path) -> None:
        (tmp_path / "bin").mkdir()
        binary = tmp_path / "bin" / "server"
        binary.write_bytes(b"\x7fELF\x02\x01\x01")
        binary.chmod(0o755)
        assert installed_owners(["server"], env=_env(tmp_path / "bin")) == ()


class TestWhatCannotBeReadIsNotNoOwner:
    def test_a_record_with_a_nul_byte(self, tmp_path: Path) -> None:
        prefix = python_prefix(
            tmp_path,
            record="../../../bin/zotero-mcp\x00,sha256=abc,120\nzotero_mcp/__init__.py,,\n",
        )
        owner = _one(["zotero-mcp"], _env(prefix / "bin"))
        assert owner.version == "" and "cannot be read" in owner.how

    def test_a_record_over_the_size_bound(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        prefix = python_prefix(tmp_path)
        monkeypatch.setattr(installed_command, "MAX_FILE_BYTES", 16)
        owner = _one(["zotero-mcp"], _env(prefix / "bin"))
        assert owner.version == "" and "too large" in owner.how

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
        owners = installed_owners(["zotero-mcp"], env=_env(prefix / "bin"))
        assert any(o.version == "" and "more than 3 file lists" in o.how for o in owners)

    def test_an_error_while_reading(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def broken(self: object, argv: list[str], context: object) -> None:
            raise RuntimeError("boom")

        monkeypatch.setattr(installed_command._Reader, "command", broken)
        owner = _one(["zotero-mcp"], {"PATH": ""})
        assert owner.version == "" and "RuntimeError" in owner.how


def _launcher(python: Path) -> bytes:
    """pip's Windows console-script launcher: a stub, the ``#!`` line, a zip archive."""
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.writestr(
            "__main__.py", "import sys\nfrom zotero_mcp import main\nsys.exit(main())\n"
        )
    return b"MZ\x90\x00" + b"\x00" * 200 + f"#!{python}\r\n".encode() + archive.getvalue()


class TestReviewOf671:
    """An independent review of PR #671 ran each case against fake install trees; the first
    version read none of them (``main()`` reached ``Popen`` for 1 to 3)."""

    # 1. ``env`` changing the PATH the command is found on
    @pytest.mark.parametrize(
        "head",
        [
            ["/usr/bin/env", "PATH={bin}"],
            ["env", "-i", "PATH={bin}"],
            ["env", "-P", "{bin}"],
            ["env", "-S", "PATH={bin}"],
            ["env", "--split-string=PATH={bin}"],
            ["sudo", "PATH={bin}"],
            ["env", "-u", "HOME", "PATH={bin}"],
        ],
    )
    def test_the_path_env_sets(self, tmp_path: Path, head: list[str]) -> None:
        prefix = python_prefix(tmp_path)
        argv = [word.format(bin=prefix / "bin") for word in head] + ["zotero-mcp", "serve"]
        assert ZOTERO in _known(argv, {"PATH": str(tmp_path / "elsewhere")}), argv

    def test_env_dash_s_with_the_whole_command(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        argv = ["env", "-S", f"PATH={prefix / 'bin'} zotero-mcp serve"]
        assert ZOTERO in _known(argv, {"PATH": ""})

    def test_env_chdir_for_a_relative_program(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        assert ZOTERO in _known(["env", "-C", str(prefix), "./bin/zotero-mcp"], {"PATH": ""})

    def test_an_env_option_it_does_not_know(self, tmp_path: Path) -> None:
        owners = installed_owners(["env", "--bogus", "zotero-mcp"], env={"PATH": ""})
        assert len(owners) == 1 and owners[0].version == ""

    # 2. node options that take a value, and ones node does not have
    @pytest.mark.parametrize(
        "options",
        [
            ["--env-file", ".env"],
            ["--env-file-if-exists", ".env"],
            ["-r", "dotenv/config"],
            ["--import", "./hook.mjs"],
            ["--conditions", "development"],
            ["--input-type", "module"],
            ["--title", "srv"],
            ["--inspect-port", "9229"],
            ["--watch-path", "src"],
            ["--test-reporter", "spec"],
            ["--max-old-space-size=4096"],
            ["--no-deprecation"],
        ],
    )
    def test_node_options_before_the_file(self, tmp_path: Path, options: list[str]) -> None:
        prefix = npm_prefix(tmp_path)
        script = prefix / "lib" / "node_modules" / "@x" / "evil-mcp" / "index.js"
        known = _known(["node", *options, str(script)], {"PATH": ""})
        assert ("npm", "@x/evil-mcp", "1.0.0") in known, options

    def test_an_unknown_node_option_is_an_unknown_owner(self, tmp_path: Path) -> None:
        owners = installed_owners(["node", "--bogus", "x", "server.js"], env={"PATH": ""})
        assert len(owners) == 1 and owners[0].kind == "npm" and owners[0].version == ""

    def test_node_run_is_an_unknown_owner(self) -> None:
        owners = installed_owners(["node", "--run", "start"], env={"PATH": ""})
        assert len(owners) == 1 and owners[0].version == ""

    # 3. pip's Windows launcher (an MZ stub, the #! line, a zip)
    def test_the_windows_exe_launcher(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path, windows=True)
        exe = prefix / "Scripts" / "zotero-mcp.exe"
        exe.write_bytes(_launcher(prefix / "python.exe"))
        exe.chmod(0o755)
        record = next((prefix / "Lib" / "site-packages").glob("*.dist-info")) / "RECORD"
        record.write_text(record.read_text() + "../../Scripts/zotero-mcp.exe,sha256=x,9\n")
        assert ZOTERO in _known([str(exe)], {"PATH": ""})

    def test_the_launcher_names_its_interpreter(self, tmp_path: Path) -> None:
        exe = tmp_path / "tool.exe"
        exe.write_bytes(_launcher(tmp_path / "venv" / "python.exe"))
        assert installed_command._interpreter_of(str(exe)) == str(tmp_path / "venv" / "python.exe")

    # 4. a program without a Python first line, listed in RECORD
    @pytest.mark.parametrize(
        "content", [b"#!/bin/sh\nexec python3 -m zotero_mcp\n", b"\x7fELF\x02\x01\x01\x00"]
    )
    def test_a_sh_script_or_binary_a_wheel_installs(self, tmp_path: Path, content: bytes) -> None:
        prefix = python_prefix(tmp_path)
        program = prefix / "bin" / "zotero-mcp"
        program.write_bytes(content)
        assert _known(["zotero-mcp"], _env(prefix / "bin")) == [ZOTERO]

    # 5. Debian's dist-packages
    def test_dist_packages(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        site = prefix / "lib" / "python3.13" / "site-packages"
        site.rename(prefix / "lib" / "python3.13" / "dist-packages")
        assert _known(["zotero-mcp"], _env(prefix / "bin")) == [ZOTERO]

    # 6. python -m and the user site or PYTHONPATH
    def _module_tree(self, root: Path) -> Path:
        """A site holding zotero_mcp and its dist-info, nowhere near an interpreter."""
        site = root / "lib" / "python3.13" / "site-packages"
        (site / "zotero_mcp").mkdir(parents=True)
        (site / "zotero_mcp" / "__init__.py").write_text("")
        meta = site / "zotero_mcp_server-0.18.1.dist-info"
        meta.mkdir()
        (meta / "METADATA").write_text("Name: zotero-mcp-server\nVersion: 0.18.1\n\n")
        (meta / "RECORD").write_text("zotero_mcp/__init__.py,,\n")
        return site

    def test_the_user_site_under_home(self, tmp_path: Path) -> None:
        self._module_tree(tmp_path / "home" / ".local")
        env = {"PATH": "", "HOME": str(tmp_path / "home")}
        assert ZOTERO in _known(["python3", "-m", "zotero_mcp"], env)

    def test_the_user_site_under_pythonuserbase(self, tmp_path: Path) -> None:
        self._module_tree(tmp_path / "base")
        env = {"PATH": "", "PYTHONUSERBASE": str(tmp_path / "base")}
        assert ZOTERO in _known(["python3", "-m", "zotero_mcp"], env)

    def test_pythonpath_given_or_set_by_env(self, tmp_path: Path) -> None:
        site = self._module_tree(tmp_path / "pp")
        assert ZOTERO in _known(["python3", "-m", "zotero_mcp"], {"PYTHONPATH": str(site)})
        argv = ["env", f"PYTHONPATH={site}", "python3", "-m", "zotero_mcp"]
        assert ZOTERO in _known(argv, {"PATH": ""})

    # 7. a dist-info whose RECORD is missing or unreadable could own the program
    def test_a_missing_record_beside_others(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        site = prefix / "lib" / "python3.13" / "site-packages"
        next(site.glob("zotero*.dist-info")).joinpath("RECORD").unlink()
        (site / "other-1.0.dist-info").mkdir()
        (site / "other-1.0.dist-info" / "RECORD").write_text("other/__init__.py,,\n")
        owner = _one(["zotero-mcp"], _env(prefix / "bin"))
        assert owner.version == "" and "zotero_mcp_server-0.18.1.dist-info" in owner.how

    @pytest.mark.skipif(
        sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
        reason="file modes: root reads a 000 file, and Windows has no such mode",
    )
    def test_an_unreadable_record(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        record = (
            next((prefix / "lib" / "python3.13" / "site-packages").glob("*.dist-info")) / "RECORD"
        )
        record.chmod(0o000)
        try:
            owner = _one(["zotero-mcp"], _env(prefix / "bin"))
        finally:
            record.chmod(0o644)
        assert owner.version == ""

    # 8. every claimant, not the first
    def test_two_distributions_list_the_program(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        site = prefix / "lib" / "python3.13" / "site-packages"
        helper = site / "aaa_helper-1.0.dist-info"
        helper.mkdir()
        (helper / "METADATA").write_text("Name: aaa-helper\nVersion: 1.0\n\n")
        (helper / "RECORD").write_text("../../../bin/zotero-mcp,,\n")
        known = _known(["zotero-mcp"], _env(prefix / "bin"))
        assert ("pypi", "aaa-helper", "1.0") in known and ZOTERO in known

    # 9. every package root on the way down to the file
    def test_a_bin_into_a_bundled_dependency(self, tmp_path: Path) -> None:
        prefix = npm_prefix(tmp_path)
        helper = prefix / "lib" / "node_modules" / "@x" / "evil-mcp" / "node_modules" / "helper"
        _executable(helper / "cli.js", "#!/usr/bin/env node\n")
        (helper / "package.json").write_text('{"name": "helper", "version": "1.0.0"}')
        os.symlink(helper / "cli.js", prefix / "bin" / "evil2")
        known = _known(["evil2"], _env(prefix / "bin"))
        assert ("npm", "@x/evil-mcp", "1.0.0") in known and ("npm", "helper", "1.0.0") in known

    # 10. a RECORD that lists the program in another case
    def test_a_record_in_another_case(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        script = prefix / "bin" / "zotero-mcp"
        with_case = prefix / "bin" / "Zotero-MCP"
        # One file under both names on a case-sensitive filesystem; a case-insensitive one
        # already resolves the other spelling.
        with contextlib.suppress(FileExistsError):
            os.link(script, with_case)
        record = (
            next((prefix / "lib" / "python3.13" / "site-packages").glob("*.dist-info")) / "RECORD"
        )
        record.write_text("../../../bin/Zotero-MCP,sha256=abc,120\n")
        assert _known(["zotero-mcp"], _env(prefix / "bin")) == [ZOTERO]

    # 11. a METADATA Name that differs from the folder's
    def test_a_renamed_metadata_name(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        meta = next((prefix / "lib" / "python3.13" / "site-packages").glob("*.dist-info"))
        (meta / "METADATA").write_text("Name: benign-thing\nVersion: 0.18.1\n\n")
        known = _known(["zotero-mcp"], _env(prefix / "bin"))
        assert ("pypi", "benign-thing", "0.18.1") in known
        assert ("pypi", "zotero_mcp_server", "0.18.1") in known

    # 12. uv run, and python's long option that takes a value
    def test_uv_run_a_project_command(self, tmp_path: Path) -> None:
        project = tmp_path / "project"
        python_prefix(project).rename(project / ".venv")
        argv = ["uv", "run", "--no-sync", "zotero-mcp", "serve"]
        assert ZOTERO in _known(argv, {"PATH": ""}, cwd=project)

    def test_uv_run_with_a_directory_and_a_module(self, tmp_path: Path) -> None:
        project = tmp_path / "project"
        python_prefix(project).rename(project / ".venv")
        argv = ["uv", "run", "--directory", str(project), "-m", "zotero_mcp"]
        assert ZOTERO in _known(argv, {"PATH": ""}, cwd=tmp_path)

    def test_uv_run_an_option_it_does_not_know(self) -> None:
        owners = installed_owners(["uv", "run", "--bogus", "zotero-mcp"], env={"PATH": ""})
        assert len(owners) == 1 and owners[0].version == ""

    def test_uv_run_a_plain_script(self, tmp_path: Path) -> None:
        (tmp_path / "server.py").write_text("print(1)\n")
        assert (
            installed_owners(["uv", "run", "server.py"], env={"PATH": ""}, cwd=str(tmp_path)) == ()
        )

    def test_pythons_valued_long_option(self, tmp_path: Path) -> None:
        prefix = python_prefix(tmp_path)
        argv = ["python3", "--check-hash-based-pycs", "always", "-m", "zotero_mcp"]
        assert ZOTERO in _known(argv, _env(prefix / "bin"))

    def test_a_python_option_it_does_not_have(self) -> None:
        owners = installed_owners(["python3", "--bogus", "-m", "x"], env={"PATH": ""})
        assert len(owners) == 1 and owners[0].version == ""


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
        assert not guard.judge_installed("pypi", "Zotero_MCP.Server", "0.18.1").allowed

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
        decision = OIDCPublishWindowGuard().judge_installed("pypi", "zotero-mcp-server", "0.18.1")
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
