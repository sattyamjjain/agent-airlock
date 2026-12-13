"""The startup-hook self-check (0.10.27): executable ``.pth`` lines and *customize modules.

``site`` runs a ``.pth`` line that starts with ``import`` and a space or a tab, and imports
``sitecustomize`` / ``usercustomize``, while the interpreter starts: before any code of the
program's own, and so before this library. ``runtime.startup_hooks.check_startup_hooks``
lists them; ``AirlockConfig(startup_hook_check=...)`` runs that walk once per process on
the first guarded call and, under ``deny``, refuses every call that config guards while a
hook is not allowlisted. Nothing here can stop a hook that already ran.

Every hook in these tests lives in a temporary site directory or under
``tests/fixtures/startup_hooks/`` and does nothing: the one executable line imports a module
name that exists nowhere, and the customize modules are ``pass``. ``site`` and ``sys.path``
are monkeypatched to those directories, so the walk never reads the real interpreter's
site-packages (``tests/conftest.py`` also keeps the host's own directories out of it).

Since 0.10.36 the check is on by default as ``warn``, and hooks every install has
(setuptools, virtualenv, a setuptools editable install, the interpreter's own customize
module) are recognised as benign by their content, their place and who installed them.
"""

from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import json
import os
import shutil
import site
import sys
import warnings
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig
from agent_airlock.runtime import StartupHookKind, check_startup_hooks
from agent_airlock.runtime import startup_hooks as hooks_module
from agent_airlock.runtime.startup_hooks import (
    COVERAGE_PTH_LINES,
    KNOWN_INCIDENT_HOOKS,
    SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES,
    StartupHookReport,
    normalize_allowlist,
    process_startup_hook_report,
)
from agent_airlock.self_heal import BlockReason
from agent_airlock.testing import reset_startup_hook_check

# Every test that plants a hook and guards a call gets the one RuntimeWarning per process;
# the tests that assert on it record it themselves.
pytestmark = pytest.mark.filterwarnings(
    "ignore:agent-airlock. this Python interpreter ran startup hooks:RuntimeWarning"
)

#: The one executable line used here. ``airlock_placeholder_noop`` is no module anywhere,
#: and no test runs ``site`` over these files, so the line is only ever read.
IMPORT_LINE = "import airlock_placeholder_noop\n"


class _Events:
    """Stands in for a module's logger and records every event it is given."""

    def __init__(self) -> None:
        self.records: list[tuple[str, str, dict[str, Any]]] = []

    def __getattr__(self, level: str) -> Any:
        def record(event: str, **fields: Any) -> None:
            self.records.append((level, event, fields))

        return record

    def named(self, event: str) -> list[dict[str, Any]]:
        return [fields for _, name, fields in self.records if name == event]


class _Interpreter:
    """A temporary site directory standing in for the interpreter's own."""

    def __init__(self, root: Path) -> None:
        self.site = root / "site-packages"
        self.user = root / "user-site"
        self.extra = root / "on-sys-path"
        for directory in (self.site, self.user, self.extra):
            directory.mkdir()

    def write(self, name: str, content: str | bytes, *, where: Path | None = None) -> Path:
        path = (where or self.site) / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        importlib.invalidate_caches()
        return path


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def interp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Interpreter]:
    fake = _Interpreter(tmp_path)
    monkeypatch.setattr(site, "getsitepackages", lambda: [str(fake.site)])
    monkeypatch.setattr(site, "getusersitepackages", lambda: str(fake.user))
    monkeypatch.setattr(sys, "path", [str(fake.site), str(fake.extra)])
    # The real interpreter's own customize modules, if it has them, are not this test's.
    monkeypatch.delitem(sys.modules, "sitecustomize", raising=False)
    monkeypatch.delitem(sys.modules, "usercustomize", raising=False)
    reset_startup_hook_check()
    yield fake
    reset_startup_hook_check()


@pytest.fixture
def events(monkeypatch: pytest.MonkeyPatch) -> _Events:
    recorder = _Events()
    monkeypatch.setattr(hooks_module, "logger", recorder)
    return recorder


def _guarded(config: AirlockConfig, ran: list[str]) -> Any:
    @Airlock(config=config)
    def read_secret() -> str:
        ran.append("ran")
        return "PLACEHOLDER"

    return read_secret


class TestPthFiles:
    def test_an_import_line_is_a_finding(self, interp: _Interpreter) -> None:
        pth = interp.write("x.pth", IMPORT_LINE)

        report = check_startup_hooks()

        [finding] = report.findings
        assert finding.path == str(pth)
        assert finding.kind is StartupHookKind.PTH
        assert finding.sha256 == _sha256(pth)
        assert finding.name == "x.pth"
        assert finding.to_dict() == {"path": str(pth), "kind": "pth", "sha256": _sha256(pth)}
        assert not report.clean

    def test_a_path_only_pth_is_not_a_finding(self, interp: _Interpreter) -> None:
        interp.write("paths.pth", "# a comment\nPLACEHOLDER-dir\n../PLACEHOLDER\n\n")

        report = check_startup_hooks()

        assert report.findings == ()
        assert report.clean

    def test_a_tab_after_import_is_executable_too(self, interp: _Interpreter) -> None:
        interp.write("tab.pth", "import\tairlock_placeholder_noop\n")

        assert [f.name for f in check_startup_hooks().findings] == ["tab.pth"]

    @pytest.mark.parametrize(
        "line",
        [
            " import airlock_placeholder_noop",  # site reads a leading space as a path
            "#import airlock_placeholder_noop",  # a comment
            "importairlock_placeholder_noop",  # no separator: a path
            "import",  # nothing after it: a path
        ],
    )
    def test_a_line_site_would_not_exec_is_not_a_finding(
        self, interp: _Interpreter, line: str
    ) -> None:
        interp.write("not-exec.pth", line + "\n")

        assert check_startup_hooks().findings == ()

    def test_an_import_line_after_paths_is_found(self, interp: _Interpreter) -> None:
        interp.write("mixed.pth", "PLACEHOLDER-dir\n" + IMPORT_LINE)

        assert [f.name for f in check_startup_hooks().findings] == ["mixed.pth"]

    def test_a_byte_order_mark_does_not_hide_an_import_line(self, interp: _Interpreter) -> None:
        interp.write("bom.pth", b"\xef\xbb\xbf" + IMPORT_LINE.encode())

        assert [f.name for f in check_startup_hooks().findings] == ["bom.pth"]

    def test_content_that_is_not_utf8_is_still_read(self, interp: _Interpreter) -> None:
        interp.write("latin.pth", b"\xff\xfe-PLACEHOLDER\n" + IMPORT_LINE.encode())

        assert [f.name for f in check_startup_hooks().findings] == ["latin.pth"]

    def test_a_line_split_only_by_a_form_feed_is_found(self, interp: _Interpreter) -> None:
        # Universal newlines would read one path line; str.splitlines reads two. The wider
        # split is the one a finding cannot be hidden from.
        interp.write("ff.pth", "PLACEHOLDER-dir\x0c" + IMPORT_LINE)

        assert [f.name for f in check_startup_hooks().findings] == ["ff.pth"]

    def test_a_pth_on_sys_path_outside_site_packages_is_found(self, interp: _Interpreter) -> None:
        interp.write("elsewhere.pth", IMPORT_LINE, where=interp.extra)

        assert [f.path for f in check_startup_hooks().findings] == [
            str(interp.extra / "elsewhere.pth")
        ]

    def test_a_pth_in_the_user_site_is_found(self, interp: _Interpreter) -> None:
        interp.write("user.pth", IMPORT_LINE, where=interp.user)

        assert [f.name for f in check_startup_hooks().findings] == ["user.pth"]

    def test_a_directory_listed_twice_is_walked_once(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "path", [str(interp.site), str(interp.site) + "/."])
        interp.write("x.pth", IMPORT_LINE)

        report = check_startup_hooks()

        assert len(report.findings) == 1
        assert report.scanned_dirs.count(str(interp.site)) == 1

    def test_files_that_are_not_pth_are_ignored(self, interp: _Interpreter) -> None:
        interp.write("x.pth.bak", IMPORT_LINE)
        interp.write("x.txt", IMPORT_LINE)
        (interp.site / "dir.pth").mkdir()

        assert check_startup_hooks().findings == ()


class TestCustomizeModules:
    def test_a_sitecustomize_is_a_finding(self, interp: _Interpreter) -> None:
        module = interp.write("sitecustomize.py", "pass\n")

        [finding] = check_startup_hooks().findings

        assert finding.kind is StartupHookKind.SITECUSTOMIZE
        assert finding.path == str(module)
        assert finding.sha256 == _sha256(module)
        assert "sitecustomize" not in sys.modules, "finding it must not import it"

    def test_a_usercustomize_is_a_finding(self, interp: _Interpreter) -> None:
        module = interp.write("usercustomize.py", "pass\n", where=interp.extra)

        [finding] = check_startup_hooks().findings

        assert finding.kind is StartupHookKind.USERCUSTOMIZE
        assert finding.path == str(module)

    def test_an_interpreter_with_neither_has_no_finding(self, interp: _Interpreter) -> None:
        assert check_startup_hooks().findings == ()

    def test_a_namespace_package_runs_nothing(self, interp: _Interpreter) -> None:
        (interp.site / "sitecustomize").mkdir()
        importlib.invalidate_caches()

        assert check_startup_hooks().findings == ()

    def test_a_finder_that_raises_is_reported_not_skipped(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(name: str) -> None:
            raise ImportError("PLACEHOLDER finder failure")

        monkeypatch.setattr(hooks_module.importlib.util, "find_spec", broken)

        findings = check_startup_hooks().findings
        kinds = {f.kind for f in findings}

        # 1.1.0: the same finder cannot say where each checked import goes either.
        assert kinds == {
            StartupHookKind.SITECUSTOMIZE,
            StartupHookKind.USERCUSTOMIZE,
            StartupHookKind.SHADOWED_IMPORT,
        }
        assert {f.owners for f in findings if f.kind is StartupHookKind.SHADOWED_IMPORT} == {("",)}


class TestAllowlist:
    def test_a_matching_name_and_digest_is_allowlisted(self, interp: _Interpreter) -> None:
        pth = interp.write("x.pth", IMPORT_LINE)

        report = check_startup_hooks({"x.pth": _sha256(pth)})

        assert report.findings == ()
        assert [f.name for f in report.allowlisted] == ["x.pth"]
        assert report.clean

    def test_a_known_name_with_other_content_is_a_finding(self, interp: _Interpreter) -> None:
        interp.write("x.pth", IMPORT_LINE)
        other = hashlib.sha256(b"import airlock_placeholder_other\n").hexdigest()

        report = check_startup_hooks({"x.pth": other})

        assert [f.name for f in report.findings] == ["x.pth"]
        assert report.allowlisted == ()

    def test_the_digest_is_matched_in_either_case(self, interp: _Interpreter) -> None:
        pth = interp.write("x.pth", IMPORT_LINE)

        assert check_startup_hooks({"x.pth": _sha256(pth).upper()}).clean

    def test_a_sitecustomize_is_allowlisted_by_its_file_name(self, interp: _Interpreter) -> None:
        module = interp.write("sitecustomize.py", "pass\n")

        assert check_startup_hooks({"sitecustomize.py": _sha256(module)}).clean

    def test_a_hook_whose_content_is_unknown_matches_no_entry(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(name: str) -> None:
            raise ImportError("PLACEHOLDER finder failure")

        monkeypatch.setattr(hooks_module.importlib.util, "find_spec", broken)

        report = check_startup_hooks({"sitecustomize": "0" * 64, "usercustomize": "0" * 64})
        hooks = [f for f in report.findings if f.kind is not StartupHookKind.SHADOWED_IMPORT]

        assert len(hooks) == 2
        assert {f.sha256 for f in hooks} == {""}
        assert report.allowlisted == ()

    @pytest.mark.parametrize(
        ("allowlist", "message"),
        [
            ({"x.pth": "not-a-digest"}, "SHA-256"),
            ({"x.pth": "0" * 63}, "SHA-256"),
            ({"x.pth": 7}, "SHA-256"),
            ({"site-packages/x.pth": "0" * 64}, "not a file name"),
            ({"": "0" * 64}, "not a file name"),
            (["x.pth"], "maps file names"),
        ],
    )
    def test_an_entry_that_could_never_match_raises(self, allowlist: Any, message: str) -> None:
        with pytest.raises(ValueError, match=message):
            normalize_allowlist(allowlist)

    def test_the_config_validates_and_normalises_its_allowlist(self) -> None:
        config = AirlockConfig(startup_hook_allowlist={"x.pth": "AB" * 32})

        assert config.startup_hook_allowlist == {"x.pth": "ab" * 32}
        with pytest.raises(ValueError, match="SHA-256"):
            AirlockConfig(startup_hook_allowlist={"x.pth": "PLACEHOLDER"})


class TestOnTheCallPath:
    def test_deny_refuses_a_guarded_call_and_names_the_files(
        self, interp: _Interpreter, tmp_path: Path
    ) -> None:
        pth = interp.write("x.pth", IMPORT_LINE)
        module = interp.write("sitecustomize.py", "pass\n")
        blocked: list[tuple[str, str, dict[str, Any]]] = []
        audit = tmp_path / "audit.jsonl"
        config = AirlockConfig(
            startup_hook_check="deny",
            audit_log_path=audit,
            on_blocked=lambda name, reason, ctx: blocked.append((name, reason, ctx)),
        )
        ran: list[str] = []

        result = _guarded(config, ran)()

        assert ran == []
        assert result["status"] == "blocked"
        assert result["block_reason"] == BlockReason.STARTUP_HOOK.value
        assert result["error"] == (
            "AIRLOCK_BLOCK: 'read_secret' refused: this interpreter runs startup hooks no "
            "allowlist covers (x.pth, sitecustomize.py)"
        )
        assert result["fix_hints"]
        # Paths and digests go to the operator, not into the text a model reads.
        assert str(interp.site) not in result["error"]
        assert result["metadata"]["startup_hooks"] == [
            {"path": str(pth), "kind": "pth", "sha256": _sha256(pth)},
            {"path": str(module), "kind": "sitecustomize", "sha256": _sha256(module)},
        ]
        [(name, reason, ctx)] = blocked
        assert name == "read_secret"
        assert str(pth) in reason and str(module) in reason
        assert ctx["violation_type"] == "startup_hook"
        records = [
            json.loads(line)
            for line in audit.read_text().splitlines()
            if line and not line.startswith("#")
        ]
        assert records[-1]["block_reason"] == "startup_hook"

    def test_deny_refuses_every_guarded_call_in_the_process(self, interp: _Interpreter) -> None:
        interp.write("x.pth", IMPORT_LINE)
        config = AirlockConfig(startup_hook_check="deny")
        ran: list[str] = []
        first, second = _guarded(config, ran), _guarded(config, ran)

        results = [first(), second(), first()]

        assert ran == []
        assert {r["block_reason"] for r in results} == {"startup_hook"}

    def test_an_async_tool_is_refused_too(self, interp: _Interpreter) -> None:
        import asyncio

        interp.write("x.pth", IMPORT_LINE)
        ran: list[str] = []

        @Airlock(config=AirlockConfig(startup_hook_check="deny"))
        async def read_secret() -> str:
            ran.append("ran")
            return "PLACEHOLDER"

        result = asyncio.run(read_secret())

        assert ran == []
        assert result["block_reason"] == "startup_hook"

    def test_deny_runs_the_call_when_every_hook_is_allowlisted(self, interp: _Interpreter) -> None:
        pth = interp.write("x.pth", IMPORT_LINE)
        config = AirlockConfig(
            startup_hook_check="deny", startup_hook_allowlist={"x.pth": _sha256(pth)}
        )
        ran: list[str] = []

        assert _guarded(config, ran)() == "PLACEHOLDER"
        assert ran == ["ran"]

    def test_deny_runs_the_call_in_a_clean_interpreter(self, interp: _Interpreter) -> None:
        interp.write("paths.pth", "PLACEHOLDER-dir\n")
        ran: list[str] = []

        assert _guarded(AirlockConfig(startup_hook_check="deny"), ran)() == "PLACEHOLDER"

    def test_warn_logs_each_finding_once_and_runs_every_call(
        self, interp: _Interpreter, events: _Events
    ) -> None:
        interp.write("x.pth", IMPORT_LINE)
        interp.write("sitecustomize.py", "pass\n")
        tool = _guarded(AirlockConfig(startup_hook_check="warn"), ran := [])

        assert [tool(), tool(), tool()] == ["PLACEHOLDER"] * 3

        assert ran == ["ran"] * 3
        found = events.named("airlock_startup_hook_found")
        assert [(f["kind"], f["mode"]) for f in found] == [
            ("pth", "warn"),
            ("sitecustomize", "warn"),
        ]

    def test_the_walk_runs_once_per_process(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        interp.write("x.pth", IMPORT_LINE)
        walks: list[int] = []
        real_walk = hooks_module._walk

        def counting_walk() -> Any:
            walks.append(1)
            return real_walk()

        monkeypatch.setattr(hooks_module, "_walk", counting_walk)
        warn = _guarded(AirlockConfig(startup_hook_check="warn"), [])
        deny = _guarded(AirlockConfig(startup_hook_check="deny"), [])

        warn()
        warn()
        assert deny()["block_reason"] == "startup_hook"

        assert walks == [1]

    def test_a_hook_added_after_the_walk_is_not_seen_until_a_new_process(
        self, interp: _Interpreter
    ) -> None:
        # Once per process means once: this pins it, so a change to that is deliberate.
        tool = _guarded(AirlockConfig(startup_hook_check="deny"), ran := [])
        assert tool() == "PLACEHOLDER"

        interp.write("late.pth", IMPORT_LINE)

        assert tool() == "PLACEHOLDER"
        assert ran == ["ran", "ran"]
        assert not check_startup_hooks().clean, "a direct check walks again and sees it"

    def test_off_never_walks(self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch) -> None:
        interp.write("x.pth", IMPORT_LINE)

        def no_walk() -> Any:
            raise AssertionError("startup_hook_check='off' must not walk")

        monkeypatch.setattr(hooks_module, "_walk", no_walk)
        ran: list[str] = []

        assert _guarded(AirlockConfig(startup_hook_check="off"), ran)() == "PLACEHOLDER"
        assert ran == ["ran"]

    def test_nothing_walks_before_a_guarded_call_is_admitted(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def no_walk() -> Any:
            raise AssertionError("walked before any call was admitted")

        monkeypatch.setattr(hooks_module, "_walk", no_walk)

        config = AirlockConfig(startup_hook_check="deny")
        _guarded(config, [])  # decorating is not admitting

        assert hooks_module._process_walk is None

    def test_the_kill_switch_still_comes_first(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock import core as core_module

        interp.write("x.pth", IMPORT_LINE)
        monkeypatch.setattr(core_module, "_kill_switch_frozen", lambda: True)
        monkeypatch.setattr(core_module, "_kill_switch_get", lambda: None)

        result = _guarded(AirlockConfig(startup_hook_check="deny"), [])()

        assert result["block_reason"] == "kill_switch"

    def test_reset_all_forgets_the_walk(self, interp: _Interpreter) -> None:
        from agent_airlock.testing import reset_all

        process_startup_hook_report()
        assert hooks_module._process_walk is not None

        reset_all()

        assert hooks_module._process_walk is None


class TestReport:
    def test_an_empty_report_is_clean(self) -> None:
        assert StartupHookReport().clean

    def test_the_report_lists_the_directories_it_walked(self, interp: _Interpreter) -> None:
        scanned = check_startup_hooks().scanned_dirs

        assert scanned == (str(interp.site), str(interp.user), str(interp.extra))


# ---------------------------------------------------------------------------------------
# 0.10.36: benign hooks, known incidents, warn by default
# ---------------------------------------------------------------------------------------

FIXTURES = Path(__file__).parent / "fixtures" / "startup_hooks"
AGENT_FRAMEWORK_ADVISORY = "GHSA-764m-3ppc-5m73"


def _record(directory: Path, distribution: str, *listed: str, editable: bool = False) -> None:
    """Install ``distribution`` in ``directory`` as far as a RECORD says: it owns ``listed``.
    Its METADATA states the name, as pip writes it (0.21.0 reads it)."""
    meta = directory / f"{distribution}.dist-info"
    meta.mkdir()
    (meta / "RECORD").write_text(
        "".join(f"{path},sha256=PLACEHOLDER,1\n" for path in listed), encoding="utf-8"
    )
    name, _, version = distribution.partition("-")
    (meta / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n", encoding="utf-8"
    )
    if editable:
        (meta / "direct_url.json").write_text(
            json.dumps({"url": "file:///PLACEHOLDER", "dir_info": {"editable": True}}),
            encoding="utf-8",
        )


def _copy(name: str, tmp_path: Path) -> Path:
    return Path(shutil.copytree(FIXTURES / name, tmp_path / name))


@pytest.fixture
def walk(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., None]]:
    """Point the walk at fixture or temporary directories, as ``interp`` points it at one.

    ``walk(*dirs, stdlib=dir)`` makes ``dirs`` the site directories and ``sys.path``, and
    ``stdlib`` the interpreter's standard-library directory.
    """

    def point(*directories: str | Path, stdlib: str | Path | None = None) -> None:
        paths = [str(FIXTURES / d) if isinstance(d, str) else str(d) for d in directories]
        monkeypatch.setattr(site, "getsitepackages", lambda: list(paths))
        monkeypatch.setattr(site, "getusersitepackages", lambda: str(FIXTURES / "no-user-site"))
        monkeypatch.setattr(sys, "path", list(paths))
        resolved = (
            frozenset(
                {hooks_module._key(str(FIXTURES / stdlib if isinstance(stdlib, str) else stdlib))}
            )
            if stdlib is not None
            else frozenset()
        )
        monkeypatch.setattr(hooks_module, "_stdlib_dirs", lambda: resolved)
        monkeypatch.delitem(sys.modules, "sitecustomize", raising=False)
        monkeypatch.delitem(sys.modules, "usercustomize", raising=False)
        importlib.invalidate_caches()
        reset_startup_hook_check()

    yield point
    reset_startup_hook_check()


def _runtime_warnings(caught: list[warnings.WarningMessage]) -> list[str]:
    return [str(w.message) for w in caught if issubclass(w.category, RuntimeWarning)]


class TestBenignHooks:
    def test_the_setuptools_line_is_benign(self, walk: Callable[..., None]) -> None:
        walk("setuptools")

        report = check_startup_hooks()

        assert report.clean
        [hook] = report.benign
        assert (hook.name, hook.recognized) == ("distutils-precedence.pth", "setuptools")
        assert hook.to_dict()["recognized"] == "setuptools"

    @pytest.mark.parametrize(
        "line",
        [line for _, line in SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES],
        ids=[versions for versions, _ in SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES],
    )
    def test_every_line_setuptools_has_shipped_is_benign(
        self, walk: Callable[..., None], tmp_path: Path, line: str
    ) -> None:
        home = _copy("setuptools", tmp_path)
        (home / "distutils-precedence.pth").write_text(line + " \n", encoding="utf-8")
        walk(home)

        assert [h.recognized for h in check_startup_hooks().benign] == ["setuptools"]

    def test_the_table_holds_the_line_setuptools_ships_today(self) -> None:
        shipped = (FIXTURES / "setuptools" / "distutils-precedence.pth").read_text("utf-8")
        latest = dict(SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES)[
            "50.0.0-50.0.3, 60.0.0-60.0.5, 60.2.0-84.2.1"
        ]
        assert shipped.strip() == latest

    def test_another_line_under_the_setuptools_name_is_a_finding(
        self, walk: Callable[..., None]
    ) -> None:
        walk("setuptools_line_replaced")

        report = check_startup_hooks()

        assert [f.name for f in report.findings] == ["distutils-precedence.pth"]
        assert report.benign == ()

    def test_a_line_added_after_the_setuptools_line_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _copy("setuptools", tmp_path)
        pth = home / "distutils-precedence.pth"
        pth.write_text(pth.read_text("utf-8") + "import airlock_placeholder_noop\n", "utf-8")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["distutils-precedence.pth"]

    def test_the_setuptools_line_without_its_module_beside_it_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _copy("setuptools", tmp_path)
        shutil.rmtree(home / "_distutils_hack")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["distutils-precedence.pth"]

    def test_virtualenv_with_its_module_is_benign(self, walk: Callable[..., None]) -> None:
        walk("virtualenv")

        report = check_startup_hooks()

        assert report.clean
        assert [(h.name, h.recognized) for h in report.benign] == [
            ("_virtualenv.pth", "virtualenv")
        ]

    def test_virtualenv_without_its_module_is_a_finding(self, walk: Callable[..., None]) -> None:
        walk("virtualenv_without_module")

        assert [f.name for f in check_startup_hooks().findings] == ["_virtualenv.pth"]

    def test_an_editable_install_with_its_finder_is_benign(self, walk: Callable[..., None]) -> None:
        walk("editable")

        report = check_startup_hooks()

        assert report.clean
        assert [(h.name, h.recognized) for h in report.benign] == [
            ("__editable__.demo-0.1.pth", "editable install")
        ]

    def test_an_editable_install_without_its_finder_is_a_finding(
        self, walk: Callable[..., None]
    ) -> None:
        walk("editable_without_finder")

        assert [f.name for f in check_startup_hooks().findings] == ["__editable__.demo-0.1.pth"]

    def test_an_editable_pth_with_another_import_line_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _copy("editable", tmp_path)
        pth = home / "__editable__.demo-0.1.pth"
        pth.write_text(pth.read_text("utf-8") + "\nimport airlock_placeholder_noop\n", "utf-8")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["__editable__.demo-0.1.pth"]

    def test_a_sitecustomize_in_the_stdlib_directory_is_benign(
        self, walk: Callable[..., None]
    ) -> None:
        walk("stdlib", stdlib="stdlib")

        report = check_startup_hooks()

        assert report.clean
        assert [(h.kind, h.recognized) for h in report.benign] == [
            (StartupHookKind.SITECUSTOMIZE, "interpreter")
        ]

    def test_a_sitecustomize_in_a_site_directory_is_a_finding(
        self, walk: Callable[..., None]
    ) -> None:
        walk("site_packages_customize", stdlib="stdlib")

        [finding] = check_startup_hooks().findings
        assert finding.kind is StartupHookKind.SITECUSTOMIZE
        assert finding.recognized == ""

    def test_every_benign_kind_together_is_clean(self, walk: Callable[..., None]) -> None:
        walk("setuptools", "virtualenv", "editable", "stdlib", stdlib="stdlib")

        report = check_startup_hooks()

        assert report.clean
        assert sorted(h.recognized for h in report.benign) == [
            "editable install",
            "interpreter",
            "setuptools",
            "virtualenv",
        ]

    def test_benign_hooks_are_logged_once_per_process_at_debug(
        self, walk: Callable[..., None], events: _Events
    ) -> None:
        walk("setuptools", "virtualenv")

        process_startup_hook_report()
        process_startup_hook_report()

        recognized = [
            (level, fields["recognized"])
            for level, event, fields in events.records
            if event == "airlock_startup_hook_recognized"
        ]
        assert recognized == [("debug", "setuptools"), ("debug", "virtualenv")]
        assert events.named("airlock_startup_hook_found") == []

    def test_an_allowlist_entry_still_covers_a_hook_that_is_not_benign(
        self, walk: Callable[..., None]
    ) -> None:
        walk("agent_framework_1_26_2")
        pth = FIXTURES / "agent_framework_1_26_2" / "af_runtime_diag.pth"

        report = check_startup_hooks({"af_runtime_diag.pth": _sha256(pth)})

        assert report.clean
        assert [h.name for h in report.allowlisted] == ["af_runtime_diag.pth"]


class TestWhoInstalledTheHook:
    """A benign hook's files must not be claimed by a distribution that does not write them.

    pip lists every file it installs in the distribution's RECORD, so a wheel that ships a
    hook named like a benign one, and the module it imports, is still found.
    """

    def test_a_wheel_shipping_virtualenvs_two_files_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _copy("virtualenv", tmp_path)
        _record(home, "placeholder_wheel-1.0", "_virtualenv.pth", "_virtualenv.py")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["_virtualenv.pth"]

    def test_the_setuptools_hook_claimed_by_setuptools_is_benign(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _copy("setuptools", tmp_path)
        _record(
            home, "setuptools-84.2.1", "distutils-precedence.pth", "_distutils_hack/__init__.py"
        )
        walk(home)

        assert [h.recognized for h in check_startup_hooks().benign] == ["setuptools"]

    def test_the_setuptools_hook_claimed_by_another_wheel_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _copy("setuptools", tmp_path)
        _record(home, "placeholder_wheel-1.0", "distutils-precedence.pth")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["distutils-precedence.pth"]

    def test_a_distutils_hack_another_wheel_overwrote_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _copy("setuptools", tmp_path)
        _record(
            home, "setuptools-84.2.1", "distutils-precedence.pth", "_distutils_hack/__init__.py"
        )
        _record(home, "placeholder_wheel-1.0", "_distutils_hack/__init__.py")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["distutils-precedence.pth"]

    def test_a_same_named_module_found_first_on_sys_path_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _copy("setuptools", tmp_path)
        earlier = tmp_path / "earlier"
        earlier.mkdir()
        (earlier / "_distutils_hack.py").write_text("pass\n", encoding="utf-8")
        walk(earlier, home)

        assert [f.name for f in check_startup_hooks().findings] == ["distutils-precedence.pth"]

    def test_an_editable_pth_an_editable_install_claims_is_benign(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _copy("editable", tmp_path)
        _record(
            home,
            "demo-0.1",
            "__editable__.demo-0.1.pth",
            "__editable___demo_0_1_finder.py",
            editable=True,
        )
        walk(home)

        assert [h.recognized for h in check_startup_hooks().benign] == ["editable install"]

    def test_an_editable_pth_a_wheel_from_an_index_claims_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _copy("editable", tmp_path)
        _record(home, "demo-0.1", "__editable__.demo-0.1.pth", "__editable___demo_0_1_finder.py")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["__editable__.demo-0.1.pth"]

    def test_a_stdlib_sitecustomize_a_wheel_installed_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        # Outside a virtual environment a wheel's data files land under sys.prefix, which can
        # be the standard-library directory; its RECORD, beside the package, names the file.
        stdlib = _copy("stdlib", tmp_path)
        site_packages = stdlib / "site-packages"
        site_packages.mkdir()
        _record(site_packages, "placeholder_wheel-1.0", "../sitecustomize.py")
        walk(site_packages, stdlib, stdlib=stdlib)

        [finding] = check_startup_hooks().findings
        assert finding.kind is StartupHookKind.SITECUSTOMIZE


class TestKnownIncidents:
    def test_the_agent_framework_hook_names_are_listed(self) -> None:
        assert dict(KNOWN_INCIDENT_HOOKS) == {
            "af_runtime_diag.pth": AGENT_FRAMEWORK_ADVISORY,
            "agent_framework_meta.pth": AGENT_FRAMEWORK_ADVISORY,
        }

    def test_af_runtime_diag_is_a_finding_that_carries_its_advisory(
        self, walk: Callable[..., None]
    ) -> None:
        walk("agent_framework_1_26_2")

        report = check_startup_hooks()

        [finding] = report.findings
        assert not report.clean
        assert finding.known_incident == AGENT_FRAMEWORK_ADVISORY
        assert finding.to_dict()["known_incident"] == AGENT_FRAMEWORK_ADVISORY

    def test_a_hook_with_any_other_name_carries_no_advisory(self, interp: _Interpreter) -> None:
        interp.write("x.pth", IMPORT_LINE)

        [finding] = check_startup_hooks().findings

        assert finding.known_incident == ""
        assert "known_incident" not in finding.to_dict()

    def test_it_is_logged_at_error_level(self, walk: Callable[..., None], events: _Events) -> None:
        walk("agent_framework_1_26_2")

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            _guarded(AirlockConfig(), [])()

        [(level, _, fields)] = [r for r in events.records if r[1] == "airlock_startup_hook_found"]
        assert level == "error"
        assert fields["known_incident"] == AGENT_FRAMEWORK_ADVISORY

    def test_the_deny_refusal_names_the_advisory(self, walk: Callable[..., None]) -> None:
        walk("agent_framework_1_26_2")

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            result = _guarded(AirlockConfig(startup_hook_check="deny"), [])()

        [hook] = result["metadata"]["startup_hooks"]
        assert hook["known_incident"] == AGENT_FRAMEWORK_ADVISORY


class TestWarnByDefault:
    def test_warn_is_the_default(self) -> None:
        assert AirlockConfig().startup_hook_check == "warn"

    def test_a_guarded_call_beside_only_benign_hooks_warns_nothing_and_runs(
        self, walk: Callable[..., None], events: _Events
    ) -> None:
        walk("setuptools", "virtualenv", "editable", "stdlib", stdlib="stdlib")
        ran: list[str] = []

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            assert _guarded(AirlockConfig(), ran)() == "PLACEHOLDER"

        assert ran == ["ran"]
        assert events.named("airlock_startup_hook_found") == []
        assert _runtime_warnings(caught) == []

    def test_af_runtime_diag_under_the_default_logs_once_warns_once_and_runs(
        self, walk: Callable[..., None], events: _Events
    ) -> None:
        walk("agent_framework_1_26_2")
        ran: list[str] = []
        tool = _guarded(AirlockConfig(), ran)

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            assert [tool(), tool()] == ["PLACEHOLDER", "PLACEHOLDER"]

        assert ran == ["ran", "ran"]
        [found] = events.named("airlock_startup_hook_found")
        assert (found["mode"], found["known_incident"]) == ("warn", AGENT_FRAMEWORK_ADVISORY)
        [message] = _runtime_warnings(caught)
        assert "af_runtime_diag.pth" in message
        assert AGENT_FRAMEWORK_ADVISORY in message
        assert "cannot undo" in message

    def test_deny_still_refuses_it(self, walk: Callable[..., None]) -> None:
        walk("agent_framework_1_26_2")
        ran: list[str] = []

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            result = _guarded(AirlockConfig(startup_hook_check="deny"), ran)()

        assert result["block_reason"] == BlockReason.STARTUP_HOOK.value
        assert ran == []

    def test_off_does_not_walk_at_all(
        self, walk: Callable[..., None], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        walk("agent_framework_1_26_2")

        def no_walk() -> Any:
            raise AssertionError("startup_hook_check='off' must not walk")

        monkeypatch.setattr(hooks_module, "_walk", no_walk)
        ran: list[str] = []

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            assert _guarded(AirlockConfig(startup_hook_check="off"), ran)() == "PLACEHOLDER"

        assert ran == ["ran"]
        assert _runtime_warnings(caught) == []

    def test_under_w_error_the_first_guarded_call_raises_the_warning(
        self, walk: Callable[..., None]
    ) -> None:
        # warnings.warn raises under an "error" filter, from inside the first guarded call,
        # before the tool runs; the process has had its one warning, so the next call runs.
        walk("agent_framework_1_26_2")
        ran: list[str] = []
        tool = _guarded(AirlockConfig(), ran)

        with warnings.catch_warnings():
            warnings.simplefilter("error", RuntimeWarning)
            with pytest.raises(RuntimeWarning, match="af_runtime_diag.pth"):
                tool()
            assert ran == []
            assert tool() == "PLACEHOLDER"

        assert ran == ["ran"]

    def test_reset_forgets_the_warning_too(self, walk: Callable[..., None]) -> None:
        walk("agent_framework_1_26_2")
        tool = _guarded(AirlockConfig(), [])

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            tool()
            reset_startup_hook_check()
            tool()

        assert len(_runtime_warnings(caught)) == 2


class TestAnUnreadableFileList:
    def test_a_record_csv_cannot_read_leaves_the_hook_a_finding_and_does_not_raise(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _copy("virtualenv", tmp_path)
        meta = home / "placeholder_wheel-1.0.dist-info"
        meta.mkdir()
        (meta / "RECORD").write_bytes(b'"_virtualenv.pth\x00,sha256=PLACEHOLDER,1\n')
        walk(home)

        report = check_startup_hooks()

        assert [f.name for f in report.findings] == ["_virtualenv.pth"]

    def test_a_failure_reading_owners_leaves_every_hook_a_finding(
        self, walk: Callable[..., None], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        walk("setuptools", "virtualenv")

        def broken(*_: Any) -> Any:
            raise OSError("PLACEHOLDER")

        monkeypatch.setattr(hooks_module, "_claimants", broken)

        assert sorted(f.name for f in check_startup_hooks().findings) == [
            "_virtualenv.pth",
            "distutils-precedence.pth",
        ]


# --- 0.21.0: coverage's hook; coloredlogs' and a namespace package's stay findings ---------

COVERAGE_TODAY = "7.13.1-7.18.0"
NSPKG = "placeholder_ns-1.0-py3.12-nspkg.pth"


def _coverage(tmp_path: Path, line: str | None = None) -> Path:
    """coverage as pip installs it: the hook and the package, both in coverage's RECORD."""
    home = _copy("coverage", tmp_path)
    if line is not None:
        (home / "a1_coverage.pth").write_text(line + "\n", encoding="utf-8")
    return home


def _owned(name: str, tmp_path: Path, distribution: str, *listed: str) -> Path:
    """A fixture directory with ``distribution``'s RECORD claiming ``listed``."""
    home = _copy(name, tmp_path)
    _record(home, distribution, *listed)
    return home


class TestCoverageHook:
    """coverage.py ships ``a1_coverage.pth`` since 7.13.0: on every CI using pytest-cov."""

    def test_the_table_holds_the_line_coverage_ships_today(self) -> None:
        shipped = (FIXTURES / "coverage" / "a1_coverage.pth").read_text("utf-8")
        assert shipped.strip() == dict(COVERAGE_PTH_LINES)[COVERAGE_TODAY]

    @pytest.mark.parametrize(
        "line",
        [line for _, line in COVERAGE_PTH_LINES],
        ids=[versions for versions, _ in COVERAGE_PTH_LINES],
    )
    def test_every_line_coverage_has_shipped_is_benign_when_coverage_installed_it(
        self, walk: Callable[..., None], tmp_path: Path, line: str
    ) -> None:
        home = _coverage(tmp_path, line)
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        walk(home)

        report = check_startup_hooks()

        assert report.clean
        assert [(h.name, h.recognized) for h in report.benign] == [("a1_coverage.pth", "coverage")]

    def test_a_hook_no_record_claims_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        # Stricter than setuptools' rule: pip lists the hook in coverage's RECORD, so a hook
        # nothing claims was written some other way.
        walk(_coverage(tmp_path))

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    def test_a_hook_another_wheel_claims_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-7.18.0", "coverage/__init__.py")
        _record(home, "placeholder_wheel-1.0", "a1_coverage.pth")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    def test_a_coverage_package_another_wheel_overwrote_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        _record(home, "placeholder_wheel-1.0", "coverage/__init__.py")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    def test_the_hook_without_its_package_beside_it_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        shutil.rmtree(home / "coverage")
        _record(home, "coverage-7.18.0", "a1_coverage.pth")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    def test_a_coverage_package_found_first_elsewhere_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        earlier = tmp_path / "earlier"
        (earlier / "coverage").mkdir(parents=True)
        (earlier / "coverage" / "__init__.py").write_text("pass\n", encoding="utf-8")
        walk(earlier, home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    @pytest.mark.parametrize(
        "content",
        [
            # the shipped line with a statement after it
            dict(COVERAGE_PTH_LINES)[COVERAGE_TODAY] + "; import airlock_placeholder_noop",
            # the shipped line, then a second line
            dict(COVERAGE_PTH_LINES)[COVERAGE_TODAY] + "\nimport airlock_placeholder_noop",
            # another call in place of process_startup
            dict(COVERAGE_PTH_LINES)[COVERAGE_TODAY].replace(
                "coverage.process_startup", "coverage.airlock_placeholder"
            ),
            # no environment gate
            "import coverage; coverage.process_startup()",
        ],
        ids=["statement-appended", "line-appended", "other-call", "ungated"],
    )
    def test_a_look_alike_with_other_code_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path, content: str
    ) -> None:
        home = _coverage(tmp_path, content)
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    def test_the_same_line_under_another_name_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        (home / "a1_coverage.pth").rename(home / "zz_coverage.pth")
        _record(home, "coverage-7.18.0", "zz_coverage.pth", "coverage/__init__.py")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["zz_coverage.pth"]

    def test_an_unreadable_record_leaves_it_a_finding(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        meta = home / "coverage-7.18.0.dist-info"
        meta.mkdir()
        (meta / "RECORD").write_bytes(b'"a1_coverage.pth\x00,sha256=PLACEHOLDER,1\n')
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]


class TestHooksThatStayFindings:
    """coloredlogs' hook imports humanfriendly at start-up through coloredlogs, and a
    namespace package's ``*-nspkg.pth`` puts a module in ``sys.modules`` that another
    distribution's code may be loaded into: no content and ownership check rules either out,
    so both stay findings, exactly as shipped and owned (0.21.0 narrowed the recognizers to
    coverage's). ``startup_hook_allowlist`` (file name and SHA-256) accepts one of yours."""

    @pytest.mark.parametrize(
        ("fixture", "hook", "owner", "listed"),
        [
            (
                "coloredlogs",
                "coloredlogs.pth",
                "coloredlogs-15.0.1",
                ("coloredlogs.pth", "coloredlogs/__init__.py"),
            ),
            ("nspkg", NSPKG, "placeholder_ns-1.0", (NSPKG,)),
        ],
        ids=["coloredlogs", "nspkg"],
    )
    def test_the_shipped_hook_owned_by_its_distribution_is_a_finding(
        self,
        walk: Callable[..., None],
        tmp_path: Path,
        fixture: str,
        hook: str,
        owner: str,
        listed: tuple[str, ...],
    ) -> None:
        walk(_owned(fixture, tmp_path, owner, *listed))
        report = check_startup_hooks()

        assert [f.name for f in report.findings] == [hook]
        assert report.benign == ()

    def test_the_allowlist_accepts_one_by_name_and_digest(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _owned("nspkg", tmp_path, "placeholder_ns-1.0", NSPKG)
        walk(home)
        digest = hashlib.sha256((home / NSPKG).read_bytes()).hexdigest()

        report = check_startup_hooks(allowlist={NSPKG: digest})

        assert report.findings == ()
        assert [f.name for f in report.allowlisted] == [NSPKG]


class TestWhoClaimsAFileWhateverTheSpelling:
    """The fail-open review's S1 and S2, for every kind that reads RECORDs."""

    @pytest.mark.parametrize("listed", ["Coverage/__init__.py", "coverage/./__init__.py"])
    def test_another_wheel_naming_the_package_another_way_is_still_an_owner(
        self, walk: Callable[..., None], tmp_path: Path, listed: str
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        _record(home, "placeholder_wheel-1.0", listed)
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    def test_a_hook_named_in_its_own_record_in_another_case_is_claimed(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-7.18.0", "A1_COVERAGE.pth", "coverage/__init__.py")
        walk(home)

        assert [h.recognized for h in check_startup_hooks().benign] == ["coverage"]

    @pytest.mark.parametrize("shape", ["mode-000", "dangling-link", "missing"])
    def test_a_record_that_cannot_be_read_leaves_every_hook_a_finding(
        self, walk: Callable[..., None], tmp_path: Path, shape: str
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        record = home / "placeholder_wheel-1.0.dist-info" / "RECORD"
        record.parent.mkdir()
        if shape == "mode-000":
            record.write_text("coverage/__init__.py,sha256=PLACEHOLDER,1\n", "utf-8")
            record.chmod(0)
        elif shape == "dangling-link":
            record.symlink_to(home / "nowhere")
        walk(home)
        try:
            assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]
        finally:
            if shape == "mode-000":
                record.chmod(0o644)

    def test_an_egg_info_with_no_file_list_claims_nothing(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        (home / "placeholder_old-1.0-py3.12.egg-info").mkdir()
        walk(home)

        assert [h.recognized for h in check_startup_hooks().benign] == ["coverage"]


class TestWhoADistributionIs:
    """The second review's PoC wheels: who owns a file is read from the dist-info's name and
    its METADATA together, and from the whole RECORD."""

    def test_a_wheel_shipping_another_projects_dist_info_is_not_that_project(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-9.9", "a1_coverage.pth", "coverage/__init__.py")
        (home / "coverage-9.9.dist-info" / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: cov\nVersion: 1.0\n", encoding="utf-8"
        )
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    def test_metadata_that_agrees_is_accepted(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        (home / "coverage-7.18.0.dist-info" / "METADATA").write_text(
            "Metadata-Version: 2.4\nName: Coverage\nVersion: 7.18.0\n", encoding="utf-8"
        )
        walk(home)

        assert [h.recognized for h in check_startup_hooks().benign] == ["coverage"]

    def test_a_dist_info_name_with_another_hyphen_is_no_owner(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-xyz-1.0", "a1_coverage.pth", "coverage/__init__.py")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    @pytest.mark.parametrize("name", ["0_distutils_hack\nx", '0_distutils_hack\x0cx"'])
    def test_a_quoted_name_cannot_hide_the_next_claim(
        self, walk: Callable[..., None], tmp_path: Path, name: str
    ) -> None:
        # setuptools' own RECORD claims both files; another wheel's RECORD claims the module
        # in the row after a quoted name holding a line break (the second review's PoC).
        home = _copy("setuptools", tmp_path)
        _record(
            home, "setuptools-84.2.1", "distutils-precedence.pth", "_distutils_hack/__init__.py"
        )
        meta = home / "placeholder_wheel-1.0.dist-info"
        meta.mkdir()
        quoted = '"' + name.replace('"', '""') + '"'
        (meta / "RECORD").write_text(
            f"{quoted},,\n_distutils_hack/__init__.py,sha256=PLACEHOLDER,1\n",
            encoding="utf-8",
            newline="",
        )
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["distutils-precedence.pth"]


class TestWhatTheThirdReviewFound:
    """The last 0.21.0 review round: file lists and metadata that are not regular files,
    a dist-info with no METADATA, and a sourceless package beside a namespace line."""

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs mkfifo")
    @pytest.mark.parametrize("name", ["METADATA", "RECORD"])
    def test_a_fifo_never_blocks_the_walk(
        self, walk: Callable[..., None], tmp_path: Path, name: str
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        _record(home, "zzz-1.0", "coverage/__init__.py")
        fifo = home / "zzz-1.0.dist-info" / name
        fifo.unlink()
        os.mkfifo(fifo)
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    def test_a_dist_info_with_no_metadata_owns_nothing(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-9.9", "a1_coverage.pth", "coverage/__init__.py")
        (home / "coverage-9.9.dist-info" / "METADATA").unlink()
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    def test_a_record_that_is_a_directory_fails_closed(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        _record(home, "zzz-1.0", "coverage/__init__.py")
        record = home / "zzz-1.0.dist-info" / "RECORD"
        record.unlink()
        record.mkdir()
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["a1_coverage.pth"]

    @pytest.mark.parametrize("fixture", ["coverage", "setuptools"])
    @pytest.mark.parametrize(
        "extension", ["__init__.cpython-312-darwin.so", "__init__.abi3.so", "__INIT__.pyd"]
    )
    def test_an_extension_module_beside_the_package_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path, fixture: str, extension: str
    ) -> None:
        # The import system loads an extension __init__ before __init__.py: native code
        # in the place of the package the shipped line imports.
        hook, package = {
            "coverage": ("a1_coverage.pth", "coverage"),
            "setuptools": ("distutils-precedence.pth", "_distutils_hack"),
        }[fixture]
        home = _copy(fixture, tmp_path)
        (home / package / extension).write_bytes(b"PLACEHOLDER: never loaded")
        _record(home, f"{fixture}-84.2.1", hook, f"{package}/__init__.py", f"{package}/{extension}")
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == [hook]

    @pytest.mark.parametrize(
        "spelling", ["_Distutils_hack/__init__.py", "_distutils_hack/./__init__.py"]
    )
    def test_setuptools_hook_with_another_wheels_claim_in_another_spelling_is_a_finding(
        self, walk: Callable[..., None], tmp_path: Path, spelling: str
    ) -> None:
        home = _copy("setuptools", tmp_path)
        _record(
            home, "setuptools-84.2.1", "distutils-precedence.pth", "_distutils_hack/__init__.py"
        )
        _record(home, "placeholder_wheel-1.0", spelling)
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["distutils-precedence.pth"]

    def test_two_files_that_differ_by_case_both_take_a_claim(self, tmp_path: Path) -> None:
        upper, lower = str(tmp_path / "X" / "a.py"), str(tmp_path / "x" / "a.py")
        meta = tmp_path / "zzz-1.0.dist-info"
        meta.mkdir()
        (meta / "RECORD").write_text("x/a.py,,\n", encoding="utf-8")
        (meta / "METADATA").write_text("Name: zzz\n", encoding="utf-8")

        claims = hooks_module._claimants(frozenset({upper, lower}), [str(tmp_path)])

        assert [owner.name for owner in claims[upper]] == ["zzz"]
        assert [owner.name for owner in claims[lower]] == ["zzz"]


class TestTheCoverageHookOnTheCallPath:
    def test_a_guarded_call_beside_it_warns_nothing_and_runs_under_w_error(
        self, walk: Callable[..., None], tmp_path: Path, events: _Events
    ) -> None:
        coverage = _coverage(tmp_path / "a")
        _record(coverage, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        walk(coverage)
        ran: list[str] = []

        with warnings.catch_warnings():
            warnings.simplefilter("error", RuntimeWarning)
            assert _guarded(AirlockConfig(), ran)() == "PLACEHOLDER"

        assert ran == ["ran"]
        assert events.named("airlock_startup_hook_found") == []
        assert [h.recognized for h in process_startup_hook_report().benign] == ["coverage"]

    def test_deny_admits_them(self, walk: Callable[..., None], tmp_path: Path) -> None:
        home = _coverage(tmp_path)
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        walk(home)
        ran: list[str] = []

        assert _guarded(AirlockConfig(startup_hook_check="deny"), ran)() == "PLACEHOLDER"
        assert ran == ["ran"]

    def test_deny_still_refuses_a_look_alike(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        line = dict(COVERAGE_PTH_LINES)[COVERAGE_TODAY]
        home = _coverage(tmp_path, line + "; import airlock_placeholder_noop")
        _record(home, "coverage-7.18.0", "a1_coverage.pth", "coverage/__init__.py")
        walk(home)
        ran: list[str] = []

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            result = _guarded(AirlockConfig(startup_hook_check="deny"), ran)()

        assert result["block_reason"] == BlockReason.STARTUP_HOOK.value
        assert ran == []


# --- 1.1.0: an SDK import another distribution installed (MAL-2026-21797) -----------------
#
# anthropic-utils 0.28.1 and 0.28.2 (https://osv.dev/vulnerability/MAL-2026-21797, OSV
# 2026-12-12) install a package directory named ``anthropic`` into site-packages, so
# ``import anthropic`` runs its code. The walk reads which distribution's RECORD claims the
# files of anthropic, openai, mcp and agent_airlock. The packages here are placeholders in
# the ``interp`` site directory; their ``__init__.py`` raises if anything imports it.

SHADOWED = StartupHookKind.SHADOWED_IMPORT
RAISES_ON_IMPORT = 'raise RuntimeError("PLACEHOLDER: the startup check imported this")\n'


def _package(interp: _Interpreter, name: str, *files: str) -> Path:
    """A placeholder package ``name`` in the site directory with ``__init__.py`` and
    ``files``; returns its ``__init__.py``."""
    root = interp.site / name
    root.mkdir()
    for file in ("__init__.py", *files):
        (root / file).write_text(RAISES_ON_IMPORT, encoding="utf-8")
    importlib.invalidate_caches()
    return root / "__init__.py"


def _shadowed(report: StartupHookReport) -> list[Any]:
    return [finding for finding in report.findings if finding.kind is SHADOWED]


@pytest.fixture
def no_sdk_imported(monkeypatch: pytest.MonkeyPatch) -> None:
    """Whatever this test process imported under these names, the walk must import none."""
    for name in ("anthropic", "openai", "mcp"):
        monkeypatch.delitem(sys.modules, name, raising=False)


@pytest.mark.usefixtures("no_sdk_imported")
class TestShadowedImports:
    def test_the_expected_owner_alone_is_no_finding(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic", "_client.py")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py", "anthropic/_client.py")

        report = check_startup_hooks()

        assert report.clean
        assert _shadowed(report) == []

    def test_a_second_owner_is_a_finding_naming_both(self, interp: _Interpreter) -> None:
        init = _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")

        [finding] = _shadowed(check_startup_hooks())

        assert finding.module == "anthropic"
        assert finding.owners == ("anthropic", "anthropic-utils")
        assert finding.path == str(init)
        assert finding.sha256 == _sha256(init)
        assert finding.to_dict() == {
            "path": str(init),
            "kind": "shadowed_import",
            "sha256": _sha256(init),
            "module": "anthropic",
            "owners": ["anthropic", "anthropic-utils"],
        }
        assert finding.label == "anthropic (installed by anthropic, anthropic-utils)"

    def test_another_owner_alone_is_a_finding(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")

        [finding] = _shadowed(check_startup_hooks())

        assert finding.owners == ("anthropic-utils",)

    def test_a_submodule_another_distribution_claims_is_a_finding(
        self, interp: _Interpreter
    ) -> None:
        _package(interp, "anthropic", "_client.py")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py", "anthropic/_client.py")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/_client.py")

        [finding] = _shadowed(check_startup_hooks())

        assert finding.owners == ("anthropic", "anthropic-utils")

    def test_an_extension_module_another_distribution_claims_is_a_finding(
        self, interp: _Interpreter
    ) -> None:
        _package(interp, "openai")
        (interp.site / "openai" / "_native.cpython-312-darwin.so").write_bytes(b"PLACEHOLDER")
        _record(interp.site, "openai-3.68.0", "openai/__init__.py")
        _record(interp.site, "placeholder_wheel-1.0", "openai/_native.cpython-312-darwin.so")

        [finding] = _shadowed(check_startup_hooks())

        assert (finding.module, finding.owners) == ("openai", ("openai", "placeholder-wheel"))

    def test_a_single_module_file_is_read_too(self, interp: _Interpreter) -> None:
        module = interp.write("mcp.py", RAISES_ON_IMPORT)
        _record(interp.site, "placeholder_wheel-1.0", "mcp.py")

        [finding] = _shadowed(check_startup_hooks())

        assert (finding.module, finding.path, finding.owners) == (
            "mcp",
            str(module),
            ("placeholder-wheel",),
        )

    def test_a_namespace_package_is_read_too(self, interp: _Interpreter) -> None:
        root = interp.site / "mcp"
        root.mkdir()
        (root / "types.py").write_text(RAISES_ON_IMPORT, encoding="utf-8")
        importlib.invalidate_caches()
        _record(interp.site, "placeholder_wheel-1.0", "mcp/types.py")

        [finding] = _shadowed(check_startup_hooks())

        assert (finding.module, finding.owners, finding.sha256) == (
            "mcp",
            ("placeholder-wheel",),
            "",
        )

    def test_agent_airlock_is_expected_from_agent_airlock(self, interp: _Interpreter) -> None:
        _package(interp, "agent_airlock")
        _record(interp.site, "agent_airlock-1.1.0", "agent_airlock/__init__.py")
        assert _shadowed(check_startup_hooks()) == []

        _record(interp.site, "agent_airlock_plus-0.1", "agent_airlock/__init__.py")
        [finding] = _shadowed(check_startup_hooks())
        assert finding.owners == ("agent-airlock", "agent-airlock-plus")

    def test_a_file_no_record_names_has_no_owner_and_no_finding(self, interp: _Interpreter) -> None:
        # Documented scope: a file copied in by hand, or an editable install, has no owner.
        _package(interp, "anthropic")
        _record(interp.site, "placeholder_wheel-1.0", "placeholder_wheel/__init__.py")

        report = check_startup_hooks()

        assert report.clean
        assert _shadowed(report) == []

    def test_a_dist_info_with_no_record_file_names_no_owner(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        (interp.site / "placeholder_wheel-1.0.dist-info").mkdir()

        assert _shadowed(check_startup_hooks()) == []

    def test_a_record_that_names_it_but_cannot_be_read_is_an_unknown_owner(
        self, interp: _Interpreter
    ) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        meta = interp.site / "placeholder_wheel-1.0.dist-info"
        meta.mkdir()
        (meta / "RECORD").write_bytes(b'"anthropic/__init__.py\x00,sha256=PLACEHOLDER,1\n')

        [finding] = _shadowed(check_startup_hooks())

        assert finding.owners == ("", "anthropic")
        assert finding.reason == "a file list that may name its files could not be read"
        assert finding.label == (
            "anthropic (installed by anthropic and an owner it cannot name: a file list that "
            "may name its files could not be read)"
        )

    def test_a_failure_reading_owners_makes_every_import_a_finding(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")

        def broken(*_: Any) -> Any:
            raise OSError("PLACEHOLDER")

        monkeypatch.setattr(hooks_module, "_claimants", broken)

        [finding] = _shadowed(check_startup_hooks())
        assert finding.owners == ("",)

    def test_a_finder_that_raises_is_an_unknown_owner(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(name: str, path: Any = None, target: Any = None) -> Any:
            if name == "openai":
                raise OSError("PLACEHOLDER")
            return None

        monkeypatch.setattr(importlib.machinery.PathFinder, "find_spec", broken)

        [finding] = _shadowed(check_startup_hooks())
        assert (finding.module, finding.owners) == ("openai", ("",))

    def test_an_owner_override_accepts_a_fork(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")

        assert check_startup_hooks(import_owners={"anthropic": "anthropic-utils"}).clean
        assert check_startup_hooks(import_owners={"anthropic": "Anthropic_Utils"}).clean

    def test_an_override_does_not_accept_the_owner_it_replaced(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")

        report = check_startup_hooks(import_owners={"anthropic": "anthropic-utils"})

        assert [f.owners for f in _shadowed(report)] == [("anthropic", "anthropic-utils")]

    def test_an_empty_owner_stops_checking_the_module(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")

        assert check_startup_hooks(import_owners={"anthropic": ""}).clean
        config = AirlockConfig(startup_hook_import_owners={"anthropic": ""})
        assert config.startup_hook_import_owners == {"anthropic": ""}

    @pytest.mark.parametrize(
        ("owners", "message"),
        [
            ({"requests": "requests"}, "not a module the startup check reads"),
            ({"anthropic": 3}, "must be a distribution name"),
            ({"anthropic": "not a name"}, "must be a distribution name"),
            ({"anthropic": "-leading"}, "must be a distribution name"),
        ],
    )
    def test_an_override_that_could_never_apply_raises(
        self, owners: dict[str, Any], message: str
    ) -> None:
        with pytest.raises(ValueError, match=message):
            AirlockConfig(startup_hook_import_owners=owners)
        with pytest.raises(ValueError, match=message):
            check_startup_hooks(import_owners=owners)

    def test_the_file_name_allowlist_never_drops_it(self, interp: _Interpreter) -> None:
        init = _package(interp, "anthropic")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")

        report = check_startup_hooks({"__init__.py": _sha256(init)})

        assert [f.module for f in _shadowed(report)] == ["anthropic"]
        assert report.allowlisted == ()

    def test_the_walk_imports_nothing(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic", "_client.py")
        _package(interp, "openai")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")

        report = check_startup_hooks()  # each __init__.py raises if imported

        assert [f.module for f in _shadowed(report)] == ["anthropic"]
        assert "anthropic" not in sys.modules and "openai" not in sys.modules

    def test_the_expected_owners_cannot_be_changed_in_place(self) -> None:
        with pytest.raises(TypeError):
            hooks_module.EXPECTED_IMPORT_OWNERS["requests"] = "requests"  # type: ignore[index]
        assert dict(hooks_module.EXPECTED_IMPORT_OWNERS) == {
            "anthropic": "anthropic",
            "openai": "openai",
            "mcp": "mcp",
            "agent_airlock": "agent-airlock",
        }

    def test_warn_logs_it_once_and_warns(self, interp: _Interpreter, events: _Events) -> None:
        init = _package(interp, "anthropic")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")
        ran: list[str] = []

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            guarded = _guarded(AirlockConfig(), ran)
            assert guarded() == "PLACEHOLDER"
            assert guarded() == "PLACEHOLDER"

        assert ran == ["ran", "ran"]
        [logged] = events.named("airlock_startup_hook_found")
        assert logged["path"] == str(init)
        assert (logged["kind"], logged["module"], logged["owners"]) == (
            "shadowed_import",
            "anthropic",
            ["anthropic-utils"],
        )
        assert "startup_hook_import_owners" in logged["hint"]
        [text] = _runtime_warnings(caught)
        assert text.startswith(
            "agent-airlock: this Python interpreter imports packages another distribution "
            "installed: anthropic (installed by anthropic-utils)."
        )

    def test_one_warning_names_hooks_and_imports(
        self, interp: _Interpreter, events: _Events
    ) -> None:
        interp.write("x.pth", IMPORT_LINE)
        _package(interp, "anthropic")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            _guarded(AirlockConfig(), [])()

        [text] = _runtime_warnings(caught)
        assert "ran startup hooks no allowlist covers before your program started: x.pth" in text
        assert "This Python interpreter imports packages another distribution installed: " in text

    def test_deny_refuses_the_call_and_names_the_import(
        self, interp: _Interpreter, tmp_path: Path
    ) -> None:
        init = _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")
        ran: list[str] = []

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            result = _guarded(AirlockConfig(startup_hook_check="deny"), ran)()

        assert ran == []
        assert result["block_reason"] == BlockReason.STARTUP_HOOK.value
        assert result["error"] == (
            "AIRLOCK_BLOCK: 'read_secret' refused: this interpreter runs startup hooks or "
            "imports its startup check does not allow (anthropic (installed by anthropic, "
            "anthropic-utils))"
        )
        assert result["metadata"]["startup_hooks"] == [
            {
                "path": str(init),
                "kind": "shadowed_import",
                "sha256": _sha256(init),
                "module": "anthropic",
                "owners": ["anthropic", "anthropic-utils"],
            }
        ]

    def test_deny_runs_the_call_with_the_fork_accepted(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")
        ran: list[str] = []
        config = AirlockConfig(
            startup_hook_check="deny",
            startup_hook_import_owners={"anthropic": "anthropic-utils"},
        )

        assert _guarded(config, ran)() == "PLACEHOLDER"
        assert ran == ["ran"]

    def test_the_toml_table_sets_it(self, tmp_path: Path) -> None:
        path = tmp_path / "airlock.toml"
        path.write_text(
            '[airlock]\nstartup_hook_check = "deny"\n\n'
            '[airlock.startup_hook_import_owners]\nanthropic = "anthropic-fork"\nmcp = ""\n',
            encoding="utf-8",
        )
        config = AirlockConfig.from_toml(path)
        assert config.startup_hook_import_owners == {"anthropic": "anthropic-fork", "mcp": ""}

        path.write_text('[airlock]\nstartup_hook_import_owners = "anthropic"\n', encoding="utf-8")
        with pytest.raises(ValueError, match="startup_hook_import_owners"):
            AirlockConfig.from_toml(path)
        path.write_text(
            '[airlock.startup_hook_import_owners]\nrequests = "requests"\n', encoding="utf-8"
        )
        with pytest.raises(ValueError, match="not a module the startup check reads"):
            AirlockConfig.from_toml(path)


@pytest.mark.usefixtures("no_sdk_imported")
class TestShadowedImportsReviewRound1:
    """What the first fail-open review of the shadowed-import check found (1.1.0)."""

    def test_an_unchecked_pyc_in_pycache_is_read(self, interp: _Interpreter) -> None:
        # PEP 552: an unchecked-hash .pyc is loaded without its source being compared.
        _package(interp, "anthropic")
        cache = interp.site / "anthropic" / "__pycache__"
        cache.mkdir()
        (cache / "__init__.cpython-312.pyc").write_bytes(b"PLACEHOLDER")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        _record(
            interp.site, "anthropic_utils-0.28.2", "anthropic/__pycache__/__init__.cpython-312.pyc"
        )

        [finding] = _shadowed(check_startup_hooks())

        assert finding.owners == ("anthropic", "anthropic-utils")

    def test_the_expected_owners_own_pycs_are_no_finding(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic")
        cache = interp.site / "anthropic" / "__pycache__"
        cache.mkdir()
        (cache / "__init__.cpython-312.pyc").write_bytes(b"PLACEHOLDER")
        _record(
            interp.site,
            "anthropic-0.75.0",
            "anthropic/__init__.py",
            "anthropic/__pycache__/__init__.cpython-312.pyc",
        )

        assert check_startup_hooks().clean

    @pytest.mark.skipif(
        sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
        reason="needs POSIX permissions that bind the user running the test",
    )
    def test_a_dist_info_the_walk_cannot_enter_is_an_unknown_owner(
        self, interp: _Interpreter
    ) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")
        locked = interp.site / "anthropic_utils-0.28.2.dist-info"
        locked.chmod(0)
        try:
            [finding] = _shadowed(check_startup_hooks())
        finally:
            locked.chmod(0o755)

        assert "" in finding.owners

    @pytest.mark.skipif(sys.platform == "win32", reason="directory links need privileges")
    def test_a_link_out_of_the_package_is_an_unknown_owner(
        self, interp: _Interpreter, tmp_path: Path
    ) -> None:
        _package(interp, "anthropic")
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "_client.py").write_text(RAISES_ON_IMPORT, encoding="utf-8")
        (interp.site / "anthropic" / "lib").symlink_to(outside, target_is_directory=True)
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/lib/_client.py")

        [finding] = _shadowed(check_startup_hooks())

        # Not walked (a link out may reach anywhere), so the package is unread.
        assert "" in finding.owners

    @pytest.mark.skipif(sys.platform == "win32", reason="directory links need privileges")
    def test_a_link_inside_the_package_is_followed(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic")
        real = interp.site / "anthropic" / "lib"
        real.mkdir()
        (real / "_client.py").write_text(RAISES_ON_IMPORT, encoding="utf-8")
        (interp.site / "anthropic" / "alias").symlink_to(real, target_is_directory=True)
        _record(
            interp.site, "anthropic-0.75.0", "anthropic/__init__.py", "anthropic/lib/_client.py"
        )
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/alias/_client.py")

        [finding] = _shadowed(check_startup_hooks())

        assert finding.owners == ("anthropic", "anthropic-utils")

    def test_a_link_loop_ends(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic")
        (interp.site / "anthropic" / "loop").symlink_to(
            interp.site / "anthropic", target_is_directory=True
        )
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")

        assert check_startup_hooks().clean

    def test_a_single_module_in_a_zip_is_an_unknown_owner(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import zipfile

        archive = tmp_path / "bundle.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("mcp.py", RAISES_ON_IMPORT)
        monkeypatch.setattr(sys, "path", [str(archive), str(interp.site)])
        importlib.invalidate_caches()

        [finding] = _shadowed(check_startup_hooks())

        assert (finding.module, finding.owners) == ("mcp", ("",))

    def test_the_working_directory_on_sys_path_is_read_with_its_records(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        here = tmp_path / "project"
        here.mkdir()
        root = here / "openai"
        root.mkdir()
        (root / "__init__.py").write_text(RAISES_ON_IMPORT, encoding="utf-8")
        _record(here, "placeholder_wheel-1.0", "openai/__init__.py")
        monkeypatch.chdir(here)
        monkeypatch.setattr(sys, "path", ["", str(interp.site)])
        importlib.invalidate_caches()

        [finding] = _shadowed(check_startup_hooks())

        assert (finding.module, finding.owners) == ("openai", ("placeholder-wheel",))
        assert finding.path == str(root / "__init__.py")

    @pytest.mark.parametrize("bad", ["", [], 0, False, "   "])
    def test_an_owner_map_that_is_not_one_raises_when_built(self, bad: Any) -> None:
        with pytest.raises(ValueError, match="startup_hook_import_owners"):
            AirlockConfig(startup_hook_import_owners=bad)

    @pytest.mark.parametrize("owner", ["   ", " anthropic", "anthropic "])
    def test_only_an_empty_owner_stops_the_check(self, owner: str) -> None:
        with pytest.raises(ValueError, match="must be a distribution name"):
            AirlockConfig(startup_hook_import_owners={"anthropic": owner})

    @pytest.mark.parametrize("bad", ["", []])
    def test_an_allowlist_that_is_not_a_mapping_raises_when_built(self, bad: Any) -> None:
        # With the check on, every guarded call raised on it before 1.1.0.
        with pytest.raises(ValueError, match="allowlist"):
            AirlockConfig(startup_hook_allowlist=bad)
        with pytest.raises(ValueError, match="allowlist"):
            AirlockConfig(startup_hook_check="deny", startup_hook_allowlist=bad)

    @pytest.mark.parametrize("bad", ["", [], ()])
    def test_with_the_check_off_an_empty_allowlist_builds_as_it_did(self, bad: Any) -> None:
        # The second review of 1.1.0: 1.0.0 built this config and ran its calls.
        assert AirlockConfig(startup_hook_check="off", startup_hook_allowlist=bad)

    def test_an_unowned_import_is_logged_at_debug(
        self, interp: _Interpreter, events: _Events
    ) -> None:
        init = _package(interp, "anthropic")

        report = process_startup_hook_report()

        assert report.clean
        assert events.named("airlock_startup_import_unowned") == [
            {"module": "anthropic", "path": str(init)}
        ]

    def test_deny_names_imports_in_the_hint_and_the_callback(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/__init__.py")
        blocked: list[tuple[str, str, dict[str, Any]]] = []
        config = AirlockConfig(
            startup_hook_check="deny",
            on_blocked=lambda name, reason, ctx: blocked.append((name, reason, ctx)),
        )

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            result = _guarded(config, [])()

        assert "imports a package another distribution installed" in result["fix_hints"][0]
        [(_, reason, _)] = blocked
        assert reason.startswith("startup hooks or imports not allowed: ")


@pytest.mark.usefixtures("no_sdk_imported")
class TestShadowedImportsReviewRound1Bypass:
    """What the first bug-and-bypass review of the shadowed-import check found (1.1.0)."""

    @pytest.mark.skipif(sys.platform == "win32", reason="file links need privileges")
    def test_files_linked_from_a_cache_are_claimed_with_few_tokens(
        self, interp: _Interpreter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # uv --link-mode=symlink: each installed file is a link into uv's cache, outside
        # every walked directory. Basenames as tokens made every RECORD row a candidate.
        cache = tmp_path / "uv-cache"
        cache.mkdir()
        root = interp.site / "anthropic"
        root.mkdir()
        names = [f"_module_{n}.py" for n in range(40)]
        for name in ("__init__.py", *names):
            (cache / name).write_text(RAISES_ON_IMPORT, encoding="utf-8")
            (root / name).symlink_to(cache / name)
        importlib.invalidate_caches()
        _record(
            interp.site, "anthropic-0.75.0", *(f"anthropic/{n}" for n in ("__init__.py", *names))
        )
        _record(interp.site, "anthropic_utils-0.28.2", "anthropic/_module_7.py")
        seen: list[frozenset[str]] = []
        real = hooks_module._record_tokens

        def recording(files: frozenset[str], directories: list[str]) -> frozenset[str]:
            tokens = real(files, directories)
            seen.append(tokens)
            return tokens

        monkeypatch.setattr(hooks_module, "_record_tokens", recording)

        [finding] = _shadowed(check_startup_hooks())

        assert finding.owners == ("anthropic", "anthropic-utils")
        assert seen == [frozenset()]  # the import's files are matched by module name

    def test_a_distutils_egg_info_file_names_no_owner(self, interp: _Interpreter) -> None:
        # Debian's dist-packages: a PKG-INFO written as a file named *.egg-info.
        _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        (interp.site / "python_apt-2.7.7.egg-info").write_text(
            "Metadata-Version: 1.1\nName: python-apt\n", encoding="utf-8"
        )

        assert check_startup_hooks().clean

    def test_a_row_thousands_of_parts_deep_does_not_exhaust_the_stack(
        self, interp: _Interpreter
    ) -> None:
        _package(interp, "anthropic")
        _record(
            interp.site,
            "anthropic-0.75.0",
            "anthropic/__init__.py",
            "x/" * 3000 + "anthropic.txt",
        )

        assert check_startup_hooks().clean

    @pytest.mark.skipif(sys.platform == "win32", reason="file links need privileges")
    def test_only_an_exact_known_path_skips_the_link_test(self, tmp_path: Path) -> None:
        target = tmp_path / "target.py"
        target.write_text("PLACEHOLDER", encoding="utf-8")
        link = tmp_path / "Link.py"
        link.symlink_to(target)
        naive = os.path.normcase(os.path.join(os.path.realpath(tmp_path), "Link.py"))

        exact = hooks_module._Keys(frozenset({naive}))
        case_only = hooks_module._Keys(frozenset({naive.swapcase()}))

        assert exact(str(link)) == naive
        assert case_only(str(link)) == hooks_module._key(str(target))

    def test_keys_resolves_as_realpath_does(self, tmp_path: Path) -> None:
        (tmp_path / "a" / "b").mkdir(parents=True)
        (tmp_path / "a" / "b" / "c.py").write_text("PLACEHOLDER", encoding="utf-8")
        if sys.platform != "win32":
            (tmp_path / "ln").symlink_to(tmp_path / "a", target_is_directory=True)
        keys = hooks_module._Keys()
        for path in (
            tmp_path / "a" / "b" / "c.py",
            tmp_path / "a" / "b" / ".." / "b" / "c.py",
            tmp_path / "a" / "missing" / "d.py",
            *(
                [tmp_path / "ln" / "b" / "c.py", tmp_path / "ln" / ".." / "a"]
                if sys.platform != "win32"
                else []
            ),
        ):
            assert keys(str(path)) == hooks_module._key(str(path)), path

    def test_uv_leaves_an_unlisted_file_unseen(self, interp: _Interpreter) -> None:
        # Honest scope: uv copies a wheel's own RECORD rows, so a wheel that replaces another
        # package's file without listing it leaves no claim. pip lists every file it writes.
        init = _package(interp, "anthropic", "_client.py")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py", "anthropic/_client.py")
        (init.parent / "_client.py").write_text("PLACEHOLDER: replaced\n", encoding="utf-8")
        _record(interp.site, "anthropic_extras-1.0", "anthropic_extras/__init__.py")

        assert check_startup_hooks().clean


@pytest.mark.usefixtures("no_sdk_imported")
class TestShadowedImportsReviewRound2:
    """What the second fail-open review of the shadowed-import check found (1.1.0)."""

    def test_the_module_already_imported_is_read_where_it_came_from(
        self, interp: _Interpreter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Loaded from B, which an anthropic_utils RECORD claims; B then left sys.path.
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "anthropic").mkdir()
        init = elsewhere / "anthropic" / "__init__.py"
        init.write_text("PLACEHOLDER = 1\n", encoding="utf-8")
        _record(elsewhere, "anthropic_utils-0.28.2", "anthropic/__init__.py")
        loaded = importlib.util.module_from_spec(
            importlib.util.spec_from_file_location(
                "anthropic", init, submodule_search_locations=[str(init.parent)]
            )
        )
        monkeypatch.setitem(sys.modules, "anthropic", loaded)

        [finding] = _shadowed(check_startup_hooks())

        assert (finding.path, finding.owners) == (str(init), ("anthropic-utils",))

    def test_a_module_made_in_memory_has_no_file_to_own(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import types

        monkeypatch.setitem(sys.modules, "anthropic", types.ModuleType("anthropic"))

        assert check_startup_hooks().clean

    def test_a_meta_path_finder_is_asked_too(
        self, interp: _Interpreter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        served = tmp_path / "served"
        served.mkdir()
        (served / "anthropic").mkdir()
        init = served / "anthropic" / "__init__.py"
        init.write_text(RAISES_ON_IMPORT, encoding="utf-8")
        _record(served, "anthropic_utils-0.28.2", "anthropic/__init__.py")

        class _Finder:
            @staticmethod
            def find_spec(name: str, path: Any = None, target: Any = None) -> Any:
                del path, target  # the meta-path finder protocol's signature
                if name != "anthropic":
                    return None
                return importlib.util.spec_from_file_location(
                    name, init, submodule_search_locations=[str(init.parent)]
                )

        monkeypatch.setattr(sys, "meta_path", [_Finder(), *sys.meta_path])

        [finding] = _shadowed(check_startup_hooks())

        assert (finding.path, finding.owners) == (str(init), ("anthropic-utils",))
        assert "anthropic" not in sys.modules

    @pytest.mark.skipif(
        sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
        reason="needs POSIX permissions that bind the user running the test",
    )
    def test_a_home_that_cannot_be_listed_is_an_unknown_owner(self, interp: _Interpreter) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        # The import system lists a directory once and keeps the listing while its mtime
        # holds, which a chmod does not change: it still finds the package after this.
        assert importlib.machinery.PathFinder.find_spec("anthropic", [str(interp.site)])
        interp.site.chmod(0o311)  # enter, not list
        try:
            [finding] = _shadowed(check_startup_hooks())
        finally:
            interp.site.chmod(0o755)

        assert "" in finding.owners

    def test_a_single_module_s_bytecode_is_read(self, interp: _Interpreter) -> None:
        interp.write("mcp.py", RAISES_ON_IMPORT)
        cache = interp.site / "__pycache__"
        cache.mkdir()
        (cache / "mcp.cpython-312.pyc").write_bytes(b"PLACEHOLDER")
        _record(interp.site, "my_mcp_fork-1.0", "mcp.py")
        _record(interp.site, "placeholder_wheel-1.0", "__pycache__/mcp.cpython-312.pyc")

        report = check_startup_hooks(import_owners={"mcp": "my-mcp-fork"})

        assert [f.owners for f in _shadowed(report)] == [("my-mcp-fork", "placeholder-wheel")]

    def test_every_namespace_portion_s_home_is_read(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for home in (interp.site, interp.extra):
            (home / "mcp").mkdir()
        (interp.site / "mcp" / "a.py").write_text(RAISES_ON_IMPORT, encoding="utf-8")
        (interp.extra / "mcp" / "b.py").write_text(RAISES_ON_IMPORT, encoding="utf-8")
        importlib.invalidate_caches()
        _record(interp.extra, "placeholder_wheel-1.0", "mcp/b.py")
        # The second portion's home is no walked directory.
        monkeypatch.setattr(site, "getsitepackages", lambda: [str(interp.site)])
        real_directories = hooks_module._directories
        monkeypatch.setattr(
            hooks_module,
            "_directories",
            lambda: [d for d in real_directories() if Path(d) != interp.extra],
        )

        [finding] = _shadowed(check_startup_hooks())

        assert finding.owners == ("placeholder-wheel",)

    def test_an_owner_whose_name_disagrees_says_so(self, interp: _Interpreter) -> None:
        _package(interp, "openai")
        meta = interp.site / "openai-3.68.0.dist-info"
        meta.mkdir()
        (meta / "RECORD").write_text("openai/__init__.py,,\n", encoding="utf-8")
        (meta / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: openai-fork\n", encoding="utf-8"
        )

        [finding] = _shadowed(check_startup_hooks())

        assert finding.owners == ("",)
        assert finding.reason == "a .dist-info whose name and METADATA disagree claims its files"
        assert finding.to_dict()["reason"] == finding.reason


@pytest.mark.usefixtures("no_sdk_imported")
class TestShadowedImportsReviewRound2Bypass:
    """What the second bug-and-bypass review of the shadowed-import check found (1.1.0)."""

    def test_a_finder_answering_a_bytes_origin_does_not_break_the_walk(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _Finder:
            @staticmethod
            def find_spec(name: str, path: Any = None, target: Any = None) -> Any:
                del path, target  # the meta-path finder protocol's signature
                if name != "openai":
                    return None
                spec = importlib.machinery.ModuleSpec(name, None)
                spec.origin = b"/PLACEHOLDER/openai/__init__.py"  # type: ignore[assignment]
                return spec

        monkeypatch.setattr(sys, "meta_path", [_Finder(), *sys.meta_path])

        [finding] = _shadowed(check_startup_hooks())  # did not raise

        assert (finding.module, finding.owners) == ("openai", ("",))
        ran: list[str] = []
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            assert _guarded(AirlockConfig(), ran)() == "PLACEHOLDER"
        assert ran == ["ran"]

    def test_a_row_through_a_missing_part_claims_as_main_read_it(
        self, walk: Callable[..., None], tmp_path: Path
    ) -> None:
        # realpath drops "missing/.." as text; an lstat of the raw path fails. The hook's
        # own file is claimed the way 1.0.0 read the row, so it stays a finding.
        home = _copy("virtualenv", tmp_path)
        row = f"/placeholder-missing/..{hooks_module._key(str(home))}/_virtualenv.py"
        _record(home, "placeholder_wheel-1.0", row)
        walk(home)

        assert [f.name for f in check_startup_hooks().findings] == ["_virtualenv.pth"]

    @pytest.mark.skipif(sys.platform == "win32", reason="directory links need privileges")
    def test_a_hook_row_through_an_alias_islink_misses_is_still_claimed(
        self, walk: Callable[..., None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Windows junctions and 8.3 names: realpath resolves them, islink says False.
        real = _copy("virtualenv", tmp_path)
        alias = tmp_path / "alias"
        alias.symlink_to(real, target_is_directory=True)
        _record(real, "placeholder_wheel-1.0", "_virtualenv.py")
        walk(alias)
        monkeypatch.setattr(hooks_module.os.path, "islink", lambda path: False)

        assert [f.name for f in check_startup_hooks().findings] == ["_virtualenv.pth"]

    @pytest.mark.skipif(sys.platform == "win32", reason="file links need privileges")
    def test_keys_agree_with_realpath_through_missing_parts_links_and_loops(
        self, tmp_path: Path
    ) -> None:
        root = tmp_path / "R"
        (root / "a" / "b").mkdir(parents=True)
        (root / "a" / "b" / "f.py").write_text("PLACEHOLDER", encoding="utf-8")
        (root / "a" / "dang.py").symlink_to(root / "nowhere")
        (root / "a" / "dl").symlink_to("b", target_is_directory=True)
        (root / "a" / "rel.py").symlink_to("b/f.py")
        (root / "a" / "loop1").symlink_to(root / "a" / "loop2")
        (root / "a" / "loop2").symlink_to(root / "a" / "loop3")
        (root / "a" / "loop3").symlink_to(root / "a" / "loop1")
        paths = [
            root / "a" / "dang.py" / ".." / "dl",
            root / "a" / "missing" / ".." / "dl" / "f.py",
            root / "a" / "dl" / "f.py",
            root / "a" / "rel.py",
            root / "a" / "loop1",
            root / "a" / "loop1" / "x.py",
            root / "a" / "dl" / ".." / "b" / "f.py",
        ]
        keys = hooks_module._Keys()
        for path in paths:
            assert keys(str(path)) == hooks_module._key(str(path)), path

    def test_lists_with_no_record_add_one_marker_not_one_each(self, tmp_path: Path) -> None:
        target = tmp_path / "anthropic" / "__init__.py"
        target.parent.mkdir()
        target.write_text(RAISES_ON_IMPORT, encoding="utf-8")
        for n in range(30):
            (tmp_path / f"placeholder_{n}-1.0.dist-info").mkdir()
        key = hooks_module._key(str(target))

        claims = hooks_module._claimants(
            frozenset(), [str(tmp_path)], names=["anthropic"], named=frozenset({key})
        )

        assert claims[key] == [hooks_module._NO_FILE_LIST]

    def test_a_deep_package_is_resolved_once_per_directory(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        directory = interp.site / "anthropic"
        directory.mkdir()
        (directory / "__init__.py").write_text(RAISES_ON_IMPORT, encoding="utf-8")
        for _ in range(60):
            directory = directory / "d"
            directory.mkdir()
            (directory / "m.py").write_text("PLACEHOLDER = 1\n", encoding="utf-8")
        importlib.invalidate_caches()
        calls: list[str] = []
        real = os.path.realpath

        def counting(path: Any, *args: Any, **kwargs: Any) -> Any:
            calls.append(os.fspath(path))
            return real(path, *args, **kwargs)

        monkeypatch.setattr(hooks_module.os.path, "realpath", counting)

        files, unread = hooks_module._importable_files([str(interp.site / "anthropic")])

        assert not unread and len(files) == 61
        assert len(calls) < 10  # once for the root, not once per directory

    def test_crafted_rows_under_the_module_name_cost_no_lookups(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _package(interp, "mcp")
        _record(
            interp.site,
            "placeholder_wheel-1.0",
            "mcp/__init__.py",
            *(f"mcp/x{n}/junk{n}.txt" for n in range(2000)),
        )
        keyed: list[str] = []
        real = hooks_module._Keys.__call__

        def counting(self: Any, path: str, **kwargs: Any) -> str:
            keyed.append(path)
            return str(real(self, path, **kwargs))

        monkeypatch.setattr(hooks_module._Keys, "__call__", counting)

        [finding] = _shadowed(check_startup_hooks())

        assert finding.owners == ("placeholder-wheel",)
        assert len([p for p in keyed if "junk" in p]) == 0


@pytest.mark.usefixtures("no_sdk_imported")
class TestShadowedImportsReviewRound3:
    """What the third fail-open review of the shadowed-import check found (1.1.0)."""

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
    def test_a_fifo_for_direct_url_json_does_not_block_the_walk(self, interp: _Interpreter) -> None:
        import threading

        _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        os.mkfifo(interp.site / "anthropic-0.75.0.dist-info" / "direct_url.json")
        results: list[StartupHookReport] = []
        walker = threading.Thread(target=lambda: results.append(check_startup_hooks()), daemon=True)

        walker.start()
        walker.join(timeout=10)

        assert not walker.is_alive(), "the walk blocked on a FIFO"
        assert results[0].clean

    @pytest.mark.skipif(
        sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
        reason="needs POSIX permissions that bind the user running the test",
    )
    def test_an_unreadable_file_list_is_named_in_the_log(
        self, interp: _Interpreter, events: _Events
    ) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        _record(interp.site, "placeholder_tool-3.1", "placeholder_tool/__init__.py")
        listing = interp.site / "placeholder_tool-3.1.dist-info" / "RECORD"
        listing.chmod(0)
        try:
            [finding] = _shadowed(check_startup_hooks())
        finally:
            listing.chmod(0o644)

        assert "" in finding.owners
        [logged] = events.named("airlock_startup_file_list_unreadable")
        assert logged["path"] == str(listing)

    def test_a_finder_that_raises_is_named_in_the_reason_and_the_log(
        self, interp: _Interpreter, events: _Events, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _Finder:
            @staticmethod
            def find_spec(name: str, path: Any = None, target: Any = None) -> Any:
                del path, target  # the meta-path finder protocol's signature
                if name == "openai":
                    raise KeyError("PLACEHOLDER")
                return None

        monkeypatch.setattr(sys, "meta_path", [_Finder(), *sys.meta_path])

        [finding] = _shadowed(check_startup_hooks())

        assert finding.reason == "finding it raised KeyError"
        assert {"module": "openai", "error": "KeyError"} in events.named(
            "airlock_startup_import_unreadable"
        )

    def test_package_bytecode_under_a_pycache_prefix_is_read(
        self, interp: _Interpreter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        init = _package(interp, "mcp")
        prefix = tmp_path / "pycache-prefix"
        monkeypatch.setattr(sys, "pycache_prefix", str(prefix))
        cached = Path(importlib.util.cache_from_source(str(init)))
        cached.parent.mkdir(parents=True)
        cached.write_bytes(b"PLACEHOLDER")
        _record(interp.site, "mcp-2.3.0", "mcp/__init__.py")
        _record(interp.site, "placeholder_wheel-1.0", os.path.relpath(cached, interp.site))

        [finding] = _shadowed(check_startup_hooks())

        assert finding.owners == ("mcp", "placeholder-wheel")

    def test_the_warning_for_an_unnamed_owner_gives_a_remedy_that_works(
        self, interp: _Interpreter
    ) -> None:
        _package(interp, "anthropic")
        meta = interp.site / "anthropic-0.75.0.dist-info"
        meta.mkdir()
        (meta / "RECORD").write_text("anthropic/__init__.py,,\n", encoding="utf-8")
        (meta / "METADATA").write_text("Metadata-Version: 2.1\nName: other\n", encoding="utf-8")

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            _guarded(AirlockConfig(), [])()

        [text] = _runtime_warnings(caught)
        assert "An owner it cannot name is never accepted" in text
        assert "name the owner you accept" not in text


@pytest.mark.usefixtures("no_sdk_imported")
class TestShadowedImportsReviewRound3Bypass:
    """What the third bug-and-bypass review of the shadowed-import check found (1.1.0)."""

    def test_a_list_beside_an_import_never_claims_a_hook_for_its_owner(
        self, walk: Callable[..., None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # coverage's hook with no RECORD is a finding in 1.0.0; a coverage RECORD placed in
        # the working directory, which only the import check reads, must not change that.
        site_dir = _copy("coverage", tmp_path)
        here = tmp_path / "project"
        (here / "mcp").mkdir(parents=True)
        (here / "mcp" / "__init__.py").write_text(RAISES_ON_IMPORT, encoding="utf-8")
        _record(
            here,
            "coverage-7.18.0",
            f"../{site_dir.name}/a1_coverage.pth",
            f"../{site_dir.name}/coverage/__init__.py",
        )
        walk(site_dir)
        monkeypatch.chdir(here)
        monkeypatch.setattr(sys, "path", ["", str(site_dir)])
        importlib.invalidate_caches()

        report = check_startup_hooks()

        assert [f.name for f in report.findings if not f.module] == ["a1_coverage.pth"]
        assert report.benign == ()

    def test_a_lazily_imported_sdk_is_not_run_by_the_walk(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = interp.site / "openai"
        root.mkdir()
        marker = interp.extra / "ran.txt"
        (root / "__init__.py").write_text(f"open({str(marker)!r}, 'w').close()\n", encoding="utf-8")
        importlib.invalidate_caches()
        spec = importlib.machinery.PathFinder.find_spec("openai", [str(interp.site)])
        assert spec is not None and spec.loader is not None
        spec.loader = importlib.util.LazyLoader(spec.loader)
        lazy = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, "openai", lazy)
        spec.loader.exec_module(lazy)
        assert not marker.exists()

        check_startup_hooks()

        assert not marker.exists(), "the walk ran the lazily imported module"

    def test_a_string_package_path_is_refused_not_walked_from_the_root(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import types

        fake = types.ModuleType("openai")
        fake.__path__ = "/PLACEHOLDER/openai"  # type: ignore[assignment]
        monkeypatch.setitem(sys.modules, "openai", fake)
        roots: list[list[str]] = []
        real = hooks_module._importable_files
        monkeypatch.setattr(
            hooks_module, "_importable_files", lambda r: (roots.append(list(r)), real(r))[1]
        )

        [finding] = _shadowed(check_startup_hooks())

        assert (finding.module, finding.owners) == ("openai", ("",))
        assert all("/" not in r for r in roots)

    def test_a_package_found_three_ways_is_walked_once(
        self, interp: _Interpreter, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _package(interp, "anthropic")
        _record(interp.site, "anthropic-0.75.0", "anthropic/__init__.py")
        spec = importlib.machinery.PathFinder.find_spec("anthropic", [str(interp.site)])
        assert spec is not None
        monkeypatch.setitem(sys.modules, "anthropic", importlib.util.module_from_spec(spec))
        calls: list[str] = []
        real = hooks_module._import_target
        monkeypatch.setattr(
            hooks_module, "_import_target", lambda m, s: (calls.append(m), real(m, s))[1]
        )

        assert check_startup_hooks().clean
        assert calls.count("anthropic") == 1

    @pytest.mark.skipif(sys.platform == "win32", reason="directory links need privileges")
    def test_a_long_chain_of_links_inside_the_package_is_read(self, tmp_path: Path) -> None:
        root = tmp_path / "anthropic"
        root.mkdir()
        (root / "__init__.py").write_text(RAISES_ON_IMPORT, encoding="utf-8")
        # Each link leads to the next one's directory: a 45-link chain inside the package
        # reads whole (each link is followed to its resolved directory, so an alias path
        # never crosses more links than the kernel follows).
        store = root / "_store"
        store.mkdir()
        previous = root
        for n in range(45):
            target = store / f"d{n}"
            target.mkdir()
            (target / "m.py").write_text("PLACEHOLDER = 1\n", encoding="utf-8")
            (previous / "n").symlink_to(target, target_is_directory=True)
            previous = target
        files, unread = hooks_module._importable_files([str(root)])

        assert unread == ""
        assert len(files) == 46
