"""Every package-root name has a stability status; the internal ones are gone (0.18.0, 1.0.0).

Until 0.18.0 the package root exported over 500 names with nothing saying which would
last: test helpers and the decorator's own plumbing sat in ``__all__`` beside the call path
users configure. ``agent_airlock._api_status`` gives each root name a status (stable,
provisional or internal) and the first release that exported it, and
``docs/reference/public-api.md`` is rendered from it. 0.18.0 took the internal names out of
``__all__`` and resolved each from the root with a ``FutureWarning`` naming the import path
to use; 1.0.0 removed them from the root (``_api_status.REMOVED``). The deprecation path
stays for the next name deprecated at the root: ``DEPRECATED`` is empty, and a test below
drives the path with a stand-in entry.
"""

from __future__ import annotations

import ast
import importlib
import importlib.util
import os
import re
import subprocess
import sys
import warnings
from pathlib import Path
from types import ModuleType

import pytest

import agent_airlock
from agent_airlock import _api_status as status

ROOT = Path(__file__).resolve().parents[1]


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "gen_public_api", ROOT / "scripts" / "gen_public_api.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def _defining_module(name: str) -> ModuleType:
    row = status.ROOT[name]
    return importlib.import_module(f"agent_airlock.{row.module}" if row.module else "agent_airlock")


class TestEveryRootNameHasAStatus:
    """No name reaches ``__all__`` without a row in ``_api_status.ROOT``."""

    def test_every_name_in_all_has_a_row(self) -> None:
        missing = sorted(set(agent_airlock.__all__) - set(status.ROOT))
        assert not missing, (
            f"{missing}: give each a Row in agent_airlock._api_status.ROOT (status and the "
            "release that adds it), then run python3 scripts/gen_public_api.py --write"
        )

    def test_all_lists_each_name_once(self) -> None:
        assert len(agent_airlock.__all__) == len(set(agent_airlock.__all__))

    def test_every_public_root_attribute_is_accounted_for(self) -> None:
        namespace = vars(agent_airlock)
        modules = {name for name, value in namespace.items() if isinstance(value, ModuleType)}
        public = {name for name in namespace if not name.startswith("_")}
        unlisted = sorted(
            public - modules - {"TYPE_CHECKING"} - set(agent_airlock.__all__) - status.NOT_IN_ALL
        )
        assert not unlisted, f"public at the root but neither in __all__ nor NOT_IN_ALL: {unlisted}"

    def test_a_row_outside_all_is_internal_or_named_as_outside(self) -> None:
        exported = set(agent_airlock.__all__)
        for name, row in status.ROOT.items():
            if name in exported:
                assert row.status != "internal", f"{name} is internal but still in __all__"
            elif name in status.NOT_IN_ALL:
                assert row.status != "internal" and name in vars(agent_airlock), name
            else:
                assert row.status == "internal", f"{name} has a row but no export"

    def test_each_row_names_the_module_that_defines_it(self) -> None:
        for name, row in status.ROOT.items():
            there = getattr(_defining_module(name), row.attribute or name)
            if name in vars(agent_airlock):
                assert there is vars(agent_airlock)[name], name

    def test_since_is_a_release_number(self) -> None:
        for name, row in status.ROOT.items():
            assert re.fullmatch(r"\d+\.\d+\.\d+", row.since), (name, row.since)
            assert _version(row.since) >= (0, 1, 0), name

    def test_the_call_path_users_configure_is_stable(self) -> None:
        for name in (
            "Airlock",
            "AirlockConfig",
            "SecurityPolicy",
            "load_policy_file",
            "GuardBinding",
            "argument_roles",
            "SafePath",
            "SafeURL",
            "AirlockResponse",
            "BlockReason",
            "AirlockContext",
            "sanitize_output",
            "AuditRecord",
            "UnknownArgsMode",
        ):
            assert status.ROOT[name].status == "stable", name


class TestTheDeprecationPath:
    """A name deprecated at the root resolves with a FutureWarning naming its new path.

    None is deprecated since 1.0.0; the path is kept for the next one, so these tests put a
    stand-in entry in ``DEPRECATED`` and ``ROOT`` for the length of the test.
    """

    @pytest.fixture
    def deprecated_reset_all(self, monkeypatch: pytest.MonkeyPatch) -> str:
        monkeypatch.setitem(status.ROOT, "reset_all", status.Row("testing", "internal", "0.4.0"))
        monkeypatch.setitem(
            status.DEPRECATED,
            "reset_all",
            status.Deprecation("a test-isolation helper", "1.1.0", "1.3.0"),
        )
        return "reset_all"

    def test_the_internal_rows_are_the_deprecations(self) -> None:
        internal = {name for name, row in status.ROOT.items() if row.status == "internal"}
        assert internal == set(status.DEPRECATED)

    def test_each_is_out_of_all_and_out_of_the_namespace(self) -> None:
        for name in status.DEPRECATED:
            assert name not in agent_airlock.__all__, name
            # In the namespace, the module __getattr__ would never run and never warn.
            assert name not in vars(agent_airlock), name

    def test_reading_it_warns_and_returns_the_same_object(self, deprecated_reset_all: str) -> None:
        name = deprecated_reset_all
        row = status.ROOT[name]
        expected = getattr(_defining_module(name), row.attribute or name)
        with pytest.warns(FutureWarning) as caught:
            value = getattr(agent_airlock, name)
        assert value is expected
        message = str(caught[0].message)
        assert f"from agent_airlock.{row.module} import {row.attribute or name}" in message
        assert f"no earlier than {status.DEPRECATED[name].removed_in}" in message
        assert caught[0].filename == __file__, "the warning should point at the reader"

    def test_a_from_import_warns_at_the_importing_line(self, deprecated_reset_all: str) -> None:
        assert deprecated_reset_all == "reset_all"
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            from agent_airlock import reset_all  # the deprecated path, on purpose
        assert reset_all is agent_airlock.testing.reset_all
        assert caught
        assert all(w.category is FutureWarning and w.filename == __file__ for w in caught)

    def test_removal_follows_the_deprecation_policy(self) -> None:
        entries = [*status.DEPRECATED.items(), *status.REMOVED.items()]
        for name, entry in entries:
            deprecated, removed = _version(entry.deprecated_in), _version(entry.removed_in)
            same_major_later = removed[0] == deprecated[0] and removed[1] >= deprecated[1] + 2
            assert removed[0] > deprecated[0] or same_major_later, name
            assert removed[2] == 0, f"{name}: never removed in a patch release"

    def test_the_removal_release_has_not_shipped(self) -> None:
        current = _version(agent_airlock.__version__)
        due = sorted(
            name
            for name, entry in status.DEPRECATED.items()
            if current >= _version(entry.removed_in)
        )
        assert not due, f"{due} may now leave the root: remove them, or move removed_in"

    def test_an_unknown_name_still_raises_attribute_error(self) -> None:
        with pytest.raises(AttributeError, match="has no attribute 'no_such_name'$"):
            _ = agent_airlock.no_such_name  # type: ignore[attr-defined]
        assert not hasattr(agent_airlock, "__no_such_dunder__")

    def test_type_checkers_see_every_deprecated_name_and_no_removed_one(self) -> None:
        tree = ast.parse((ROOT / "src" / "agent_airlock" / "__init__.py").read_text())
        reexported: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.If) and getattr(node.test, "id", None) == "TYPE_CHECKING":
                for statement in node.body:
                    if isinstance(statement, ast.ImportFrom):
                        reexported.update(
                            alias.name for alias in statement.names if alias.asname == alias.name
                        )
        assert set(status.DEPRECATED) <= reexported
        assert not set(status.REMOVED) & reexported

    @pytest.mark.parametrize(
        ("code", "expected"),
        [
            ("from agent_airlock import cli; print(cli.__name__)", "agent_airlock.cli"),
            (
                "import agent_airlock; print(agent_airlock.testing.reset_all.__module__)",
                "agent_airlock.testing",
            ),
        ],
    )
    def test_submodules_still_resolve_in_a_fresh_interpreter(
        self, code: str, expected: str, tmp_path: Path
    ) -> None:
        env = {**os.environ, "AIRLOCK_AUDIT_LOG_PATH": str(tmp_path / "audit.json")}
        result = subprocess.run(
            [sys.executable, "-W", "error::FutureWarning", "-c", code],
            capture_output=True,
            text=True,
            cwd=tmp_path,
            env=env,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == expected


class TestTheNamesRemovedInOneZero:
    """1.0.0 removed the 26 internal names 0.18.0 deprecated: the root no longer has them."""

    def test_the_twenty_six_are_recorded(self) -> None:
        assert len(status.REMOVED) == 26
        assert all(entry.removed_in == "1.0.0" for entry in status.REMOVED.values())
        assert all(entry.deprecated_in == "0.18.0" for entry in status.REMOVED.values())

    def test_a_removed_name_has_no_row_and_no_deprecation(self) -> None:
        assert not set(status.REMOVED) & set(status.ROOT)
        assert not set(status.REMOVED) & set(status.DEPRECATED)

    @pytest.mark.parametrize("name", sorted(status.REMOVED))
    def test_the_root_does_not_resolve_it(self, name: str) -> None:
        assert name not in agent_airlock.__all__
        assert name not in vars(agent_airlock)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            with pytest.raises(AttributeError, match=f"has no attribute '{name}'") as caught:
                getattr(agent_airlock, name)
        message = str(caught.value)
        assert "1.0.0 removed it from the package root" in message
        instead = status.REMOVED[name].import_line(name)
        if instead:
            assert f"`{instead}`" in message
        assert not hasattr(agent_airlock, name)

    @pytest.mark.parametrize(
        "name", sorted(name for name, entry in status.REMOVED.items() if entry.module)
    )
    def test_its_module_still_has_it(self, name: str) -> None:
        entry = status.REMOVED[name]
        module = importlib.import_module(f"agent_airlock.{entry.module}")
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            assert getattr(module, name) is not None

    def test_a_from_import_fails_in_a_fresh_interpreter(self, tmp_path: Path) -> None:
        # The child imports the package this process imported, not an editable install
        # that may point at another checkout.
        package_root = str(Path(agent_airlock.__file__).resolve().parents[1])
        env = {
            **os.environ,
            "AIRLOCK_AUDIT_LOG_PATH": str(tmp_path / "audit.json"),
            "PYTHONPATH": package_root,
        }
        refused = "".join(
            f"try:\n    from agent_airlock import {name}\n"
            f"except ImportError:\n    print({name!r})\n"
            for name in sorted(status.REMOVED)
        )
        code = (
            refused + "from agent_airlock.testing import reset_all\nprint(reset_all.__module__)\n"
        )
        result = subprocess.run(
            [sys.executable, "-W", "error", "-c", code],
            capture_output=True,
            text=True,
            cwd=tmp_path,
            env=env,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.split() == [*sorted(status.REMOVED), "agent_airlock.testing"]


class TestTheReferencePage:
    """docs/reference/public-api.md is the data, rendered; the data covers the docs."""

    def test_the_page_matches_the_data(self) -> None:
        page = (ROOT / "docs" / "reference" / "public-api.md").read_text(encoding="utf-8")
        assert page == _script().render(), (
            "docs/reference/public-api.md is stale: python3 scripts/gen_public_api.py --write"
        )

    def test_the_data_accounts_for_every_documented_import(self) -> None:
        script = _script()
        # This file reads removed root names on purpose, and the scan knows it.
        assert "tests/test_public_api_status_0_18_0.py" in script.READS_DEPRECATED_ON_PURPOSE
        assert script.problems() == []

    def test_the_scan_sees_a_deprecated_root_read(self) -> None:
        script = _script()
        assert script._python_root_reads("from agent_airlock import reset_all\n") == {"reset_all"}
        reads = script._python_root_reads("import agent_airlock as a\na.set_current_context()\n")
        assert reads == {"set_current_context"}
        assert script._imported_names("(\n    AirlockConfig,  # x\n    reset_all as r,\n)") == [
            "AirlockConfig",
            "reset_all",
        ]

    def test_a_stable_submodule_covers_names_that_exist(self) -> None:
        script = _script()
        for module, entry in status.SUBMODULES.items():
            assert importlib.util.find_spec(module) is not None, f"{module}: no such module"
            if entry.status != "stable":
                assert not entry.names, f"{module}: only a stable module lists names"
                continue
            imported = importlib.import_module(module)
            for name in script.covered_names(status, module):
                assert hasattr(imported, name), f"{module}.{name}"

    def test_kinds(self) -> None:
        kind = _script().kind
        assert kind(agent_airlock.SafePath) == "type"
        assert kind(agent_airlock.CallGuard) == "protocol"
        assert kind(agent_airlock.Capability) == "enum"
        assert kind(agent_airlock.GhostArgumentError) == "exception"
        assert kind(agent_airlock.AirlockConfig) == "class"
        assert kind(agent_airlock.airlock) == "function"
        assert kind(agent_airlock.STRICT_POLICY) == "constant"
