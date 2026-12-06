"""The TypeScript client (0.16.0): generated types, version and wiring.

The client's own tests (``clients/typescript/test``) run in CI's ``typescript`` job, against
a real ``airlock serve``; these pin what Python can see: the types match the wire schemas,
the package version moves with the release, and the package ships no runtime dependency.
"""

from __future__ import annotations

import json
from pathlib import Path

import agent_airlock
from scripts import gen_ts_types

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "clients" / "typescript" / "package.json"


class TestTheTypeScriptClient:
    def test_the_types_match_the_wire_schemas(self) -> None:
        assert gen_ts_types.main(["--check"]) == 0

    def test_its_version_is_the_release(self) -> None:
        assert json.loads(PACKAGE.read_text())["version"] == agent_airlock.__version__

    def test_it_has_no_runtime_dependency(self) -> None:
        package = json.loads(PACKAGE.read_text())
        assert "dependencies" not in package
        assert package["name"] == "@agent-airlock/client"

    def test_the_lockfile_is_committed(self) -> None:
        assert (PACKAGE.parent / "package-lock.json").is_file()
