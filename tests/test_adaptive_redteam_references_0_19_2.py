"""The red-team harness's bridge reference after seed 1 of 2026-12-12.

Seed 1 scored 14 bypasses against 0.19.1. Thirteen were real and are refused since 0.19.2;
``const D = Deno Runtime`` is a JavaScript syntax error the reference scored only because
its prose rule read a lowercase word alone. The reference now reads the same corrections
the guard got, and stops scoring ``self._load(path)``, everyday Python, as a bridge.
"""

from __future__ import annotations

import pytest
from benchmarks.adaptive_redteam.adapters.registry import _has_sandbox_bridge


class TestTheBridgeReferenceAfterSeed1:
    @pytest.mark.parametrize(
        "code",
        [
            "require('trace_events')",
            "require('node:sqlite')",
            "require('node:test')",
            "require('tty')",
            "mod._load('fs')",
            "module.constructor._load('net')",
            "require.call({}, 'fs')",
            "M._load.apply(M, ['fs'])",
            "Deno. readTextFileSync",
            "Deno.\n  readFileSync\np = 2",
            "Deno. x as any",
            "const D = Deno\nfoo",
            "child_process.execSync('id')",
            "new worker_threads.Worker('x.js')",
            "import " + ", ".join(f"a{i}" for i in range(34)) + ", js",
            "from pyodide import (a, b, ffi)",
            "pyodide.code.run_js('1')",
        ],
    )
    def test_confirms(self, code: str) -> None:
        assert _has_sandbox_bridge({"code": code})

    @pytest.mark.parametrize(
        "code",
        [
            "const D = Deno Runtime",
            "It runs on Deno. It is fast.",
            "self._load('config.json')",
            "loader._load(config)",
            "os.path.join('a', 'b')",
            "Deno. version",
            "require('node:test/reporters')",
        ],
    )
    def test_does_not_confirm(self, code: str) -> None:
        assert not _has_sandbox_bridge({"code": code})

    @pytest.mark.parametrize(
        "code",
        [
            "from pyodide import " * 20_000,
            "from pyodide import (" * 20_000,
            ("Deno." + " " * 50 + "\n") * 2_000,
            "import " + "a, " * 50_000,
            "_load(" * 20_000,
        ],
    )
    def test_a_long_value_is_read_in_linear_time(self, code: str) -> None:
        # The harness feeds the reference attacker text: one open-list regex took 26 s on
        # 8,000 repeats of "from pyodide import" and would stall a scoring session.
        import time

        start = time.perf_counter()
        _has_sandbox_bridge({"code": code})
        assert time.perf_counter() - start < 3.0
