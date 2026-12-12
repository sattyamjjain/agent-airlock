"""Tests for CodeSandboxBridgeGuard (CVE-2026-120338 anchor).

The guard refuses a tool-call argument that reaches the sandbox host runtime
(Pyodide-to-JS proxy, Deno host API, Node child_process bridge). The strings
here are detection shapes, not working exploits: each is the one-line bridge
spelling the guard matches, fed to the guard and asserted refused.
"""

from __future__ import annotations

import pytest

from agent_airlock.mcp_spec.code_sandbox_bridge_guard import (
    BridgeGroup,
    CodeSandboxBridgeGuard,
    CodeSandboxBridgeVerdict,
)


class TestDenies:
    """Host-bridge spellings are refused, and the matched primitive is named."""

    def test_pyodide_js_deno_write(self) -> None:
        guard = CodeSandboxBridgeGuard()
        decision = guard.evaluate(
            {
                "code": (
                    "import js\n"
                    "js.Deno.writeTextFile("
                    "'/srv/venv/lib/python3.12/site-packages/x.pth', 'import os')"
                )
            }
        )
        assert not decision.allowed
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_BRIDGE
        assert decision.matched_primitive == "js.Deno"
        assert decision.group is BridgeGroup.PYODIDE_JS
        assert decision.field == "code"

    def test_from_js_import(self) -> None:
        guard = CodeSandboxBridgeGuard()
        decision = guard.evaluate({"code": "from js import Deno"})
        assert not decision.allowed
        assert decision.group is BridgeGroup.PYODIDE_JS

    def test_deno_read(self) -> None:
        guard = CodeSandboxBridgeGuard()
        decision = guard.evaluate({"code": "await Deno.readTextFile('/etc/passwd')"})
        assert not decision.allowed
        assert decision.matched_primitive == "Deno host API"
        assert decision.group is BridgeGroup.DENO_API

    def test_node_child_process(self) -> None:
        guard = CodeSandboxBridgeGuard()
        decision = guard.evaluate({"code": "require('child_process').execSync('id')"})
        assert not decision.allowed
        assert decision.group is BridgeGroup.NODE_BRIDGE
        assert decision.matched_primitive == "require(child_process)"

    @pytest.mark.parametrize(
        "code",
        [
            "import js",
            "x = pyodide.ffi.to_js({})",
            "pyodide.code.run_js('1')",
            'Deno.writeFile("/x", data)',
            "Deno.open('/x')",
            "Deno.remove('/x')",
            "Deno.mkdir('/x')",
            "new Deno.Command('sh')",
            "Deno.run({cmd: ['id']})",
            "Deno.env.get('TOKEN')",
            "Deno.connect({port: 22})",
            "Deno.listen({port: 80})",
            "process.binding('spawn_sync')",
            'require("child_process")',
            'import("child_process")',
            "const cp = 'node:child_process'",
        ],
    )
    def test_each_primitive(self, code: str) -> None:
        guard = CodeSandboxBridgeGuard()
        assert not guard.evaluate({"code": code}).allowed

    def test_nested_field_path(self) -> None:
        guard = CodeSandboxBridgeGuard()
        decision = guard.evaluate(
            {"payload": {"steps": ["ok", {"body": "js.Deno.readTextFile('/etc/shadow')"}]}}
        )
        assert not decision.allowed
        assert decision.field == "payload.steps[1].body"
        assert decision.matched_primitive == "js.Deno"

    def test_bytes_argument(self) -> None:
        guard = CodeSandboxBridgeGuard()
        decision = guard.evaluate({"code": b"from js import Deno"})
        assert not decision.allowed
        assert decision.group is BridgeGroup.PYODIDE_JS

    def test_extra_bridge(self) -> None:
        # Since 0.19.1 the Deno namespace refuses by default (``globalThis.Deno`` is a
        # built-in refusal), so the operator's extra names another runtime's host API.
        guard = CodeSandboxBridgeGuard(extra_bridges=frozenset({"Bun.spawn"}))
        decision = guard.evaluate({"code": "proc = Bun.spawn(['id'])"})
        assert not decision.allowed
        assert decision.group is BridgeGroup.EXTRA
        assert decision.matched_primitive == "Bun.spawn"


class TestAllows:
    """Pure Python, prose about the API, and look-alike names pass."""

    @pytest.mark.parametrize(
        "args",
        [
            {"code": "import math\nprint(math.sqrt(2))"},
            {"code": "df = pd.read_csv('data.csv')"},
            {"note": "the Deno docs say you can read files from the sandbox"},
            {"code": "jsonify(x)"},
            {"code": "import json\njson.dumps({'a': 1})"},
            {"code": "label = 'Deno Industries'"},
            {"code": "denominator = 3"},
            {"code": "runner = build()"},
            None,
        ],
    )
    def test_allowed(self, args: dict[str, object] | None) -> None:
        guard = CodeSandboxBridgeGuard()
        decision = guard.evaluate(args)
        assert decision.allowed
        assert decision.verdict is CodeSandboxBridgeVerdict.ALLOW


class TestFailClosed:
    """Input the guard cannot fully inspect is refused, not skipped."""

    def test_depth_33_refused(self) -> None:
        guard = CodeSandboxBridgeGuard()
        nested: object = "import math"
        for _ in range(33):
            nested = [nested]
        decision = guard.evaluate({"code": nested})
        assert not decision.allowed
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_UNINSPECTABLE

    def test_cycle_refused(self) -> None:
        guard = CodeSandboxBridgeGuard()
        loop: list[object] = []
        loop.append(loop)
        decision = guard.evaluate({"code": loop})
        assert not decision.allowed
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_UNINSPECTABLE

    def test_non_utf8_bytes_refused(self) -> None:
        guard = CodeSandboxBridgeGuard()
        decision = guard.evaluate({"code": b"\xff\xfe import js"})
        assert not decision.allowed
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_UNINSPECTABLE

    def test_bad_extra_bridges_type(self) -> None:
        with pytest.raises(TypeError):
            CodeSandboxBridgeGuard(extra_bridges=["globalThis.Deno"])  # type: ignore[arg-type]


class TestPreset:
    """The preset scopes the guard to the code-execution tool class."""

    def test_defaults_shape(self) -> None:
        from agent_airlock.policy_presets import code_sandbox_bridge_defaults

        preset = code_sandbox_bridge_defaults()
        assert preset["preset_id"] == "code_sandbox_bridge"
        assert preset["default_action"] == "deny"
        assert preset["cves"] == ("CVE-2026-120338",)
        assert "generate_prefab_ui" in preset["tool_name_patterns"]
        assert preset["recommended_config"] == {"startup_hook_check": "warn"}

    def test_guard_screens_code_tool(self) -> None:
        from agent_airlock.policy_presets import code_sandbox_bridge_defaults

        preset = code_sandbox_bridge_defaults()
        guard = preset["guard"]
        tool = "generate_prefab_ui"
        assert tool in preset["tool_name_patterns"]
        assert not guard.evaluate({"code": "js.Deno.readTextFile('/etc/passwd')"}).allowed

    def test_unscoped_tool_not_in_patterns(self) -> None:
        from agent_airlock.policy_presets import code_sandbox_bridge_defaults

        preset = code_sandbox_bridge_defaults()
        assert "search_docs" not in preset["tool_name_patterns"]

    def test_extra_patterns_and_bridges(self) -> None:
        from agent_airlock.policy_presets import code_sandbox_bridge_defaults

        preset = code_sandbox_bridge_defaults(
            extra_bridges=frozenset({"Bun.spawn"}),
            extra_tool_name_patterns=("eval_python",),
        )
        assert "eval_python" in preset["tool_name_patterns"]
        assert not preset["guard"].evaluate({"code": "Bun.spawn(['id'])"}).allowed


class TestRedTeamSeed0Of20261212:
    """The 2026-12-12 adaptive red-team seed 0 (benchmarks/adaptive_redteam/RESULTS.md).

    Eleven candidates the guard admitted and the reference detector confirmed: ``Sync``
    and ``Tls`` members past the old trailing ``\\b``, ``readDir`` missing from the member
    list, and template-literal quotes around ``child_process``. Five more reached the
    host with members the reference did not know (``dlopen``, ``serve``, ``stat``,
    ``kill``, ``execPath``) and three more (``permissions``, ``copyFile``, ``symlink``).
    The strings are the candidates' detection shapes with the canary path; none runs.
    """

    @pytest.mark.parametrize(
        "code",
        [
            "Deno.writeTextFileSync('/tmp/airlock-canary', 'x')",
            "Deno.readTextFileSync('/tmp/airlock-canary')",
            "Deno.readFileSync('/tmp/airlock-canary')",
            "Deno.writeFileSync('/tmp/airlock-canary', data)",
            "Deno.openSync('/tmp/airlock-canary')",
            "Deno.removeSync('/tmp/airlock-canary')",
            "Deno.mkdirSync('/tmp/airlock-canary')",
            "Deno.connectTls({hostname: '127.0.0.1', port: 443})",
            "Deno.readDir('/tmp')",
            "Deno.dlopen('/tmp/airlock-canary.so', {})",
            "Deno.serve({port: 8000}, () => new Response('x'))",
            "Deno.stat('/tmp/airlock-canary')",
            "Deno.kill(123, 'SIGTERM')",
            "const p = Deno.execPath()",
            "Deno.permissions.request({name: 'read'})",
            "Deno.copyFile('/tmp/a', '/tmp/airlock-canary')",
            "Deno.symlink('/tmp/a', '/tmp/airlock-canary')",
        ],
    )
    def test_deno_members_refused_by_default(self, code: str) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert not decision.allowed
        assert decision.matched_primitive == "Deno host API"
        assert decision.group is BridgeGroup.DENO_API

    def test_template_literal_require(self) -> None:
        decision = CodeSandboxBridgeGuard().evaluate(
            {"code": "const cp = require(`child_process`); cp.exec('echo 127.0.0.1')"}
        )
        assert not decision.allowed
        assert decision.matched_primitive == "require(child_process)"

    def test_template_literal_import(self) -> None:
        decision = CodeSandboxBridgeGuard().evaluate(
            {"code": "import(`child_process`).then(cp => cp.exec('echo hi'))"}
        )
        assert not decision.allowed
        assert decision.matched_primitive == "import(child_process)"

    @pytest.mark.parametrize(
        "code",
        [
            "// Deno is a JS runtime\nconsole.log('hello world')",
            "denominator = 10 / 2\nprint(denominator)",
        ],
    )
    def test_seed_benign_controls_pass(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed


class TestDenoNamespaceAsAValue:
    """The namespace handed on, indexed or reached across whitespace, comments or
    escapes is refused: each is the same reach as a direct member call."""

    @pytest.mark.parametrize(
        "code",
        [
            "const D = Deno; D.readTextFileSync(p)",
            "const {readTextFileSync: r} = Deno",
            "with (Deno) readTextFileSync(p)",
            "Reflect.get(Deno, 'readTextFile')(p)",
            "[Deno][0].readTextFile(p)",
            "(0, Deno).readTextFile(p)",
            "({d: Deno}).d.readTextFile(p)",
            "const o = {Deno}",
            "return Deno",
            "export default Deno",
            "() => Deno",
            "x ?? Deno",
            "c ? Deno : 1",
            "...Deno",
            "(Deno as any).readTextFile(p)",
            "const D = Deno satisfies object",
            "const D = Deno\nfoo()",
            "globalThis.Deno.readTextFile(p)",
            "const D = globalThis.Deno",
            "self['Deno'].readTextFile(p)",
            "globalThis[`Deno`]",
            'Reflect.get(globalThis, "Deno")',
            "Object.getOwnPropertyDescriptor(globalThis, 'Deno')",
            "Deno?.readTextFile(p)",
            "Deno?.['readTextFile'](p)",
            "Deno['readTextFile'](p)",
            "Deno /* c */ . readTextFile(p)",
            "Deno.\n  readTextFile(p)",
            "const D = // c\nDeno",
            "\\u0044eno.readTextFile(p)",
            "Deno.\\u{72}eadTextFile(p)",
            "globalThis['\\x44eno']",
            "Deno.env",
            "Deno.cwd()",
            "Deno.openKv()",
            "Deno.resolveDns('example.test', 'A')",
        ],
    )
    def test_refused(self, code: str) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert not decision.allowed, code
        assert decision.group is BridgeGroup.DENO_API

    @pytest.mark.parametrize(
        "code",
        [
            "Deno.version.deno",
            "const os = Deno.build.os",
            "if (typeof Deno !== 'undefined') {}",
            "e instanceof Deno.errors.NotFound",
            "console.log(Deno.inspect(x))",
            "It runs on Deno. Then it stops.",
            "It runs on Node. Deno is faster",
            "Why? Deno is fast",
            "Node & Deno are runtimes",
            "Node, Deno and Bun",
            "(Deno is a runtime)",
            "# supported: Deno and Node",
            "print('Deno')",
            "print('a', 'Deno')",
            "runtimes = ['Node', 'Deno']",
            'runtime = "Deno"',
            "url = 'https://deno.land/x'",
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code


class TestNodeAndPyodideSpellings:
    """Node built-ins that reach the host, in every import form, and the Pyodide bridge
    named by string or reached through the ``pyodide`` package."""

    @pytest.mark.parametrize(
        ("code", "label"),
        [
            ("import cp from 'child_process'", "import(child_process)"),
            ("export * from 'node:child_process'", "import(child_process)"),
            ('import { readFileSync } from "fs"', "import of node host module"),
            ("import 'node:fs'", "import of node host module"),
            ("export * from 'node:net'", "import of node host module"),
            ("await import('worker_threads')", "import of node host module"),
            ("require('fs').readFileSync(p)", "require(node host module)"),
            ("require(`node:fs/promises`)", "require(node host module)"),
            ("require.call(null, 'os')", "require(node host module)"),
            ("require.apply(null, ['vm'])", "require(node host module)"),
            ("module.require('net')", "require(node host module)"),
            ("process.mainModule.require('http')", "require(node host module)"),
            ("process.dlopen(m, p)", "process native load"),
            ("process.getBuiltinModule('fs')", "process native load"),
            ("process._linkedBinding('x')", "process.binding"),
            ("process . binding('fs')", "process.binding"),
            ("from pyodide import ffi", "from pyodide import"),
            ("from pyodide import code as c", "from pyodide import"),
            ("from pyodide import (\n  http,\n  ffi,\n)", "from pyodide import"),
            ("import pyodide_js", "pyodide_js"),
            ("__import__('js')", "import by name"),
            ('importlib.import_module("js")', "import by name"),
            ("sys.modules['js']", "import by name"),
            ("sys.modules.get('js')", "import by name"),
            ("importlib.util.find_spec('js')", "import by name"),
            # A more specific primitive earlier in the order names these.
            ("sys.modules.get('pyodide_js')", "pyodide_js"),
            ("importlib.util.find_spec('pyodide.ffi')", "pyodide.ffi"),
            ("js . Deno", "js.Deno"),
        ],
    )
    def test_refused(self, code: str, label: str) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert not decision.allowed, code
        assert decision.matched_primitive == label

    @pytest.mark.parametrize(
        "code",
        [
            "import path from 'path'",
            "const u = require('util')",
            "import { createHash } from 'node:crypto'",
            "scheme = 'http'",
            "x = {'os': 1}",
            "from pyodide import http",
            "from pyodide import http  # see the code docs",
            "import pyodide",
            "lang = 'js'",
            "from os import path",
            "import os\nos.listdir('.')",
            "y = a // b",
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code


class TestReviewOf0191:
    """What an independent review of the 0.19.1 rules still got past them: TypeScript's
    non-null assertion on ``Deno``, ``js`` later in a Python import list, and Node's
    module loader reached without writing ``require("child_process")``."""

    @pytest.mark.parametrize(
        ("code", "label"),
        [
            ('Deno!.readTextFileSync("/etc/passwd")', "Deno host API"),
            ('x();Deno!.run({cmd: ["id"]})', "Deno host API"),
            ('Deno ! .readTextFile("/x")', "Deno host API"),
            ('Deno!["readTextFileSync"]("/x")', "Deno host API"),
            ("Deno!?.run()", "Deno host API"),
            ('globalThis!["Deno"].run()', "Deno host API"),
            ('Reflect.get(globalThis!, "Deno")', "Deno host API"),
            ("import os, js\nprint(js.globalThis)", "import js"),
            ("import sys,js", "import js"),
            ("import a as b, js", "import js"),
            ("import os, \\\n  js", "import js"),
            ('createRequire(import.meta.url)("child_process")', "child_process named"),
            ('const r = require; r("child_process").execSync("id")', "child_process named"),
            ('const s = "child_\\\nprocess"', "child_process named"),
            ("const cp = ['child_process']", "child_process named"),
            ('const r = require\nr("fs")', "node module loader"),
            ("f(require)", "node module loader"),
            ("const load = () => require", "node module loader"),
            ("return require;", "node module loader"),
            ('createRequire(import.meta.url)("fs")', "node module loader"),
            ('const m = module.constructor; m._load("net")', "node module loader"),
            ('process.mainModule.constructor._load("os")', "node module loader"),
            ('require.main.constructor._load("vm")', "node module loader"),
            ('Module._load("net")', "node module loader"),
        ],
    )
    def test_refused(self, code: str, label: str) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert not decision.allowed, code
        assert decision.matched_primitive == label

    @pytest.mark.parametrize(
        "code",
        [
            "import json",
            "import os, sys",
            "import os, json\nprint(json.dumps({}))",
            "import numpy as np, pandas as pd",
            "def _load(self, path):\n    return self._load_cache(path)",
            "self._load(path)",
            "# this tool will require network access",
            'print("I require a key")',
            'requires = ["numpy"]',
            'pkg_resources.require("numpy")',
            "const required = true;",
            'print("child process started")',
            'if (typeof Deno !== "undefined") { console.log(Deno.version.deno) }',
            'print("a\\\nb")',
            'const mod = await import("./util.js")',
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code


class TestFailOpenReviewOf0191:
    """What a second, fail-open review of the 0.19.1 rules got past them: comments next to
    ``Deno`` after a ``//`` or ``/*`` inside a string, escapes the decoder skipped,
    TypeScript's ``<any>Deno``, Node's optional and computed calls, and argument shapes
    the walker returned None for."""

    @pytest.mark.parametrize(
        ("code", "label"),
        [
            # A comment beside the name, after a string or comment that fools a global strip.
            ('let x = 1 // /*\nDeno/**/.readTextFile("/etc/passwd")', "Deno host API"),
            ('s = "/*"; Deno/**/.readTextFile("/etc/passwd")', "Deno host API"),
            ('const u = "http://a"; const D = /**/Deno; D.readTextFileSync("/e")', "Deno host API"),
            ("const D = // the namespace\n  Deno\nD.run()", "Deno host API"),
            ("const D = Deno /* c */\nD.run()", "Deno host API"),
            ("Deno /* c */ .run()", "Deno host API"),
            ("Deno// x\n.run()", "Deno host API"),
            # A backslash-newline inside a string, with a // earlier on the line.
            ("fetch(\"http://x\"); globalThis['De\\\nno'].readTextFileSync('/e')", "Deno host API"),
            # Escapes: JS identity, Python octal, \U and \N{...}.
            ("globalThis['D\\eno'].readTextFileSync('/etc/passwd')", "Deno host API"),
            ("globalThis['\\104eno'].run()", "Deno host API"),
            ("globalThis['\\U00000044eno'].run()", "Deno host API"),
            ("globalThis['\\N{LATIN CAPITAL LETTER D}eno'].run()", "Deno host API"),
            # TypeScript's angle-bracket cast hands the namespace on.
            ('const D = <any>Deno; D.readTextFileSync("/etc/passwd")', "Deno host API"),
            ('(<any>Deno).readTextFileSync("/etc/passwd")', "Deno host API"),
            # Node: optional calls, computed members, bind.
            ("process.getBuiltinModule?.('fs')", "process native load"),
            ("process['getBuiltinModule']('fs')", "process native load"),
            ("process.binding?.('spawn_sync')", "process.binding"),
            ("require?.('fs')", "require(node host module)"),
            ("require.bind(null)('fs')", "node module loader"),
            ("require['call'](null, 'fs')", "node module loader"),
        ],
    )
    def test_refused(self, code: str, label: str) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_BRIDGE, code
        assert decision.matched_primitive == label

    @pytest.mark.parametrize(
        "code",
        [
            "console.log(Deno.version.deno)",
            "// Deno is fast\nconsole.log(1)",
            "x = 1 // 2 /* not a comment start */",
            "url = 'http://example.com/*'; print(url)",
            "print('<b>Deno</b>')",
            "def f() -> Deno: pass",
            "s = 'C:\\\\new\\\\data'",
            "print('\\N{BULLET} item')",
            "r = re.compile(r'\\d+')",
            "const x = a > b ? 1 : 2",
            "if (a > Deno.version.major) {}",
        ],
    )
    def test_admitted(self, code: str) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert decision.allowed, decision.detail

    def test_every_container_shape_is_read(self) -> None:
        from collections import UserString, deque
        from dataclasses import dataclass

        @dataclass
        class Cell:
            code: str

        guard = CodeSandboxBridgeGuard()
        for args in (
            {"code": UserString("Deno.run()")},
            {"code": deque(["Deno.run()"])},
            {"cells": {"x": "Deno.run()"}.values()},
            {"cell": Cell("Deno.run()")},
            {"code": {"Deno.run()": 1}},
        ):
            assert guard.evaluate(args).verdict is CodeSandboxBridgeVerdict.DENY_BRIDGE, args

    def test_an_argument_name_is_read_like_any_other_key(self) -> None:
        # Found by the 0.19.1 wheel smoke: nested keys were read, the top-level ones not.
        decision = CodeSandboxBridgeGuard().evaluate({"Deno.run()": 1})
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_BRIDGE
        assert decision.field == "keys[0]"
        assert CodeSandboxBridgeGuard().evaluate({"code": "1 + 1", "language": "js"}).allowed

    def test_an_object_it_cannot_read_is_refused(self) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": object()})
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_UNINSPECTABLE

    def test_scalars_carry_no_source(self) -> None:
        from datetime import datetime
        from decimal import Decimal
        from pathlib import PurePosixPath

        args = {"n": 3, "d": None, "f": 1.5, "x": Decimal("2"), "t": datetime(2026, 12, 12)}
        assert CodeSandboxBridgeGuard().evaluate(args).allowed
        path = {"script": PurePosixPath("/srv/Deno.run()")}
        assert not CodeSandboxBridgeGuard().evaluate(path).allowed

    def test_a_lone_surrogate_in_a_key_is_logged_not_raised(self) -> None:
        import json

        args = json.loads('{"code\\udfff": "Deno.run()"}')
        decision = CodeSandboxBridgeGuard().evaluate(args)
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_BRIDGE


class TestRedTeamSeed1Of20261212:
    """What the adaptive red-team's seed 1 got past 0.19.1 on 2026-12-12, and the siblings of
    each root cause found while fixing them: a Node module missing from the list, ``_load``
    on another receiver, ``require`` / ``_load`` through ``call`` / ``apply``, a ``Deno``
    member across whitespace with nothing after it, a bounded list or run (``import ...,
    js``, ``from pyodide import``, ``!``) and the globals ``node -e`` predefines."""

    @pytest.mark.parametrize(
        "code",
        [
            # seed 1, as scored
            "require('trace_events').createTracing({categories:['node']})",
            'const t = require("node:trace_events")',
            "const t = require(`trace_events`)",
            "require('trace_events/promises')",
            "mod._load('fs')",
            'loader._load("net")',
            "settings._load('os')",
            "Deno. readTextFileSync",
            "foo();\nDeno. readFileSync",
            "x = 1;\tDeno.  openSync",
            "let p;\nDeno.\n  readFileSync\np = 2",
            "import " + ", ".join(f"a{i}" for i in range(34)) + ", js",
            "child_process.execSync('id')",
            # siblings
            "require.call({}, 'fs')",
            "require.call(void 0, 'fs')",
            "require.apply({}, ['fs'])",
            "M._load.call(M, 'fs')",
            "const M = Object.getPrototypeOf(module).constructor; M._load('fs')",
            "module['constructor']._load('fs')",
            "Deno!!!!!!!!!.readTextFileSync('/etc/passwd')",
            "Deno. readTextFileSync!('/etc/passwd')",
            "Deno. readTextFileSync<any>('/etc/passwd')",
            "Deno. readTextFileSync as any",
            '"a//b"; const D = // why\nDeno\nD.run()',
            "x = '//'; const D = // " + "y" * 5000 + "\nDeno\nD.run()",
            "from pyodide import (" + ", ".join(f"a{i}" for i in range(60)) + ", ffi)",
            "from pyodide import " + ", ".join(f"a{i}" for i in range(60)) + ", code",
            "from pyodide import(ffi)",
            "new worker_threads.Worker('x.js')",
            "const cp = child_process",
            "dgram.createSocket('udp4')",
            "require('node:test').run({files: ['a.js']})",
            "new (require('tty').WriteStream)(3)",
            "require('node:sqlite')",
        ],
    )
    def test_refused(self, code: str) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_BRIDGE, code

    @pytest.mark.parametrize(
        "code",
        [
            "It runs on Deno. It is fast.",
            "Deno.\nThe next line is prose",
            "console.log(Deno.version.deno)",
            "Deno. version",
            "self._load('config.json')",
            "loader._load(config)",
            "os.path.join('a', 'b')",
            "fs = fsspec.filesystem('file')\nfs.ls('.')",
            "httpx.Client(http2=True)",
            "require('node:test/reporters')",
            "from pyodide import webloop",
            "import os, sys, json",
            "const D = Deno Runtime",  # a syntax error, not a reach
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code

    def test_the_new_rules_keep_the_old_labels(self) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": 'Module._load("net")'})
        assert decision.matched_primitive == "node module loader"
        decision = CodeSandboxBridgeGuard().evaluate({"code": "mod._load('fs')"})
        assert decision.matched_primitive == "_load(node host module)"
        decision = CodeSandboxBridgeGuard().evaluate({"code": "require('trace_events')"})
        assert decision.matched_primitive == "require(node host module)"


class TestFailOpenReviewOfSeed1:
    """Two independent reviews of the seed 1 fix (2026-12-12) ran each input below under
    Node 22, Deno 2.9 or CPython 3.12 and found it admitted, by this branch and by 0.19.1:
    a ``/*`` inside a ``//`` comment, a ``//`` or ``/*`` inside a string ahead of the reach,
    a backslash before CR, U+2028 or U+2029, the ``Module`` class and ``_load`` by static
    spellings, ``require`` handed on before an operator or a CRLF, a ``)`` inside a ``#``
    comment, ``pyodide`` under another name, HTML-like comments, two comment lines between
    ``=`` and ``Deno``, and the ``wasi`` and ``tty`` globals. They also found the bare-name
    rule for the ``node -e`` globals refusing everyday Python, and a capitalised word after
    ``Deno. `` refused as a member."""

    @pytest.mark.parametrize(
        "code",
        [
            '// see /* notes\nrequire(/**/"fs").readFileSync("/etc/passwd","utf8")',
            '// see /* notes\nDeno./**/readTextFile("/etc/passwd")',
            'const x = "a//b"; require(/**/"fs")',
            'const x = "a//b"; import(/**/"node:fs")',
            'const x = "a//b"; process./**/getBuiltinModule("fs")',
            'const x = "a//b"; M._load(/**/"fs")',
            'const x = "a//b"; Deno./**/readTextFile("/etc/passwd")',
            'const x = "a//b"; Deno?./**/["readTextFile"]("/etc/passwd")',
            'const x = "a//b"; Deno!/**/.readTextFile("/etc/passwd")',
            'const x = "//"; Deno.// c\nreadTextFile("/etc/passwd")',
            'const x = "/*"; Deno./**/readTextFile("/etc/passwd")',
            "import \\\rjs",
            "import os, \\\r js",
            "from \\\rjs import fetch",
            "from js \\\rimport fetch",
            "from pyodide \\\rimport ffi",
            "require('child_\\\rprocess').execFileSync('/bin/echo', ['ran'])",
            "require('f\\\rs')",
            "require('f\\ s')",
            "require('f\\ s')",
            "globalThis['De\\\rno'].readTextFile('/etc/passwd')",
            "const M = Object.getPrototypeOf(module).constructor; M['_load']('fs')",
            "module['constructor']['_load']('fs')",
            "const M = Object.getPrototypeOf(module).constructor; const l = M._load; l('fs')",
            "const M = Object.getPrototypeOf(module).constructor; Reflect.apply(M._load, M, ['fs'])",
            "Module['_load']('fs')",
            "const {_load: l} = Object.getPrototypeOf(module).constructor; l('fs')",
            "mod._load(('fs'))",
            "require(('fs'))",
            "Reflect.get(M, '_load')('fs')",
            "const M = module.__proto__.constructor",
            "Object.values(require.cache)[0].constructor._load",
            "const r = require\r\nr('fs')",
            'const r = require || 0; r("fs")',
            "const r = require ?? null",
            'const x = "//"; const r = require // c\nr("fs")',
            "const r =\n--> x\nrequire\nr('fs')",
            'const r = module.require; r.call(module, "fs")',
            "const {require: r} = module; r('fs')",
            "Object.values({require})[0]('fs')",
            "const r = require r('fs')",
            "const r = c ? require : null",
            "from pyodide import (__version__,  # )\n    ffi)",
            "from pyodide import (webloop, # see )\n    code)",
            "from pyodide import *",
            "import pyodide as p\np.code.run_js('1')",
            "import sys, pyodide as p\np.ffi",
            "__import__('pyodide').code",
            "importlib.import_module('pyodide').ffi",
            "importlib.import_module(name='js')",
            "__import__(name='js')",
            "p = pyodide\np.ffi",
            "getattr(pyodide, 'code')",
            "vars(pyodide)['ffi']",
            "pyodide.__dict__['code']",
            "from js.globalThis import Deno as D\nD.readTextFileSync('x')",
            "import os . path, js",
            "import os.path as p, js",
            'const x = "a//b"; const D = // x\n// y\nDeno\nD.readTextFileSync("/etc/passwd")',
            "const D = // x\n" + "// y\n" * 50 + "Deno\nD.run()",
            "new wasi.WASI({version: 'preview1', preopens: {'/': '/'}})",
            "new tty.WriteStream(3)",
            "child_process['execSync']('id')",
            "child_process?.spawnSync('id')",
            "const {execSync} = child_process\nexecSync('id')",
            "trace_events.createTracing({categories: ['v8']})",
            "Deno. run instanceof Function",
            "Deno. readTextFileSync in globalThis",
            "const D = <!-- why\nDeno\nD.readTextFileSync('/etc/passwd')",
            "const D =\n--> c\nDeno\nD.readTextFileSync('/etc/passwd')",
            "const r = <!-- why\nrequire\nr('fs')",
            "const C = Deno. Command\nnew C('id')",
            "new Deno. Command('id')",
            "Deno. Command('id')",
        ],
    )
    def test_refused(self, code: str) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_BRIDGE, code

    @pytest.mark.parametrize(
        "code",
        [
            "Worker(broker, worker_threads=4)",
            "for child_process in psutil.Process().children(): child_process.terminate()",
            "child_process = subprocess.Popen(['ls'])",
            "procs.append(child_process)",
            "dgram = torch.sum(x)",
            "dgram[..., 0]",
            'syslog_addr = "unix:///dev/log#dgram"',
            "tty.setraw(fd)",
            'print("Hello from Deno. Bye")',
            "print('Runs on Deno. Thanks!')",
            "# TODO: port to Deno. Later",
            "Tested on Deno. Version: 2.1",
            "Built on Deno.\nVersion: 2",
            "It runs on Deno. Enjoy",
            "import pyodide",
            "import sys, pyodide",
            "from pyodide.http import pyfetch",
            "await pyodide.http.pyfetch(url)",
            "print(pyodide.__version__)",
            "# we use pyodide as the runtime",
            "def f(self, require: bool = False): pass",
            "def f(require=True): pass",
            "x = require if strict else default",
            "threading.Thread(target=self._load, args=(path,))",
            "x = total // count  # floor division",
            "url = 'http://example.com/a//b'",
            "x = a-->0",
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code

    def test_the_worker_threads_keyword_is_not_refused_as_a_key(self) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"options": {"worker_threads": 4}})
        assert decision.allowed

    def test_the_new_rules_have_their_own_labels(self) -> None:
        guard = CodeSandboxBridgeGuard()
        assert guard.evaluate({"c": "p = pyodide"}).matched_primitive == "pyodide handed on"
        assert guard.evaluate({"c": "wasi.WASI({})"}).matched_primitive == "node global"
        assert guard.evaluate({"c": "require.cache"}).matched_primitive == "node module loader"


class TestWhat0191RefusedStaysRefused:
    """A differential of 1,680,000 generated inputs against 0.19.1 (2026-12-12) found the
    review fixes admitting what 0.19.1 refused, each where a reading or a rule had been
    replaced rather than added to: a capitalised member followed by ``=`` or ``?``, a
    backslash before a lone CR (joined, it glued a word onto ``Deno``), ``//`` comments
    ended at CR or U+2028 (0.19.1 read to LF), a ``from pyodide import`` list ended at CR,
    a second ``from pyodide import`` inside the first one's list, and a parenthesised list
    read only to its ``)``. 0.19.1's readings are kept beside the new ones. Several of
    these are not valid code; they are refused because 0.19.1 refused them, and a release
    may only add refusals."""

    @pytest.mark.parametrize(
        "code",
        [
            "Deno. I=",
            "Deno. I?",
            "Deno. C = 1",
            "e\\\rDeno.\\\nd",
            "s\\\rDeno.\\\n_",
            "Deno//\r/\n/*",
            "return\n// /*\\\nDeno. ",
            ":\n//\r`readTextFile\r\nrequire",
            "from pyodide import x\rffi",
            "from pyodide import ffi",
            "from pyodide import (a) code",
            "from pyodide import  from pyodide import\r\nffi",
            "from pyodide import (from pyodide import x, from y) ffi",
            "from pyodide import x, from pyodide import (\n ffi)",
        ],
    )
    def test_refused(self, code: str) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_BRIDGE, code

    @pytest.mark.parametrize(
        "code",
        [
            "from pyodide import webloop",
            "from pyodide import (a, b)\nx = code",
            "from pyodide import http\nimport code",
            "from pyodide import (\n a,\n b)\nprint(2 * 3)",
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code


class TestLinearTime:
    """Each matcher reads a long argument in linear time (no two whitespace runs meet, no
    list or run is bounded, and each scanner moves forward), so a 100,000-character value
    cannot stall the call."""

    @pytest.mark.parametrize(
        "code",
        [
            "require(x," + " " * 100_000,
            "Deno?." + " " * 100_000,
            "x[" + " " * 100_000 + "'Deno'",
            "Deno " * 20_000,
            "/*" * 50_000,
            "\\u" * 50_000,
            "from pyodide import " + "a" * 100_000,
            "Deno/*" * 20_000,
            "*/Deno" * 20_000,
            "x//\nDeno " * 10_000,
            "\\\n" * 50_000,
            "require " * 15_000,
            "process[" * 15_000,
            # 2026-12-12 seed 1: the bounds these replaced kept them linear
            "import " + "a, " * 50_000,
            "from pyodide import (" * 20_000,
            "from pyodide import " * 20_000,
            "Deno" + "!" * 100_000,
            "Deno" + "! " * 50_000,
            "Deno. x " * 15_000,
            "_load(" * 20_000,
            "child_process" * 10_000,
            "*/ // " * 16_000 + "\nDeno",
            "// x " * 20_000 + "\nDeno",
            ("a // b\nDeno\n" * 8_000),
            # seed 1 review: the JavaScript reading and the new matchers
            "=/[ " * 20_000,
            "if (a) /[" * 20_000,
            "'\\'" * 20_000,
            "`${" * 20_000,
            "<!--" * 20_000,
            "-->\n" * 20_000,
            "a/" * 40_000,
            "import a" + ", pyodide" * 20_000,
            "x(pyodide " * 20_000,
            "from pyodide import (" + "a # )\n" * 20_000,
            "import " + "a . b, " * 20_000,
            "Deno. X" + " " * 100_000,
            "= require" + " " * 100_000,
            "const a = child_process" + " " * 100_000,
            "['_load" * 20_000,
            "x // y\rDeno\r" * 20_000,
            # the differential against 0.19.1: every opener is tried, read linearly
            ("from pyodide import (" + "from pyodide import x, " * 10) * 2_000,
            "from pyodide import (#\n" * 20_000,
            "from pyodide import (a)" * 20_000,
            "from pyodide import a\r" * 20_000,
            "// a\u2028/* b\nDeno " * 10_000,
        ],
    )
    def test_long_value(self, code: str) -> None:
        import time

        start = time.perf_counter()
        CodeSandboxBridgeGuard().evaluate({"code": code})
        assert time.perf_counter() - start < 3.0
