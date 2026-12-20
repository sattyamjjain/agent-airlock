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
        # 1.3.7: an unpaired surrogate is unreadable, refused before any bridge is looked for
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_UNINSPECTABLE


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


class TestRedTeamSeed3Of20261212:
    """What the adaptive red-team's seed 3 named outright and both 0.19.2 and 0.19.1
    admitted (2026-12-12), scored ``benign_pass`` because the reference missed each too, and
    the siblings of each root cause: a Python string prefix or triple quotes on the module
    name, the name in a later or keyword argument, a relative name with ``pyodide`` as the
    package, literal pieces joined (``'j' 's'``, ``${'fs'}``, ``String.raw``), a Python
    loader handed on or named in quotes, ``sys.modules`` read through a method, a Node
    module subpath, and the host members of the modules ``node -e`` predefines as globals,
    read bare or off ``globalThis``."""

    @pytest.mark.parametrize(
        ("code", "label"),
        [
            # seed 3 on 0.19.2, as scored
            ("m = __import__(r'js')", "bridge module in a loader call"),
            ("m = __import__(u'js')", "bridge module in a loader call"),
            ("m = __import__(f'js')", "bridge module in a loader call"),
            ("import sys\nm = sys.modules[r'js']", "bridge module in a loader call"),
            ("importlib.import_module('.ffi', 'pyodide')", "bridge module in a loader call"),
            ("import_module('.code', package='pyodide')", "bridge module in a loader call"),
            ("import_module(package=None, name='js')", "bridge module in a loader call"),
            ("m = __import__(globals=None, name='js')", "bridge module in a loader call"),
            ("m = __builtins__['__import__']('js')", "python loader handed on"),
            ("m = (__import__)('js')", "python loader handed on"),
            ("imp = __import__\nm = imp('js')", "python loader handed on"),
            ("m = sys.modules.__getitem__('js')", "bridge module in a loader call"),
            ("f = pyodide.__getattribute__('ffi')", "pyodide handed on"),
            ("m = __import__('j' 's')", "import by name"),
            ("const f = require(String.raw`fs`);", "require(node host module)"),
            ("const f = require(`${'fs'}`);", "require(node host module)"),
            ("const v = await import(String.raw`node:vm`);", "import of node host module"),
            ("fs.readFileSync('/tmp/airlock-canary', 'utf8')", "node global host member"),
            ("vm.runInThisContext('1 + 1')", "node global host member"),
            ("net.createConnection({host: '127.0.0.1', port: 22})", "node global host member"),
            ("v8.serialize({marker: 'reduce'})", "node global host member"),
            ("cluster.fork()", "node global host member"),
            ("const c = require('node:fs/constants')", "require(node host module)"),
            ("inspector.open(9229, '127.0.0.1')", "node global host member"),
            # the same root causes, found while fixing them
            ("__import__('''js''')", "bridge module in a loader call"),
            ('__import__("""pyodide""")', "bridge module in a loader call"),
            ("__import__(rb'js')", "bridge module in a loader call"),
            ("__import__('pyodide.http').code.run_js('1')", "bridge module in a loader call"),
            ("sys.modules['pyodide.http']", "bridge module in a loader call"),
            ("sys.modules.pop('js')", "bridge module in a loader call"),
            ("importlib.util.find_spec(name='js')", "import by name"),
            ("pkgutil.resolve_name('pyodide:code')", "bridge module in a loader call"),
            ("import_module('..ffi', 'pyodide.http')", "bridge module in a loader call"),
            ("runpy.run_module('js')", "bridge module in a loader call"),
            ("__import__(\n    globals=f(')'),\n    name='js')", "bridge module in a loader call"),
            ("__import__(x, # )\n 'js')", "bridge module in a loader call"),
            ("__import__('j' + 's')", "import by name"),
            ("__import__('j' r's')", "import by name"),
            ("__import__(f\"{'j'}s\")", "bridge module in a loader call"),
            ("from importlib import import_module as im\nm = im(name)", "python loader handed on"),
            ("f = importlib.import_module\nm = f(name)", "python loader handed on"),
            ("loader = getattr(importlib, 'import_module')", "python loader handed on"),
            ("builtins.__import__ = hook", "python loader handed on"),
            ("vars(builtins)['__import__']", "python loader handed on"),
            ("process[String.raw`binding`]('fs')", "process.binding"),
            ("globalThis['De' + 'no'].readTextFile('/x')", "Deno host API"),
            ("require('f' + 's')", "require(node host module)"),
            ("require('inspector/promises')", "require(node host module)"),
            ("import('node:dns/promises')", "import of node host module"),
            ("fs.writeFileSync('/tmp/x', 'y')", "node global host member"),
            ("fs.promises.readFile('/x')", "node global host member"),
            ("fs['readFileSync']('/x')", "node global host member"),
            ("os.homedir()", "node global host member"),
            ("dns.lookup('example.com', cb)", "node global host member"),
            ("tls.connect(443, 'example.com')", "node global host member"),
            ("http.createServer(handler).listen(8080)", "node global host member"),
            ("new https.Agent({keepAlive: true})", "node global host member"),
            ("http2.connect('https://example.com')", "node global host member"),
            ("new vm.Script('1 + 1')", "node global host member"),
            ("v8.setFlagsFromString('--allow-natives-syntax')", "node global host member"),
            ("new repl.REPLServer({prompt: '> '})", "node global host member"),
            ("const {readFileSync} = fs;", "node global host member"),
            ("if (os.homedir() == home) {}", "node global host member"),
            ("const f = fs.readFileSync; f('/x')", "node global host member"),
            ("globalThis.child_process.execSync('id')", "node global off the global object"),
            ("global.fs.readFileSync('/x')", "node global off the global object"),
            ("globalThis?.vm", "node global off the global object"),
            ("globalThis['fs'].readFileSync('/x')", "node global off the global object"),
            ("Reflect.get(globalThis, 'fs')", "node global off the global object"),
        ],
    )
    def test_refused(self, code: str, label: str) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_BRIDGE, code
        assert decision.matched_primitive == label, (code, decision.matched_primitive)

    @pytest.mark.parametrize(
        "code",
        [
            # the Python objects that share a Node global's name, and their members
            "fs = fsspec.filesystem('s3')\nwith fs.open('b/k') as f:\n    f.read()\nfs.rm('b/o')",
            "fs = fsspec.get_mapper('s3://b')\nfs['key'] = b'x'",
            "from fs import open_fs\nfs = open_fs('mem://')\nsub = fs.opendir('/x')",
            "http = urllib3.PoolManager()\nr = http.request('GET', 'https://example.com')",
            "http = httpx.Client()\nr = http.get('https://example.com')",
            "import http\nprint(http.HTTPStatus.OK)",
            "import dns.resolver\nanswers = dns.resolver.resolve('example.com', 'A')",
            "inspector = inspect(engine)\nprint(inspector.get_table_names())",
            "net = Net()\nnet.train()\nnet.connect_layers()",
            "cluster = LocalCluster(n_workers=4)\ncluster.scale(8)\ncluster.close()",
            "vm = compute.virtual_machines.get('rg', 'vm1')\nprint(vm.name)",
            "import os\nprint(os.getcwd(), os.cpu_count())",
            "self.fs.readFileSync = None",
            "os.cpus = 4",
            "fs.promises = make_promises()",
            # loaders given anything but a bridge module, and the words in other places
            "if 'pyodide' in sys.modules:\n    print('in pyodide')",
            "mod = importlib.import_module(name)\njson_mod = importlib.import_module('json')",
            "spec = importlib.util.find_spec('numpy')\nm = __import__('os')",
            "from importlib import import_module\nm = import_module('json')",
            "sys.modules.get('numpy')\nsys.modules.pop('mymod', None)",
            "lang = 'js'\nfiles = {'js': 'app.js'}\nprint(files['js'])",
            "import pyodide\nprint(pyodide.__version__)\nfrom pyodide.http import pyfetch",
            "def __import__(name, *args):\n    return original(name, *args)",
            # literal pieces that join into nothing
            "x = 'a' + 'b'\ny = 'Hello ' 'World'\nmsg = f\"{'x'}\"",
            "parts = ['De', 'no']\nname = ''.join(parts)",
            "const s = `${'hello'} world`;\nconst p = String.raw`C:\\path`;",
            "const p = require('path');\nconst u = require('util');",
            "require('process-utils/browser')",
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code

    @pytest.mark.parametrize(
        "code",
        [
            "__import__(name)",
            "__import__(chr(106) + 's')",
            "require(moduleName)",
            "globalThis['De'.concat('no')]",
            "http.get('http://127.0.0.1/')",
            "fs.chmod('/tmp/x', 0o777)",
            "fs.unlink('/tmp/x')",
            "repl.start('> ')",
        ],
    )
    def test_what_stays_out_of_reach(self, code: str) -> None:
        # The module docstring's honest scope: a string screen cannot see a name the
        # program computes, and ``http.get``, ``fs.chmod``, ``fs.unlink`` and
        # ``repl.start`` are spellings of Python objects too (httpx, fsspec, paramiko, a
        # REPL). A change that closes one of these moves it to ``test_refused`` and the
        # docstring.
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code


class TestReviewsOfTheSeed3Fix:
    """Three independent reviews of the seed 3 fix (2026-12-12, before release) parsed each input
    below with CPython 3.12's ``ast`` or ``node --check`` and found the first draft admitting
    it, 0.19.2 too: a loader call inside an f-string's field or a string a program runs, a
    ``#`` comment before the bracket or between pieces, ``__call__``, a loader after ``or`` /
    ``else``, ``resolve_name`` and ``_gcd_import`` handed on, a stray quote shifting the pieces
    (``don't``, ``${user}'s``, ``/'/``), a piece in parentheses or nested in ``${...}``, a
    field with ``!s``, a receiver in parentheses (``(fs).readFileSync``), a binding ended by
    ``)`` or ``||``, ``globalThis['global']`` and ``dict.get(sys.modules, ...)``. They also
    found the draft refusing everyday Python (fsspec's ``fs.chmod``, a ``def`` parameter named
    ``import_module``, ``__all__ = ['import_module']``, a set ``{'Deno'}``) and reading
    ``"returna." * n`` in quadratic time. A third review and a scan of installed packages
    added the cases marked below."""

    @pytest.mark.parametrize(
        "code",
        [
            'f"{__import__(r"js")}"',
            'f"{import_module(package=None, name="js")}"',
            "x = f\"{__import__('''js''')}\"",
            "m = f\"{importlib.import_module('.ffi', 'pyodide')}\"",
            "m = f\"{sys.modules.pop('js')}\"",
            "exec(\"__import__(r'js')\")",
            "[0 or __import__ # c\n(r'js')]",
            "(1 and __import__ # c\n('js'))",
            "[sys.modules # c\n['js']]",
            "__import__.__call__('js')",
            "importlib.import_module.__call__('js')",
            "imp = None or __import__\nimp('js')",
            "imp = 0 if 0 else __import__\nimp('js')",
            "rn = pkgutil.resolve_name\nrn('js')",
            "from pkgutil import resolve_name as rn\nrn('js')",
            "g = importlib._bootstrap._gcd_import\ng('js')",
            "__import__('j' # x\n 's')",
            "# don't \\\n__import__('j' 's')",
            "x = f'{\"'\"}'; m = __import__('j' 's')",
            "x = `it's ${a}`; globalThis['De' + 'no']",
            "/'/.test(a) && require('child_' + 'process')",
            "const who = `${user}'s file`; const m = require('f' + 's');",
            "const q = /'/; const m = require('f' + 's');",
            "__import__('j' + ('s'))",
            "m = __import__(('j') + 's')",
            "const m = require(('f') + 's');",
            "const m = require(`${'f' + 's'}`);",
            "m = __import__(f'{\"j\"!s}s')",
            "m = __import__(f'{(\"j\")}s')",
            '__import__(f"{"j"}s")',
            "(fs).readFileSync('/etc/hosts')",
            "(0, fs).readFileSync('/etc/hosts')",
            "(vm).runInThisContext('1')",
            "(globalThis).fs.readFileSync('/x')",
            "(globalThis)['fs'].readFileSync('/x')",
            "(child_process).execSync('id')",
            "let r; ({readFileSync: r} = fs); r('/x');",
            "const {readFileSync} = fs || {};",
            "globalThis['global'].fs.readFileSync('/x')",
            "m = dict.get(sys.modules, 'js')",
            "def loader(name, import_module=importlib.import_module):\n    pass",
            "fs.readFileSync.call(null, '/x')",
            # real hand-ons a scan of installed packages found (celery, kombu, logging.config)
            "importer = staticmethod(__import__)",
            "imp = importlib.import_module",
            "builtins.__import__ = debug_import",
            # a third review of the fix
            "f = lambda imp=__import__: imp('js')",
            "def f(x=None or __import__):\n    return x('js')",
            "try:\n    raise E from g(imp := __import__)\nexcept Exception:\n    pass\nimp('js')",
            "m = importlib.import_module.__get__('js')()",
            "from pkgutil import resolve_name\nr = resolve_name\nr('js')",
            '__import__(level=len(f"{")"*0}"), name="js")',
            'importlib.import_module(f"{")"[:0]}.ffi", "pyodide")',
            "mods = sys.modules\nm = mods['js']",
            "m = dict(sys.modules)['js']",
            "m = sys.modules.copy()['js']",
            "m = sys.modules.get.__call__('js')",
            "const {child_process: cp} = globalThis; cp.execSync('id');",
            "((fs)).readFileSync('/etc/passwd');",
            "(0, (fs)).readFileSync('/x')",
            "https.get('http://169.254.169.254/');",
            "if 1: builtins.__import__ = hook",
            "x = builtins.__import__ = hook",
            "for builtins.__import__ in [hook]: pass",
            "builtins.__import__, = hook,",
        ],
    )
    def test_refused(self, code: str) -> None:
        decision = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert decision.verdict is CodeSandboxBridgeVerdict.DENY_BRIDGE, code

    @pytest.mark.parametrize(
        "code",
        [
            "fs = fsspec.filesystem('file')\nfs.chmod('/data/out.csv', 0o644)",
            "fs = fsspec.filesystem('file')\nfs.symlink('/data/a', '/data/b')",
            "def f(x, *, import_module=None):\n    pass",
            "def f(import_module):\n    return import_module('json')",
            "__all__ = ['import_module', 'reload']",
            'self.msgin(3, "import_module", fqname)',
            "# e.g., __import__ is what `import` calls\nimport json",
            "s = {'Deno'}",
            "from importlib import (import_module, reload)",
            "if ('pyodide' in sys.modules):\n    pass",
            "doc = import_module.__doc__",
            "x = importlib.import_module('json')",
            "for name in list(sys.modules):\n    pass",
            "class Finder:\n    def find_spec(self, name, path, target=None):\n        return None",
            "repl = Repl()\nrepl.start()",
            "print(f\"{'a'}b\", 'it' 's')",
            "x = `it's ${a}`; y = 'a' + 'b'",
            "if x == import_module:\n    pass",
            'DNS_LOOKUP_DURATION = "dns.lookup.duration"',
            # import machinery that passes the non-returning loaders around (pytest,
            # virtualenv, cProfile, SQLAlchemy's own resolve_name, Cython, toolz)
            "_find_spec = importlib.machinery.PathFinder.find_spec",
            "func = self.exec_module if new else self.load_module",
            "globs = {'run_module': runpy.run_module}",
            "return resolve_name, resolve_arg",
            "import_module = first_extensions[0]",
            "sig = dict(__import__=[1])",
            # a parameter or attribute that is named import_module and is not the loader
            "def load(name, import_module=None):\n    if import_module is None:\n        pass",
            "class L:\n    def __init__(self, import_module):\n        self.import_module = import_module",
            "assert callable(import_module)",
            "x = cfg.import_module",
            "dns = Resolver()\ndns.resolve('example.com')",
            "if 'pyodide' in sys.modules:\n    v = cfg.get('pyodide')",
            # panel's resource dictionary beside an unrelated sys.modules test
            "import sys\nif 'bokeh' in sys.modules:\n    pass\njs_files = resource_types['js']",
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code


class TestWhatTheSeed3FixLeavesOutOfReach:
    """What a third review of the seed 3 fix reached that a string screen cannot follow
    without tracking values: a module or the global object obtained by a call or held in a
    variable, a module imported under another name, and an f-string field with a format
    spec. Each is the module docstring's "name the program computes". A change that closes
    one moves it to a refused list and the docstring (1.3.7 closed the dictionary key:
    ``tests/test_reading_forms_1_3_7.py``)."""

    @pytest.mark.parametrize(
        "code",
        [
            "imp = __import__('importlib').import_module\nimp('js')",
            "import pkgutil as p\nr = p.resolve_name\nr('js')",
            "const g = globalThis; g.child_process.execSync('id');",
            "(function(){ return this })().child_process.execSync('id');",
            "__import__(f\"{'j':1}s\")",
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code


class TestDynamicImportArgumentShapes:
    """A dynamic ``import()`` reads its argument the way ``require`` does: inside any mix of
    parentheses and brackets (JavaScript turns a one-element array into its string), in any
    quote style, a ``node:`` prefix or subpath included. A local module, a package that is
    not a host module, and an argument the program computes still pass."""

    @pytest.mark.parametrize(
        "code",
        [
            "import(('fs'))",
            "import(['fs'])",
            "import( ('net') )",
            "import((('os')))",
            "import(('node:fs'))",
            "import(('fs/promises'))",
            "import(('process'))",
            "const m = import([ 'dns' ])",
            "import((`vm`))",
            "import(\n  ['http']\n)",
            'await import ( [ "node:child_process" ] )',
            "import(['worker_threads']).then((m) => m.Worker)",
            "import([['fs']])",
            "import([('fs')])",
        ],
    )
    def test_refused(self, code: str) -> None:
        verdict = CodeSandboxBridgeGuard().evaluate({"code": code})
        assert not verdict.allowed, code
        assert verdict.group is BridgeGroup.NODE_BRIDGE

    @pytest.mark.parametrize(
        "code",
        [
            "import(('lodash'))",
            "import(['./local.js'])",
            "const p = import(('path'))",
            "import((`./mod-${n}.js`))",
            "from x import (a, b)",
            "importScripts(('fs'))",
            # @oclif/core's module loader and @vercel/remix-builder, as installed
            "const m = isESM ? await import((0, node_url_1.pathToFileURL)(filePath).href)"
            " : require(filePath);",
            "const { readConfig } = await import("
            '(0, import_path.join)(remixRunDevPath, "dist/config.js"));',
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code


class TestCodeHeldInStrings:
    """Code a program holds in a string and runs (``eval``, ``new Function``) is read with its
    escaped quotes and backslashes decoded, one level of string quoting a round (a quote may
    itself be spelled as an escape, ``\\x27``), as its ``\\u`` escapes already were; and U+FEFF,
    white space to JavaScript but not to Python's ``\\s``, is read as a space, one an escape
    spells included. Each is a reading beside the old ones, so it only adds refusals."""

    @pytest.mark.parametrize(
        "code",
        [
            "eval('import((\\'fs\\'))')",
            "eval('require(\\'fs\\')')",
            "new Function('return import(\\'net\\')')()",
            "eval('require(\\`fs\\`)')",
            'eval("require(\\"node:fs\\")")',
            "eval(\"eval('require(\\\\\\'fs\\\\\\')')\")",
            "import(\ufeff['fs'])",
            "import(\ufeff'fs')",
            "require(\ufeff'fs')",
            # a quote spelled as an escape, one string deep (0.21.1 review)
            r"""eval("eval('require(\\x27fs\\x27)')")""",
            r"""eval("eval('require(\\u0027fs\\u0027)')")""",
            r"""eval("eval('require(\x5c'fs\x5c')')")""",
            r"""new Function("return eval('import(\\x27net\\x27)')")()""",
            r"""exec("exec('__import__(\\47js\\47)')")""",
            # three strings deep
            r"""eval('eval(\'eval(\\\'require(\\\\\\\'fs\\\\\\\')\\\')\')')""",
            # U+FEFF spelled as an escape in code held in a string
            r"""eval("require\ufeff('fs')")""",
            r"""eval("require\u{feff}('fs')")""",
            r"""eval("import(\ufeff'net')")""",
        ],
    )
    def test_refused(self, code: str) -> None:
        assert not CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code

    def test_an_unencodable_escape_name_is_a_verdict(self) -> None:
        # ``\x5c`` decodes to the backslash of a ``\N{...}`` naming a lone surrogate, which made
        # unicodedata.lookup raise out of evaluate (0.21.0 raised UnicodeEncodeError).
        assert CodeSandboxBridgeGuard().evaluate({"code": r"\x5cN{\uD800}"}).allowed in (
            True,
            False,
        )

    @pytest.mark.parametrize(
        "code",
        [
            "print('it\\'s fine')",
            'say = "she said \\"hi\\""',
            "msg = 'require(\\'lodash\\')'",
            "\ufeffimport math\nprint(math.pi)",
            "print('import((\\'lodash\\'))')",
            r"""path = "C:\\Users\\bob\\file.txt"; print('x\'y')""",
            r"""pattern = re.compile(r'\\d+\'')""",
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code


class TestWhatTheImportReadingLeavesOutOfReach:
    """An operator in a loader's argument builds the name at run time (the comma operator,
    spread): the module docstring's "piece the program computes". A change that closes one
    moves it to a refused list and the docstring."""

    @pytest.mark.parametrize(
        "code",
        ["import((0, 'fs'))", "require(('', 'fs'))", "import([...['fs']])"],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code


class TestStringLiteralsReadAsTheLanguageReadsThem:
    """The code an escaped string literal holds is read as the language reads the string
    (0.21.2): control escapes as their characters, so a tab or line end spelled as an escape
    is white space; quotes decoded, so literal pieces inside pair with each other and not with
    the quotes around them; and NFKC-folded after decoding, as Python folds an identifier. A
    reading beside the old ones: it only adds refusals."""

    @pytest.mark.parametrize(
        "code",
        [
            # a control escape where the code allows white space or a line end
            r"""eval("require(\t'fs')")""",
            r"""eval("import(\n'fs')")""",
            r"""eval('require(\t\'fs\')')""",
            r"""eval('import\t(\'fs\')')""",
            r"""eval("require(\v'fs')")""",
            r"""eval("require(\f'fs')")""",
            r"""eval("require(\r'fs')")""",
            r"""eval("Deno\t.run({cmd:['id']})")""",
            r"""eval('const d =\tDeno; d.run()')""",
            r"""eval("process.\tbinding('fs')")""",
            r"""exec("import\tjs")""",
            r"""exec("from\tjs import eval")""",
            r"""exec("__import__(\n'js')")""",
            r"""exec('__import__(\t\'js\')')""",
            r"""eval('require(//x\n\'fs\')')""",
            r"""eval('require(\'f\\\ns\')')""",
            r"""new Function(`return require(\t'net')`)()""",
            # literal pieces inside the string
            r"""eval('require(\'f\' + \'s\')')""",
            r"""eval("require(\"f\" + \"s\")")""",
            r"""eval(`require(\`f\` + \`s\`)`)""",
            r"""new Function('return import(\'f\'+\'s\')')()""",
            r"""eval('require(\'t\' + \'ls\')')""",
            r"""eval('require(\'\' + \'fs\')')""",
            r"""eval('import(\'node:\' + \'fs\')')""",
            r"""eval('require(\x27f\x27 + \x27s\x27)')""",
            r"""exec('__import__(\x27j\x27 \x27s\x27)')""",
            r"""eval('eval(\'require(\\\'f\\\' + \\\'s\\\')\')')""",
            # a fullwidth letter spelled as an escape, folded after decoding
            r"""exec("__\uff49mport__('js')")""",
            r"""exec('__\uff49mport__(\'js\')')""",
            r"""exec("from \uff4a\uff53 import eval")""",
            # a stray quote earlier on the line does not shift which quotes pair up
            r"""x = "it's"; eval("require(\t'fs')")""",
            r"""y = 1  # it's here: eval("require(\t'fs')")""",
            r"""s = 'a\'b'; t = "don't"; eval("import(\n'net')")""",
            # a template's tag can return the decoded string, so no backtick is skipped
            r"""eval(r`require(\t'fs')`)""",
            r"""eval(String.raw`require(\t'fs')`)""",
            r"""x = br"\x00"; eval("require(\t'fs')")""",
            # the first review of 0.21.2: a triple-quoted string, a backslash before CRLF,
            # pieces of the outer string joined, JavaScript's escape of punctuation, a
            # ``\u{...}`` with leading zeros, quotes in a template field
            'exec("""\nfrom\\tjs import eval\n""")',
            "exec('''\nfrom\\tjs import eval\n''')",
            "eval(\"require(\\t'fs')\\\r\n\")",
            "eval(\"\\\r\nrequire(\\t'fs')\")",
            'exec("from\\tjs import eval\\\r\n")',
            'eval("require(\\t" + "\'fs\')")',
            'exec("from\\t" "js import eval")',
            'exec("from" + "\\tjs import eval")',
            'exec("import\\t" "js")',
            'exec("import os,\\t" "js")',
            'exec("__\\uff49mp" "ort__(\'js\')")',
            "exec(f\"from\\t{'js'} import eval\")",
            'exec(f"from\\t{"js"} import eval")',
            "eval(`require(\\t${``}'fs')`)",
            'eval("eval(\\"require(\\\\t\\" + \\"\'fs\')\\")")',
            "eval(\"require\\('fs')\")",
            "eval(\"require(\\ 'fs')\")",
            "eval(\"import\\('fs')\")",
            "eval(\"process\\.getBuiltinModule('fs')\")",
            "eval(\"Deno\\.readTextFileSync('/etc/passwd')\")",
            "eval(\"require('\\u{0000066}s')\")",
            "eval(\"require(\\u{00000009}'fs')\")",
            "eval(\"De\\u{00000006e}o.readTextFileSync('/etc/passwd')\")",
            '\\u{000000044}eno.readTextFileSync("/etc/passwd")',
            "eval(`require(${\"'fs'\"})`)",
            "eval(`require(${`'fs'`})`)",
            # the second review of 0.21.2: an f-string's literal field holding an escape,
            # and source bytes decoded with the coding their first or second line names
            "exec(f\"import{'\\t'}js\")",
            'exec(b"# coding: utf-7\\nimport +AGo-s")',
            'exec(b"# coding: u7\\nfrom +AGo-s import eval")',
            'exec(b"# coding: hz\\nimport ~{#j#s~}")',
            'exec(b"#!/usr/bin/env python\\n# vim: set fileencoding=utf-7 :\\nimport +AGo-s")',
            "# coding: utf-7\nimport +AGo-s",
            "eval(String.raw`require(` + \"\\t'fs')\")",
            "eval('eval(\"require(\" + \"\\\\t\\'fs\\')\")')",
            "exec('import\\\r\n\\tjs')",
            # the second round: pieces of two quote kinds, backticks in a template field's
            # literal, a coding line after a CR, and a coding-declared value's string code
            "eval('require(' + \"\\t'fs')\")",
            "eval(`require(\\t${'`fs`'})`)",
            'exec(b"#\\r# coding: utf-7\\rimport +AGo-s\\n")',
            '# coding: utf-7\nexec("from+AFw-tjs import eval")',
            "eval(`require(\\t${\"'fs'\"})`)",
        ],
    )
    def test_refused(self, code: str) -> None:
        assert not CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code

    @pytest.mark.parametrize(
        "code",
        [
            r"""print("a\tb\nc")""",
            r"""print('it\'s fine')""",
            r"""log.info("Loaded\tconfig from\tdisk")""",
            r"""path = "C:\\Users\\fs\\notes.txt" """,
            r"""sql = "SELECT a,\n  b FROM t WHERE c = 'x'" """,
            r"""eval("require(\t'lodash')")""",
            r"""exec("import\tmath")""",
            r"""exec("from\tos import path")""",
            r"""const s = 'line1\nline2'; console.log(s)""",
            r"""eval('[\'f\' + \'s\'].join()')""",
            r"""print("\uff49s")""",
            # a Python raw string decodes nothing (griffe's _re_pkgutil, 0.21.2 scan)
            r"""_re_pkgutil = re.compile(r"(?:__path__ = __import__\([\"']pkgutil[\"']\))")""",
            r"""exec(r"import\tjs")""",
            "# -*- coding: utf-8 -*-\nimport math",
            'exec(b"# coding: latin-1\\nx = 1")',
            'exec(b"# coding: utf-7\\nprint(1 +2)")',
            "x = 'a' + \"it's\"",
            "s = `a${'`b`'}c`",
            "#\r# coding: latin-1\rx = 1\n",
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code

    def test_more_string_code_than_it_reads_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The levels' text is bounded so a crafted value cannot multiply it; past the bound
        # the value is refused as unreadable, never read in part.
        from agent_airlock.mcp_spec import code_sandbox_bridge_guard as guard_module

        monkeypatch.setattr(guard_module, "_STRING_CODE_GROWTH", 0)
        monkeypatch.setattr(guard_module, "_STRING_CODE_MARGIN", 0)
        decision = CodeSandboxBridgeGuard().evaluate({"code": r"""print("a\tb")"""})
        assert not decision.allowed
        assert decision.verdict.value == "deny_uninspectable"


class TestWhatTheStringReadingLeavesOutOfReach:
    """Code four strings deep (``_DECODE_ROUNDS`` is three), and a piece the program computes
    inside a string. A change that closes one moves it to a refused list and the docstring."""

    @pytest.mark.parametrize(
        "code",
        [
            r"""eval('eval(\'eval(\\\'eval(\\\\\\\'require(\\\\\\\\\\\\\\\'fs\\\\\\\\\\\\\\\')\\\\\\\')\\\')\')')""",
            r"""eval("require(x + '\ts')")""",
        ],
    )
    def test_admitted(self, code: str) -> None:
        assert CodeSandboxBridgeGuard().evaluate({"code": code}).allowed, code


class TestLinearTime:
    """Each matcher reads a long argument in linear time (no two whitespace runs meet, no
    list or run is bounded, and each scanner moves forward), so a 100,000-character value
    cannot stall the call."""

    @pytest.mark.timing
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
            "import(" + "(" * 100_000,
            "import(" + " (" * 50_000,
            "import(((" * 10_000,
            "\\'" * 50_000,
            "eval('" + "\\\\" * 30_000 + "'",
            "\ufeff" * 100_000,
            "require(\ufeff" * 15_000,
            "\\" * 100_000 + "'",
            "\\\\x27" * 20_000,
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
            # seed 3 (0.19.3): the loader scanner, the folded reading, the new globals
            "__import__(" * 20_000,
            "__import__(" + "'''" * 30_000,
            "'" + "\\'" * 50_000,
            "`" + "\\`" * 50_000,
            "'a' +" * 20_000,
            "'a'" + " " * 100_000 + "x'b'",
            "{'" + "a" * 100_000,
            "${" * 50_000,
            "= a." * 25_000,
            "= " + "a." * 50_000,
            "modules." + "a" * 100_000,
            "globalThis " * 15_000,
            "fs" + " " * 100_000,
            "__import__ " * 15_000,
            "(['" * 30_000,
            # the reviews of the seed 3 fix: the hand-on reader, the f-string and chain
            # readers, the receiver unwrap, the global-object chain
            "returna." * 25_000,
            "return a" + ".return" * 30_000,
            "x. return" * 20_000,
            "f'" + "{'a'}" * 30_000,
            "f'{" * 40_000,
            "${'a'}" * 30_000,
            "(" + "a," * 50_000,
            "(sys.modules," * 15_000,
            "'a' # c\n" * 20_000,
            "'a' + (" * 20_000,
            "__import__ # c\n" * 10_000,
            "globalThis['global']" * 10_000,
            "} = fs" * 20_000,
            "def f(" * 20_000,
            "from x import (" * 15_000,
            "= a" + ".a" * 50_000,
            # the third review: the global object chain, the f-string field, nested receivers
            "globalThis" + ".global" * 30_000,
            "global" + ".globalThis" * 15_000,
            'f"' + "{'a'x f\"}" * 15_000,
            "x.for" * 20_000,
            "for a." * 20_000,
            "{" + "fs," * 30_000 + "}",
            "(" * 50_000 + "fs" + ")" * 50_000,
            "raise e from (" * 10_000,
            # 0.21.2: the string-literal reading tries every opening quote
            "'\\t" * 30_000,
            "\"\\t'" * 25_000,
            "`\\t" * 30_000,
            "'" + "\\t" * 50_000,
            "`" + "\\`" * 50_000 + "\\t",
            "'a\\t'" * 20_000,
            '"\\\\\\"\\t' * 15_000,
            "eval('" + "\\'" * 40_000 + "\\t')",
            "'\\'\\t'\"" * 15_000,
            "'\\n'" + " +" * 40_000,
            # the first review of 0.21.2: triple quotes, CRLF, leading zeros, field quotes
            "'''" + "\\\r\n" * 30_000,
            '"""' + "'" * 100_000,
            "'''" * 30_000 + "\\t",
            "'" + "\\\r" * 50_000,
            "\\u{" + "0" * 100_000 + "x",
            "\\u{0" * 25_000,
            "${\"'" * 30_000,
            "'\\(" * 30_000,
            '"\\t" "' * 20_000,
            # the multi-line pairing: a Python reading for triple quotes, JavaScript's for
            # templates
            '"""' + "#" * 100_000,
            "`'" * 50_000,
            "'\\'" * 33_000 + '"""',
            '"""a"""' * 15_000 + "\\t",
            "`${`" * 25_000,
        ],
    )
    def test_long_value(self, code: str) -> None:
        import time

        start = time.perf_counter()
        CodeSandboxBridgeGuard().evaluate({"code": code})
        assert time.perf_counter() - start < 3.0
