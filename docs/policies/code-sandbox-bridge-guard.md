# Code-sandbox host-bridge guard (CVE-2026-120338, v0.10.31+)

`agent_airlock.mcp_spec.code_sandbox_bridge_guard.CodeSandboxBridgeGuard` refuses a
tool-call argument that reaches out of a code sandbox to the host runtime, before the
string is handed to the interpreter.

## Why

[CVE-2026-120338][nvd] (CNA JFrog, CVSS 3.1 10.0, CWE-94/269/693): a generative-UI tool
ran caller-supplied Python inside a Pyodide (CPython-on-WASM) runtime hosted in a Deno
subprocess. The subprocess held read, write and network permission, and the runner left the
Deno API reachable on the JavaScript global object, so the sandboxed Python reached the host
through Pyodide's `js` proxy and read and wrote files as the server user — persisting by
writing a `.pth` into the server virtualenv. The remote path is an MCP tool
(`generate_prefab_ui`) that forwards its `code` argument into the sandbox; on an
unauthenticated server any client can call it. Fixed upstream by revoking the host
permissions before accepting code.

The class is not one product's: any code-execution tool whose sandbox leaves a host bridge
reachable is exposed.

## What it matches

Any string argument, at any depth (mappings, lists, tuples, sets; `bytes` decoded strictly):

- **Pyodide-to-JS bridge**: `from js import` and `from js.<name> import`, `import js`
  (`import os, js` and `import os . path, js` too, however many modules come first),
  `pyodide.ffi`, `pyodide.code`, `pyodide.__dict__`, `from pyodide import ffi` / `code` / `*`
  (a `)` inside a `#` comment does not end the list), `pyodide_js`, `js.Deno`, those module
  names (plain `pyodide` too, `name=` included) passed to `__import__`,
  `importlib.import_module`, `find_spec` or `sys.modules`, and since 0.19.2 `pyodide` under
  another name: `import pyodide as p`, `p = pyodide`, `getattr(pyodide, 'code')`.
  `import sys, pyodide`, `pyodide.http` and `# we use pyodide as the runtime` pass.
- **Deno host API** (refused by default since 0.19.1): the `Deno` namespace used as anything
  but a read-only member. `Deno.version`, `Deno.build`, `Deno.errors`, `Deno.inspect` and
  `Deno.noColor` pass; every other member is refused, `Sync` and `Tls` variants, `readDir`,
  `dlopen`, `serve`, `kill` and members a later Deno adds included. So is a computed member
  (`Deno[name]`), the namespace handed on as a value (`const D = Deno`, `f(Deno)`,
  `{d: Deno}`, `return Deno`, `globalThis.Deno`, `(Deno as any)`) and the string `"Deno"`
  as an index or an argument after an object (`globalThis["Deno"]`,
  `Reflect.get(globalThis, "Deno")`), TypeScript's non-null `Deno!.run` and `Deno!["run"]`
  (any number of `!`) and its cast `<any>Deno` included, with comments allowed beside the name
  (`Deno/**/.run`, `const D = /* c */ Deno`). A member reached across whitespace
  (`Deno. readTextFileSync`, `Deno. Command('id')`) is refused when code follows it, or when it
  is lowercase and no word follows it on its line, as in a sentence (`It runs on Deno. It is
  fast` and `print("Hello from Deno. Bye")` pass; `Deno. run instanceof Function` is refused). `typeof Deno`, the word followed by another word on its
  line (`Node, Deno and Bun`) and a quoted name that is not an index (`print('Deno')`) pass.
- **Node bridge**: `process.binding`, `process._linkedBinding`, `process.dlopen` and
  `process.getBuiltinModule`, called or not, optional (`?.(`) or computed
  (`process["getBuiltinModule"]`), and any Node built-in that reaches the host (`child_process`,
  `fs`, `net`, `http`, `https`, `vm`, `worker_threads`, `os` and the rest, with or without
  `node:`; since 0.19.2 also `trace_events`, `tty` and `node:test`) named in `require(...)`,
  `require?.(...)`, `_load(...)` on any receiver, a dynamic `import()`, a static `import` or
  `export ... from`, in any of JavaScript's three quote styles, in parentheses too
  (`require(('fs'))`); the name `child_process` in any quoted string; the Node-only modules
  `node -e` and the REPL predefine as globals, by their host members (`child_process.execSync`,
  `worker_threads.Worker`, `trace_events.createTracing`, `dgram.createSocket`, `wasi.WASI`,
  `tty.WriteStream`), a quoted index (`child_process['execSync']`) or a binding
  (`const cp = child_process`, `const {execSync} = child_process`); and the module loader
  reached another way (`createRequire`, `process.mainModule`, `require.main`,
  `require.cache`, `require` or `_load` through `bind`, `call` or `apply` whatever the first
  argument, `require[...]`, `Module._load` and `M['_load']`, `module.constructor`,
  `module.__proto__`, `module.require`, `Object.getPrototypeOf(module)`, `} = module`, or
  `require` handed on as a value: `const r = require`, `f(require)`, `require || 0`,
  `c ? require : null`). The bare names `worker_threads`, `child_process` and `dgram` pass:
  they are Python names too (`Worker(broker, worker_threads=4)`).
- Operator-supplied `extra_bridges` (each matched as a literal substring).

Each value is read as written, NFKC-folded, with a backslash before a line end joined (LF,
CR, CRLF, U+2028 and U+2029: JavaScript continues a string across each), with escapes decoded
(JavaScript's `\u`, `\u{}`, `\x` and identity escapes such as `\D`; Python's octal `\104`,
`\U` and `\N{...}`; up to three rounds, for code that decodes and runs a string), and with
comments removed several ways: block comments first, line comments first, 0.19.1's way, and
as JavaScript reads them, strings, template literals and regular-expression literals kept
whole (so the `//` in `"a//b"` starts no comment) and HTML-like `<!--` and line-leading
`-->` comments dropped. A refusal on any reading refuses the value. 0.19.2 still makes every
reading 0.19.1 made, and a differential of 1,680,000 generated inputs on 2026-12-12 found
none that 0.19.1 refuses and 0.19.2 admits. Comments next to a `Deno` are also
skipped where the name sits. Every pattern reads a long value in linear time.

Mapping keys, the argument names included, are read as well as values, and so are a
`UserString`, a deque, a mapping's values view, a pydantic model, a dataclass, a named tuple
and a path. Input the guard cannot
fully read (nesting past 32 levels, a container holding itself, bytes that are not UTF-8, an
object of any other type) is refused (`DENY_UNINSPECTABLE`), not skipped. Numbers, dates and
`None` carry no source and pass.

## Quickstart

```python
from agent_airlock import CodeSandboxBridgeGuard, CodeSandboxBridgeVerdict

guard = CodeSandboxBridgeGuard()
decision = guard.evaluate({"code": "import js\njs.Deno.readTextFile('/etc/passwd')"})
# decision.allowed is False
# decision.verdict is CodeSandboxBridgeVerdict.DENY_BRIDGE
# decision.matched_primitive == "js.Deno"
```

## Companion preset

`agent_airlock.policy_presets.code_sandbox_bridge_defaults()` returns the guard scoped to
the code-execution tool class (`generate_prefab_ui`, `run_python`, `execute_python`,
`execute_code`, `code_interpreter`, `run_code`). Every bridge group denies: legitimate code
sent to a generative-UI tool is Python and UI components only, so a `js` import in that
argument is an escape, not a feature. The preset's `recommended_config` is
`{"startup_hook_check": "warn"}`.

## Honest scope

A syntax-shape screen, the second defence at the argument seam. It catches the disclosed
class and the obvious spellings. It does **not** catch a bridge assembled at run time inside
the sandbox (a name built from pieces, `globalThis["De" + "no"]`, a blob decoded and
executed): a string it cannot see through is a string it cannot screen. Web APIs every
JavaScript runtime has (`fetch`, `WebSocket`, `Worker`) and Pyodide's `pyfetch` are not
bridges here; the sandbox's own network permission governs them. Because the `Deno` rule
refuses by default, a comment or string in a code argument where the word ends a phrase after
`(`, `,`, `:` or `=` (`# runtimes: Node, Deno`) is refused too. Under `node -e` and in the
Node REPL every built-in module is also a global (`fs.readFileSync(...)` with no `require`).
The guard refuses the Node-only names above, but not `fs`, `os`, `net`, `http`, `https`,
`http2`, `dns`, `tls`, `vm`, `v8`, `cluster`, `inspector` or `repl`, which are everyday names
in Python code; a deployment that runs JavaScript that way can add them through
`extra_bridges` (`"fs."` is a substring, so `myfs.` matches too).

The 2026-12-12 adaptive red-team seed found eleven spellings the member list missed
(`*Sync`, `connectTls`, `readDir`, template-literal `child_process`); the namespace rule
replaced the list ([results](../benchmarks/adaptive-redteam.md)). Seed 1 the same day found 13
more against 0.19.1 (`trace_events`, `_load` on another receiver, `Deno.` and whitespace with
nothing after the member, a 33rd module before `js`, a bare `child_process`), fixed in 0.19.2
with the siblings each root cause had (`require.call({}, 'fs')`, a ninth `!`, a
`from pyodide import` list past 200 characters). Two reviews of that fix, before it shipped,
ran 74 more inputs under Node 22, Deno 2.9 and CPython 3.12 that 0.19.1 admitted (a `//`
inside a string ahead of a `/**/`, a backslash before CR or U+2028, `M['_load']`,
`const r = require || 0`, `import pyodide as p`, `wasi.WASI`, HTML-like comments) and found
the first draft's bare-name rule refusing Python (`worker_threads=4`); 0.19.2 refuses all 74
and admits the 27 benign inputs beside them. The real fix is to upgrade the sandbox runtime so the
host API is unreachable and its permissions are revoked before untrusted code runs — how
CVE-2026-120338 was fixed upstream. Pair this guard with:

- `AirlockConfig(startup_hook_check="warn")`, the default since 0.10.36, on any process
  that hosts a code-execution tool (leave it on), so a persistence file written through
  another path is caught at the next start; and
- the default [`SafePath`](../api/airlock.md) deny list, which refuses `.pth` writes into
  site directories and `sitecustomize.py` / `usercustomize.py`.

Related: [`EvalRCEGuard`](eval-rce-cve-2026-44717.md) screens the same argument seam for
bare Python eval-family sinks.

[nvd]: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-120338
