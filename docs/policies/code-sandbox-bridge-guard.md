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
  another name: `import pyodide as p`, `p = pyodide`, `getattr(pyodide, 'code')`. Since
  0.19.3 the module name counts in any argument of any Python loader (`__import__`,
  `import_module`, `find_spec`, `pkgutil.resolve_name`, `runpy.run_module`, `load_module`,
  importlib's `_gcd_import`), keyword arguments and a relative name's `package` included
  (`import_module('.ffi', 'pyodide')`), with any string prefix or triple quotes
  (`__import__(r'js')`, `__import__('''js''')`), a `pyodide` submodule too
  (`__import__('pyodide.http')` returns the package), and so does `sys.modules` read through
  any method (`.__getitem__('js')`, `.pop('js')`) or passed first to a function
  (`dict.get(sys.modules, 'js')`). A `#` comment may sit before the bracket, and a call a
  string would hide is read too (an f-string's field, `exec("__import__(r'js')")`). A loader
  that returns what it loads (`__import__`, `import_module`, `pkgutil.resolve_name`,
  importlib's `_gcd_import`) handed on as a value (`imp = __import__`,
  `x = None or __import__`, `print(__import__)`),
  imported under another name (`import_module as im`), called through `__call__`, replaced
  on a module (`builtins.__import__ = hook`) or looked up by name
  (`__builtins__['__import__']`, `getattr(importlib, 'import_module')`) is refused, and so
  is `pyodide.__getattribute__`. `import sys, pyodide`, `pyodide.http`,
  `import_module('json')`, `import_module(name)`, a parameter or keyword argument named
  `import_module`, `from importlib import (import_module, reload)`,
  `__all__ = ['import_module']` and `# we use pyodide as the runtime` pass.
  Since 1.3.7 such a loader is also refused where code keeps it as a value: a statement of
  its own (`builtins.__import__`, which Pyodide hands to JavaScript as the last value), a
  decorator (`@__import__`), an operand of `not` or `yield from`, a `match` subject, an
  f-string or t-string field (`f"{(g := __import__)}"`, `t'{__import__}'.values[0]`), a
  dict key (`{__import__: 0}`) and a parameter's annotation (`def h(a: __import__)`). A
  lookup by name reads the literal name in parentheses, with a string prefix, after a
  walrus or joined from pieces (`getattr(builtins, ('__import__'))`,
  `getattr(builtins, '__imp' 'ort__')`, `object.__getattribute__(builtins, '__import__')`),
  and a code runner given the name as bytes (`eval(b'__import__')`).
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
  `node:`; since 0.19.2 also `trace_events`, `tty` and `node:test`; since 0.19.3 any subpath,
  `node:fs/constants` and `inspector/promises` included) named in `require(...)`,
  `require?.(...)`, `_load(...)` on any receiver, a dynamic `import()`, a static `import` or
  `export ... from`, in any of JavaScript's three quote styles, in parentheses too
  (`require(('fs'))`); the name `child_process` in any quoted string; the Node-only modules
  `node -e` and the REPL predefine as globals, by their host members (`child_process.execSync`,
  `worker_threads.Worker`, `trace_events.createTracing`, `dgram.createSocket`, `wasi.WASI`,
  `tty.WriteStream`), a quoted index (`child_process['execSync']`) or a binding
  (`const cp = child_process`, `const {execSync} = child_process`); since 0.19.3 the other
  host modules it predefines (`fs`, `os`, `net`, `http`, `https`, `http2`, `dns`, `tls`,
  `vm`, `v8`, `cluster`, `inspector`, `repl`) by their Node-only members
  (`fs.readFileSync`, `vm.runInThisContext`, `net.createConnection`, `cluster.fork`,
  `inspector.open`), the member quoted (`fs['readFileSync']`) or a binding
  (`const {readFileSync} = fs`, `({readFileSync: r} = fs)`, `= fs || {}`), and any of
  these globals read off the global object (`globalThis.child_process`, `global.fs`,
  `globalThis['vm']`, `Reflect.get(globalThis, 'fs')`, `globalThis['global'].fs`); and the
  module loader
  reached another way (`createRequire`, `process.mainModule`, `require.main`,
  `require.cache`, `require` or `_load` through `bind`, `call` or `apply` whatever the first
  argument, `require[...]`, `Module._load` and `M['_load']`, `module.constructor`,
  `module.__proto__`, `module.require`, `Object.getPrototypeOf(module)`, `} = module`, or
  `require` handed on as a value: `const r = require`, `f(require)`, `require || 0`,
  `c ? require : null`, and since 1.3.7 through a class or a value it returns:
  `class A extends require {}`, `require.prototype.constructor`, `require.constructor`,
  `require.valueOf()`, and `await`, `yield`, `return` or `throw` before `require`). The bare names `worker_threads`, `child_process` and `dgram` pass:
  they are Python names too (`Worker(broker, worker_threads=4)`).
- Operator-supplied `extra_bridges` (each matched as a literal substring).

Each value is read as written, NFKC-folded, with a backslash before a line end joined (LF,
CR, CRLF, U+2028 and U+2029: JavaScript continues a string across each), with escapes decoded
(JavaScript's `\u`, `\u{}`, `\x` and identity escapes such as `\D`; Python's octal `\104`,
`\U` and `\N{...}`; up to three rounds, for code that decodes and runs a string), and with
comments removed several ways: block comments first, line comments first, 0.19.1's way, and
as JavaScript reads them, strings, template literals and regular-expression literals kept
whole (so the `//` in `"a//b"` starts no comment) and HTML-like `<!--` and line-leading
`-->` comments dropped. Since 0.19.3 each of those readings is read again with its
literal pieces joined: adjacent or `+`-joined string literals (`'j' 's'`, `'De' + 'no'`),
a piece in parentheses or after a `#` comment included, a literal in a template's `${...}`
or an f-string's field (`` `${'fs'}` ``, `f'{("j")!s}s'`), and the `String.raw` tag, which
returns its template unchanged; a receiver's parentheses are dropped too
(`(fs).readFileSync`, `(0, fs).readFileSync`). A refusal on any reading refuses
the value. 0.19.2 still makes every reading 0.19.1 made, and a differential of 1,680,000
generated inputs on 2026-12-12 found none that 0.19.1 refuses and 0.19.2 admits; 0.19.3
still makes every reading 0.19.2 made, and a differential of 1,000,000 generated inputs
the same day on the final code (206,573 of them refused by 0.19.2) found none that 0.19.2 refuses and
0.19.3 admits. The extra readings cost time: over 3,345 Python
files (7.8 KB on average) 0.19.3 takes 31.6 ms a file against 0.19.2's 11.7 ms, still in
linear time. Comments next to a `Deno` are also
skipped where the name sits. Every pattern reads a long value in linear time.

Mapping keys, the argument names included, are read as well as values, and so are a
`UserString`, a deque, a mapping's values view, a pydantic model, a dataclass, a named tuple
and a path. Input the guard cannot
fully read (nesting past 32 levels, a container holding itself, bytes that are not UTF-8, an
object of any other type, and since 1.3.7 an unpaired surrogate or text whose `str()` differs
from the text it holds) is refused (`DENY_UNINSPECTABLE`), before any other rule, not skipped. Numbers, dates and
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
the sandbox (a name the program computes, `globalThis['De'.concat('no')]`,
`__import__(name)`, `require(moduleName)`, a blob decoded and executed): a string it cannot
see through is a string it cannot screen. Pieces that are all literals
(`globalThis["De" + "no"]`) are joined and read since 0.19.3. A loader, module or global
object reached through a value is out of reach too: a call's result
(`__import__('importlib').import_module`), a variable (`const g = globalThis;
g.child_process`), a module imported under another name (`import pkgutil as p`), a
dictionary key, an f-string field with a format spec. A literal name is read in the forms
1.3.7 lists above; one unpacked (`eval(*['__import__'])`), indexed, formatted or passed
through a call (`eval(str('__import__'))`, `''.join([...])`), `compile(source=...)` given by
keyword, and a runner reached through a value or by name (`eval.__call__(L)`,
`[eval][0](L)`, `getattr(builtins, 'eval')(L)`) are not read. In JavaScript, CommonJS's
wrapper arguments (`arguments[1]` is `require`) and another module's `require`
(`module.parent.require`) are not read either. Web APIs every
JavaScript runtime has (`fetch`, `WebSocket`, `Worker`) and Pyodide's `pyfetch` are not
bridges here; the sandbox's own network permission governs them. Because the `Deno` rule
refuses by default, a comment or string in a code argument where the word ends a phrase after
`(`, `,`, `:` or `=` (`# runtimes: Node, Deno`) is refused too. Under `node -e` and in the
Node REPL every built-in module is also a global (`fs.readFileSync(...)` with no `require`).
Since 0.19.3 the guard refuses the Node-only members of `fs`, `os`, `net`, `http` and the
rest, but not the bare names or the members a Python object of the same name has: fsspec's
`fs.open`, `fs.rm`, `fs.chmod` and `fs.symlink`, paramiko's `unlink` and `readlink`,
urllib3's `http.request`, httpx's `http.get`, dnspython's `dns.resolver`, SQLAlchemy's
`inspector.get_table_names()`, a REPL object's `start`. A deployment that runs
JavaScript that way can add them through `extra_bridges` (`"fs."` is a substring, so `myfs.`
matches too).

Import-hook code is refused too, since it hands a loader on: celery's
`imp = import_module`, `logging.config`'s `staticmethod(__import__)`,
`builtins.__import__ = hook`, an `import_module` imported under another name. A scan of
103,426 Python files on 2026-12-12 (the standard library and site-packages of an Anaconda
Python 3.12, and this repo's virtualenv) found 22 that 0.19.3 refuses and 0.19.2 admits: 19
that hand a loader on in this way (beartype, celery, IPython's deepreload, `logging.config`,
importlib's own `_bootstrap`) and three copies of pygments' JavaScript lexer, whose keyword
list, once its adjacent literals are joined, holds `|require|`, which a 0.19.2 rule refuses.
`find_spec`, `load_module` and `run_module` passed around as values (import machinery does
it) are not refused.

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
and admits the 27 benign inputs beside them. Seeds 2 to 4 the same day, against 0.19.2,
scored 55 bypasses, none of them real (each is code no runtime parses), and wrote 25 attack
shapes that named the bridge outright and that both the guard and the red-team reference
admitted: a string prefix or triple quotes on the module name (`__import__(r'js')`), the name
in a keyword or later argument, a relative name with `pyodide` as the package, literal pieces
(`'j' 's'`, `` require(`${'fs'}`) ``, ``String.raw`fs` ``), a loader handed on
(`imp = __import__`), `sys.modules.__getitem__`, `node:fs/constants`, and `fs.readFileSync` or
`cluster.fork()` under `node -e`. 0.19.3 refuses 24 of the 25; `http.get(url)` stays with
`extra_bridges`, since httpx and urllib3 spell it the same way. Three reviews of that fix,
before it shipped, parsed more inputs with CPython 3.12's `ast` or `node --check` that the
draft and 0.19.2 both admitted (a loader call inside an f-string's field or `exec("...")`, a
`#` comment before the bracket, `__import__.__call__`, `resolve_name` handed on, a stray
quote in `${user}'s` shifting which quotes pair up, `((fs)).readFileSync`, `} = fs)`,
`globalThis['global'].fs`, `sys.modules` copied, `https.get`), found the draft refusing
everyday code (fsspec's `fs.chmod`, a parameter named `import_module`, `__all__ =
['import_module']`, a set `{'Deno'}`, OpenTelemetry's `"dns.lookup.duration"`), and found
three of its rules reading a long value in quadratic time (`"returna." * n` took 31.7 s at
200,000 characters). A scan of installed packages found import machinery that passes
`find_spec`, `load_module` and `run_module` around refused too. With the siblings found while
fixing them, 0.19.3 refuses those 64 inputs and admits the 32 benign ones beside them, and
reads each adversarial shape tried in linear time. The real fix is to upgrade the sandbox runtime so the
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
