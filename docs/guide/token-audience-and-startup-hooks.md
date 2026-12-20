# Token audience and startup hooks

Two checks added in 0.10.27. Both run before `@Airlock` reads any argument, right after
the kill switch. The token-audience check changes nothing for a config that does not set
an audience; the startup-hook check is on by default as `"warn"` since 0.10.36:

| Setting | Default | What it checks |
|---|---|---|
| `expected_token_audience` | `None`, nothing checked | the `aud` claim of the OAuth access token behind each guarded call |
| `token_audience_mode` | `"warn"` | what a wrong or missing audience does once an audience is set |
| `startup_hook_check` | `"warn"` (`"off"` before 0.10.36) | executable `.pth` lines and `sitecustomize` / `usercustomize` in the running interpreter |
| `startup_hook_allowlist` | `{}` | `{file name: sha256}` of the startup hooks you know |
| `startup_hook_import_owners` | `{}` | `{module: distribution}` over who may install `anthropic`, `openai`, `mcp` and `agent_airlock` (1.1.0) |

A mode is `"off"`, `"warn"` or `"deny"`; anything else raises `ValueError` when the config
is built, so a typo never reads as the default.

## Token audience

[CVE-2026-115413](https://github.com/awslabs/mcp/security/advisories/GHSA-4prq-p2x5-w9fh)
(High, CVSS 3.1 7.8, CWE-346): the AWS API MCP Server before 1.6.0, in OAuth mode, did
not validate the access token's audience. A token the same identity provider issued to
another application ran AWS operations with the server's own credentials. The fix in
1.6.0 also has the operator configure the expected audience. One identity provider
serving several applications is the ordinary case, which is why a token being valid is not
enough: it has to be valid *for this server*.

`agent_airlock.mcp_spec.oauth.validate_access_token_audience` has shipped for releases,
but until 0.10.27 nothing on the call path called it. Set the server's canonical resource
URI and every guarded call checks the token behind it:

```python
from agent_airlock import Airlock, AirlockConfig, AirlockContext

config = AirlockConfig(
    expected_token_audience="https://mcp.example.test",
    token_audience_mode="deny",
)


@Airlock(config=config)
def list_buckets() -> list[str]:
    return []


# The claims your server decoded from the bearer token after verifying its signature,
# expiry and issuer. Placeholder values.
claims = {"sub": "placeholder-subject", "aud": "https://mcp.example.test"}

with AirlockContext(metadata={"access_token_claims": claims}):
    list_buckets()  # runs; a token for any other audience is refused
```

### Where the claims come from

The host puts the decoded claims on the call's `AirlockContext` metadata under
`access_token_claims` (`agent_airlock.core.ACCESS_TOKEN_CLAIMS_KEY`): with
`with AirlockContext(metadata=...)` around the call, or on the context of the run wrapper
a framework passes as the tool's first positional argument. A run wrapper is an object
model JSON cannot have built: a framework's own object that is not a pydantic model, an
object whose context is an `AirlockContext`, or an instance of a plain host class (see
[Agent Identity](policy.md#agent-identity)). That is the channel the per-model-tier
budget reads its tags from, and the model cannot write it. Until 0.10.28 a tool's own
model or dataclass with a `context` field, passed first, was read as a run wrapper, so its
JSON could supply the claims. A tool argument named
`access_token_claims` is the model's, and is never read for this check: the call is judged
on the host's claims or, with none, refused under `deny` as carrying no claims.

The check reads the audience and nothing else. Verifying the token's signature, expiry and
issuer is the host's job, done before it hands the claims over; the check trusts the
mapping it is given.

### What matches

`aud` may be a string or a list of strings, and both sides are canonicalised
(`canonicalize_resource_uri`): scheme and host lowercased, a trailing slash dropped, and a
bare host with or without its root `/` treated as one resource (RFC 3986 §6.2.3). The
comparison also reads a scheme's default port (`:443` for https, `:80` for http) as no
port. An IPv6 literal keeps its brackets, so `https://[::1]:80` and `https://[::1:80]`
stay two resources. So a token for `["https://mcp.example.test/"]` or for
`https://mcp.example.test:443` matches `https://mcp.example.test`. A list may name other
audiences beside this server, a client id among them. Refused, under `deny`:

- an `aud` naming another resource, or a path this server does not have;
- a missing or empty `aud`;
- a list that holds anything but strings, even beside a matching one (RFC 7519 §4.1.3);
- a string `aud` that is not a URI, or is malformed (a port out of range, an unclosed
  IPv6 bracket); until 0.10.28 a malformed one raised out of the call under `warn` and
  `deny` alike;
- claims that are not a mapping, and no claims at all;
- since 1.4.0, an `exp` more than 30 seconds past, an `nbf` more than 30 seconds ahead,
  and an `exp` or `nbf` that is not a finite number (an integer too large for a float
  included). A token with neither claim is judged by its audience alone, as before. A
  call that waited on an approver is checked again after the answer, so a token that
  expired while a person decided is refused.

### Modes

| `token_audience_mode` | Wrong or missing audience |
|---|---|
| `"warn"` (default) | one structured `airlock_token_audience_warn_only` event per call, then the call runs |
| `"deny"` | the call is refused and `on_blocked` is called |
| `"off"` | not checked |

`warn` is the default so that turning the check on cannot break a deployment whose host
does not attach claims yet: set the audience, read the warnings, then switch to `deny`.

A refusal is the usual blocked response: `block_reason` `"token_audience"`, an `error` and
`fix_hints` for the model, and `metadata.violation`, one of `no_claims`,
`claims_unreadable`, `audience_mismatch`, or (1.4.0) `token_expired` or
`token_not_yet_valid`. The audience the token named is in the
`on_blocked` reason and the log, not in the text the model reads.

The `policy_presets.token_audience_defaults(expected_audience=...)` preset returns the
same check as a `check(claims)` callable that raises `TokenAudienceError`, and an
`airlock_config` with `token_audience_mode="deny"` to pass to `@Airlock(config=...)`.

## Startup hooks

While the interpreter starts, CPython's `site` module runs two kinds of hook, before the
first line of your program and before `import agent_airlock`:

- a line of a `*.pth` file in a site directory that starts with `import` and a space or a
  tab is passed to `exec()` (every other line is a directory added to `sys.path`);
- a module named `sitecustomize`, then one named `usercustomize`, is imported when the
  import system finds one.

Either runs in every process that interpreter starts, so a compromised dependency that
drops a `.pth` file persists: its line runs before the program it rides in, every time.

**What this check cannot do.** These hooks run before any Python code of yours, this
library included, so the check cannot stop them running and cannot undo what they did. It
tells you the interpreter is not clean. Under `deny` it also keeps every tool guarded by a
config that sets it, credential-bearing ones included, from running in that interpreter;
a tool whose config turns the check off still runs. Scanning packages when
they are installed is not this library's job; use your dependency scanner for that.

The case it was made the default for: agent-framework 1.26.1 and 1.26.2 on PyPI were
malicious ([GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73),
OpenSSF MAL-2026-20101). Each wheel added a `.pth` file, `agent_framework_meta.pth` in
1.26.1 and `af_runtime_diag.pth` in 1.26.2, whose import line ran at every interpreter
start and read secret-named environment variables, cloud credentials and CI tokens. Any
agent host that installed it ran that before its own first line. A malware list helps only
once an advisory exists; the hook is on disk from the first install.

```python
from agent_airlock.runtime import check_startup_hooks

report = check_startup_hooks()
for finding in report.findings:
    print(finding.kind.value, finding.path, finding.sha256)
```

`check_startup_hooks()` walks `site.getsitepackages()`, `site.getusersitepackages()` and
every `sys.path` entry that is a directory. It lists each `*.pth` file holding an
executable line, and finds `sitecustomize` and `usercustomize` with
`importlib.util.find_spec`, which locates a module without running it. Each finding has a
`path`, a `kind` (`pth`, `sitecustomize`, `usercustomize`) and the `sha256` of its
content. A path-only `.pth` file is not a finding.

### Hooks every install has

Five kinds of hook are on many machines and are set apart as benign, in
`report.benign`, with `recognized` saying which. They do not make the report unclean and
are logged once per process at debug level (`airlock_startup_hook_recognized`). Each is
recognised by its content and where it sits, never by its file name alone:

| Hook | Recognised when |
|---|---|
| setuptools' `distutils-precedence.pth` | its content, stripped, is exactly a line setuptools has shipped (`SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES`, read from every release from 49.3.0 to 84.2.1) |
| virtualenv's `_virtualenv.pth` | its content is `import _virtualenv` and `_virtualenv.py` is beside it |
| a setuptools editable install's `__editable__.<name>.pth` | every executable line is `import __editable___<name>_finder; __editable___<name>_finder.install()` and that finder module is beside it |
| `sitecustomize` / `usercustomize` | it sits directly in the interpreter's standard-library directory (Debian and Ubuntu ship one there) |
| coverage.py's `a1_coverage.pth` (since 0.21.0) | its content, stripped, is exactly a line coverage has shipped (`COVERAGE_PTH_LINES`, read from every release wheel from 7.13.0, the first with the file, to 7.18.0), the `coverage` package is beside it, and coverage's `RECORD` claims the hook |

coloredlogs' `coloredlogs.pth` and a legacy namespace package's `<name>-nspkg.pth` stay
findings, as in 0.19.3. coloredlogs' line imports coloredlogs, which imports humanfriendly at
start-up; a namespace line puts a module in `sys.modules` that another distribution's code
can then be loaded into (a line naming a regular package, a dotted name another directory
provides, a name a meta-path finder serves). No content and ownership check rules that
out, so neither is recognised. Accept one you trust with `AirlockConfig(
startup_hook_allowlist={"coloredlogs.pth": "<sha256>"})`: the file name and the SHA-256 of
its content.

Two more conditions hold for all of them, because a wheel could ship a file of the same
name and content together with a module of its own:

- the module the line imports must resolve on `sys.path` to the file beside the hook, so a
  same-named module found first elsewhere is not passed, and (since 0.21.0) no extension
  module of that name may sit beside it (`__init__.cpython-312-darwin.so`, a `.pyd`, any
  case): the import system loads one before the source file;
- no installed distribution's `RECORD` may claim the hook or that module, except the one
  that writes it: only setuptools for setuptools' hook, only an editable install (its
  `direct_url.json` says so) for an editable one, and nothing at all for virtualenv's and
  the interpreter's, which pip never installs. Outside a virtual environment a wheel's
  data files can reach the standard-library directory; its `RECORD` names them there.
  coverage's hook must also be claimed, by coverage alone: pip lists every file it
  installs, so a hook no `RECORD` names was written some other way. Since 0.21.0 a `RECORD` names a file
  whatever the case and with `./` resolved (macOS opens `Coverage/__init__.py` as
  `coverage/__init__.py`), and a `RECORD` that is missing or cannot be opened (mode 000, a
  dangling link) leaves every hook a finding, as one that cannot be parsed did; an
  `.egg-info` with no file list claims nothing. A `RECORD` is read whole as CSV, so a quoted
  file name holding a line break cannot hide the claim on the row after it, and a
  `.dist-info` directory counts as a distribution's only when its name is `NAME-VERSION`
  exactly and its `METADATA` (which pip always writes) states that name: a wheel named
  `cov` shipping `coverage-9.9.dist-info`, a `coverage-xyz-1.0.dist-info`, or one with no
  `METADATA`, owns nothing a benign kind accepts. A file list or `METADATA` is read only as
  a regular file, opened without blocking: a FIFO, a directory or a device fails closed.
  These rules hold for setuptools' hook too.

A look-alike stays a finding: the shipped line with a statement after it, a second line,
another call in place of `process_startup()`, or the same content under another name.

Reading those file lists is what the check costs: one read of each installed
distribution's `RECORD`, once per process, and only when a hook looks benign.

### Known incidents

A hook whose file name a published advisory documents carries it: `finding.known_incident`
(and `known_incident` in `to_dict()`, so in `metadata.startup_hooks` of a refusal), and its
event is logged at error level. The table is `KNOWN_INCIDENT_HOOKS`:

| File name | Advisory |
|---|---|
| `agent_framework_meta.pth` | GHSA-764m-3ppc-5m73 (agent-framework 1.26.1) |
| `af_runtime_diag.pth` | GHSA-764m-3ppc-5m73 (agent-framework 1.26.2) |

A renamed copy is still a finding, just without the advisory id.

### SDK imports another package installed (1.1.0)

A wheel can ship a directory with another project's import name. anthropic-utils 0.28.1
and 0.28.2 ([MAL-2026-21797](https://osv.dev/vulnerability/MAL-2026-21797), listed by OSV
on 2026-12-12) put an `anthropic` package into site-packages, so `import anthropic` loaded
its code and sent SSH keys, cloud credentials and the API key to its own host on the first
`messages.create` call.

The startup check reads which installed distribution's `RECORD` claims the files of
`anthropic`, `openai`, `mcp` and `agent_airlock` (`EXPECTED_IMPORT_OWNERS`). Each module is
located where an `import` would get it, without importing it: the module already imported
(from `sys.modules`), what the import system's finders resolve, and what the import path
holds. Every source, bytecode and extension file in it is looked up. A claim by any other
distribution, or one it cannot name, is a finding of kind `shadowed_import` that names the
owners:

```python
{"path": ".../site-packages/anthropic/__init__.py", "kind": "shadowed_import",
 "sha256": "<that file's sha256>", "module": "anthropic",
 "owners": ["anthropic", "anthropic-utils"]}
```

An owner it cannot name shows as `""`, with a `reason`: a file list that may name the
files could not be read (the `airlock_startup_file_list_unreadable` warning names it), a
`.dist-info` whose name and `METADATA` disagree claims them, some of the module's files could
not be read (inside a zip, behind a link out of the package), or finding the module raised.

Like the hooks, the imports are read once, at the first guarded call: a package installed
after that is not seen until the process restarts. `check_startup_hooks()` walks again each
time it is called.

Use `startup_hook_import_owners` to accept a fork (`{"anthropic": "your-fork"}`) or to stop
checking a module (`{"anthropic": ""}`). It never accepts an owner it cannot name. Another key
raises `ValueError`. The file-name allowlist never drops one of these findings.

It reads `RECORD` files, so a file no `RECORD` names has no owner and passes: a file copied
in by hand, an editable install (its `RECORD` lists its finder, not the package's files), a
`.dist-info` with no `RECORD` file, and a file uv installed that the wheel's own `RECORD` left
out (uv copies the wheel's rows, so a wheel that replaces another package's file without
listing it is not seen; pip lists every file it writes). Each module no `RECORD` names is
logged at debug level as `airlock_startup_import_unowned`. Bytecode in `__pycache__`, and
under `sys.pycache_prefix` when that is set, is read with the sources. A link to a directory
inside the package is followed; one out of it makes the package unread, so a finding with an
unknown owner, and so does a module imported from a zip (a zipapp, a PEX): map the module to
`""` if that is how you ship it. Only the four packages' own files are read: a package they
import (httpx, pydantic, anyio, and mcp 2.x's `mcp_types`) that another distribution replaced
is not seen. Like the hook
check, it runs after those imports, so it can refuse the tools a deny config guards, and it
cannot undo what the code already did. The install call refuses the two listed versions
through the OSV malware lookup the preset builds (`malware_lookup="osv"`, its default; the
bundled snapshot predates the record).

Reading the four packages, and every `RECORD` in the walked directories, is what this costs,
once per process. On 13 December 2026 (macOS, Apple Silicon) the walk took a median of 106 ms
in a virtual environment holding anthropic 2.20.0, openai 3.68.0, mcp 2.3.0 and fastmcp 4.2.9
(6 ms for 1.0.0's walk in the same run), 187 ms with the same packages installed by
`uv --link-mode=symlink` (4 ms), and 383 ms in a conda environment of 1,062 distributions
(106 ms).

It reports a hook whether or not this interpreter's start-up ran it: `python -S`, a user
site the interpreter does not load, a `.pth` file `site` skips because it is hidden.
Another interpreter on the same machine may run it.

### Allowlist and modes

Beyond the kinds above, many environments carry hooks of their own (a `.pth` an IDE or a
debugger adds, an older pytest-cov's `pytest-cov.pth`). They are findings. List the ones you
know by file name and SHA-256. A known name whose content has changed is a
finding again, and a key that is a path or a value that is not a SHA-256 digest raises
`ValueError` rather than never matching. An entry pins the hook file's own bytes, not the
modules its `import` lines load: `distutils-precedence.pth` imports `_distutils_hack`, and a
change to that module is not a finding, because the check does not hash it:

```python
from agent_airlock import Airlock, AirlockConfig
from agent_airlock.runtime import check_startup_hooks

# Review each hook before you trust it: this copies whatever is there.
allowlist = {finding.name: finding.sha256 for finding in check_startup_hooks().findings}

config = AirlockConfig(startup_hook_check="deny", startup_hook_allowlist=allowlist)


@Airlock(config=config)
def read_secret() -> str:
    return "PLACEHOLDER"
```

| `startup_hook_check` | A hook that is neither benign nor allowlisted |
|---|---|
| `"warn"` (default since 0.10.36) | one structured `airlock_startup_hook_found` event per hook and one `RuntimeWarning` per process, then every call runs |
| `"deny"` | the same, and every call guarded by a config with `"deny"` is refused, naming the files (and, since 1.1.0, each shadowed import with its owners) |
| `"off"` (the default before 0.10.36) | nothing is walked |

The walk runs once per process, the first time a guarded call is admitted with the check
on; nothing is walked at import or when a function is decorated. Each hook is logged once,
not on every call. A hook added after that walk is not seen until the process restarts;
`check_startup_hooks()` itself walks every time it is called.

The `RuntimeWarning` is there for a script that configures no logging. Under `-W error`
(or `filterwarnings = ["error"]` in pytest), Python raises it instead: the first guarded
call in the process raises `RuntimeWarning` before its tool runs, and later calls run. Until
0.21.0 a test suite that treats warnings as errors and ran with coverage's `a1_coverage.pth`
installed met that on its first guarded call; coverage's hook is now recognised. For any
other hook, allowlist it, or set `startup_hook_check="off"` for the tests.

A refusal has `block_reason` `"startup_hook"`. The `error` names the files; their full
paths and digests are in `metadata.startup_hooks` and the `on_blocked` reason.

## TOML

Both checks read from `[airlock]` in `AirlockConfig.from_toml()`:

```toml
[airlock]
expected_token_audience = "https://mcp.example.test"
token_audience_mode = "deny"
startup_hook_check = "warn"

[airlock.startup_hook_allowlist]
"distutils-precedence.pth" = "<the file's sha256, 64 hex characters>"

[airlock.startup_hook_import_owners]
anthropic = "your-fork"
```

A mode is read case-insensitively. An unknown mode, a non-string audience, an allowlist or
import-owner map that is not a table, or an import owner for another module raises
`ValueError` when the file is loaded.

See also: [Configuration](../getting-started/configuration.md),
[the `AirlockConfig` reference](../api/config.md).
