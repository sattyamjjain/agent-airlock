# Airlock Decorator

The main entry point for Agent-Airlock.

## Airlock

```python
from agent_airlock import Airlock
```

### Signature

Generated from the source at build time, so it cannot drift from the code.

::: agent_airlock.core.Airlock
    options:
      show_root_heading: true
      show_root_toc_entry: false
      heading_level: 4
      members: false

These five are the only constructor arguments. All are keyword-only, and the decorator is
always called: `@Airlock()`, not `@Airlock`. Unknown-argument handling, output sanitization
and capability policy live on `AirlockConfig` (passed as `config=`) or on the
`SecurityPolicy`. Circuit breakers, retries and cost tracking are separate helpers, shown
below.

### Basic Usage

```python
@Airlock()
def my_tool(x: int) -> int:
    return x * 2
```

### With UnknownArgsMode (V0.4.0)

The mode is a config field, `AirlockConfig(unknown_args=...)`. The default is
`STRIP_AND_LOG`.

```python
from agent_airlock import Airlock, AirlockConfig, UnknownArgsMode

# Production - reject unknown arguments
@Airlock(config=AirlockConfig(unknown_args=UnknownArgsMode.BLOCK))
def prod_tool(x: int) -> int:
    return x * 2

# Staging - strip and log
@Airlock(config=AirlockConfig(unknown_args=UnknownArgsMode.STRIP_AND_LOG))
def staging_tool(x: int) -> int:
    return x * 2

# Development - silently strip
@Airlock(config=AirlockConfig(unknown_args=UnknownArgsMode.STRIP_SILENT))
def dev_tool(x: int) -> int:
    return x * 2
```

### With Configuration

```python
from agent_airlock import Airlock, AirlockConfig

config = AirlockConfig(
    sanitize_output=True,
    mask_pii=True,
)

@Airlock(config=config)
def my_tool(x: int) -> int:
    return x * 2
```

### With Policy

```python
from agent_airlock import Airlock, SecurityPolicy

policy = SecurityPolicy(
    allowed_tools=["*"],
    rate_limits={"*": "100/hour"},
)

@Airlock(policy=policy)
def my_tool(x: int) -> int:
    return x * 2
```

### With Dynamic Policy (V0.1.5+)

```python
from agent_airlock import Airlock, SecurityPolicy, AirlockContext

def resolve_policy(ctx: AirlockContext) -> SecurityPolicy:
    """Resolve policy based on context."""
    if ctx.workspace_id == "enterprise":
        return SecurityPolicy(allowed_tools=["*"], rate_limits={"*": "10000/hour"})
    return SecurityPolicy(allowed_tools=["*"], rate_limits={"*": "100/hour"})

@Airlock(policy=resolve_policy)
def my_tool(x: int) -> int:
    return x * 2
```

A resolver that returns `None` refuses the call. Until 0.10.24 it ran the call with no
policy at all, so a tenant the resolver did not know was allowed everything. Return
`PERMISSIVE_POLICY` to allow a call on purpose.

The resolver receives the context read from the tool's first positional argument when that
is a run wrapper: an object with a `context`, `ctx`, `request_context` or `session_context`
attribute that model JSON cannot have built, such as an agent framework's run context (the
tool's own model or dataclass with a `context` field is not one; see
[Agent Identity](../guide/policy.md#agent-identity)). When the call has none, or its
context carries no agent id, the identity, roles and workspace of a context set around the
call (`with AirlockContext(...)`) are used. For a tool with
neither, like `my_tool` here, the context is empty (`workspace_id` is `None`), so
`resolve_policy` returns the 100/hour policy.

### With Sandbox

```python
# When E2B is not installed or configured, the call is refused with a blocked
# response. sandbox_required=True also rules out the one local fallback: running the
# function here if agent_airlock.sandbox itself fails to import.
@Airlock(sandbox=True, sandbox_required=True)
def dangerous_tool(code: str) -> str:
    return eval(code)
```

### With Capability Gating (V0.4.0)

`@requires` only declares what a tool needs. `@Airlock` checks the declaration against the
`capability_policy` of the `SecurityPolicy` passed as `policy=`, or, when that has none,
the one on `AirlockConfig`. With neither set, nothing is checked.

```python
from agent_airlock import (
    Airlock, AirlockConfig, Capability, requires, READ_ONLY_CAPABILITY_POLICY,
)

config = AirlockConfig(capability_policy=READ_ONLY_CAPABILITY_POLICY)

@Airlock(config=config)
@requires(Capability.FILESYSTEM_READ)
def read_tool(path: str) -> str:  # runs: FILESYSTEM_READ is granted
    return open(path).read()

@Airlock(config=config)
@requires(Capability.FILESYSTEM_READ | Capability.NETWORK_HTTP)
def fetch_and_save(url: str, path: str) -> bool:  # blocked: NETWORK_HTTP is not granted
    data = requests.get(url).text
    open(path, "w").write(data)
    return True
```

### With Circuit Breaker (V0.4.0)

`Airlock` takes no circuit-breaker argument. `CircuitBreaker` is its own decorator: stack
it under `@Airlock`, so it sees the tool's exceptions. Airlock turns an exception into a
blocked response, so a breaker stacked above it would never count a failure. While the
circuit is open the tool body does not run, and the call returns the same blocked response
Airlock gives for any exception the tool raises.

```python
from agent_airlock import Airlock, CircuitBreaker, AGGRESSIVE_BREAKER

breaker = CircuitBreaker("external-api", AGGRESSIVE_BREAKER)  # opens after 3 failures

@Airlock()
@breaker
def external_api_call(query: str) -> dict:
    return requests.get("https://api.example.com", params={"q": query}).json()
```

### With Cost Tracking (V0.4.0)

`Airlock` takes no cost-tracker argument. `CostTracker` is standalone: record each call's
token usage with `track()`. Amounts are `Decimal`. A `BudgetConfig` limit (per call or
per session, in money or tokens) works like this:

- **Before the call.** `tracker.check_admission(estimate=None)` raises
  `BudgetExceededError` when a session limit is already reached (`total >= limit`, so a
  limit of `0` refuses the first call), when the budget was exceeded earlier, or when the
  `TokenUsage` estimate it is given would cross a limit. `track()` calls it on entry, so a
  refused call's `with` body never runs; `track("tool", estimate=...)` passes an estimate.
- **After the call.** Without an estimate, the call that crosses a limit runs, and
  `record()` keeps its record (it ran) and raises `BudgetExceededError`. The most a session
  overshoots is that one call.
- **Until `reset()`.** Once a limit was crossed, every later admission is refused, and so
  is every later `record()`.

Until 0.10.29 a limit of `0` was no limit, and the call that crossed a limit was dropped
from the total, so a later, cheaper call was admitted.

```python
from decimal import Decimal
from agent_airlock import CostTracker, BudgetConfig, TokenUsage

tracker = CostTracker(budget=BudgetConfig(max_cost_per_session=Decimal("100")))

with tracker.track("expensive_tool", estimate=TokenUsage(input_tokens=1500)) as call:
    result = call_expensive_api(query)
    call.set_tokens(input_tokens=1200, output_tokens=300)
```

The budget `@Airlock` itself enforces before a call runs is the per-model-tier one,
`SecurityPolicy(model_tier_budget=...)`. A call is tagged with its tier through
`AirlockContext` metadata (`airlock_tier`, `input_tokens`, `model_id`), never through tool
arguments. The worst case is priced at `model_id`'s row in the tracker's pricing table (a
dated snapshot, `<key>-YYYYMMDD`, at its model's row); a model the table does not list at
the table's dearest row; with no `model_id`, at the tracker's own model. See the
[Policy API](policy.md).

### With Retry Policy (V0.4.0)

`Airlock` takes no retry argument. `RetryPolicy` is its own decorator: stack it under
`@Airlock`, so it retries the tool body. Arguments are validated before the body runs, so
a call Airlock rejects is never retried. When the retries run out, `RetryExhaustedError` is
raised and Airlock returns it as a blocked response.

```python
from agent_airlock import Airlock, RetryPolicy, STANDARD_RETRY

@Airlock()
@RetryPolicy(STANDARD_RETRY)
def flaky_tool(query: str) -> dict:
    return requests.get("https://flaky-api.com", params={"q": query}).json()
```

### Async Support

```python
@Airlock()
async def async_tool(x: int) -> int:
    await asyncio.sleep(0.1)
    return x * 2
```

### Streaming Support (V0.1.5+)

`@Airlock` on a generator function masks each item the generator yields, as it would a
returned value, and runs each step under the call's network airgap and context (until
0.10.20 it did neither). Since 0.10.28 the same holds for a coroutine or a lazy iterator a
tool returns (`map`, `filter`, an iterator or async iterator class that is not a context
manager), and an Airlock refusal raised while any of these runs is written to the audit log
as a block before the consumer gets the exception. `StreamingAirlock` is not a decorator.
For a cap on the stream as a whole, decorate the generator function with
`create_streaming_wrapper`, which masks each string chunk and applies `max_output_chars`
across the chunks:

```python
from agent_airlock import create_streaming_wrapper

@create_streaming_wrapper
def stream_tool(query: str):
    for chunk in generate_chunks(query):
        yield chunk

@create_streaming_wrapper
async def async_stream_tool(query: str):
    async for chunk in generate_async_chunks(query):
        yield chunk
```

Used as a bare decorator it applies the default `AirlockConfig()`. To pass a config, call
it as `create_streaming_wrapper(stream_tool, config)`, or wrap a generator yourself with
`StreamingAirlock(config).wrap_generator(gen)` (`wrap_async_generator` for an async one).

## AirlockResponse

The shape of a blocked call's return value. The wrapper returns
`AirlockResponse.to_dict()`, a plain `dict`, not the object; keys with no value are left
out.

```python
from agent_airlock import AirlockResponse
```

### Keys

| Key | Type | Description |
|-----|------|-------------|
| `success` | `bool` | `False` for a blocked call |
| `status` | `str` | `"blocked"`, or `"completed"` for a success under `return_dict=True` |
| `error` | `str` | Error message |
| `block_reason` | `str` | Why it was blocked, e.g. `"ghost_arguments"`, `"validation_error"` |
| `fix_hints` | `list[str]` | Corrective suggestions for the LLM |
| `retryable` | `bool` | Whether a retry can pass: `false` for a kill switch, a startup hook, a spent budget, an exceeded amplification budget, a denied escalation, an indeterminate policy, a halted run, a spent run budget, an effect of unknown status and a tool the policy does not allow; `true` for a validation error, a shell or installer argument refusal, a secret or personal data in an argument and a rate limit (after `metadata.reset_seconds`). Absent when the refusal does not say |
| `metadata` | `dict` | Details, e.g. the function name and the offending arguments |
| `result` | `Any` | The tool's result (successes under `return_dict=True`) |
| `warnings` | `list[str]` | E.g. how many values were masked |

### Example

```python
from agent_airlock import Airlock, AirlockConfig, UnknownArgsMode

@Airlock(config=AirlockConfig(unknown_args=UnknownArgsMode.BLOCK))
def my_tool(x: int) -> int:
    return x * 2

result = my_tool(x="invalid", ghost=True)
# The unknown argument is caught before type validation runs:
# {
#     "success": False,
#     "status": "blocked",
#     "error": "AIRLOCK_BLOCK: Unknown arguments detected: ghost",
#     "block_reason": "ghost_arguments",
#     "fix_hints": [
#         "Remove these unknown arguments: ghost",
#         "Check the function signature for valid parameter names"
#     ],
#     "metadata": {"function": "my_tool", "ghost_arguments": ["ghost"]}
# }

result = my_tool(x="invalid")
# {
#     "success": False,
#     "status": "blocked",
#     "error": "AIRLOCK_BLOCK: Tool 'my_tool' validation failed. x: Input should be a valid integer",
#     "block_reason": "validation_error",
#     "fix_hints": ["'x' must be an integer, not str"],
#     "metadata": {"function": "my_tool", "error_count": 1, "errors": [...]}
# }
```

## Safe Types (V0.4.0)

### SafePath

```python
from agent_airlock import SafePath, SafePathStrict, SafePathInTmp

def read_file(path: SafePath) -> str:
    """Path validated against traversal attacks."""
    return open(path).read()

def write_temp(path: SafePathInTmp) -> bool:
    """Path must be under /tmp/airlock."""
    ...
```

`SafePath` refuses parent traversal, a leading `~` and any path matching
`DEFAULT_PATH_DENY_PATTERNS`: secrets (`.env`, `.ssh`, `*.pem`, `.aws`), `.git` and a few
system files. Since 0.10.30 the defaults also hold two lists you can import on their own:

- `PERSISTENCE_DENY_PATTERNS`: places that start a program again with nobody asking.
  launchd jobs (`Library/LaunchAgents`, `Library/LaunchDaemons`), the crontab spools and
  `/etc/cron.*`, systemd unit directories (system and `~/.config/systemd/user`), the Windows
  Startup folders, shell start files (`.bashrc`, `.bash_profile`, `.profile`, `.zshrc`,
  `.zprofile`, `.zshenv`, `config.fish` and the rest), `authorized_keys` wherever it is, and
  (since 0.10.31) the Python startup hooks: a `.pth` file under a `site-packages` or
  `dist-packages` directory, `sitecustomize.py` and `usercustomize.py`. Python runs an
  `import` line in a site `.pth` at every interpreter start, so a write there persists code
  (the CVE-2026-120338 step). `.pth` is scoped to site directories on purpose: a PyTorch
  checkpoint is also named `*.pth`, and a model-file write elsewhere stays allowed.
- `AGENT_CONFIG_DENY_PATTERNS`: files a coding agent or IDE reads as something to run.
  `.mcp.json`, `~/.claude.json`, `.claude/settings.json`, `.claude/settings.local.json`,
  `.cursor/mcp.json`, `.vscode/mcp.json`, `.vscode/tasks.json`, `~/.gitconfig` and
  `~/.config/git/config`, and since 0.10.41 a repository's `.git/hooks/*`, `.git/config` and
  husky's `.husky/*`, and since 1.3.5 the hook, plugin and MCP files of the other hosts
  Airlock has a door for: `.codex/hooks.json`, `.codex/config.toml`, `.cursor/hooks.json`,
  `.github/hooks/*`, `.github/copilot/settings.json`, `.github/mcp.json`,
  `~/.copilot/mcp-config.json`, `.gemini/settings.json`, `~/.gemini/extensions/*`, Droid's
  `.factory/hooks.json`, `.factory/settings.json`, `.factory/settings.local.json` and
  `.factory/mcp.json`, Augment's `.augment/settings.json` and `.augment/settings.local.json`,
  `.devin/hooks.v1.json`, `.kiro/hooks/*` and `.kiro/settings/mcp.json`, Amp's
  `.amp/settings.json` and `~/.config/amp/settings.json`, the plugin directories of Amp,
  OpenCode and Kilo Code (`.amp/plugins/*`, `.opencode/plugins/*`, `.kilo/plugin/*`,
  `.kilocode/plugin/*` and `~/.config/amp/plugins/*`, `~/.config/opencode/plugins/*`,
  `~/.config/kilo/plugin/*`), OpenCode's and Kilo Code's config files (`opencode.json`,
  `opencode.jsonc`, `kilo.json`, `kilo.jsonc` in any directory, and
  `~/.config/kilo/config.json`), Claude Code's `~/.claude/plugins/*`,
  `.junie/mcp/mcp.json`, `.warp/.mcp.json`, Cline's `cline_mcp_settings.json` in any
  directory, goose's `~/.config/goose/config.yaml` and its Windows copy under
  `AppData/Roaming/Block/goose`, and Zed's `~/.config/zed/settings.json` and
  `.zed/settings.json`; VS Code's `.vscode/settings.json` (CVE-2025-53773) and its user
  settings (`~/.config/Code/User/settings.json`, and the macOS and Windows ones below a
  home); and Airlock's own `~/.config/airlock/*` and `~/.local/state/agent-airlock/*`.
  `ShellCommandPolicy`'s `redirect_deny` default holds this list too, and since 1.3.5 it
  refuses removing one of these files as it refuses writing it.
- `CREDENTIAL_DENY_PATTERNS` (0.21.0, `agent_airlock.safe_types`): files whose content is a
  credential. Claude Code's `.claude/.credentials.json` and its `.claude.json.*` backups,
  Codex's `.codex/auth.json`, the
  Google Cloud, Azure and Kubernetes CLIs' `.config/gcloud`, `.azure` and `.kube/config`,
  `.docker/config.json`, the GitHub CLI's `.config/gh/hosts.yml`, git's
  `.git-credentials` and `.config/git/credentials`, `.netrc`, `.npmrc`, `.pypirc`, Cargo's
  and RubyGems' credentials, `.gnupg`, `/etc/gshadow`, `/etc/master.passwd`, and the `/etc/shadow-` and
  `/etc/gshadow-` backups, and since 1.3.5 `airlock serve`'s
  `~/.local/state/agent-airlock/serve.token`.
  `ShellCommandPolicy`'s `read_deny` default holds this list, with the secret-bearing
  entries of the two lists above and of `DEFAULT_PATH_DENY_PATTERNS`.

The three lists match whatever the case, since macOS and Windows file systems ignore it by
default, so `/Users/u/library/launchagents/x.plist` is refused too. The older patterns
keep their case-sensitive match. Every pattern is also checked against the path with each
component's trailing dots and spaces dropped, which is the path Windows opens:
`.ssh./id_rsa`, `.mcp.json.` and `.env ` (a trailing space) are refused, and the refusal
names the path as written. `FilesystemPolicy(deny_patterns=...)` gets the same fold.

So the default validator refuses paths 0.10.29 allowed. To check a narrower set, pass your
own list to `SafePathValidator(deny_patterns=[...])` or
`create_safe_path_type(deny_patterns=[...])`; `deny_patterns=[]` turns the pattern check
off (traversal and `~` are still refused). These lists cover a write made through a
`SafePath` argument of a tool call. Airlock does not see an extension being installed, or
what an IDE's own browser does.

### SafeURL

```python
from agent_airlock import SafeURL, SafeURLAllowHttp

def fetch_api(url: SafeURL) -> dict:
    """URL must be HTTPS."""
    return requests.get(url).json()

def fetch_legacy(url: SafeURLAllowHttp) -> dict:
    """URL can be HTTP or HTTPS."""
    return requests.get(url).json()
```

Both refuse a URL that points somewhere it should not (`file://`, a cloud metadata
endpoint, a private, loopback or link-local address, `localhost`) and, since 0.10.22, one
that carries what no URL carries raw: a character RFC 3986 requires to be percent-encoded
(a control character, a space, `"`, `<`, `>`, `\`, `^`, a backtick, `{`, `|`, `}`) or the
shell command substitution `$(`. Percent-encode it (`%20`, `%24(`) if it is meant
literally. Non-ASCII text is left alone, so internationalized URLs pass, and so is `$name`,
which real URLs use (OData's `$select`).

Since 1.2.0 the check reads the host the way a client connects to it. An address in
integer, short, octal or hex form is refused like the address it decodes to
(`https://2130706433/` is 127.0.0.1, `https://10.1/` is 10.0.0.1). The blocked names,
`extra_blocked_hosts` and `localhost` match with trailing dots dropped and after NFKC
folding, so `https://metadata.google.internal./` and `https://ｌｏｃａｌｈｏｓｔ/` are
refused. Soft hyphens and zero-width characters, which IDNA drops, are dropped too, a
percent-encoded host is read decoded, and `*.localhost` is localhost (RFC 6761).

Since 1.2.1 a numeric host with a leading-zero part is also read as decimal, as macOS's
resolver and Java's `InetAddress` read it (`https://010.0.0.1/` is 10.0.0.1 to them), and
the IPv4 address a NAT64 or SIIT address carries is checked like the address itself. The
shared address space (`100.64.0.0/10`) and multicast are refused as internal. With
`dns_rebinding_guard=True`, and in `resolve_and_pin`, a resolver answer that is empty, not a
list, or not a canonical address (`127.1`, `010.0.0.1`, an IPv4 address with a zone) is
refused, so nothing unchecked is pinned.
`allowed_hosts` still has to match the host as written. The check resolves no name unless
`dns_rebinding_guard=True`, so a public name that resolves to a private address passes;
turn the guard on, or use `SSRFEgressGuard`, when that matters.

## Capability (V0.4.0)

```python
from agent_airlock import Capability

# Available capabilities (Flag enum, can combine with |)
Capability.FILESYSTEM_READ
Capability.FILESYSTEM_WRITE
Capability.FILESYSTEM_DELETE
Capability.NETWORK_HTTP
Capability.NETWORK_HTTPS
Capability.NETWORK_ARBITRARY   # raw sockets
Capability.PROCESS_EXEC        # external processes, no shell
Capability.PROCESS_SHELL
Capability.DATA_PII
Capability.DATA_SECRETS
Capability.DATABASE_READ
Capability.DATABASE_WRITE
```

Named combinations: `FILESYSTEM_ALL` (read, write, delete), `NETWORK_ALL` (HTTP, HTTPS,
arbitrary), `DANGEROUS` (`PROCESS_SHELL | FILESYSTEM_DELETE | NETWORK_ARBITRARY`) and
`SAFE_READ` (`FILESYSTEM_READ | DATABASE_READ | NETWORK_HTTPS`).

## CircuitBreaker (V0.4.0)

```python
from agent_airlock import CircuitBreaker, CircuitState, AGGRESSIVE_BREAKER

breaker = CircuitBreaker("external-api", AGGRESSIVE_BREAKER)  # name, CircuitBreakerConfig

# Check state
breaker.state  # CircuitState.CLOSED, OPEN, or HALF_OPEN

# Get stats
stats = breaker.stats  # CircuitStats: total_failures, consecutive_failures, times_opened, ...

# Close the circuit and clear the stats
breaker.reset()
```

Used directly (`with breaker:`), an open circuit raises `CircuitBreakerError`, whose
`retry_after` is the seconds left until a trial call is allowed.

## Predefined Constants

### Policies

```python
from agent_airlock import (
    PERMISSIVE_POLICY,
    STRICT_POLICY,
    READ_ONLY_POLICY,
    BUSINESS_HOURS_POLICY,
)
```

### Capability Policies (V0.4.0)

```python
from agent_airlock import (
    PERMISSIVE_CAPABILITY_POLICY,
    STRICT_CAPABILITY_POLICY,
    READ_ONLY_CAPABILITY_POLICY,
    NO_NETWORK_CAPABILITY_POLICY,
)
```

### Circuit Breakers (V0.4.0)

`CircuitBreakerConfig` presets, passed to `CircuitBreaker(name, config)`:

```python
from agent_airlock import (
    AGGRESSIVE_BREAKER,    # opens after 3 failures, trial call after 10s
    CONSERVATIVE_BREAKER,  # opens after 10 failures, trial call after 60s
    DEFAULT_BREAKER,       # opens after 5 failures, trial call after 30s
)
```

### Retry Policies (V0.4.0)

`RetryConfig` presets, passed to `RetryPolicy(config)`:

```python
from agent_airlock import (
    NO_RETRY,          # 0 retries
    FAST_RETRY,        # 3 retries, 0.1s base delay, 1s cap
    STANDARD_RETRY,    # 3 retries, 1s base delay, 30s cap
    AGGRESSIVE_RETRY,  # 5 retries, 0.5s base delay, 60s cap
    PATIENT_RETRY,     # 10 retries, 2s base delay, 300s cap
)
```

### Unknown Args Modes (V0.4.0)

```python
from agent_airlock import (
    PRODUCTION_MODE,   # UnknownArgsMode.BLOCK
    STAGING_MODE,      # UnknownArgsMode.STRIP_AND_LOG
    DEVELOPMENT_MODE,  # UnknownArgsMode.STRIP_SILENT
)
```

## Utility Functions

### get_current_context

Get the current Airlock context (available inside tools):

```python
from agent_airlock import get_current_context

@Airlock()
def my_tool(x: int) -> int:
    ctx = get_current_context()
    print(f"Workspace: {ctx.workspace_id}")
    return x * 2
```

### observe (V0.4.0)

Context manager/decorator for observability:

```python
from agent_airlock import observe

@observe("my_operation")
def my_function():
    ...

with observe("my_operation", tool_name="my_tool") as span:
    span.set_attribute("key", "value")
    ...
```

## Type Hints

```python
from agent_airlock import Airlock
from typing import Any, TypeVar, Callable

F = TypeVar('F', bound=Callable[..., Any])

# Airlock preserves function signatures
@Airlock()
def my_tool(x: int, y: str = "default") -> dict:
    return {"x": x, "y": y}

# Type hints work correctly
result: dict = my_tool(x=5)
```
