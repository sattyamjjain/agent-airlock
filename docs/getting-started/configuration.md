# Configuration

Agent Airlock provides flexible configuration through multiple sources.

## Configuration Priority

Configuration values are loaded in this order (highest priority first):

1. **Environment variables**: only the few listed [below](#environment-variables).
   `E2B_API_KEY` is the exception: it is used only when no key was given in code or TOML.
2. **Constructor arguments** (`AirlockConfig(...)`), or the values
   `AirlockConfig.from_toml()` reads from a **configuration file** (`airlock.toml`)
3. **Default values**

`@Airlock()` with no `config` uses `DEFAULT_CONFIG`, an `AirlockConfig()` built when
`agent_airlock` is imported, so environment variables meant for it must be set before
the import.

## AirlockConfig Options

The values shown are the defaults.

```python
from agent_airlock import AirlockConfig, UnknownArgsMode

config = AirlockConfig(
    # Validation (replaced strict_mode, which 1.0.0 removed)
    unknown_args=UnknownArgsMode.STRIP_AND_LOG,  # BLOCK / STRIP_AND_LOG / STRIP_SILENT

    # Output Sanitization
    sanitize_output=True,     # Enable output sanitization
    mask_pii=True,            # Mask PII (email, phone, SSN, credit card, IP address)
    pii_locales=[],           # ["in"] also masks Aadhaar, PAN, UPI, IFSC, etc.
    mask_secrets=True,        # Mask secrets (API keys, passwords, etc.)
    max_output_chars=20000,   # Truncate string results past this (0 = no limit)

    # E2B Sandbox
    e2b_api_key=None,         # E2B API key (prefer the E2B_API_KEY env var)
    sandbox_timeout=60,       # Sandbox execution timeout in seconds

    # Filesystem
    filesystem_policy=None,   # FilesystemPolicy for path validation

    # Network
    network_policy=None,      # NetworkPolicy for egress control

    # Honeypot
    honeypot_config=None,     # HoneypotConfig for deception

    # Capability gating
    capability_policy=None,   # CapabilityPolicy that @requires is checked against

    # Call-time checks (V0.10.27)
    expected_token_audience=None,  # this server's resource URI; checks each call's token aud
    token_audience_mode="warn",    # off / warn / deny, once an audience is set
    startup_hook_check="warn",     # off / warn / deny: .pth import lines, *customize modules
    startup_hook_allowlist={},     # {file name: sha256} of the startup hooks you know
    startup_hook_import_owners={}, # {module: distribution}: accept a fork, "" stops a check

    # Error Hooks
    on_validation_error=None, # Callback for validation errors
    on_blocked=None,          # Callback for blocked calls
    on_rate_limit=None,       # Callback for rate limit events
)
```

## Unknown Arguments Mode

The `UnknownArgsMode` enum provides explicit control over ghost argument handling:

```python
from agent_airlock import UnknownArgsMode, get_recommended_mode

# Explicit modes
UnknownArgsMode.BLOCK         # Reject calls with unknown args (production)
UnknownArgsMode.STRIP_AND_LOG # Strip and log warnings (staging; the default)
UnknownArgsMode.STRIP_SILENT  # Silently strip (development)

# Predefined mode constants
from agent_airlock import PRODUCTION_MODE, STAGING_MODE, DEVELOPMENT_MODE

# Recommended mode for an environment name you pass in
mode = get_recommended_mode("production")  # BLOCK
# "staging" and "development" give STRIP_AND_LOG; an unrecognised name gives BLOCK
```

## Environment Variables

Only these variables are read. Everything else (sanitization, output limits, sandbox
timeout, filesystem and network policy) is set in code or in `airlock.toml`.

```bash
# Unknown Args Mode; overrides the constructor and the TOML file
export AIRLOCK_UNKNOWN_ARGS=block  # or strip_and_log, strip_silent

# E2B Sandbox; used when no e2b_api_key is set in code or TOML
export E2B_API_KEY=your-key-here

# Audit log file; used when no audit_log_path is set in code or TOML
export AIRLOCK_AUDIT_LOG_PATH=/var/log/agent-airlock/audit.jsonl
```

1.0.0 removed `AIRLOCK_STRICT_MODE` and `AIRLOCK_MAX_OUTPUT_TOKENS`. `AIRLOCK_STRICT_MODE`
still set makes building an `AirlockConfig` raise `ValueError`: unset it, and use
`AIRLOCK_UNKNOWN_ARGS=block` where it was `true`. `AIRLOCK_MAX_OUTPUT_TOKENS`, which never
changed anything, is ignored with a warning.

## Configuration File

Nothing reads `airlock.toml` on its own. Create one in your project root and load it:

```python
from agent_airlock import Airlock, AirlockConfig

config = AirlockConfig.from_toml("airlock.toml")  # from_toml_if_exists() falls back to defaults

@Airlock(config=config)
def my_tool(x: int) -> int:
    return x * 2
```

Keys go under `[airlock]`. Since 0.12.1 an unknown key, in `[airlock]` or a nested table,
raises `ValueError` naming it, as do a value of the wrong type, an unknown capability
name and an unknown `unknown_args` mode; until then they were logged and ignored, so a
typo such as `allow_egres = false` left the setting at its default. Rate limits are not a TOML
setting: they belong to `SecurityPolicy(rate_limits=...)`.

```toml
[airlock]
unknown_args = "block"
sanitize_output = true
mask_pii = true
mask_secrets = true
max_output_chars = 10000
sandbox_timeout = 30

# V0.10.27 call-time checks; a mode that is not off / warn / deny raises
expected_token_audience = "https://mcp.example.test"
token_audience_mode = "deny"
startup_hook_check = "warn"

# V0.3.0 Filesystem
[airlock.filesystem]
allowed_roots = ["/app/data", "/tmp"]
deny_patterns = ["*.env", "**/.git/**"]
allow_symlinks = false
bind_resolved_paths = false  # true: the tool gets the absolute path that was checked

# V0.3.0 Network: only api.company.com, on port 443. allow_egress = false would refuse
# every connection and lookup, and the allowlists would then do nothing
[airlock.network]
allow_egress = true
allowed_hosts = ["api.company.com"]
allowed_ports = [443]
block_private_ips = true      # refuse loopback, private, link-local and metadata at connect

# Per-tool URL rules (step 5), keyed by tool name
[airlock.endpoints.fetch]
allowed_endpoints = ["api.company.com"]
resolve_hostnames = true          # default: resolve an admitted name, refuse internal answers
deny_on_resolution_failure = true # default: refuse a name that does not resolve
# Optional path scope: only these scheme://host[:port]/path/ prefixes (default: no scope)
allowed_url_prefixes = ["https://api.company.com/v1/tools/"]
# Schemes a URL may use; the default (absent) is http, https, ws and wss (V0.10.41)
allowed_schemes = ["https"]

# V0.3.0 Honeypot
[airlock.honeypot]
strategy = "honeypot"
fake_delay_ms = 100

# V0.10.27 startup hooks you know, by file name
[airlock.startup_hook_allowlist]
"distutils-precedence.pth" = "<the file's sha256, 64 hex characters>"

# 1.1.0 who may install anthropic, openai, mcp and agent_airlock ("" stops the check)
[airlock.startup_hook_import_owners]
anthropic = "anthropic"
```

The token-audience and startup-hook keys are described in
[Token audience and startup hooks](../guide/token-audience-and-startup-hooks.md).

## Filesystem Paths

`FilesystemPolicy` decides which paths a call may name; it does not open them. Its check
runs before the tool, against the path as it resolves then, so it is not atomic: a
directory swapped for a symlink after the check is followed by the tool's own `open()`.
Open through `open_contained_file` (or `open_contained`, for a raw descriptor) to have the
open walk the checked path from the allowed root without following a symlink, and set
`bind_resolved_paths=True` to hand the tool the absolute path that was checked. What each
covers, and the platforms the atomic open needs, are in
[Core Concepts](../guide/concepts.md#filesystem-paths-and-the-open-that-follows).

```python
from pathlib import Path

from agent_airlock import Airlock, AirlockConfig, FilesystemPolicy, open_contained_file

policy = FilesystemPolicy(allowed_roots=[Path("/srv/app/data")], bind_resolved_paths=True)


@Airlock(config=AirlockConfig(filesystem_policy=policy))
def write_report(path: str, text: str) -> str:
    with open_contained_file(path, policy, "w") as handle:
        handle.write(text)
    return path
```

## Per-Tool Configuration

Override configuration for specific tools:

```python
from agent_airlock import Airlock, AirlockConfig, UnknownArgsMode

# Global config (permissive for development)
default_config = AirlockConfig(unknown_args=UnknownArgsMode.STRIP_SILENT)

# Strict config for sensitive operations
strict_config = AirlockConfig(
    unknown_args=UnknownArgsMode.BLOCK,
    mask_pii=True,
)

@Airlock(config=default_config)
def search_users(query: str) -> list:
    return [...]

@Airlock(config=strict_config)
def delete_user(user_id: int) -> dict:
    return [...]
```

## Endpoint Policies and Private Addresses

`AirlockConfig(endpoint_policies={tool_name: EndpointPolicy(...)})` checks every URL a tool's
arguments carry before the tool runs (step 5). Since 0.10.29 it reads the address a host
stands for, not the literal string: decimal (`http://2130706433/`), hex
(`http://0x7f000001/`), octal (`http://0251.0376.0251.0376/`), short (`http://127.1/`) and
IPv4-mapped IPv6 forms are refused like the addresses they decode to. A hostname that passes
the blocked patterns and `allowed_endpoints` is then resolved, and refused when any address it
resolves to is private, loopback, link-local or a cloud metadata address
(`http://169.254.169.254.nip.io/` included), or when it does not resolve. Only names the
policy would admit are looked up, so a name it refuses is never sent to DNS.

Since 1.2.1 a numeric host with a leading-zero part is also read as decimal, as macOS's
resolver and Java's `InetAddress` read it (`http://010.0.0.1/` is 10.0.0.1 to them and
8.0.0.1 to `inet_aton`), and the IPv4 address a NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`)
or SIIT (`::ffff:0:a.b.c.d`) address carries is checked like the address itself. A resolved
answer is read only as a canonical address: an answer like `010.0.0.1`, one with trailing
text, or an IPv4 address with a zone is refused whatever `deny_on_resolution_failure` says.
`NetworkPolicy(block_private_ips=True)` reads a connect target the same way, while
`allowed_private_ips` still matches only the addresses its entries name, so listing a NAT64
address does not exempt the IPv4 address it carries.

Since 0.10.41 it refuses a URL whose scheme is not `http`, `https`, `ws` or `wss`
(`scheme_not_allowed`) before any host check: `gopher://api.example.com:70/` reaches
whatever listens on that port, however trusted the host is
([CVE-2026-75519](https://www.cve.org/CVERecord?id=CVE-2026-75519)'s class).
`allowed_schemes=["https", "sftp"]` replaces the set, so name every scheme the tool needs.

Since 1.2.0 `blocked_patterns` and the metadata names also match the host after NFKC
folding, with `。`, `．` and `｡` read as dots: `https://ｅｖｉｌ.example.com/` meets an
`evil.example.com` pattern. ARTEX's CVE-2026-151921 is this class. The localhost check reads
the same spellings and `*.localhost`, and the private check a fullwidth or percent-encoded
address.

That lookup adds the resolver's latency to each call with a hostname URL. An allowlisted
name that resolves to an internal service needs `allow_private_ips=True`, and a test that
allowlists a made-up name needs `resolver=` (a function from a hostname to its addresses) or
`resolve_hostnames=False`. The escape hatch is for private ranges, not a rebind to metadata:
an `allowed_endpoints` host (and, for `SSRFEgressGuard`, an `allow_internal_hosts` host) that
resolves to a cloud metadata address is refused unless `allow_metadata_urls=True` (for
`SSRFEgressGuard`, unless that address is in `allow_internal_hosts` too). Task and pod
credential addresses count as metadata.

`allowed_url_prefixes` scopes the allowlist to a path, not just a host (CVE-2026-120492): an
operator who wants only `https://api.example.com/v1/tools/` lists that, and a URL is refused
unless one entry matches on scheme, host and port and the URL's path, with its dot segments
and servlet path parameters resolved, stays under the entry's path at a segment boundary. So
`/v1/tools/..;/admin` and `/v1/tools/%2e%2e;x/admin`, which a servlet container collapses to
`/v1/admin`, are refused, and a path carrying `%2f`, `%5c`, a backslash, `%00` or a raw control character is refused
outright. An empty list (the default) keeps host-only behaviour. The host, blocked-pattern,
private and metadata checks all run before the path check.

`NetworkPolicy(block_private_ips=True)` refuses the same internal addresses inside the network
airgap, at every connect and datagram the tool makes during the call. `allowed_hosts` does not
exempt an address from it; `allowed_private_ips` does (a local egress proxy, a sidecar).

```python
from agent_airlock import Airlock, AirlockConfig, EndpointPolicy, NetworkPolicy

config = AirlockConfig(
    endpoint_policies={
        "fetch": EndpointPolicy(
            allowed_endpoints=["api.example.com"],
            allowed_url_prefixes=["https://api.example.com/v1/tools/"],
        )
    },
    network_policy=NetworkPolicy(block_private_ips=True, allowed_private_ips=["127.0.0.1"]),
)


@Airlock(config=config)
def fetch(url: str) -> str:
    return url
```

### `SSRFEgressGuard`: schemes and the addresses it checked

`SSRFEgressGuard` makes the same address checks as a standalone guard (`check_url(url)`,
`check(args)`, or the `ssrf_egress_guard_defaults()` preset), for a tool that fetches on
its own. Since 0.10.41:

- It refuses a URL whose scheme is not `http`, `https`, `ws` or `wss` (`deny_scheme`),
  before any lookup and before `allow_internal_hosts`. `gopher://`, `dict://`, `ldap://`,
  `ftp://` and `tftp://` name a host the way a web URL does and reach a service the address
  check knows nothing about: anymd's `read_pdf` checked neither
  ([CVE-2026-75519](https://www.cve.org/CVERecord?id=CVE-2026-75519)).
  `allow_schemes=("https", "ftp")` replaces the set, and the address checks still apply to
  what it admits. A scheme with no host (`file:///`, `netdoc:`, `jar:`) stays
  `deny_no_host`, and a bare host or `//host` has no scheme to judge. `check(args)` checks
  any argument that starts `scheme://`, where until 0.10.41 it read six schemes.
- An allowed decision lists the addresses it checked in `checked_ips`. The guard resolves a
  name when it checks it, and your HTTP client resolves it again when it connects: a name
  whose record changes in between (DNS rebinding) passes the check and reaches the new
  address. Since 0.17.0, wrap the fetch in `pinned_resolution(decision)`
  (`agent_airlock.pinned_dns`): inside it, a lookup of that host returns only
  `checked_ips`, and the URL's host is kept for TLS. It covers clients that resolve through
  `socket.getaddrinfo` (the standard library, `httpx`, `requests`) and asyncio's
  `loop.getaddrinfo` (asyncio streams, `aiohttp`'s default threaded resolver,
  `httpx.AsyncClient` on asyncio); for one with its own DNS stack (`aiohttp` with `aiodns`,
  a proxy), give it `checked_ips` yourself. Inside an Airlock network airgap the pin sits
  beneath the airgap, so the airgap checks the pinned answer, and closing the airgap leaves
  the pin in place. `checked_ips` is empty when nothing was checked
  (`deny_on_resolution_failure=False` admitting a name that did not resolve) and on an allow
  from `check(args)`, so call `check_url` on the URL you fetch. A name that resolves to no
  address is `deny_unresolvable`; until 0.10.41 it was allowed.
- Since 1.4.0 `@Airlock` pins for you when the guard is bound to the policy
  (`SecurityPolicy(guards=(GuardBinding(SSRFEgressGuard(...)),))`): the allow from
  `check(args)` lists each checked host's addresses in `pins`, and the tool runs with its
  lookups of those hosts held to them. A lookup is matched by every spelling the name folds
  to, so the `xn--` name a UTS #46 client asks for (pydantic's `HttpUrl`, `yarl`) is held
  too. `socket.gethostbyname` and `gethostbyname_ex` answer from the pin, and a socket
  `connect`, `connect_ex`, `sendto` or `sendmsg` given a pinned name gets a pinned address
  of its family. Deferred results (a generator, a stream) run inside the same pin.
- A host the guard admitted without checking an address (`deny_on_resolution_failure=False`,
  an `allow_internal_hosts` name that did not resolve, a bare value read only by its shape
  that did not resolve) is pinned to nothing: the tool's lookup of it fails. One guard that
  read a round-robin name twice keeps every address it checked; two bound guards that
  checked one name keep only the addresses both saw, and so does a guarded tool called from
  inside another; a name left with none fails its lookup. A shadow binding, or a policy in
  shadow mode, pins nothing.
- What the pin does not reach: a sandboxed tool (it resolves elsewhere); a thread the tool
  starts itself, `loop.run_in_executor` with a plain function, a subprocess; uvloop and
  clients with their own DNS stack (`aiodns`, a proxy); a connection a pool opened before the
  call. Nor does it reach a tool Airlock decides on but does not run: the doors (`airlock
  serve`, `check`, the hooks, `airlock run`) and the adapters built on `DecisionEngine` (LiteLLM, Strands,
  Agent Framework, Haystack, Semantic Kernel, Agno, LlamaIndex, DSPy) answer before the host
  makes the call, so the host resolves the name again. Those are the airgap's limits too.

### What the call-path checks cannot see

- Step 5 reads the URLs in the tool's arguments, once, before the tool runs. A redirect the
  tool follows, a page that navigates or loads another URL, and a name the tool resolves
  again later (DNS rebinding) are not arguments, so step 5 never sees them. A bound
  `SSRFEgressGuard` pins the names it checked (above).
- The airgap sees them only with `block_private_ips` on, and only for the connects and
  datagrams the call's own context makes: the tool's code, the asyncio tasks it creates and
  `asyncio.to_thread`. A thread the tool starts itself, a subprocess (a headless browser, a
  `curl`), a socket made from `_socket` directly, an event loop that does its own socket I/O
  (uvloop) and other processes are outside it (see
  [The Network Airgap](../guide/concepts.md#the-network-airgap)).
- A name passed straight to `socket.connect` is resolved by the airgap and then again by the
  connect itself, so a record that changes between the two lookups is not seen. Clients that
  look up first and connect to the address (`socket.create_connection`, `urllib`, `requests`,
  `httpx`) are not exposed to that.
- The checks read an argument the host builds through its own methods. The argument walk
  behind steps 2.7, 2.75, 2.76, 3 and 5 iterates a `list` or `dict` subclass with its own
  `__iter__` and `items()`, and step 5 and a bound `SSRFEgressGuard` read a `bytes` subclass
  through its `__bytes__`, so one whose methods leave out or replace a value is read as it
  says. A model cannot build one (tool arguments arrive as JSON: plain `str`, `list`,
  `dict`); pass plain types from host code.

## Capability Gating

Configure fine-grained permissions per tool. `@requires` declares what a tool needs;
`@Airlock` checks that against a capability policy, taken from the `SecurityPolicy`
passed as `policy=` or, when that has none, from `AirlockConfig(capability_policy=...)`.
With no capability policy set, `@requires` is not enforced.

```python
from agent_airlock import (
    Airlock, AirlockConfig, Capability, requires,
    STRICT_CAPABILITY_POLICY, READ_ONLY_CAPABILITY_POLICY,
)

# Using predefined policies
config = AirlockConfig(capability_policy=READ_ONLY_CAPABILITY_POLICY)

# Using decorator
@Airlock(config=config)
@requires(Capability.FILESYSTEM_READ)
def read_file(path: str) -> str: ...  # allowed: FILESYSTEM_READ is granted

@Airlock(config=config)
@requires(Capability.FILESYSTEM_READ | Capability.NETWORK_HTTP)
def fetch_and_save(url: str, path: str) -> bool: ...  # blocked: NETWORK_HTTP is not granted
```

## Safe Types

Use built-in safe types for automatic validation:

```python
from agent_airlock import SafePath, SafePathStrict, SafeURL, SafeURLAllowHttp

# Path types
def read_file(path: SafePath) -> str:
    """Validates against traversal attacks."""
    ...

def write_config(path: SafePathStrict) -> bool:
    """Same checks, and also rejects absolute paths."""
    ...

# URL types
def fetch_api(url: SafeURL) -> dict:
    """Validates HTTPS only."""
    ...

def fetch_legacy(url: SafeURLAllowHttp) -> dict:
    """Allows both HTTP and HTTPS."""
    ...
```

## Circuit Breaker

Configure fault tolerance for external dependencies. `Airlock` takes no circuit-breaker
argument: `CircuitBreaker(name, config)` is its own decorator. Stack it under `@Airlock`
so it sees the tool's exceptions; Airlock turns an exception into a blocked response, so a
breaker stacked above it never counts a failure.

```python
from agent_airlock import (
    Airlock, CircuitBreaker, CircuitBreakerConfig,
    AGGRESSIVE_BREAKER, CONSERVATIVE_BREAKER,
)

# Predefined configs
breaker = CircuitBreaker("external-api", AGGRESSIVE_BREAKER)  # Opens after 3 failures

@Airlock()
@breaker
def risky_external_call(query: str) -> dict: ...

# Custom config
breaker = CircuitBreaker("payments-api", CircuitBreakerConfig(
    failure_threshold=5,      # Open after 5 consecutive failures
    timeout=30.0,             # Allow a trial call after 30s
    success_threshold=2,      # Close again after 2 successes
))
```

## Cost Tracking

Monitor and limit API spending. `Airlock` takes no cost-tracker argument: a `CostTracker`
records the token usage you report to it. Amounts are `Decimal`, and a limit of `0` is a
limit (nothing may be spent). A limit blocks a call before it runs when the limit is
already reached, or when you pass a cost estimate that would cross it
(`track("tool", estimate=TokenUsage(...))`, or `check_admission(estimate)`). Otherwise the
call that crosses runs and is recorded, `BudgetExceededError` is raised, and every later
call is refused until `reset()`: the most a session overshoots is one call.

```python
from decimal import Decimal
from agent_airlock import CostTracker, BudgetConfig, BudgetExceededError

tracker = CostTracker(budget=BudgetConfig(
    max_cost_per_session=Decimal("100"),  # Fail if exceeded
    warn_at_percentage=80.0,              # Log a budget_warning from 80%
))
tracker.add_callback(my_alert)            # Called with every CostRecord

with tracker.track("expensive_tool") as call:
    result = call_expensive_api(query)
    call.set_tokens(input_tokens=1200, output_tokens=300)
```

The budget `@Airlock` itself checks before a call runs is the per-model-tier one,
`SecurityPolicy(model_tier_budget=...)`, with each call tagged through `AirlockContext`
metadata rather than its arguments. See the [Policy API](../api/policy.md).

## Retry Policies

Configure automatic retry with backoff. `Airlock` takes no retry argument: `RetryPolicy`
is its own decorator. Stack it under `@Airlock`, so it retries the tool body and never a
call Airlock has already rejected.

```python
from agent_airlock import (
    Airlock, RetryPolicy, RetryConfig,
    FAST_RETRY, STANDARD_RETRY, PATIENT_RETRY,
)

# Predefined configs
@Airlock()
@RetryPolicy(STANDARD_RETRY)  # 3 retries, 1s base delay
def flaky_api_call(query: str) -> dict: ...

# Custom policy
policy = RetryPolicy(RetryConfig(
    max_retries=3,            # Retries after the first attempt
    base_delay=0.1,
    max_delay=5.0,
    exponential_base=2.0,
    jitter=True,
    retryable_exceptions=(ConnectionError, TimeoutError),
))
```

When the retries run out, `RetryExhaustedError` is raised.

## Masking Strategies

`@Airlock` masks each detected value with that type's default strategy: `FULL` for SSN,
password, private key and connection string, `TYPE_ONLY` for IFSC, `PARTIAL` for the rest.
`AirlockConfig` has no strategy setting. To choose one, run the standalone sanitizer with
a `mask_config` mapping; a type left out of the mapping is masked `FULL`:

```python
from agent_airlock import MaskingStrategy, SensitiveDataType, sanitize_output

result = sanitize_output(
    "john@example.com",
    mask_config={SensitiveDataType.EMAIL: MaskingStrategy.PARTIAL},  # Show partial data
)
```

Available strategies:

| Strategy | Example | Result |
|----------|---------|--------|
| `FULL` | `john@example.com` | `[REDACTED]` |
| `PARTIAL` | `john@example.com` | `j***@example.com` |
| `TYPE_ONLY` | `john@example.com` | `[EMAIL]` |
| `HASH` | `john@example.com` | `[HMAC:3f9a8c2e1b7d4065]` (keyed per request) |

## Sensitive Data Types

`AirlockConfig` selects types by group only: `mask_pii`, `mask_secrets` and `pii_locales`.
To mask specific types, call the standalone `mask_sensitive_data`, or use
`WorkspacePIIConfig(enabled_types=...)` (see [Workspace Configuration](#workspace-configuration)):

```python
from agent_airlock import SensitiveDataType, mask_sensitive_data

masked, detections = mask_sensitive_data(
    "john@example.com, SSN 123-45-6789",
    types=[SensitiveDataType.SSN, SensitiveDataType.CREDIT_CARD],
)
# masked == "john@example.com, SSN [REDACTED]"
```

Available types:

**Standard** (`mask_pii=True`):
- `EMAIL` - Email addresses
- `PHONE` - Phone numbers
- `SSN` - Social Security Numbers
- `CREDIT_CARD` - Credit card numbers
- `IP_ADDRESS` - IP addresses

**Secrets** (`mask_secrets=True`):
- `API_KEY` - API keys (OpenAI, Anthropic, Google, GitHub, Slack formats)
- `AWS_KEY` - AWS access keys
- `PASSWORD` - Values after a secret's label (`password=`, `"api_key": "..."`)
- `JWT` - JSON Web Tokens
- `BEARER_TOKEN` - The token after `Bearer` when it is not a JWT (since 0.10.36)
- `CONNECTION_STRING` - Database connection strings
- `PRIVATE_KEY` - Private key markers

**India-Specific** (`mask_pii=True` with `pii_locales=["in"]`):
- `AADHAAR` - 12-digit Aadhaar numbers (with Verhoeff validation)
- `PAN` - Permanent Account Number
- `UPI_ID` - UPI identifiers
- `IFSC` - Bank IFSC codes
- `PERSONAL_NAME_DEVANAGARI` - Names in Devanagari script
- `INDIA_MOBILE` - Mobile numbers with a `+91`, `91` or `0` prefix, written as one run or in 5-5 groups

## OpenTelemetry Observability

Configure enterprise-grade monitoring:

```python
from agent_airlock import configure_observability, OpenTelemetryProvider

configure_observability(OpenTelemetryProvider(
    service_name="my-agent-service",
    endpoint="http://otel-collector:4317",  # Optional
))

# Use observe() context manager
from agent_airlock import observe

with observe("my_operation", tool_name="my_tool") as span:
    span.set_attribute("key", "value")
    result = do_work()
```

## Workspace Configuration

For multi-tenant applications:

```python
from agent_airlock import WorkspacePIIConfig, sanitize_with_workspace_config

config = WorkspacePIIConfig(
    workspace_id="enterprise-acme",
    allow_email_domains=["acme.com"],  # Don't mask internal emails
    mask_email_domains=["competitor.com"],  # Mask only these; other emails stay
    custom_patterns={
        "employee_id": r"EMP-\d{6}",
    },
)

result = sanitize_with_workspace_config(content, config)  # masked text: result.content
```

## Error Hooks

Register callbacks for monitoring:

```python
from agent_airlock import AirlockConfig
from pydantic import ValidationError

def log_validation_error(tool_name: str, error: ValidationError):
    print(f"Validation failed for {tool_name}: {error}")

def log_blocked(tool_name: str, reason: str, context: dict):
    print(f"Blocked {tool_name}: {reason}")

def log_rate_limit(tool_name: str, retry_after: int):
    print(f"Rate limited {tool_name}, retry in {retry_after}s")

config = AirlockConfig(
    on_validation_error=log_validation_error,
    on_blocked=log_blocked,
    on_rate_limit=log_rate_limit,
)
```
