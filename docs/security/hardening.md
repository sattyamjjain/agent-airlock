# Hardening guide

What to turn on, in roughly the order it pays off. Each item names the setting and links
the page that explains it. Start in [shadow mode](../guide/shadow-mode.md) if you are
adding Airlock to agents that already run, and switch to enforcing once the shadow
refusals are the ones you want.

## The policy

- **Deny by default.** `SecurityPolicy(allowed_tools=[...])` names the tools a deployment
  needs and refuses the rest; since 0.20.0 an empty allowlist denies every tool
  (`default_deny=True` is the default), so leave `default_deny=False` unset. `STRICT_POLICY`
  is a starting point that also requires an agent identity and a global rate limit; narrow
  its `["*"]` allowlist with `STRICT_POLICY.narrow(allowed_tools=[...])`.
- **Require an identity.** `require_agent_id=True`, with `allowed_roles` where roles
  differ, so a call with no caller is refused ([policy engine](../guide/policy.md)).
- **Escalate what is irreversible.** `escalate_tools` and an `approver` for deletes,
  payments, sends and deploys; approvals bind to the argument digest
  ([bound approvals](../guide/bound-approvals.md)).
- **Rate-limit per agent.** `rate_limits` with `rate_limit_scope="agent"` so one agent
  cannot spend another's budget.
- **Freeze it.** `policy.freeze()` records a digest; `verify_frozen()` refuses a policy
  changed afterwards. Keep a [policy file](../guide/policy-file.md) under review, mode
  0600 (the loader refuses a group- or world-writable file), and check it in CI with
  `airlock policy check`.

## What arguments may reach

- **Filesystem.** `AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[...]))`
  limits paths to the roots; symlinks are refused unless `allow_symlinks=True`; add
  `deny_patterns` for secrets in the roots (`.env`, `*.pem`). Give path arguments the
  `path` [role](../guide/argument-roles.md) and prose the `free_text` role.
- **Network.** `AirlockConfig(endpoint_policies={"fetch": EndpointPolicy(allowed_endpoints=[...])})`,
  one per tool that takes a URL, refuses private and metadata addresses by default and
  resolves host names before it allows them;
  `network_policy=NetworkPolicy(allow_egress=False)` or an `allowed_hosts` list contains
  what the tool itself connects to.
- **Shell.** `tool_arg_sink_guard` on arguments that reach a shell
  ([shell and installer arguments](../guide/shell-and-installer-arguments.md)) and a
  `shell_command_policy` for tools that run commands ([shell commands](../guide/shell-commands.md)).
- **Secrets.** `argument_secret_guard` in `block` or `mask` mode
  ([secrets in arguments](../guide/argument-secrets.md)); output sanitization is on by
  default, and `known_secrets` / `known_secret_env` add the values you already hold.

## Running tools

- **Sandbox.** `@Airlock(sandbox=True, sandbox_required=True)` runs the tool in an E2B
  micro-VM and refuses the call when the sandbox is unavailable, rather than running it
  locally ([sandbox](../guide/sandbox.md)).
- **Runs.** A `RunGuard` halts a run on a refusal you name and catches loops; an
  amplification budget caps how many calls one run makes
  ([halting a run](../guide/run-guard.md)).
- **Side effects.** `effect_guard` makes an irreversible tool at-most-once per tool call id
  ([at-most-once dispatch](../guide/effect-guard.md)).

## MCP and coding agents

- **Pin tool definitions.** `create_secure_mcp_server(pin_guard=...)` refuses a server
  whose tools changed after you approved them ([tool-definition pins](../guide/tool-definition-pins.md)).
- **Coding agents.** Run [`airlock serve`](../doors/serve.md) and install the hook in every
  agent with [managed settings](../doors/managed-settings.md), with the host's fail-closed
  setting on; the serve token file is yours with mode 0600.

## Evidence

- **Keep the audit log** (on by default) and ship it off the machine
  ([shipping to a SIEM](../observability/collector-recipes.md)); turn on the hash-chained
  [decision log](../guide/decision-record.md) where you need records written before a tool
  can run. Airlock creates both files owner-only (0600), as it does its SQLite stores and
  the reports its commands write with `--output`, and leaves the mode of a file that already
  exists as it is ([file modes](../guide/results-alerts-retention.md#file-modes)).
- **Trace it.** `AirlockConfig(telemetry="otel")` for a span per call
  ([telemetry](../observability/telemetry.md)).
- **Keep a kill switch ready.** A signed broadcast freezes every guarded call in the fleet
  ([kill switch](../cli/kill-switch.md)).

None of this stops prompt injection or misuse inside the policy: see
[limits](limits.md).
