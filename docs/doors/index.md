# Doors: Airlock in front of coding agents and gateways

`@Airlock` guards a Python function. A *door* puts the same decision in front of a tool
call Airlock does not own: a coding agent's built-in `Bash` or `Write`, an MCP tool behind
Claude Code, a call a gateway forwards. The door never runs the tool. It checks the call
as `@Airlock` would (argument contract, policy, paths, URLs, shell syntax, secrets, rate
limits, escalations) and answers allow, ask or deny.

| Door | Use it for |
| --- | --- |
| [`airlock check`](../cli/check.md) | one call, JSON on stdin, a verdict on stdout: scripts and CI |
| [`airlock serve`](serve.md) | a local service on loopback or a Unix socket, for hooks, gateways and other languages |
| [`airlock hook --host ...`](hooks.md) | Claude Code, Codex, Copilot, Cursor, Gemini CLI, [Kiro](kiro.md), [Factory Droid](droid.md), [Augment](augment.md) and [Devin](devin.md) pre-tool-use hooks, and [Amp](amp.md), [OpenCode and Kilo Code](opencode.md) through Airlock's plugins |
| [`airlock permission-prompt`](../cli/permission-prompt.md) | `claude -p --permission-prompt-tool` |

All of them share one engine (`agent_airlock.doors.DecisionEngine`) and one wire format
([decision API](decision-api.md)), and load the policy from a
[policy file](../guide/policy-file.md).
Since 1.3.10 the hooks, `airlock serve` and the gateway plug-ins set the directory a call's
relative paths are read under (the hook's working directory, serve's `X-Airlock-Cwd`
header, else none, which refuses them) around `DecisionEngine.check`, so a subclass that
overrides `check` and calls the base class's `check` reads under it unchanged.

## Quick start: Claude Code

```console
$ pip install agent-airlock
$ cat > ~/.config/airlock/policy.toml <<'TOML'
schema_version = 1
allowed_tools = ["*"]
denied_tools = ["mcp__untrusted__*"]
escalate_tools = { WebFetch = "network reads need a person" }
rate_limits = { Bash = "120/minute" }
TOML
$ chmod 600 ~/.config/airlock/policy.toml
$ airlock serve --policy ~/.config/airlock/policy.toml &
airlock serve: listening on 127.0.0.1:8765 (token file: ~/.local/state/agent-airlock/serve.token)
$ claude plugin marketplace add sattyamjjain/agent-airlock
$ claude plugin install agent-airlock@agent-airlock
```

Set the plugin's `serve_url` option to `http://127.0.0.1:8765` and every tool call Claude
Code makes is checked before it runs. Without a serve URL the hook decides in its own
process under `AIRLOCK_POLICY_FILE`, which costs about a quarter of a second per call and
cannot apply a setting that counts across calls (see [hooks](hooks.md#latency)).

## What a door cannot do

A door sees the call the host shows it, nothing else. It does not see a hosted tool the
host runs itself (Codex web search, Amp's `code_exec`), a call the host's hook event does
not cover (Amp's MCP servers), or the tool's own behaviour once it runs. Agents with no
hook at all (Cline, Zed, Goose, Junie, Warp) are covered only where their MCP servers run
behind [`airlock run`](mcp-run.md). [Hooks](hooks.md#what-each-host-can-and-cannot-do)
lists each host's gaps; the [limits page](../security/limits.md) lists the problems no
door solves.

A door checks a call through a proxy built from the tool's JSON Schema, so it applies no
gate keyed to the tool's own Python function: every door refuses a policy that sets
`data_flow_policy` (`@source` / `@sink`), and runs one that sets `capability_policy`
(`@requires`) without it, saying so once ([Sources and sinks](../guide/data-flow.md#in-a-door-and-in-an-adapter)).
