# Goose

Goose documents no hook that runs a command before a tool call. Its controls are the
`GOOSE_MODE` setting (`auto`, the default, `approve` or `smart_approve`) and per-tool
permission levels set through `goose configure`
([configuration file](https://goose-docs.ai/docs/guides/config-files)). Airlock guards
Goose's stdio extensions: start each through [`airlock run`](mcp-run.md). Read on 8
December 2026.

## Install

In `~/.config/goose/config.yaml` (`%APPDATA%\Block\goose\config\config.yaml` on Windows),
the extension's `cmd` becomes `airlock` and its command line moves into `args`:

```yaml
extensions:
  filesystem:
    type: stdio
    name: filesystem
    enabled: true
    cmd: airlock
    args: ["run", "--policy", "/etc/airlock/policy.toml", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
    env_keys: []
    envs: {}
    timeout: 300
```

## What this does not cover

An extension Goose does not start as a stdio command (a built-in or a remote one) never
passes through `airlock run`; for those, Goose's own `GOOSE_MODE` and permission levels
are what applies.
