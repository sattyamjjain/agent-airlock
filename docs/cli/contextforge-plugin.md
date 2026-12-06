# `airlock contextforge-plugin`: Airlock as a ContextForge plugin

`airlock contextforge-plugin` is an IBM ContextForge external plugin. ContextForge starts it
over stdio and calls it before each tool call it forwards (`tool_pre_invoke`); it decides
the call under a policy file, reloaded when it changes. What it reads and answers:
[doors: gateways](../doors/gateways.md#ibm-contextforge). Needs the `[mcp]` extra.

```yaml
# ContextForge plugins/config.yaml
plugins:
  - name: "AirlockPolicy"
    kind: "external"
    hooks: ["tool_pre_invoke"]
    mode: "sequential"
    on_error: "fail"
    mcp:
      proto: STDIO
      cmd: ["airlock", "contextforge-plugin", "--policy", "/etc/airlock/policy.toml"]
```

## Options

| Option | |
| --- | --- |
| `--policy FILE` | the policy file (TOML or JSON); default `$AIRLOCK_POLICY_FILE` |
| `--name NAME` | the plugin's name, as `plugins/config.yaml` gives it; default `AirlockPolicy` |
| `--agent-id ID` | the identity the policy sees; default `$AIRLOCK_AGENT_ID`, else `contextforge` |
| `--on-reload-error keep\|deny` | when an edited policy file does not load: keep the last good policy (default) or refuse every call until it loads |

Exit status: 0 when the gateway closes the session, 2 when it cannot start (no policy, a
policy that does not load, FastMCP not installed).
