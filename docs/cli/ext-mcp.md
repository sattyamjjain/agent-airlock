# `airlock ext-mcp`: Airlock as agentgateway's remote guardrail

`airlock ext-mcp` serves agentgateway's ExtMcp gRPC service, which an `mcpGuardrails`
processor of `kind: remote` calls before a tool call is forwarded. It decides each
`tools/call` under a policy file, reloaded when it changes. What it reads and answers:
[doors: gateways](../doors/gateways.md#agentgateway). Needs the `[grpc]` extra.

```console
$ airlock ext-mcp --policy policy.toml --listen 127.0.0.1:9001
airlock ext-mcp: listening on 127.0.0.1:9001
```

## Options

| Option | |
| --- | --- |
| `--policy FILE` | the policy file (TOML or JSON); default `$AIRLOCK_POLICY_FILE` |
| `--listen ADDR` | a loopback `host:port` or `unix:/path`; default `127.0.0.1:9001`. Any other address is refused: ExtMcp carries no credential |
| `--agent-id ID` | the identity the policy sees; default `$AIRLOCK_AGENT_ID`, else `agentgateway` |
| `--on-reload-error keep\|deny` | when an edited policy file does not load: keep the last good policy (default) or refuse every call until it loads |

Exit status: 0 on SIGTERM or Ctrl-C, 2 when it cannot start (no policy, a policy that
does not load, a non-loopback address, grpcio not installed).
