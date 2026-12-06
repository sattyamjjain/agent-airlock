# MCP gateways

An MCP gateway sits between agents and MCP servers and routes, authenticates and logs
their traffic. It does not check what a call's arguments say. Airlock plugs into a
gateway's own extension point so that every `tools/call` is decided before the gateway
forwards it. Each section below follows that gateway's source, pinned to a commit, and
says what the gateway cannot do: there, Airlock refuses rather than allows.

## Docker MCP Gateway

The gateway runs a `before` interceptor on every `tools/call` (every other MCP method
passes untouched) and is configured by a flag only:

```console
$ docker mcp gateway run --servers <server> \
    --interceptor 'before:exec:airlock hook --host docker-mcp --policy /etc/airlock/policy.toml --cwd /srv/data'
```

Or through [`airlock serve`](serve.md), with the stdlib-only client:

```console
$ docker mcp gateway run --servers <server> \
    --interceptor 'before:exec:airlock-hook --host docker-mcp --cwd /srv/data'
```

What the gateway sends and reads (`pkg/interceptors/interceptors.go` at
[`4b5180c5`](https://github.com/docker/mcp-gateway/blob/4b5180c5ba8e1b456c53b36b7f90f17964131a16/pkg/interceptors/interceptors.go),
the same at v0.44.3):

- **The request** is the Go struct marshalled as it is: `{"Session": {}, "Params":
  {"name": ..., "arguments": {...}}, "Extra": null}`. A lowercase `params` (proposed in
  docker/mcp-gateway PR #577) is read too.
- **No output** lets the call run. **Any output** is read as the tool's result and
  returned instead of calling the tool, so Airlock refuses with
  `{"content": [{"type": "text", "text": "AIRLOCK_BLOCK: ..."}], "isError": true}` and
  exit 0. A non-zero exit fails the call with a JSON-RPC error, so a crashed hook refuses
  too.
- **No tool schema** is sent. Pin each tool to the schema its server lists before the
  agent calls it, or the first call's shape is pinned:
  `airlock hook pins approve --host docker-mcp TOOL --schema tool.schema.json`.
- **No working directory** is sent. `--cwd` (or `$AIRLOCK_HOOK_CWD`) says where the
  server reads relative paths; without it, a relative path under a filesystem policy is
  refused.
- **Arguments cannot be changed.** A call Airlock would change (a ghost argument
  stripped, a secret masked) is refused.

Use `exec`, not the gateway's `http` interceptor: the gateway's HTTP client sends no
`Content-Type`, carries no token, and treats an error status with an empty body as allow.
A `before` interceptor fails every call on the gateway's `--transport streaming`
(docker/mcp-gateway issue #358); `stdio` and `sse` work.

Measured on 2026-12-06 against the gateway alone, the same corpus went from 0 of 12
malformed calls blocked to 11 of 12 with Airlock as the interceptor:
[the head-to-head](../benchmarks/vs-native-mcp-gateway.md) and
`benchmarks/vs_gateway/RESULTS.md` say what passed and why.
