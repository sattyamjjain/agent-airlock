# MCP gateways

An MCP gateway sits between agents and MCP servers and routes, authenticates and logs
their traffic. It does not check what a call's arguments say. Airlock plugs into a
gateway's own extension point so that every `tools/call` is decided before the gateway
forwards it. Each section below follows that gateway's source, pinned to a commit, and
says what the gateway cannot do: there, Airlock refuses rather than allows.

None of these gateways sends the agent's working directory. A relative path that a path
check needs (a filesystem policy, a policy engine's `paths`) is therefore refused, except
under Docker MCP Gateway when `--cwd` names the directory the server reads it in: the
plug-in's own directory says nothing about where a tool opens a path.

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

Measured on 2026-12-20 (as on 2026-12-06) against the gateway alone, the same corpus went from 0 of 12
malformed calls blocked to 11 of 12 with Airlock as the interceptor:
[the head-to-head](../benchmarks/vs-native-mcp-gateway.md) and
`benchmarks/vs_gateway/RESULTS.md` say what passed and why.

## LiteLLM

LiteLLM's MCP gateway runs a `pre_mcp_call` guardrail before it forwards a `tools/call`.
Airlock is a custom guardrail class that LiteLLM loads by name, in the proxy's
`config.yaml`:

```yaml
guardrails:
  - guardrail_name: airlock
    litellm_params:
      guardrail: agent_airlock.integrations.litellm_guardrail.AirlockGuardrail
      mode: pre_mcp_call
      default_on: true
      airlock_policy_file: /etc/airlock/policy.toml
      airlock_agent_id: litellm   # optional; the identity the policy sees
      airlock_on_reload_error: deny   # optional; keep (default) the last good policy, or deny
```

A configuration under which Airlock would not check calls stops the proxy from starting
(`GuardrailConfigError`), since LiteLLM starts without a guardrail whose constructor raises
`ValueError`: no `airlock_policy_file`, an unknown `airlock_*` key, a `mode` other than
`pre_mcp_call`, or `run_in_parallel` / `scan_raw_request`, under which LiteLLM drops a
guardrail's changed arguments. Without `default_on: true` it warns: Airlock then checks
only the requests that name it.

Install `agent-airlock` in the proxy's environment. The guardrail gets the whole call
(`mcp_tool_name`, `mcp_arguments` and the `mcp_input_schema` the server listed) and
decides it in the proxy's process under the policy file, which reloads when it changes:

- **A refusal** raises LiteLLM's `GuardrailRaisedException`; the MCP client reads it as an
  `isError` result, `Error: Guardrail violation - AIRLOCK_BLOCK: ...`, with the fix hints.
- **Changed arguments** (a stripped ghost argument, a masked secret) go back as
  `modified_arguments`, which is what the server receives. What Airlock checks is what
  the server would get: an earlier guardrail's `modified_arguments`, else the call's own. LiteLLM ignores an empty
  `modified_arguments`, so a call the checks would strip every argument from is refused.
- **An escalation** is refused: no person can be asked.
- **Identity**: `airlock_agent_id`; the caller is read from the hook's `UserAPIKeyAuth`
  only, never from the call's data (1.3.11), and its user and team ids go into the call's
  metadata. Each caller is a tenant of its own, which follows the authenticated user, so a
  rotating credential (an OAuth2 access token, a CLI session token) keeps its runs: the
  user; else a key LiteLLM issued; else the team; else a JWT's issuer and subject; else a
  bearer LiteLLM verified. Each is kept as a tagged 128-bit SHA-256, so no key or token
  text is stored or logged. A tenant's runs, their bounds, its halts and its effect records
  are its own, so no caller's traffic refuses or replays another's, while the policy and the
  audit record still see `airlock_agent_id`. A hook caller that is not a `UserAPIKeyAuth`,
  or that holds a field of another type, is refused.
- **Sessions** (1.3.10): a call whose request names a session (the `x-litellm-session-id`
  header, else `mcp-session-id`; one over 160 characters by its SHA-256) is decided in that
  session's run under its caller, so a [run guard](../guide/run-guard.md#in-a-door) halts it
  and loops count across its calls; the guardrail's own refusals there
  (`litellm_check_failed`, `litellm_all_arguments_stripped`) halt it as a gate's do. A call
  naming no session, or naming no caller whatever session it names (1.3.11), is decided as
  the first call of a new run that is never stored, so nothing it does halts or carries to
  another call; rate limits still count every one.
- **Results are not masked** by this guardrail. Use LiteLLM's own `post_mcp_call`
  guardrails for that, or run the server under [`airlock run`](mcp-run.md).

LiteLLM's Generic Guardrail API is not used: on an MCP call it sends only the arguments'
string values, without their names, numbers or booleans, which is not enough to check a
call against its schema. Checked against LiteLLM 1.112.2; a live proxy refused a wrong
type and a tool outside the policy, and stripped a ghost argument before the server saw it.
CI's `integrations (litellm)` job runs the guardrail through LiteLLM's own pre-call path.

## IBM ContextForge

ContextForge runs plugins through the `cpex` framework. An external plugin is an MCP
server the gateway starts and calls: `get_plugin_config` once, then `invoke_hook` before
each tool call. [`airlock contextforge-plugin`](../cli/contextforge-plugin.md) is that
server, over stdio only, the transport where nothing but the gateway can reach it.

```yaml
# plugins/config.yaml, with PLUGINS_ENABLED=true
plugins:
  - name: "AirlockPolicy"
    kind: "external"
    hooks: ["tool_pre_invoke"]
    mode: "sequential"   # the only mode that can both block and change a call
    on_error: "fail"     # an error refuses the call (the default)
    mcp:
      proto: STDIO        # uppercase, as cpex spells it
      cmd: ["airlock", "contextforge-plugin", "--policy", "/etc/airlock/policy.toml"]
```

Set `PLUGINS_FAIL_ON_PLUGIN_ERROR=true` as well: by default a plugin that fails to start
is skipped and the gateway runs without it.

- **What it reads**: `payload` `{name, args}` and, in
  `context.global_context.metadata.tool`, ContextForge's tool record with its
  `input_schema` (a tool with none is pinned to the shape of its first call). The policy
  sees the gateway's tool name (`name`), which ContextForge may prefix, so write the
  policy's rules (a deny list too) for those names; `original_name` goes into the call's
  metadata.
- **Allow** is `continue_processing: true`; **changed arguments** are a
  `modified_payload` whose `args` replace the call's; **a refusal** is
  `continue_processing: false` with a `violation` (`reason` the refusal, `description` the
  fix hints, `code` the block reason), which ContextForge returns to the client as an
  `isError` result: `tool_pre_invoke blocked by plugin AirlockPolicy: <code> - <reason>`.
- **An escalation** is refused, and so is a call Airlock cannot read or check; a hook other
  than `tool_pre_invoke` is an error, which fails the call under `on_error: fail`.
- **Identity**: `--agent-id` (default `contextforge`); ContextForge's authenticated user,
  read as cpex reads it (a string user; else a dict user's `email`, `user_id`, `username`
  or `sub`; else `user_context`'s `email` or `user_id`; 1.3.11), goes into the call's
  metadata and keys the per-run limits (sequence rules, the amplification ledger, effect
  records), so they count per user, per tenant. A user that names no one, a `context` or
  `global_context` that is not an object and a `tenant_id` that is not text are refused. A
  call that names no user is judged on state of its own that is never stored. The plug-in's
  context carries no session, so each call is decided in a run of its own, as in 1.3.9: a
  [run guard](../guide/run-guard.md#in-a-door)'s halt and loops do not carry from one call
  to the next. A tool with no schema is pinned only by a call made as a user the checks
  admit.

Checked against cpex 0.1.4, the framework ContextForge 1.1.2 runs: its own
`PluginManager` started the plugin, which allowed a call, stripped a ghost argument and
blocked a denied tool, a path outside the allowed root and a wrong type. CI's
`integrations (contextforge)` job runs it the same way.

## agentgateway

agentgateway calls an MCP-aware guardrail over gRPC: an `mcpGuardrails` processor of
`kind: remote` speaks its ExtMcp service (`CheckRequest` before a call is forwarded,
`CheckResponse` on a result). [`airlock ext-mcp`](../cli/ext-mcp.md) serves it:

```yaml
policies:
  mcpGuardrails:
    processors:
    - kind: remote
      host: "localhost:9001"
      failureMode: failClosed   # the default: a guardrail that fails refuses the call
      methods:
        tools/call: request     # decide every call
        tools/list: response    # let Airlock read each tool's inputSchema
```

- **The schema** of a call is the one its backend's `tools/list` showed, read by the
  response hook: under the tool's own name, or, in a listing that merges several backends,
  only when exactly one backend's `<backend>_` prefix names it. A tool no listing showed
  is pinned to the shape of its first call. The first schema recorded for a tool holds: a
  later listing that changes it is not adopted, and the tool's calls are refused (and
  audited) until `airlock ext-mcp` restarts.
- **Allow** is `pass`; **changed arguments** are `mutated`, the call's whole `params`
  replaced; **a refusal** is `error` with code `PERMISSION_DENIED` and the refusal and fix
  hints as `reason`, which agentgateway returns to the client as an `isError` result.
  Anything Airlock cannot read or check is refused the same way, so the model reads why.
- **Other methods** pass: the processor's `methods` choose what Airlock is sent.
- **Transport**: cleartext gRPC (agentgateway's h2c) on loopback or a Unix socket only.
  ExtMcp carries no credential, so `airlock ext-mcp` refuses any other address. On
  loopback TCP any local user can reach it; prefer a Unix socket, which it makes mode
  0600 (agentgateway then needs to run as the same user).

The protocol is encoded by hand (no generated code, no protobuf runtime), and its bytes
are held, byte for byte, to messages that protoc-generated code serialised from
agentgateway's `crates/protos/proto/ext_mcp.proto` at commit `1511b6f9` (the same at
v1.8.1). A real gRPC client exercised the server over TCP and a Unix socket, and
agentgateway built from source at that commit, in front of a FastMCP server, ran an allowed
call, stripped a ghost argument, and returned a wrong type and a tool outside the policy to
the client as `isError` results carrying Airlock's reason and fix hints.
