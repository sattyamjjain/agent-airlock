# Any MCP server: `airlock run`

`airlock run` puts Airlock in front of a stdio MCP server, whatever language the server is
written in. The MCP client starts `airlock run ... -- <server command>` where it would have
started the server; Airlock checks the command line, starts the server, and reads every
message between the two.

```json
{
  "mcpServers": {
    "fetch": {
      "command": "airlock",
      "args": ["run", "--policy", "/etc/airlock/policy.toml", "--", "uvx", "mcp-server-fetch"]
    }
  }
}
```

## What it checks

| Message | What happens |
|---|---|
| The server command | Checked by the stdio command guard before anything starts: a bare launcher name (`uvx`, `npx`, `node`, `python3`, ...; `--allow-binary` adds one), no shell metacharacters, no inline-code flags such as `python -c`. A refused command never starts (exit 2). |
| `tools/list` result | Each tool's `inputSchema` becomes its contract. The first full listing is pinned (`--pins tofu`, the default); a later listing that changes a tool's description or schema, or adds a tool, has that tool dropped, and calls to it are refused. Pins persist per server command in the state directory (`--pin-file` moves them). |
| `tools/call` | Decided as `airlock check` decides a call: the policy, every gate, strict types against the listed schema. A refusal is answered to the client as a tool result with `isError: true` and the refusal's fix hints, and never reaches the server. A key the schema does not name is stripped, or refused under `unknown_args = "block"`. A tool no listing showed is refused. Each retry is checked again. |
| A server's answer | Every string in its `result` or `error` is masked as `@Airlock` masks a tool's result (secrets, personal data), except the tools a listing returns (checked by the rows above), the listing's cursor and the handshake's `protocolVersion` and `capabilities`. An answer the proxy cannot read, or one with both or neither of `result` and `error`, is withheld: a `tools/call` gets an error result and any other request a JSON-RPC error. |
| A client message without an `id` | Forwarded only when its method is a `notifications/` method; any other (a `tools/call` included) is dropped and audited as `request_without_id`. |
| Anything else | Forwarded as parsed: `initialize`, the client's notifications and answers, and the server's own requests and notifications. A server's log messages (`notifications/message`) are masked; its other requests and notifications pass as sent. |

Every line is parsed strictly before it is passed on: not UTF-8, not JSON, a repeated key,
`NaN`, a batch (MCP took batching out in 2025-06-18), nesting past 64 levels or a line over
32 MiB is refused with a JSON-RPC parse error and never forwarded; a server line that does
not parse is dropped. Since 1.3.12 a message that spells a member MCP defines in another
case, such as `Name` for `name`, does not parse. Some servers read both as one. What is
forwarded is re-serialised from what was checked.
Numbers are read as the [decision API](decision-api.md#numbers) reads them: a number past a
double's range or an integer longer than 4,300 digits does not parse, a client's number
from 2^53 on whose re-serialised spelling is not its double's exact value is refused, and
`NaN` or `Infinity` is never written.

An escalation (`escalate_tools`) is refused unless the policy names an `approver`: the
proxy has no person to ask. Each `airlock run` process is one run (`session_id`
`mcp-run:<id>`), so per-run budgets and sequence rules count that connection alone.

## MCP Apps

A tool listed with `_meta.ui.visibility: ["app"]` is refused unless the proxy runs with
`--allow-app-only-tools`: the proxy cannot tell the server's UI calling it from the model.
A visibility that is not a non-empty list of `"model"` and `"app"` is read as app-only.
A `ui://` resource (matched in any case) must use `text/html;profile=mcp-app`. Its
`_meta.ui.csp` may use only the spec's four keys; each source must be one https or wss
origin or a bare host (an optional `*.` and port, no path, `;` or space, no `*.com`) and
match `--ui-domain` globs when given. See
[agent actions](../guide/agent-actions.md#mcp-apps-in-airlock-run).

## In a container

`--container IMAGE` runs the server with Docker instead: `docker run -i --rm --network none
--read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 IMAGE
[ARGS...]`. A server that needs the network gets one with `--container-network NAME`.

## What it does not see

The proxy reads the stdio transport only: a server reached over HTTP needs a gateway in
front of it. It checks the arguments a call carries, not what
the server does with them, and it masks results it returns, not data the server sends
elsewhere.

See also: [`airlock run` options](../cli/run.md).
