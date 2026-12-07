# `airlock graph serve` — live agent → tool → server topology

**Landed in v0.5.9.** Implementation `src/agent_airlock/graph/`; CLI
`src/agent_airlock/cli/graph.py`.

Builds a picture of the agent → tool → MCP-server topology recorded in an airlock
audit log and serves it locally, so an operator can show someone in thirty seconds
what their agents are actually calling.

Pure stdlib: `http.server` plus vanilla HTML/JS/CSS, so it adds **zero runtime
dependencies** and needs no extra.

Since 0.18.0 the page is **pushed** each new snapshot over a WebSocket (`/api/stream`) as
records reach the audit log: the server checks the log every half second and sends the
graph again only when it changed. While the stream is down the page polls
`/api/snapshot` every 5 seconds and tries the stream again every 5 seconds.

## Usage

```console
$ airlock graph serve --audit-log ./airlock_audit.jsonl
$ airlock graph serve --audit-log ./airlock_audit.jsonl --port 9000
```

| flag | default | meaning |
|---|---|---|
| `--audit-log PATH` | `$AIRLOCK_AUDIT_LOG_PATH`, else `./airlock_audit.json` | JSON-Lines audit file to build the graph from |
| `--host HOST` | `127.0.0.1` | bind address; loopback unless `--allow-remote` |
| `--port PORT` | `8765` | bind port |
| `--allow-remote` | off | bind one non-loopback interface's address |
| `--allowed-host HOST[:PORT]` | none | a `Host` header to accept besides the server's own (a proxy's name); repeatable |
| `--allowed-origin SCHEME://HOST[:PORT]` | none | an `Origin` to accept besides the server's own; repeatable |

## Routes

| route | answers |
|---|---|
| `GET /` | the page (`index.html`, `graph.js`, `style.css`) |
| `GET /api/snapshot` | the `GraphSnapshot` as JSON |
| `GET /api/stream` | a WebSocket (RFC 6455) whose text frames are that same JSON: one on connect, one after each change |
| `GET /api/healthz` | `{"status": "ok"}` |

The stream takes no messages: a data frame from the client closes it with 1003, and an
unmasked frame, a reserved bit, an unknown opcode or a control frame over 125 bytes with
1002. It answers a ping with a pong and pings an idle client every 25 seconds. At most
eight streams are open at once; one more is answered 503.

## What each request is checked for

Every route, the stream included, checks the request first and answers 403 when:

- the `Host` header is not this server (its bind address, `127.0.0.1`, `localhost` or
  `[::1]` with its port, or an `--allowed-host`): a page whose name was rebound to the
  loopback address (DNS rebinding) cannot read the graph;
- an `Origin` header is sent and is not this server's own origin or an
  `--allowed-origin`, and on `/api/stream` whenever the `Origin` is missing: a browser
  sends one with every WebSocket, and a cross-site page could otherwise open the stream to
  a loopback server (CVE-2026-44211's class, `WebSocketOriginGuard`);
- `Host` or `Origin` is sent twice.

The bind is checked before the socket opens: a non-loopback address needs
`--allow-remote`, and `0.0.0.0` or `::` (every interface) is refused even with it,
because the server has no authentication (the CVE-2026-23744 shape `bind_address_guard`
refuses). Before 0.18.0 the server took any `Host`, any `Origin` and any bind address.

## `graph dump` — the same snapshot, as JSON

```console
$ airlock graph dump --audit-log ./airlock_audit.jsonl
```

`--audit-log` is required here. Use this when you want the topology in a pipeline
rather than a browser: it prints the `GraphSnapshot` (its nodes, and its edges with each
one's verdict) and exits.

## Honest scope

- Live updates are pushed since 0.18.0; until then they were a 5-second poll, and the
  WebSocket transport queued for v0.5.10 had not landed. The server notices a change by
  the log file's size and modification time, every half second, so a record appears up to
  half a second after it is written; the whole graph is rebuilt and resent, not a diff.
- The graph is built **from the audit log**, so it shows calls that reached
  `@Airlock`. Each edge is `block`, `warn` or `allow` from the record's `blocked` field,
  a tool's MCP server comes from its `tool_origin` (`mcp:<server>`), and a call with no
  agent id is drawn from a `(no agent id)` node. Before 0.12.1 the builder read keys no
  record carries, so every edge showed `allow`, no server appeared, and calls without an
  agent id (most of them) were dropped; `serve` without `--audit-log` raised, and the
  server accepted connections without answering them. A tool invoked outside the decorator leaves no record and does not
  appear — the picture is of what airlock saw, not of everything that happened.
- The server has **no authentication**. It is a local operator tool. `--allow-remote`
  on a routable interface exposes your audit log's graph to anyone who can reach it; if
  you need it remote, keep it on loopback behind a proxy that authenticates, and pass the
  proxy's name as `--allowed-host` (and its origin as `--allowed-origin`).

## See also

- [`airlock console`](console.md) — verdict stream and preset rehearsal over the same log
- [Sanitization and audit](../guide/sanitization.md)
