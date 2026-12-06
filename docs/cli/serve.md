# `airlock serve`: decide tool calls for other processes

`airlock serve` runs the decision engine on loopback (default `127.0.0.1:8765`) or a Unix
socket. What it serves and what it defends against: [doors: serve](../doors/serve.md).

```console
$ airlock serve --policy policy.toml
airlock serve: listening on 127.0.0.1:8765 (token file: ~/.local/state/agent-airlock/serve.token)
$ airlock serve --policy policy.toml --socket /run/user/1000/airlock/serve.sock
```

On first start without `--token-file`, a token is created owner-only at
`<state dir>/serve.token`. The state directory is `$AIRLOCK_STATE_DIR`, else
`$XDG_STATE_HOME/agent-airlock`, else `~/.local/state/agent-airlock`; the audit log
(`audit.jsonl`) and tool pins live there too.

## Options

| Option | |
| --- | --- |
| `--policy FILE` | the policy file; default `$AIRLOCK_POLICY_FILE` |
| `--host ADDR`, `--port N` | TCP address and port (default `127.0.0.1`, `8765`) |
| `--socket PATH` | listen on a Unix socket instead; its directory must be yours and mode 0700 |
| `--token-file FILE` | `TOKEN [PRINCIPAL]` per line; on a socket, tokens apply only when this is given |
| `--agent-id ID` | the identity for tokens that name no principal; default `$AIRLOCK_AGENT_ID` |
| `--allow-remote` | bind a non-loopback address (a token is still required) |
| `--allowed-host H:P` | another `Host` header to accept (repeatable) |
| `--allowed-origin O` | an `Origin` to accept (repeatable); none by default |
| `--max-in-flight N` | decisions at once before 503 (default 32) |
| `--decision-seconds S` | time per decision before 503 (default 5) |
| `--check-interval S` | seconds between checks of the policy file (default 2) |
| `--on-reload-error keep\|deny` | when an edited policy does not load (default `keep`) |

SIGHUP reloads the policy; SIGTERM or Ctrl-C stops the server.

## Exit codes

| Code | |
| --- | --- |
| 0 | stopped cleanly |
| 2 | could not start: no policy, a policy that does not load, an unsafe token file or socket directory, a public bind without `--allow-remote`, TCP without a token |
