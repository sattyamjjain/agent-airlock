# Rust client

Status: maintenance. Since 19 December 2026 this client gets fixes and moves with the wire
schema (`airlock.check/v1` and `airlock.verdict/v1`); it gets no new features. It still
takes every release's version. The [TypeScript client](typescript.md) is the one in active
development.

The `agent-airlock-client` crate in `clients/rust/` asks a running
[`airlock serve`](../doors/serve.md) whether a tool call may run. It sends an
`airlock.check/v1` request to `POST /v1/check` over loopback HTTP or a Unix socket and reads
back the `airlock.verdict/v1` verdict ([the decision API](../doors/decision-api.md)). It is
blocking, speaks HTTP/1.1 with the standard library, and depends only on `serde` and
`serde_json`. An async caller runs `check` on a blocking thread.

Its types are written by hand from the wire schemas the Python package ships
(`agent_airlock/schemas/door/v1/`); a test reads those files and fails when a property is
added, removed or renamed on either side. Its tests start a real `airlock serve` from the
repository and run every shared [door vector](../doors/hooks.md#door-vectors) through the
client, over TCP with a token file and over a Unix socket, so the client reads exactly the
verdicts the Python decision gives.

```rust
use agent_airlock_client::{CheckRequest, CheckTool, Client};
use serde_json::json;

let airlock = Client::new().with_url("unix:/run/airlock/serve.sock");
let request = CheckRequest::new(CheckTool::new("read_file").input_schema(json!({
    "type": "object",
    "properties": {"path": {"type": "string"}},
})))
.argument("path", "./notes.md");
let verdict = airlock.check(&request);
if verdict.is_allowed() {
    read_file(verdict.arguments_to_run(&request.arguments)); // what the checks passed on
} else {
    // Hand verdict.reason and verdict.fix_hints to the model; the tool does not run.
}
```

| Method | |
|---|---|
| `Client::new()` | the URL from `$AIRLOCK_SERVE_URL`, else `http://127.0.0.1:8765`; the token file from `$AIRLOCK_SERVE_TOKEN_FILE` |
| `with_url` | `http://host:port` or `unix:/path`; `https` is refused |
| `with_token` | the bearer token |
| `with_token_file` | a file holding it, read on each check; with neither, `<state dir>/serve.token`, the file `airlock serve` creates (on a Unix socket, only when it exists) |
| `with_timeout` | a deadline for the whole check, not an idle timeout; default 5 s |

The state directory is the one `airlock serve` uses: `$AIRLOCK_STATE_DIR`, else
`$XDG_STATE_HOME/agent-airlock`, else `$HOME/.local/state/agent-airlock`. A token file is
read as the server reads it (the first `TOKEN` on a line, `#` starts a comment) and refused
when it is a symlink or open to group or others, unless it is root's and writable by no one
else. The standard library cannot read the process's uid, so where the server asks for a
file that is yours with mode 0600, the client asks for mode 0600. Off Unix, token files and
`unix:` URLs are refused. `Debug` output of a `Client` does not show the token.

## It fails closed

`check` returns a `Verdict`, never an error or a panic. Each of these is a
`Decision::Deny` verdict with `rule_id` `client_error` and `block_reason`
`policy_indeterminate`, and its `reason` says which:

- no answer: the server is not running, the connection fails or closes early, or the
  deadline passes. The deadline covers the whole exchange: a server that trickles bytes, a
  name lookup that does not answer, and a Unix-socket connect that waits (on Linux, for a
  socket whose backlog is full). The standard library gives a lookup and a Unix connect no
  timeout, so each runs on a helper thread the check stops waiting for at the deadline; the
  thread finishes on its own and what it returns is dropped;
- a status other than 200, a redirect included;
- an answer the client does not read: over 1 MiB, a header block over 64 KiB, chunked
  (`airlock serve` never sends one), or not HTTP/1.1;
- an answer that is not a verdict: not one JSON object, a key repeated in any object,
  `request_id`, `decision` or `input_digest` missing or null, a decision other than
  `allow`, `deny` or `ask`, a field of the wrong type, or a `schema` other than
  `airlock.verdict/v1` (an unknown field is ignored);
- a verdict whose `request_id` is not the one the request named;
- a request the server would refuse, not sent: over 1 MiB (the server's `MAX_INPUT_BYTES`,
  which a test reads from `doors/wire.py`), or a tool input schema that is not an object;
- a token file that cannot be read or trusted, or a token with a character a header cannot
  carry;
- a URL that is not `http` or `unix:`, or that carries user information.

On these refusals `retryable` is `Some(true)` only where trying again may help: no answer, a timeout, HTTP 429
or a 5xx. A refused token (401) or a malformed request fails the same way every time.

An `ask` verdict is not `is_allowed()`: a caller that can ask a person checks for
`Decision::Ask` itself, and one that cannot treats it as a deny. `updated_arguments` keeps
the difference between `null` (`None`: run with the call's own arguments) and `{}` (run with
none).

## Install

The crate is on crates.io as
[`agent-airlock-client`](https://crates.io/crates/agent-airlock-client) since 0.18.2. Its
version moves with the agent-airlock release.

```console
$ cargo add agent-airlock-client
```

`.github/workflows/publish-crates.yml` publishes it from a `clients/rust/vX.Y.Z` tag on a `main`
commit, after its tests pass against an `airlock serve` from the same commit, through crates.io
trusted publishing; the crate refuses token publishes
([registry setup](../distribution/client-registries.md)). An unreleased commit still builds from
a git dependency
([Cargo reference](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#specifying-dependencies-from-git-repositories));
pin a `tag` or `rev`:

```toml
[dependencies]
agent-airlock-client = { git = "https://github.com/sattyamjjain/agent-airlock" }
```

## Tests

```sh
cd clients/rust
AIRLOCK_PYTHON=../../.venv/bin/python cargo test
```

`AIRLOCK_PYTHON` names an interpreter with agent-airlock installed (default: the
repository's `.venv`, else `python3`). A server that does not start fails the tests; they
are never skipped. `Cargo.lock` is committed.
