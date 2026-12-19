# agent-airlock-client

Status: maintenance. Since 19 December 2026 this client gets fixes and moves with the wire
schema (`airlock.check/v1` and `airlock.verdict/v1`); it gets no new features. It still
takes every release's version. The [TypeScript
client](https://github.com/sattyamjjain/agent-airlock/tree/main/clients/typescript) is the
one in active development.

Ask [agent-airlock](https://github.com/sattyamjjain/agent-airlock) whether an AI agent's
tool call may run, from Rust. The client talks to `airlock serve` (a local decision
service) over loopback HTTP or a Unix socket and gets back Airlock's verdict: allow, deny
or ask, the reason and fix hints a model can read, and the arguments the checks passed on.

It fails closed: no server, a refused token, a timeout, a status other than 200 or an
answer that is not a verdict all come back as a `Decision::Deny` verdict, never as an
error or a panic. It is blocking, speaks plain HTTP/1.1 with the standard library, and
depends only on `serde` and `serde_json`.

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
if !verdict.is_allowed() {
    // Give the model verdict.reason and verdict.fix_hints; do not run the tool.
}
let arguments = verdict.arguments_to_run(&request.arguments);
```

The URL defaults to `$AIRLOCK_SERVE_URL`, else `http://127.0.0.1:8765`; `https` is not
supported. The token is `with_token`, else the first token in `with_token_file`
(`$AIRLOCK_SERVE_TOKEN_FILE`, else the `serve.token` that `airlock serve` creates in its
state directory), read on each check. A token file must not be a symlink and must have
mode 0600, or be root's and writable by no one else.

```toml
[dependencies]
agent-airlock-client = { git = "https://github.com/sattyamjjain/agent-airlock" }
```

The tests start a real `airlock serve` from the repository (`$AIRLOCK_PYTHON`, default the
repository's `.venv`) and run every shared door vector through the client over both
transports. Documentation: https://sattyamjjain.github.io/agent-airlock/clients/rust/
