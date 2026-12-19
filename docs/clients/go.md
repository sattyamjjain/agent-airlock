# Go client

Status: maintenance. Since 19 December 2026 this client gets fixes and moves with the wire
schema (`airlock.check/v1` and `airlock.verdict/v1`); it gets no new features. It still
takes every release's version. The [TypeScript client](typescript.md) is the one in active
development.

The Go module in `clients/go/` (`github.com/sattyamjjain/agent-airlock/clients/go`, package
`airlock`) asks a running [`airlock serve`](../doors/serve.md) whether a tool call may run.
It sends an `airlock.check/v1` request to `POST /v1/check` over loopback HTTP or a Unix
socket and reads back the `airlock.verdict/v1` verdict ([the decision API](../doors/decision-api.md)).
Standard library only.

Its types are written by hand from the wire schemas the Python package ships
(`agent_airlock/schemas/door/v1/`); a test reads those files and fails when a property is
added, removed or renamed on either side. Its tests start a real `airlock serve` from the
repository and run every shared [door vector](../doors/hooks.md#door-vectors) through the
client, over TCP with a token file and over a Unix socket, so the client reads exactly the
verdicts the Python decision gives.

```go
import (
	"context"

	airlock "github.com/sattyamjjain/agent-airlock/clients/go"
)

client := airlock.New(airlock.Options{URL: "unix:/run/airlock/serve.sock"})
arguments := map[string]any{"path": "./notes.md"}
verdict := client.Check(context.Background(), airlock.CheckRequest{
	Tool: airlock.CheckTool{
		Name: "read_file",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"path": map[string]any{"type": "string"}},
		},
	},
	Arguments: arguments,
})
if verdict.Allowed() {
	readFile(verdict.ArgumentsToRun(arguments)) // the arguments the checks passed on
} else {
	// Hand verdict.Reason and verdict.FixHints to the model; the tool does not run.
}
```

| Option | |
|---|---|
| `URL` | `http://host:port`, `https://...` or `unix:/path`; default `$AIRLOCK_SERVE_URL`, else `http://127.0.0.1:8765` |
| `Token` | the bearer token |
| `TokenFile` | a file holding it, read on each check: default `$AIRLOCK_SERVE_TOKEN_FILE`, else `<state dir>/serve.token`, the file `airlock serve` creates (on a Unix socket, only when it exists) |
| `Timeout` | a deadline for the whole check, not an idle timeout; default 5 s |

The state directory is the one `airlock serve` uses: `$AIRLOCK_STATE_DIR`, else
`$XDG_STATE_HOME/agent-airlock`, else `~/.local/state/agent-airlock`. A token file is read
as the server reads it (the first `TOKEN` on a line, `#` starts a comment) and refused where
the server would refuse it: a symlink, or a file that is not yours with mode 0600 or root's
and writable by no one else. Off Unix, token files are refused; pass `Token`.

## It fails closed

`Check` never returns an error. Each of these is a `Deny` verdict with `RuleID`
`client_error` and `BlockReason` `policy_indeterminate`, and its `Reason` says which:

- no answer: the server is not running, the connection fails or closes early, the deadline
  passes, or the caller's context is cancelled;
- a status other than 200, a redirect included (redirects are not followed);
- an answer over 1 MiB, or one that is not a verdict: not one JSON object, a key repeated in
  any object, `request_id`, `decision` or `input_digest` missing or null, a decision other
  than `allow`, `deny` or `ask`, a field of the wrong type, or a `schema` other than
  `airlock.verdict/v1` (fields are matched by exact name; an unknown field is ignored);
- a verdict whose `request_id` is not the one the request named;
- a request the server would refuse, not sent: over 1 MiB (the server's `MAX_INPUT_BYTES`,
  which a test reads from `doors/wire.py`), or not encodable as JSON (a NaN);
- a token file that cannot be read or trusted, or a token with a character a header cannot
  carry;
- a URL that is not `http`, `https` or `unix:`, or that carries user information.

On these refusals `Retryable` is true only where trying again may help: no answer, a timeout, HTTP 429 or a
5xx. A refused token (401) or a malformed request fails the same way every time.

An `Ask` verdict is not `Allowed()`: a caller that can ask a person checks for
`airlock.Ask` itself, and one that cannot treats it as a deny. `UpdatedArguments` keeps the
difference between `null` (run with the call's own arguments) and `{}` (run with none), and
numbers inside it are `json.Number`, so an integer is not rounded through `float64`.

The client never uses a proxy from the environment (the token would go to it), sends the
body with `Content-Length` (the server refuses a chunked one) and opens a connection per
check.

## Install

```sh
go get github.com/sattyamjjain/agent-airlock/clients/go
```

The module lives in a subdirectory of the repository, so its version tags carry the
directory as a prefix (`clients/go/vX.Y.Z`,
[Go modules reference](https://go.dev/ref/mod#module-path)). Until such a tag exists,
`go get` resolves a [pseudo-version](https://go.dev/ref/mod#pseudo-versions) of the default
branch.

## Tests

```sh
cd clients/go
AIRLOCK_PYTHON=../../.venv/bin/python go test ./...
```

`AIRLOCK_PYTHON` names an interpreter with agent-airlock installed (default: the
repository's `.venv`, else `python3`). A server that does not start fails the tests; they
are never skipped.
