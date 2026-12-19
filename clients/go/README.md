# agent-airlock Go client

Status: maintenance. Since 19 December 2026 this client gets fixes and moves with the wire
schema (`airlock.check/v1` and `airlock.verdict/v1`); it gets no new features. It still
takes every release's version. The [TypeScript
client](https://github.com/sattyamjjain/agent-airlock/tree/main/clients/typescript) is the
one in active development.

Ask [agent-airlock](https://github.com/sattyamjjain/agent-airlock) whether an AI agent's
tool call may run, from Go. The client talks to `airlock serve` (a local decision service)
over loopback HTTP or a Unix socket and gets back Airlock's verdict: allow, deny or ask,
the reason and fix hints a model can read, and the arguments the checks passed on.

It fails closed: no server, a refused token, a timeout, a status other than 200 or an
answer that is not a verdict all come back as a `Deny` verdict, never as an error. No
dependencies outside the standard library; `go.mod` declares Go 1.22.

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
if !verdict.Allowed() {
	return verdict.Reason // give the model the reason and verdict.FixHints
}
readFile(verdict.ArgumentsToRun(arguments))
```

`URL` defaults to `$AIRLOCK_SERVE_URL`, else `http://127.0.0.1:8765`. The token is
`Options.Token`, else the first token in `Options.TokenFile` (`$AIRLOCK_SERVE_TOKEN_FILE`,
else the `serve.token` that `airlock serve` creates in its state directory), read on each
check. A token file must be yours with mode 0600, or root's and writable by no one else.

```sh
go get github.com/sattyamjjain/agent-airlock/clients/go
```

The tests start a real `airlock serve` from the repository (`$AIRLOCK_PYTHON`, default the
repository's `.venv`) and run every shared door vector through the client over both
transports. Documentation: https://sattyamjjain.github.io/agent-airlock/clients/go/
