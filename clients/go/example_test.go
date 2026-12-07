package airlock_test

import (
	"context"
	"fmt"

	airlock "github.com/sattyamjjain/agent-airlock/clients/go"
)

func ExampleClient_Check() {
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
		// Give the model the reason and fix hints; do not run the tool.
		fmt.Println(verdict.Reason, verdict.FixHints)
		return
	}
	runReadFile(verdict.ArgumentsToRun(arguments))
}

func runReadFile(map[string]any) {}
