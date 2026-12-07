//go:build unix

package airlock_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	airlock "github.com/sattyamjjain/agent-airlock/clients/go"
)

// The client against a real airlock serve started from this checkout.

var lookupPolicy = map[string]any{
	"schema_version": 1,
	"allowed_tools":  []string{"lookup"},
	"default_deny":   true,
}

func lookupRequest(arguments map[string]any) airlock.CheckRequest {
	return airlock.CheckRequest{
		Tool: airlock.CheckTool{
			Name: "lookup",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"city": map[string]any{"type": "string"}},
			},
		},
		Arguments: arguments,
	}
}

func TestOverTCPWithAToken(t *testing.T) {
	t.Parallel()
	s := serve(t, lookupPolicy, true)
	ctx := context.Background()
	request := lookupRequest(map[string]any{"city": "Pune"})

	fromFile := airlock.New(airlock.Options{URL: s.URL, TokenFile: s.TokenFile}).Check(ctx, request)
	if fromFile.Decision != airlock.Allow || !fromFile.Allowed() {
		t.Fatalf("a token read from the file: %+v", fromFile)
	}
	if fromFile.InputDigest == "" || fromFile.PolicyDigest == "" || fromFile.Schema != airlock.VerdictSchema {
		t.Errorf("the verdict lost a field: %+v", fromFile)
	}
	given := airlock.New(airlock.Options{URL: s.URL, Token: testToken}).Check(ctx, request)
	if given.Decision != airlock.Allow {
		t.Fatalf("a token given directly: %+v", given)
	}

	wrong := airlock.New(airlock.Options{URL: s.URL, Token: strings.Repeat("x", 40)}).Check(ctx, request)
	if wrong.Decision != airlock.Deny || wrong.Retryable || !strings.Contains(wrong.Reason, "HTTP 401") {
		t.Errorf("a wrong token: %+v", wrong)
	}
	if wrong.RuleID != "client_error" || wrong.BlockReason != "policy_indeterminate" {
		t.Errorf("a wrong token is not a client refusal: %+v", wrong)
	}

	outside := request
	outside.Tool.Name = "wipe"
	denied := airlock.New(airlock.Options{URL: s.URL, Token: testToken}).Check(ctx, outside)
	if denied.Decision != airlock.Deny || !strings.HasPrefix(denied.Reason, "AIRLOCK_BLOCK") {
		t.Errorf("a tool outside the policy: %+v", denied)
	}
	if denied.RuleID == "client_error" || len(denied.FixHints) == 0 {
		t.Errorf("the server's refusal was not passed on: %+v", denied)
	}
}

func TestOverTCPWithNoTokenIsADeny(t *testing.T) {
	s := serve(t, lookupPolicy, true)
	t.Setenv("AIRLOCK_SERVE_TOKEN_FILE", "")
	t.Setenv("AIRLOCK_STATE_DIR", t.TempDir()) // no serve.token there
	verdict := airlock.New(airlock.Options{URL: s.URL}).Check(context.Background(), lookupRequest(nil))
	if verdict.Decision != airlock.Deny || verdict.Retryable || !strings.Contains(verdict.Reason, "token file") {
		t.Errorf("no token: %+v", verdict)
	}
}

func TestTheDefaultTokenFile(t *testing.T) {
	// airlock serve's default token file is <state dir>/serve.token; with no token
	// configured, the client reads the same file.
	s := serve(t, lookupPolicy, true)
	state := t.TempDir()
	token, err := os.ReadFile(s.TokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "serve.token"), token, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AIRLOCK_SERVE_TOKEN_FILE", "")
	t.Setenv("AIRLOCK_STATE_DIR", state)
	t.Setenv("AIRLOCK_SERVE_URL", s.URL)
	verdict := airlock.New(airlock.Options{}).Check(context.Background(), lookupRequest(nil))
	if verdict.Decision != airlock.Allow {
		t.Errorf("the default token file was not used: %+v", verdict)
	}
}

func TestOverAUnixSocket(t *testing.T) {
	t.Parallel()
	s := serve(t, lookupPolicy, false)
	client := airlock.New(airlock.Options{URL: s.URL, Timeout: 0})
	ctx := context.Background()

	clean := client.Check(ctx, lookupRequest(map[string]any{"city": "Pune"}))
	if clean.Decision != airlock.Allow || clean.UpdatedArguments != nil {
		t.Fatalf("a clean call: %+v", clean)
	}

	ghost := client.Check(ctx, lookupRequest(map[string]any{"city": "Pune", "force": true}))
	if ghost.Decision != airlock.Allow {
		t.Fatalf("a call with a ghost argument: %+v", ghost)
	}
	run := ghost.ArgumentsToRun(map[string]any{"city": "Pune", "force": true})
	if _, kept := run["force"]; kept || run["city"] != "Pune" {
		t.Errorf("the ghost argument reached the arguments to run: %v", run)
	}

	everything := client.Check(ctx, airlock.CheckRequest{
		Tool:      airlock.CheckTool{Name: "lookup"},
		Arguments: map[string]any{"force": true},
	})
	if everything.UpdatedArguments == nil || len(everything.UpdatedArguments) != 0 {
		t.Errorf("an empty updated_arguments must stay an empty map: %#v", everything.UpdatedArguments)
	}

	named := lookupRequest(nil)
	named.RequestID = "req-1"
	if verdict := client.Check(ctx, named); verdict.RequestID != "req-1" || verdict.Decision != airlock.Allow {
		t.Errorf("the request id was not echoed: %+v", verdict)
	}

	outside := lookupRequest(nil)
	outside.Tool.Name = "wipe"
	if verdict := client.Check(ctx, outside); verdict.Decision != airlock.Deny {
		t.Errorf("a tool outside the policy over the socket: %+v", verdict)
	}
}

func TestAnAskVerdictIsNotAllowed(t *testing.T) {
	t.Parallel()
	policy := map[string]any{
		"schema_version": 1,
		"allowed_tools":  []string{"deploy"},
		"escalate_tools": map[string]string{"deploy": "deploys need a person"},
		"default_deny":   true,
	}
	s := serve(t, policy, false)
	verdict := airlock.New(airlock.Options{URL: s.URL}).Check(context.Background(), airlock.CheckRequest{
		Tool: airlock.CheckTool{Name: "deploy", InputSchema: map[string]any{"type": "object"}},
	})
	if verdict.Decision != airlock.Ask || verdict.Allowed() {
		t.Errorf("an escalated tool: %+v", verdict)
	}
}
