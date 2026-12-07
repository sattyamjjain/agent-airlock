package airlock_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	airlock "github.com/sattyamjjain/agent-airlock/clients/go"
)

// The client's failure paths, against stub servers. Every one must come back as a deny
// verdict, never as an allow and never as a panic.

func sample() airlock.CheckRequest {
	return airlock.CheckRequest{
		Tool: airlock.CheckTool{
			Name:        "lookup",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"city": map[string]any{"type": "string"}}},
		},
		Arguments: map[string]any{"city": "Pune"},
	}
}

const allowAnswer = `{"schema":"airlock.verdict/v1","request_id":"r","decision":"allow","input_digest":"d"}`

// stub answers every request with status and body, and counts the requests it saw.
func stub(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	return server, &hits
}

func clientError(t *testing.T, verdict airlock.Verdict, retryable bool, reason string) {
	t.Helper()
	if verdict.Decision != airlock.Deny || verdict.Allowed() {
		t.Fatalf("not a deny: %+v", verdict)
	}
	if verdict.RuleID != "client_error" || verdict.BlockReason != "policy_indeterminate" {
		t.Errorf("not a client refusal: %+v", verdict)
	}
	if verdict.Retryable != retryable {
		t.Errorf("retryable %v, want %v: %s", verdict.Retryable, retryable, verdict.Reason)
	}
	if !strings.HasPrefix(verdict.Reason, "AIRLOCK_BLOCK: ") || !strings.HasSuffix(verdict.Reason, ", so the call is refused") {
		t.Errorf("the reason is not a refusal a model reads: %q", verdict.Reason)
	}
	if reason != "" && !strings.Contains(verdict.Reason, reason) {
		t.Errorf("the reason %q does not say %q", verdict.Reason, reason)
	}
	if len(verdict.FixHints) != 1 || verdict.UpdatedArguments != nil {
		t.Errorf("fix hints or arguments: %+v", verdict)
	}
}

func TestAnUnreachableServerIsADeny(t *testing.T) {
	client := airlock.New(airlock.Options{URL: "unix:/nonexistent/airlock.sock", Timeout: 500 * time.Millisecond})
	clientError(t, client.Check(context.Background(), sample()), true, "could not be asked")
}

func TestAURLItCannotUseIsADeny(t *testing.T) {
	for _, url := range []string{"ftp://example.com", "unix:", "http://", "http://user:pass@127.0.0.1:8765", "::"} {
		clientError(t, airlock.New(airlock.Options{URL: url, Token: "t"}).Check(context.Background(), sample()), false, "")
	}
}

func TestTheRequestOnTheWire(t *testing.T) {
	var seen *http.Request
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r
		body, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, allowAnswer)
	}))
	defer server.Close()
	token := strings.Repeat("k", 40)
	verdict := airlock.New(airlock.Options{URL: server.URL + "/ignored/path?x=1", Token: token}).Check(context.Background(), sample())
	if verdict.Decision != airlock.Allow {
		t.Fatalf("%+v", verdict)
	}
	if seen.Method != http.MethodPost || seen.URL.Path != "/v1/check" || seen.URL.RawQuery != "" {
		t.Errorf("%s %s", seen.Method, seen.URL)
	}
	if seen.Header.Get("Content-Type") != "application/json" || seen.Header.Get("Authorization") != "Bearer "+token {
		t.Errorf("headers: %v", seen.Header)
	}
	// airlock serve refuses a chunked body (411): the length must be declared.
	if seen.ContentLength != int64(len(body)) || len(seen.TransferEncoding) != 0 {
		t.Errorf("Content-Length %d for %d bytes, Transfer-Encoding %v", seen.ContentLength, len(body), seen.TransferEncoding)
	}
	var sent map[string]any
	if err := json.Unmarshal(body, &sent); err != nil {
		t.Fatal(err)
	}
	if sent["schema"] != airlock.CheckSchema || sent["tool"].(map[string]any)["name"] != "lookup" {
		t.Errorf("body: %s", body)
	}
	if _, ok := sent["request_id"]; ok {
		t.Errorf("an empty request id was sent: %s", body)
	}
}

func TestADeadlineHoldsAgainstATricklingServer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		for i := 0; i < 100; i++ {
			if _, err := io.WriteString(w, " "); err != nil {
				return
			}
			flusher.Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}))
	defer server.Close()
	started := time.Now()
	verdict := airlock.New(airlock.Options{URL: server.URL, Token: "t", Timeout: 500 * time.Millisecond}).Check(context.Background(), sample())
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Errorf("the deadline did not hold: %v", elapsed)
	}
	clientError(t, verdict, true, "no answer in 500 ms")
}

func TestACancelledCheckIsADeny(t *testing.T) {
	server, _ := stub(t, http.StatusOK, allowAnswer)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	clientError(t, airlock.New(airlock.Options{URL: server.URL, Token: "t"}).Check(ctx, sample()), true, "cancelled")
}

func TestAStatusOtherThan200IsADeny(t *testing.T) {
	cases := []struct {
		status    int
		retryable bool
	}{
		{http.StatusBadRequest, false},
		{http.StatusUnauthorized, false},
		{http.StatusForbidden, false},
		{http.StatusRequestEntityTooLarge, false},
		{http.StatusTooManyRequests, true},
		{http.StatusInternalServerError, true},
		{http.StatusServiceUnavailable, true},
	}
	for _, c := range cases {
		// A non-200 status is a deny even when its body looks like an allow.
		server, _ := stub(t, c.status, allowAnswer)
		verdict := airlock.New(airlock.Options{URL: server.URL, Token: "t"}).Check(context.Background(), sample())
		clientError(t, verdict, c.retryable, fmt.Sprintf("HTTP %d", c.status))
	}
	server, _ := stub(t, http.StatusServiceUnavailable, `{"error":"too many decisions in flight"}`)
	verdict := airlock.New(airlock.Options{URL: server.URL, Token: "t"}).Check(context.Background(), sample())
	clientError(t, verdict, true, "HTTP 503: too many decisions in flight")
}

func TestARedirectIsNotFollowed(t *testing.T) {
	target, hits := stub(t, http.StatusOK, allowAnswer)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/check", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	verdict := airlock.New(airlock.Options{URL: redirect.URL, Token: "t"}).Check(context.Background(), sample())
	clientError(t, verdict, false, "HTTP 307")
	if hits.Load() != 0 {
		t.Error("the redirect was followed")
	}
}

func TestAnAnswerThatIsNotAVerdictIsADeny(t *testing.T) {
	answers := map[string]string{
		"a repeated decision":             `{"request_id":"r","decision":"deny","decision":"allow","input_digest":""}`,
		"a decision under another case":   `{"request_id":"r","Decision":"allow","input_digest":""}`,
		"an unknown decision":             `{"request_id":"r","decision":"maybe","input_digest":""}`,
		"no input digest":                 `{"request_id":"r","decision":"allow"}`,
		"a null request id":               `{"request_id":null,"decision":"allow","input_digest":""}`,
		"a number for a string":           `{"request_id":7,"decision":"allow","input_digest":""}`,
		"updated arguments not an object": `{"request_id":"r","decision":"allow","input_digest":"","updated_arguments":"x"}`,
		"updated arguments a list":        `{"request_id":"r","decision":"allow","input_digest":"","updated_arguments":[1]}`,
		"a repeat inside the arguments":   `{"request_id":"r","decision":"allow","input_digest":"","updated_arguments":{"a":1,"a":2}}`,
		"fix hints not strings":           `{"request_id":"r","decision":"allow","input_digest":"","fix_hints":[1]}`,
		"another schema":                  `{"schema":"airlock.verdict/v2","request_id":"r","decision":"allow","input_digest":""}`,
		"two values":                      allowAnswer + allowAnswer,
		"not JSON":                        `allow`,
		"a list":                          `[` + allowAnswer + `]`,
		"null":                            `null`,
		"empty":                           ``,
	}
	for name, answer := range answers {
		server, _ := stub(t, http.StatusOK, answer)
		verdict := airlock.New(airlock.Options{URL: server.URL, Token: "t"}).Check(context.Background(), sample())
		if verdict.Decision != airlock.Deny {
			t.Errorf("%s: %+v", name, verdict)
			continue
		}
		clientError(t, verdict, false, "not a verdict")
	}
}

func TestAVerdictReadsAsSent(t *testing.T) {
	answer := `{"schema":"airlock.verdict/v1","request_id":"r","decision":"deny","reason":"AIRLOCK_BLOCK: no",
		"fix_hints":["ask for less"],"block_reason":"policy_violation","rule_id":"tool_not_allowed",
		"policy_layer":"policy","retryable":false,"updated_arguments":{"n":12345678901234567890},
		"shadow_refusals":[{"layer":"2.5"}],"policy_digest":"p","input_digest":"i","added_in_a_later_minor":1}`
	server, _ := stub(t, http.StatusOK, answer)
	verdict := airlock.New(airlock.Options{URL: server.URL, Token: "t"}).Check(context.Background(), sample())
	if verdict.Decision != airlock.Deny || verdict.Reason != "AIRLOCK_BLOCK: no" || verdict.RuleID != "tool_not_allowed" ||
		verdict.PolicyLayer != "policy" || verdict.PolicyDigest != "p" || verdict.InputDigest != "i" ||
		len(verdict.ShadowRefusals) != 1 || verdict.FixHints[0] != "ask for less" {
		t.Errorf("%+v", verdict)
	}
	// A number keeps its digits: it is not rounded through float64.
	if n, ok := verdict.UpdatedArguments["n"].(json.Number); !ok || n.String() != "12345678901234567890" {
		t.Errorf("updated arguments: %#v", verdict.UpdatedArguments)
	}
}

func TestUpdatedArgumentsNullAndEmptyDiffer(t *testing.T) {
	original := map[string]any{"city": "Pune", "force": true}
	for answer, want := range map[string]int{
		`{"request_id":"r","decision":"allow","input_digest":"","updated_arguments":null}`: 2,
		`{"request_id":"r","decision":"allow","input_digest":"","updated_arguments":{}}`:   0,
		`{"request_id":"r","decision":"allow","input_digest":""}`:                          2,
	} {
		server, _ := stub(t, http.StatusOK, answer)
		verdict := airlock.New(airlock.Options{URL: server.URL, Token: "t"}).Check(context.Background(), sample())
		if got := len(verdict.ArgumentsToRun(original)); got != want {
			t.Errorf("%s: %d arguments to run, want %d", answer, got, want)
		}
	}
}

func TestAVerdictForAnotherRequestIsADeny(t *testing.T) {
	server, _ := stub(t, http.StatusOK, allowAnswer) // request_id "r"
	request := sample()
	request.RequestID = "mine"
	verdict := airlock.New(airlock.Options{URL: server.URL, Token: "t"}).Check(context.Background(), request)
	clientError(t, verdict, false, "another request")
	if verdict.RequestID != "mine" {
		t.Errorf("the refusal names %q", verdict.RequestID)
	}
}

func TestAnAnswerTooLargeIsADeny(t *testing.T) {
	big := `{"request_id":"r","decision":"allow","input_digest":"","reason":"` + strings.Repeat("a", airlock.MaxAnswerBytes) + `"}`
	server, _ := stub(t, http.StatusOK, big)
	clientError(t, airlock.New(airlock.Options{URL: server.URL, Token: "t"}).Check(context.Background(), sample()), false, "too large")
}

func TestARequestTheServerWouldRefuseIsNotSent(t *testing.T) {
	server, hits := stub(t, http.StatusOK, allowAnswer)
	client := airlock.New(airlock.Options{URL: server.URL, Token: "t"})
	large := sample()
	large.Arguments = map[string]any{"blob": strings.Repeat("x", airlock.MaxRequestBytes)}
	clientError(t, client.Check(context.Background(), large), false, "over 1048576 bytes")
	notJSON := sample()
	notJSON.Arguments = map[string]any{"n": math.NaN()}
	clientError(t, client.Check(context.Background(), notJSON), false, "cannot be written as JSON")
	badToken := airlock.New(airlock.Options{URL: server.URL, Token: "a\r\nX-Evil: 1"})
	clientError(t, badToken.Check(context.Background(), sample()), false, "header")
	if hits.Load() != 0 {
		t.Errorf("%d requests were sent", hits.Load())
	}
}

func TestTheTokenIsNotPrinted(t *testing.T) {
	token := strings.Repeat("s", 40)
	client := airlock.New(airlock.Options{URL: "http://127.0.0.1:1", Token: token})
	for _, text := range []string{fmt.Sprint(client), fmt.Sprintf("%v %+v %#v %s", client, client, client, client)} {
		if strings.Contains(text, token) {
			t.Errorf("the token was printed: %s", text)
		}
	}
}

func TestRefusal(t *testing.T) {
	verdict := airlock.Refusal("no", "", true)
	if verdict.RequestID != "client" || verdict.Schema != airlock.VerdictSchema || verdict.Reason != "AIRLOCK_BLOCK: no, so the call is refused" {
		t.Errorf("%+v", verdict)
	}
	clientError(t, verdict, true, "")
	clientError(t, airlock.Refusal("no", "id", false), false, "")
}
