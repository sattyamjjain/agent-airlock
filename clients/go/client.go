// Package airlock is a client for airlock serve: ask agent-airlock whether an AI agent's
// tool call may run, and read back its verdict (allow, deny or ask, the reason and fix
// hints a model can read, and the arguments the checks passed on).
//
// It fails closed. No server, a refused token, a timeout, a status other than 200, an
// answer that is not an airlock.verdict/v1 verdict and a token file that cannot be read
// all come back from [Client.Check] as a Deny verdict, never as an error and never as an
// allow. Standard library only.
//
// The wire contract is docs/doors/decision-api.md and src/agent_airlock/doors/server.py in
// https://github.com/sattyamjjain/agent-airlock.
package airlock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DefaultURL is where airlock serve listens unless told otherwise.
	DefaultURL = "http://127.0.0.1:8765"
	// DefaultTimeout is the deadline for one whole check.
	DefaultTimeout = 5 * time.Second
	// MaxRequestBytes is the largest body airlock serve reads (doors/wire.py,
	// MAX_INPUT_BYTES); a larger request is refused before it is sent.
	MaxRequestBytes = 1 << 20
	// MaxAnswerBytes is the longest answer the client reads: a verdict is small.
	MaxAnswerBytes = 1 << 20
)

// Options configures a [Client]. Every field may be left zero.
type Options struct {
	// URL is http://host:port, https://... or unix:/path/to/socket. Default
	// $AIRLOCK_SERVE_URL, else DefaultURL.
	URL string
	// Token is the bearer token. When empty it is read from TokenFile on each check.
	Token string
	// TokenFile holds the token: the first TOKEN on a line, "#" starts a comment, as
	// airlock serve writes it. Default $AIRLOCK_SERVE_TOKEN_FILE, else the serve.token
	// airlock serve creates in its state directory (on a Unix socket, only when that
	// file exists). It must be yours with mode 0600, or root's and writable by no one
	// else.
	TokenFile string
	// Timeout is the deadline for the whole check, not an idle timeout. Default
	// DefaultTimeout.
	Timeout time.Duration
}

// Client asks airlock serve about tool calls. It is safe for concurrent use; each check
// opens its own connection.
type Client struct {
	url       string
	token     string
	tokenFile string
	timeout   time.Duration
	endpoint  string
	socket    string
	invalid   error
	http      *http.Client
}

// checkFailed is why a check could not be made, and whether trying again may help.
type checkFailed struct {
	msg       string
	retryable bool
}

func (e *checkFailed) Error() string { return e.msg }

func failed(msg string, retryable bool) error {
	return &checkFailed{msg: msg, retryable: retryable}
}

// New returns a client for the airlock serve that opts names. A URL it cannot use is not
// an error here: every check through it is a Deny verdict that says why.
func New(opts Options) *Client {
	c := &Client{url: opts.URL, token: opts.Token, tokenFile: opts.TokenFile, timeout: opts.Timeout}
	if c.url == "" {
		c.url = os.Getenv("AIRLOCK_SERVE_URL")
	}
	if c.url == "" {
		c.url = DefaultURL
	}
	if c.tokenFile == "" {
		c.tokenFile = os.Getenv("AIRLOCK_SERVE_TOKEN_FILE")
	}
	if c.timeout <= 0 {
		c.timeout = DefaultTimeout
	}
	dialer := &net.Dialer{}
	// No proxy (the token would go to it), no kept-alive connections (the server closes
	// each one), HTTP/1.1 only.
	transport := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      false,
		MaxResponseHeaderBytes: 64 << 10,
		DialContext:            dialer.DialContext,
	}
	if path, ok := strings.CutPrefix(c.url, "unix:"); ok {
		c.socket = path
		c.endpoint = "http://localhost/v1/check"
		if path == "" {
			c.invalid = failed("the serve URL unix: names no socket", false)
		}
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", path)
		}
	} else {
		c.endpoint, c.invalid = endpointFor(c.url)
	}
	c.http = &http.Client{
		Transport: transport,
		Timeout:   c.timeout,
		// A redirect is answered as the non-200 status it is, so it is a deny.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

func endpointFor(raw string) (string, error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return "", failed("the serve URL cannot be parsed", false)
	case u.Scheme != "http" && u.Scheme != "https":
		return "", failed("the serve URL is not http, https or unix:", false)
	case u.Host == "":
		return "", failed("the serve URL names no host", false)
	case u.User != nil:
		// net/http would send it as a Basic Authorization header.
		return "", failed("the serve URL carries user information", false)
	}
	return u.ResolveReference(&url.URL{Path: "/v1/check"}).String(), nil
}

// URL returns the serve URL this client talks to.
func (c *Client) URL() string { return c.url }

// String names the client without its token.
func (c *Client) String() string { return "airlock.Client(" + c.url + ")" }

// GoString names the client without its token.
func (c *Client) GoString() string { return c.String() }

// Refusal returns the Deny verdict for a check that could not be made. retryable is true
// only where trying again may help (no answer, a timeout, a server error): a refused
// token or a malformed request fails the same way every time.
func Refusal(reason, requestID string, retryable bool) Verdict {
	if requestID == "" {
		requestID = "client"
	}
	hint := "The operator can check the client's configuration (URL, token) and the request"
	if retryable {
		hint = "The operator can check that airlock serve is running and reachable"
	}
	return Verdict{
		Schema:      VerdictSchema,
		RequestID:   requestID,
		Decision:    Deny,
		Reason:      "AIRLOCK_BLOCK: " + reason + ", so the call is refused",
		FixHints:    []string{hint},
		BlockReason: "policy_indeterminate",
		RuleID:      "client_error",
		Retryable:   retryable,
		InputDigest: "",
	}
}

// Check decides one call. It never returns an error: a check that cannot be made is a
// Deny verdict (RuleID "client_error"). When req.RequestID is set, a verdict for any
// other request id is refused too.
func (c *Client) Check(ctx context.Context, req CheckRequest) Verdict {
	if ctx == nil {
		ctx = context.Background()
	}
	body, status, err := c.post(ctx, req)
	if err == nil && status != http.StatusOK {
		err = serverError(status, body)
	}
	if err != nil {
		retryable := true
		var f *checkFailed
		if errors.As(err, &f) {
			retryable = f.retryable
		}
		return Refusal("Airlock could not be asked ("+err.Error()+")", req.RequestID, retryable)
	}
	verdict, err := parseVerdict(body)
	if err != nil {
		reason := "airlock serve answered something that is not a verdict (" + err.Error() + ")"
		return Refusal(reason, req.RequestID, false)
	}
	if req.RequestID != "" && verdict.RequestID != req.RequestID {
		return Refusal("airlock serve answered for another request", req.RequestID, false)
	}
	return verdict
}

func (c *Client) post(ctx context.Context, req CheckRequest) ([]byte, int, error) {
	if c.invalid != nil {
		return nil, 0, c.invalid
	}
	if req.Schema == "" {
		req.Schema = CheckSchema
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, 0, failed("the request cannot be written as JSON", false)
	}
	if len(payload) > MaxRequestBytes {
		return nil, 0, failed(fmt.Sprintf("the request is over %d bytes", MaxRequestBytes), false)
	}
	token, err := c.bearer()
	if err != nil {
		return nil, 0, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, failed("the request cannot be built", false)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", "agent-airlock-go")
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(httpReq)
	if err != nil {
		return nil, 0, c.transportError(ctx, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswerBytes+1))
	if err != nil {
		return nil, 0, c.transportError(ctx, err)
	}
	if len(body) > MaxAnswerBytes {
		return nil, 0, failed("the answer is too large", false)
	}
	return body, resp.StatusCode, nil
}

// bearer is the token to send: Options.Token, else the token file's first token. On a
// Unix socket with no token file configured, a missing default file means no token.
func (c *Client) bearer() (string, error) {
	token := c.token
	if token == "" {
		path := c.tokenFile
		if path == "" {
			dir := stateDir()
			if dir != "" {
				path = filepath.Join(dir, "serve.token")
			}
			if c.socket != "" {
				if path == "" {
					return "", nil
				}
				if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
					return "", nil
				}
			}
			if path == "" {
				return "", failed("no token: set Options.Token or Options.TokenFile", false)
			}
		}
		read, err := readTokenFile(path)
		if err != nil {
			return "", failed(err.Error(), false)
		}
		token = read
	}
	if !headerSafe(token) {
		return "", failed("the token holds a character a header cannot carry", false)
	}
	return token, nil
}

func (c *Client) transportError(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return failed("the check was cancelled", true)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return failed("the caller's deadline passed with no answer", true)
	}
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return failed(fmt.Sprintf("no answer in %d ms", c.timeout.Milliseconds()), true)
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return failed(err.Error(), true)
}

func serverError(status int, body []byte) error {
	detail := ""
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) == nil {
		var text string
		if raw, ok := fields["error"]; ok && json.Unmarshal(raw, &text) == nil {
			detail = ": " + truncateRunes(text, 300)
		}
	}
	retryable := status >= 500 || status == http.StatusTooManyRequests
	return failed(fmt.Sprintf("airlock serve answered HTTP %d%s", status, detail), retryable)
}

func truncateRunes(text string, limit int) string {
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	return string([]rune(text)[:limit])
}
