package airlock

import (
	"net/http"
	"strings"
	"testing"
)

func TestReadStrict(t *testing.T) {
	good := []string{
		`{"a":1}`,
		`{"a":{"a":1},"b":[{"a":1},{"a":2}]}`,
		`[]`,
		` {"a": [1, 2, {"b": null}]} `,
	}
	for _, text := range good {
		if err := readStrict([]byte(text)); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
	bad := map[string]string{
		`{"a":1,"a":2}`:                          "repeats",
		`{"x":{"a":1,"a":2}}`:                    "repeats",
		`[{"a":1,"b":2,"a":3}]`:                  "repeats",
		`{"a":1} {"a":2}`:                        "more than one",
		`{"a":1`:                                 "",
		``:                                       "no JSON value",
		`{"decision":"deny","decision":"allow"}`: "repeats",
	}
	for text, want := range bad {
		err := readStrict([]byte(text))
		if err == nil {
			t.Errorf("%q was read", text)
			continue
		}
		if want != "" && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}

func TestFirstToken(t *testing.T) {
	cases := map[string]string{
		"abc\n":                    "abc",
		"# a comment\n\nabc def\n": "abc",
		"  abc # principal note\n": "abc",
		"abc#tail\n":               "abc",
		"\r\nabc\r\n":              "abc",
	}
	for text, want := range cases {
		got, err := firstToken(text)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", text, got, err, want)
		}
	}
	if _, err := firstToken("# only a comment\n\n"); err == nil {
		t.Error("a file with no token gave one")
	}
}

func TestHeaderSafe(t *testing.T) {
	if !headerSafe(strings.Repeat("t", 40)) || !headerSafe("Ab0-_.~+/=") {
		t.Error("a valid token was refused")
	}
	for _, token := range []string{"", "a b", "a\r\nX-Evil: 1", "tok\x00", "tök"} {
		if headerSafe(token) {
			t.Errorf("%q was accepted", token)
		}
	}
}

func TestTheTransportUsesNoProxyAndNoKeptConnection(t *testing.T) {
	for _, url := range []string{"http://127.0.0.1:8765", "unix:/run/airlock/serve.sock"} {
		c := New(Options{URL: url})
		transport, ok := c.http.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("%s: the transport is %T", url, c.http.Transport)
		}
		// A proxy from the environment would receive the bearer token.
		if transport.Proxy != nil || !transport.DisableKeepAlives || transport.ForceAttemptHTTP2 {
			t.Errorf("%s: proxy set %v, keep-alives off %v, HTTP/2 %v", url,
				transport.Proxy != nil, transport.DisableKeepAlives, transport.ForceAttemptHTTP2)
		}
		if c.http.CheckRedirect == nil || c.http.Timeout != DefaultTimeout {
			t.Errorf("%s: redirects followed or no deadline", url)
		}
	}
}
