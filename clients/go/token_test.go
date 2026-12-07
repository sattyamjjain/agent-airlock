//go:build unix

package airlock_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	airlock "github.com/sattyamjjain/agent-airlock/clients/go"
)

// The token file is read as airlock serve reads it, and refused where airlock serve would
// refuse it.

func echoAuthorization(t *testing.T) (*httptest.Server, *string) {
	t.Helper()
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(allowAnswer))
	}))
	t.Cleanup(server.Close)
	return server, &got
}

func TestATokenFileIsRead(t *testing.T) {
	server, got := echoAuthorization(t)
	path := filepath.Join(t.TempDir(), "token")
	token := strings.Repeat("a", 40)
	if err := os.WriteFile(path, []byte("# airlock serve token\n\n  "+token+" agent-7 # the ops agent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	verdict := airlock.New(airlock.Options{URL: server.URL, TokenFile: path}).Check(context.Background(), sample())
	if verdict.Decision != airlock.Allow || *got != "Bearer "+token {
		t.Errorf("%+v, Authorization %q", verdict, *got)
	}
}

func TestATokenFileOpenToOthersIsRefused(t *testing.T) {
	server, got := echoAuthorization(t)
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(strings.Repeat("a", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		verdict := airlock.New(airlock.Options{URL: server.URL, TokenFile: path}).Check(context.Background(), sample())
		clientError(t, verdict, false, "mode 0600")
	}
	if *got != "" {
		t.Error("a request was sent")
	}
}

func TestATokenFileSymlinkIsRefused(t *testing.T) {
	server, got := echoAuthorization(t)
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.WriteFile(real, []byte(strings.Repeat("a", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	verdict := airlock.New(airlock.Options{URL: server.URL, TokenFile: link}).Check(context.Background(), sample())
	clientError(t, verdict, false, "not a regular file")
	if *got != "" {
		t.Error("a request was sent")
	}
}

func TestAMissingOrEmptyTokenFileIsADeny(t *testing.T) {
	server, got := echoAuthorization(t)
	missing := airlock.New(airlock.Options{URL: server.URL, TokenFile: "/nonexistent/token"})
	clientError(t, missing.Check(context.Background(), sample()), false, "token file")
	empty := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(empty, []byte("# no token yet\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clientError(t, airlock.New(airlock.Options{URL: server.URL, TokenFile: empty}).Check(context.Background(), sample()), false, "holds no token")
	if *got != "" {
		t.Error("a request was sent")
	}
}

func TestTheTokenFileComesFromTheEnvironment(t *testing.T) {
	server, got := echoAuthorization(t)
	path := filepath.Join(t.TempDir(), "token")
	token := strings.Repeat("e", 40)
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AIRLOCK_SERVE_TOKEN_FILE", path)
	t.Setenv("AIRLOCK_SERVE_URL", server.URL)
	client := airlock.New(airlock.Options{})
	if client.URL() != server.URL {
		t.Errorf("URL %q", client.URL())
	}
	if verdict := client.Check(context.Background(), sample()); verdict.Decision != airlock.Allow || *got != "Bearer "+token {
		t.Errorf("%+v, Authorization %q", verdict, *got)
	}
}
