//go:build unix

package airlock_test

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The live tests start a real airlock serve from this checkout. $AIRLOCK_PYTHON names the
// interpreter with agent-airlock installed (default: the repository's .venv, else
// python3). A server that does not start fails the test; it is never skipped.

const testToken = "tttttttttttttttttttttttttttttttttttttttt" // 40 characters

var repoRoot = func() string {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		panic(err)
	}
	return root
}()

var listening = regexp.MustCompile(`listening on (\S+)`)

func python() string {
	if configured := os.Getenv("AIRLOCK_PYTHON"); configured != "" {
		// A relative path would be read from the server's own directory (cmd.Dir).
		if strings.ContainsRune(configured, os.PathSeparator) {
			if absolute, err := filepath.Abs(configured); err == nil {
				return absolute
			}
		}
		return configured
	}
	venv := filepath.Join(repoRoot, ".venv", "bin", "python")
	if _, err := os.Stat(venv); err == nil {
		return venv
	}
	return "python3"
}

type served struct {
	URL       string // http://127.0.0.1:PORT or unix:/path
	TokenFile string // set over TCP
	Dir       string
}

// serve starts airlock serve under policy, on loopback TCP with a token file (tcp) or on
// a Unix socket with no token, and stops it when the test ends.
func serve(t *testing.T, policy any, tcp bool) served {
	t.Helper()
	// os.MkdirTemp, not t.TempDir: a socket path must stay under 104 bytes on macOS.
	dir, err := os.MkdirTemp("", "alkgo-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	text, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, text, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-m", "agent_airlock.cli", "serve", "--policy", policyPath}
	s := served{Dir: dir}
	if tcp {
		s.TokenFile = filepath.Join(dir, "token")
		if err := os.WriteFile(s.TokenFile, []byte(testToken+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--port", "0", "--token-file", s.TokenFile)
	} else {
		socket := filepath.Join(dir, "s.sock")
		args = append(args, "--socket", socket)
		s.URL = "unix:" + socket
	}
	cmd := exec.Command(python(), args...)
	cmd.Dir = dir // the audit log and anything else the server writes stays in dir
	cmd.Env = append(os.Environ(),
		"AIRLOCK_STATE_DIR="+filepath.Join(dir, "state"),
		"AIRLOCK_AUDIT_LOG_PATH="+filepath.Join(dir, "audit.json"),
	)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("airlock serve did not start (%v); set AIRLOCK_PYTHON", err)
	}
	var mu sync.Mutex
	var logged strings.Builder
	address := make(chan string, 1)
	drained := make(chan struct{})
	go func() {
		// Read stderr to the end: a server whose log pipe fills would stop answering.
		defer close(drained)
		reader := bufio.NewReader(stderr)
		found := false
		for {
			line, err := reader.ReadString('\n')
			mu.Lock()
			if logged.Len() < 64<<10 {
				logged.WriteString(line)
			}
			mu.Unlock()
			if !found {
				if match := listening.FindStringSubmatch(line); match != nil {
					found = true
					address <- match[1]
				}
			}
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-drained:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-drained
		}
		_ = cmd.Wait()
	})
	select {
	case where := <-address:
		if tcp {
			s.URL = "http://" + where
		}
	case <-drained:
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("airlock serve exited before listening:\n%s", logged.String())
	case <-time.After(60 * time.Second):
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("airlock serve did not start in 60 s:\n%s", logged.String())
	}
	return s
}
