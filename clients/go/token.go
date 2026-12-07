package airlock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// maxTokenFileBytes is the most of a token file the client reads.
const maxTokenFileBytes = 64 << 10

// firstToken returns the first token in a token file's text: one TOKEN [PRINCIPAL] per
// line, "#" starts a comment, as airlock serve reads the file (load_tokens).
func firstToken(text string) (string, error) {
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if words := strings.Fields(line); len(words) > 0 {
			return words[0], nil
		}
	}
	return "", errors.New("the token file holds no token")
}

// headerSafe reports whether a token can be sent in a header: visible ASCII only, so a
// token cannot add a header line of its own.
func headerSafe(token string) bool {
	if token == "" {
		return false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7e {
			return false
		}
	}
	return true
}

// stateDir is the directory airlock serve keeps its default token file in
// (agent_airlock.doors.default_state_dir): $AIRLOCK_STATE_DIR, else
// $XDG_STATE_HOME/agent-airlock, else ~/.local/state/agent-airlock. Empty when none of
// them can be found.
func stateDir() string {
	if dir := os.Getenv("AIRLOCK_STATE_DIR"); dir != "" {
		return dir
	}
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "agent-airlock")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "state", "agent-airlock")
}
