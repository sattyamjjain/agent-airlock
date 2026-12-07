//go:build unix

package airlock

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// readTokenFile reads the first token from path, refusing what airlock serve refuses: a
// symlink, and a file that is not yours with mode 0600 or root's and writable by no one
// else (doors/server.py, _secret_file_ok).
func readTokenFile(path string) (string, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return "", errors.New("the token file cannot be read")
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return "", errors.New("the token file is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("the token file cannot be read")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) {
		return "", errors.New("the token file changed while it was read")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("the token file's owner cannot be read")
	}
	perm := uint32(info.Mode().Perm())
	mine := int(stat.Uid) == os.Getuid() && perm&0o077 == 0
	roots := stat.Uid == 0 && perm&0o022 == 0
	if !mine && !roots {
		return "", errors.New("the token file must be yours with mode 0600, or root's and writable by no one else")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxTokenFileBytes))
	if err != nil {
		return "", errors.New("the token file cannot be read")
	}
	return firstToken(string(data))
}
