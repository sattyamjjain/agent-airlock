//go:build !unix

package airlock

import "errors"

// readTokenFile refuses every token file off Unix: the owner and mode check airlock serve
// applies has no equivalent here, and an unchecked file is not read. Pass Options.Token.
func readTokenFile(string) (string, error) {
	return "", errors.New("token files are read only on Unix; pass Options.Token")
}
