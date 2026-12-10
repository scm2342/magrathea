//go:build !unix

package hooks

import (
	"errors"
	"os"
	"os/exec"
)

// owner: no owner check on this platform; no hook runs (plan 54: Linux, macOS and the BSDs).
func owner(os.FileInfo) (uint32, bool) { return 0, false }

func processGroup(*exec.Cmd) {}

// openNoFollow: a link at the name is refused (S-247).
func openNoFollow(path string) (*os.File, error) {
	if fi, err := os.Lstat(path); err != nil {
		return nil, err
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("a link is not permitted")
	}
	return os.Open(path)
}
