//go:build !unix

package hooks

import (
	"os"
	"os/exec"
)

// owner: no owner check on this platform; no hook runs (plan 54: Linux, macOS and the BSDs).
func owner(os.FileInfo) (uint32, bool) { return 0, false }

func processGroup(*exec.Cmd) {}
