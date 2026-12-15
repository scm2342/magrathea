//go:build linux || darwin || openbsd || freebsd

package agent

import (
	"os"
	"syscall"
)

// groupIs reports whether the file at path has the group gid.
func groupIs(path string, gid int) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Gid) == gid
}
