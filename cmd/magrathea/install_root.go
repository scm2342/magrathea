//go:build darwin || openbsd || freebsd

package main

import (
	"os"
	"syscall"
)

// ownedByRoot reports whether the file belongs to root.
func ownedByRoot(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}
