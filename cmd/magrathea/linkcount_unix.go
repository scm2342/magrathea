//go:build unix && !magrathea_agent

package main

import (
	"os"
	"syscall"
)

// linkCount is the number of hard links of a file (S-367).
func linkCount(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink) //nolint:unconvert // uint16 on some systems
	}
	return 1
}
