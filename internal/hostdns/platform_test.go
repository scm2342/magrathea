package hostdns

import (
	"runtime"
	"testing"
)

// notWindows skips a test of a keeper that Windows does not use: Windows has its NRPT keeper (plan 52 step f), and the
// owner of a file is a SID there (plan 52 step c).
func notWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a keeper of Unix: Windows has the NRPT keeper (plan 52 step f)")
	}
}
