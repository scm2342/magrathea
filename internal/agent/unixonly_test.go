package agent

import (
	"runtime"
	"testing"
)

// unixOnly skips a test whose callers are uids of Unix (os.Getuid, the groups, the subordinate UIDs). On Windows
// TestSocketCaller and TestJoinedUserRule test the callers (a SID, plan 52 §4).
func unixOnly(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the callers of this test are uids of Unix (Windows: TestSocketCaller, TestJoinedUserRule)")
	}
}
