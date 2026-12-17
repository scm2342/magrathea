package agent

import (
	"runtime"
	"testing"
)

// windowsLater skips a test on Windows until the step of plan 52 that gives the function on Windows (plan 52 step b:
// the tests that assume Linux get a reason or a fix).
func windowsLater(t *testing.T, step, why string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows: plan 52 step " + step + ", " + why)
	}
}

// unixOnly skips a test whose callers are uids of Unix (os.Getuid, the groups, the subordinate UIDs). On Windows
// TestSocketCaller and TestJoinedUserRule test the callers (a SID, plan 52 §4).
func unixOnly(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the callers of this test are uids of Unix (Windows: TestSocketCaller, TestJoinedUserRule)")
	}
}
