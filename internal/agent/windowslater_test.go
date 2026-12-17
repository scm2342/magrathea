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
