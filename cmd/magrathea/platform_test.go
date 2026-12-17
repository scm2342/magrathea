package main

import (
	"runtime"
	"testing"
)

// skipOnWindows skips a test of a function of another platform: its paths and files are those of Unix (plan 52 step
// b: the tests that assume Linux get a reason or a fix).
func skipOnWindows(t *testing.T, why string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("not on Windows: " + why)
	}
}
