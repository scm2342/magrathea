package generation

import "testing"

// needSymlinks skips a test of the generation store: its current and previous are symlinks, and the account of the
// agent on Windows has no right to make them. Plan 52 step e gives the store of Windows.
func needSymlinks(t *testing.T) {
	t.Helper()
	t.Skip("the generation store with symlinks: Windows has its own store (plan 52 step e)")
}
