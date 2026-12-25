package mobile

import "testing"

// TestLabel: the app shows the label of an internal value, the same as the other frontends (plan 67 B10,
// ANDROID-20).
func TestLabel(t *testing.T) {
	if got := Label("exit-mode", "default-on"); got != "on by default" {
		t.Errorf("Label(exit-mode, default-on) = %q", got)
	}
	if got := Label("document", "debug-grant"); got != "debug grant" {
		t.Errorf("Label(document, debug-grant) = %q", got)
	}
}
