package mobile

import (
	"strings"
	"testing"
)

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

// TestStateNotice (DOCS-FLOWS-01, plan 67 B11): the home screen shows the notice of a waiting device with its
// verification code, from the status.
func TestStateNotice(t *testing.T) {
	st := `{"deviceState":"pending","verificationCode":"ABCD-EFGH"}`
	if got := StateNotice(st); !strings.Contains(got, "verification code ABCD-EFGH") {
		t.Errorf("StateNotice = %q", got)
	}
	if got := StateNotice(`{"deviceState":"active"}`); got != "" {
		t.Errorf("active: %q", got)
	}
}
