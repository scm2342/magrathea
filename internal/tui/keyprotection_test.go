package tui

import (
	"strings"
	"testing"
)

// TestKeyProtectionText: each protection of the posture has a text; DPAPI of Windows says its limit (plan 52 §4).
func TestKeyProtectionText(t *testing.T) {
	for _, k := range []string{"tpm", "host", "none", "keystore", "keychain", "dpapi"} {
		if got := keyProtectionText(k); got == k {
			t.Errorf("%q has no text", k)
		}
	}
	if got := keyProtectionText("dpapi"); !strings.Contains(got, "not bound to the hardware") {
		t.Errorf("dpapi: %q", got)
	}
}
