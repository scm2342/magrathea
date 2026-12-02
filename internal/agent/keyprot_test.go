package agent

import "testing"

type protectedKeys struct{ Keys }

func (protectedKeys) KeyProtection() string { return "keystore" }

// TestKeyProtectionOfKeyStore (S-66): a key store that says its protection (the Android Keystore) is reported as
// such, not as plain files.
func TestKeyProtectionOfKeyStore(t *testing.T) {
	if got := keyProtection(protectedKeys{}, t.TempDir()); got != "keystore" {
		t.Errorf("got %q", got)
	}
}
