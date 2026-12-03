package admin

import (
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestWeakKeyText (S-66): the device lists show the weaker protections and "not reported" for an agent before 0.31;
// nothing for the TPM, the Android Keystore and a device without an agent.
func TestWeakKeyText(t *testing.T) {
	for _, c := range []struct {
		keys, agent, want string
	}{
		{"host", "0.31.0", "host key"}, {"none", "0.31.0", "plain files"}, {"", "0.30.0", "not reported"},
		{"tpm", "0.31.0", ""}, {"keystore", "0.31.0", ""}, {"", "", ""},
	} {
		if got := WeakKeyText(&apiv1.Device{KeyProtection: c.keys, AgentVersion: c.agent}); got != c.want {
			t.Errorf("%q %q: %q, want %q", c.keys, c.agent, got, c.want)
		}
	}
}

// TestPresenceDisconnected (ADR-0066): a device that its user disconnected shows it, not the last presence.
func TestPresenceDisconnected(t *testing.T) {
	now := time.Now()
	d := &apiv1.Device{DisconnectedMs: now.Add(-2 * time.Hour).UnixMilli(), LastSeenMs: now.Add(-3 * time.Hour).UnixMilli()}
	if got := PresenceText(d, now); got != "disconnected by the user 2h ago" {
		t.Errorf("got %q", got)
	}
}
