package admin

import (
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestKillSwitchText (release 0.35, plan 28): the device lists show a kill switch of Android that is not complete;
// nothing without a report (Linux, an older app) and nothing when both switches are on.
func TestKillSwitchText(t *testing.T) {
	for _, c := range []struct {
		vpn  *apiv1.AndroidVpn
		want string
	}{
		{nil, ""}, {&apiv1.AndroidVpn{}, "off"}, {&apiv1.AndroidVpn{AlwaysOn: true}, "always-on, not blocking"},
		{&apiv1.AndroidVpn{AlwaysOn: true, Lockdown: true}, ""},
	} {
		if got := KillSwitchText(&apiv1.Device{AndroidVpn: c.vpn}); got != c.want {
			t.Errorf("%v: got %q, want %q", c.vpn, got, c.want)
		}
	}
}

// TestWeakKeyText (S-66): the device lists show the weaker protections and "not reported" for an agent before 0.31;
// nothing for the TPM, the Android Keystore and a device without an agent.
func TestWeakKeyText(t *testing.T) {
	for _, c := range []struct {
		keys, agent, want string
	}{
		{"host", "0.31.0", "host key"}, {"none", "0.31.0", "plain files"}, {"", "0.30.0", "not reported"},
		{"tpm", "0.31.0", ""}, {"keystore", "0.31.0", ""}, {"", "", ""},
		{"keychain", "0.39.0", "macOS keychain"}, // ADR-0080: not bound to the hardware
		{"dpapi", "0.49.0", "Windows DPAPI"},     // plan 52 §4: the scope of the machine, not bound to the hardware
		{"unknown", "0.49.0", "unknown"},         // S-383: the server shows another text of the device as unknown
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
