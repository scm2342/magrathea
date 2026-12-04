package mobile

import (
	"strings"
	"testing"
)

// TestKillSwitchNotice: the hints about "Always-on VPN" and "Block connections without VPN" of Android (release 0.34).
// The bug report of 2026-12-04: the hint showed also when both switches were on, and the app said nothing about the
// blocked traffic while the VPN does not run.
func TestKillSwitchNotice(t *testing.T) {
	for _, tc := range []struct {
		name                                    string
		wanted, running, known, alwaysOn, block bool
		want                                    []string // parts of the text; nil: no text
	}{
		{name: "not wanted, off", running: true, known: true},
		{name: "wanted, both on", wanted: true, running: true, known: true, alwaysOn: true, block: true},
		{name: "wanted, both off", wanted: true, running: true, known: true,
			want: []string{"wants all traffic", `"Always-on VPN"`, `"Block connections without VPN"`}},
		{name: "wanted, block off", wanted: true, running: true, known: true, alwaysOn: true,
			want: []string{`Turn on "Block connections without VPN"`}},
		{name: "wanted, always-on off", wanted: true, running: true, known: true, block: true,
			want: []string{`Turn on "Always-on VPN"`}},
		{name: "running, not known", wanted: true, running: true,
			want: []string{"wants all traffic", `"Always-on VPN"`}},
		{name: "disconnected, block on", known: true, block: true,
			want: []string{"other apps have no internet", "VPN settings"}},
		{name: "disconnected, block off", known: true, alwaysOn: true},
		{name: "disconnected, not known", wanted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := KillSwitchNotice(tc.wanted, tc.running, tc.known, tc.alwaysOn, tc.block)
			if tc.want == nil {
				if got != "" {
					t.Fatalf("got %q, want no text", got)
				}
				return
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Fatalf("got %q, want it to contain %q", got, w)
				}
			}
		})
	}
	if got := KillSwitchNotice(true, true, true, true, false); strings.Contains(got, `"Always-on VPN"`) {
		t.Fatalf("got %q: names a switch that is on", got)
	}
}

// TestDisconnectNotice: the question before "Disconnect" and the note of "Forget network" when the kill switch of
// Android is on (release 0.34).
func TestDisconnectNotice(t *testing.T) {
	if got := DisconnectNotice(false); got != "" {
		t.Fatalf("block off: got %q", got)
	}
	if got := DisconnectNotice(true); !strings.Contains(got, "other apps have no internet") {
		t.Fatalf("block on: got %q", got)
	}
}
