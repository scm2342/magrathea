package main

import (
	"strings"
	"testing"
)

// TestPolkitRule: `magrathea install` on a host without the polkit daemon (question 312). A device needs polkit for
// "disconnect", "connect" and the overlay DNS: install refuses, unless -without-polkit. A server node needs it only for
// the overlay DNS: a warning.
func TestPolkitRule(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		server, without, present bool
		wantErr, wantWarn        string
	}{
		{name: "device with polkit", present: true},
		{name: "server with polkit", server: true, present: true},
		{name: "device with polkit and the flag", without: true, present: true},
		{name: "device without polkit", wantErr: "-without-polkit"},
		{name: "device without polkit, the flag", without: true, wantWarn: "disconnect"},
		{name: "server without polkit", server: true, wantWarn: "overlay DNS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warn, err := polkitRule(tc.server, tc.without, tc.present, "no polkit.service")
			switch {
			case tc.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "polkitd") {
					t.Fatalf("err %v, want it to contain %q and the package", err, tc.wantErr)
				}
			case err != nil:
				t.Fatalf("unexpected error %v", err)
			}
			if tc.wantWarn == "" && warn != "" {
				t.Fatalf("unexpected warning %q", warn)
			}
			if !strings.Contains(warn, tc.wantWarn) {
				t.Fatalf("warning %q, want it to contain %q", warn, tc.wantWarn)
			}
		})
	}
}
