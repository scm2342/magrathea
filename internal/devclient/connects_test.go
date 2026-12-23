package devclient

import (
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestConnectLine (plan 65 §2): one line for each new tunnel in the frontends.
func TestConnectLine(t *testing.T) {
	at := time.Date(2026, 12, 23, 9, 2, 3, 0, time.Local)
	for _, tc := range []struct {
		c    *localv1.LocalConnect
		want string
	}{
		{&localv1.LocalConnect{TimeMs: at.UnixMilli(), Peer: "10.42.0.7", Name: "nas", DurationMs: 80, Path: "direct",
			Tries: 1, Cause: "packet"}, "09:02:03  nas  0.08 s  direct  1 try"},
		{&localv1.LocalConnect{TimeMs: at.UnixMilli(), Peer: "10.42.0.7", DurationMs: 2300, Path: "relay",
			Remote: "192.0.2.1:4242", Tries: 4, OldAddress: true, Cause: "network"},
			"09:02:03  10.42.0.7  2.3 s  through a relay  4 tries, an old address, after a network change"},
		{&localv1.LocalConnect{TimeMs: at.UnixMilli(), Name: "web", DurationMs: 12000, Path: "timeout", Tries: 10,
			Cause: "nebula"}, "09:02:03  web  12 s  no answer  10 tries, started by Nebula"},
	} {
		if got := ConnectLine(tc.c); got != tc.want {
			t.Errorf("ConnectLine:\n got %q\nwant %q", got, tc.want)
		}
	}
}
