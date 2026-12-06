package main

import "testing"

// TestJoinThroughAgent (plan 51): on macOS `magrathea join <invitation>` goes through the running agent (the agent
// makes the keys as _magrathea); the flags of the caller win, and a join through an IdP keeps its own way.
func TestJoinThroughAgent(t *testing.T) {
	for _, c := range []struct {
		socket     string
		only, idp  bool
		wantSocket string
		wantOnly   bool
	}{
		{"", false, false, "/s", true},
		{"/other", false, false, "/other", true},
		{"", true, false, "/s", true},
		{"", false, true, "", false}, // -idp, -device, -web or -request
	} {
		s, o := joinThroughAgent("/s", c.socket, c.only, c.idp)
		if s != c.wantSocket || o != c.wantOnly {
			t.Errorf("%+v: %q %v", c, s, o)
		}
	}
}
