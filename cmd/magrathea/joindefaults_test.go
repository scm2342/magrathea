package main

import "testing"

// TestJoinThroughAgent (plan 51): on macOS `magrathea join <invitation>` goes through the running agent (the agent
// makes the keys as _magrathea); the flags of the caller win, and a join through an IdP keeps its own way.
func TestJoinThroughAgent(t *testing.T) {
	for _, c := range []struct {
		socket         string
		only, idp, dir bool
		wantSocket     string
		wantOnly       bool
	}{
		{"", false, false, false, "/s", true},
		{"/other", false, false, false, "/other", true},
		{"", true, false, false, "/s", true},
		{"", false, true, false, "", false}, // -idp, -device, -web or -request
		{"", false, false, true, "", false}, // -dir: a direct join into that folder (found by level A on the Mac)
		{"/other", false, false, true, "/other", false},
	} {
		s, o := joinThroughAgent("/s", c.socket, c.only, c.idp, c.dir)
		if s != c.wantSocket || o != c.wantOnly {
			t.Errorf("%+v: %q %v", c, s, o)
		}
	}
}
