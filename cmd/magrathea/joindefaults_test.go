package main

import "testing"

// TestJoinThroughAgent (plan 51): on macOS `magrathea join <invitation>` goes through the running agent (the agent
// makes the keys as _magrathea); the flags of the caller win. From release 0.44 also a join through an IdP or an
// access request (-idp, -device, -web, -request) goes through the agent.
func TestJoinThroughAgent(t *testing.T) {
	for _, c := range []struct {
		socket     string
		only, dir  bool
		wantSocket string
		wantOnly   bool
	}{
		{"", false, false, "/s", true},
		{"/other", false, false, "/other", true},
		{"", true, false, "/s", true},
		{"", false, true, "", false}, // -dir: a direct join into that folder (found by level A on the Mac)
		{"/other", false, true, "/other", false},
	} {
		s, o := joinThroughAgent("/s", c.socket, c.only, c.dir)
		if s != c.wantSocket || o != c.wantOnly {
			t.Errorf("%+v: %q %v", c, s, o)
		}
	}
}
