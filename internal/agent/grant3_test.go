package agent

import (
	"math"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestAdminUntil3 (plan 65 §5, R-03): under a grant of the generator version 3 the end of the grant comes from the
// hashed limits (EndMs of the copy), a session without an end lasts until the end of the grant, and the older grants
// keep the longest session from the first sight.
func TestAdminUntil3(t *testing.T) {
	now := int64(1_800_000_000_000)
	hour := time.Hour.Milliseconds()
	s := adminSession{untilMs: now + hour, scopes: []string{"state"}, admin: "alice", startMs: now - hour,
		stmt: &signv1.AdminSessionStatement{StartMs: now - hour, UntilMs: math.MaxInt64, TimeMs: now - hour}}
	st := func(g *DebugGrant) DebugState {
		return DebugState{AdminMs: now - hour, AdminSeenMs: now - hour, Grant: g}
	}
	for _, c := range []struct {
		name string
		g    *DebugGrant
		want int64
	}{
		{"version 2: the longest session", &DebugGrant{MaxSessionMs: 2 * hour, Generator: 2}, now + hour},
		{"version 3: the longest session", &DebugGrant{MaxSessionMs: 2 * hour, Generator: 3}, now + hour},
		{"version 3: no session end, the end of the grant", &DebugGrant{NoSessionEnd: true, EndMs: now + 5*hour,
			Generator: 3}, now + 5*hour},
		{"version 3: no session end, no end of the grant", &DebugGrant{NoSessionEnd: true, Generator: 3}, math.MaxInt64},
		{"version 3: the grant ended", &DebugGrant{NoSessionEnd: true, EndMs: now, Generator: 3}, 0},
	} {
		if got := adminUntil(st(c.g), s, now); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// TestDebugOffNoUserEnd (plan 65 §5, question 556): under a grant without the end by the user, debug off ends only
// the session of the user; the session of the admin stays (the withdrawal of the grant ends it), and no pause starts.
func TestDebugOffNoUserEnd(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	a := New(Options{Dir: t.TempDir(), Log: quiet, DeadMan: -1, Now: func() time.Time { return now }})
	ms := now.UnixMilli()
	a.state = &State{DeviceID: "dev_1", Debug: DebugState{AdminMs: ms, AdminSeenMs: ms,
		Grant: &DebugGrant{DocumentID: "doc_1", NoSessionEnd: true, NoUserEnd: true, Scopes: []string{"state"},
			AcceptedMs: ms, Generator: 3}}}
	a.debug.admin = adminSession{untilMs: math.MaxInt64, scopes: []string{"state"}, admin: "alice", startMs: ms,
		stmt: &signv1.AdminSessionStatement{StartMs: ms, UntilMs: math.MaxInt64, TimeMs: ms}}
	if a.endAdminByUser() {
		t.Error("debug off reports the end of the session of the admin")
	}
	if st := a.state.Debug; st.AdminEndedMs != 0 || st.PauseUntilMs != 0 || adminUntil(st, a.debug.admin, ms) == 0 {
		t.Fatalf("the session of the admin ended: %+v", st)
	}
	// The withdrawal ends it (endAdminLocally), also without the end by the user.
	a.endAdminLocally()
	if st := a.state.Debug; st.AdminEndedMs != ms || adminUntil(st, a.debug.admin, ms) != 0 {
		t.Fatalf("the withdrawal did not end the session of the admin: %+v", st)
	}
	// With the end by the user: debug off ends it, and the pause starts.
	a.state.Debug.AdminEndedMs = 0
	a.state.Debug.Grant.NoUserEnd, a.state.Debug.Grant.PauseMs = false, time.Hour.Milliseconds()
	if !a.endAdminByUser() {
		t.Error("debug off does not report the end of the session of the admin")
	}
	if st := a.state.Debug; st.AdminEndedMs != ms || st.PauseUntilMs != ms+time.Hour.Milliseconds() {
		t.Fatalf("the session of the admin did not end: %+v", st)
	}
}
