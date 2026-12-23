package agent

import (
	"math"
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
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
	st := func(g *DebugGrant, pause int64) DebugState {
		return DebugState{AdminMs: now - hour, AdminSeenMs: now - hour, Grant: g, PauseUntilMs: pause}
	}
	for _, c := range []struct {
		name  string
		g     *DebugGrant
		pause int64
		want  int64
	}{
		{"version 2: the longest session", &DebugGrant{MaxSessionMs: 2 * hour, Generator: 2}, 0, now + hour},
		{"version 3: the longest session", &DebugGrant{MaxSessionMs: 2 * hour, Generator: 3}, 0, now + hour},
		{"version 3: no session end, the end of the grant", &DebugGrant{NoSessionEnd: true, EndMs: now + 5*hour,
			Generator: 3}, 0, now + 5*hour},
		{"version 3: no session end, no end of the grant", &DebugGrant{NoSessionEnd: true, Generator: 3}, 0, math.MaxInt64},
		{"version 3: the grant ended", &DebugGrant{NoSessionEnd: true, EndMs: now, Generator: 3}, 0, 0},
		{"version 3: in the pause", &DebugGrant{MaxSessionMs: 2 * hour, Generator: 3}, now + hour, 0},
		// Plan 65 §5: the pause applies only when the user can end a session (an old pause of an earlier grant).
		{"version 3: no end by the user, an old pause", &DebugGrant{NoSessionEnd: true, NoUserEnd: true,
			Generator: 3}, now + hour, math.MaxInt64},
	} {
		if got := adminUntil(st(c.g, c.pause), s, now); got != c.want {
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
	// Plan 65 §5: debug off without an own session of the user is refused, with the way to end it.
	if err := a.SetDebug(t.Context(), &localv1.SetDebugRequest{}); err == nil ||
		!strings.Contains(err.Error(), "magrathea debug grant withdraw") {
		t.Fatalf("debug off under a grant without the end by the user: %v", err)
	}
	// S-491 (SR-2026-12-23): debug on is refused too; an own session of the user would replace the session of the admin.
	if err := a.SetDebug(t.Context(), &localv1.SetDebugRequest{On: true, Scopes: []string{"state"}}); err == nil ||
		!strings.Contains(err.Error(), "magrathea debug grant withdraw") {
		t.Fatalf("debug on under a grant without the end by the user: %v", err)
	}
	if a.state.Debug.UntilMs != 0 {
		t.Fatalf("debug on started a session of the user: %+v", a.state.Debug)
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

// TestWithdrawOtherDocumentKeepsAdmin (S-492, SR-2026-12-23): the withdrawal of a document that this device did not
// accept as its debug grant does not end the session of an admin.
func TestWithdrawOtherDocumentKeepsAdmin(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	a := New(Options{Dir: t.TempDir(), Log: quiet, DeadMan: -1, Now: func() time.Time { return now }})
	ms := now.UnixMilli()
	a.state = &State{DeviceID: "dev_1", Debug: DebugState{AdminMs: ms, AdminSeenMs: ms,
		Grant: &DebugGrant{DocumentID: "doc_1", NoSessionEnd: true, NoUserEnd: true, Scopes: []string{"state"},
			AcceptedMs: ms, Generator: 3}}}
	a.debug.admin = adminSession{untilMs: math.MaxInt64, scopes: []string{"state"}, admin: "alice", startMs: ms,
		stmt: &signv1.AdminSessionStatement{StartMs: ms, UntilMs: math.MaxInt64, TimeMs: ms}}
	if err := a.withdrawGrant(t.Context(), "doc_other"); err == nil {
		t.Fatal("the withdrawal of another document is not an error")
	}
	if st := a.state.Debug; st.AdminEndedMs != 0 || st.Grant == nil || adminUntil(st, a.debug.admin, ms) == 0 {
		t.Fatalf("the withdrawal of another document ended the session of the admin: %+v", st)
	}
}
