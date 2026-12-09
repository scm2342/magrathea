package agent

import (
	"context"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestDebugGrantConsent (release 0.40, plan 47 §6.1, §9.1): the agent answers in the session of an admin only in the
// limits of its own copy of the grant, also when the state has a larger session (a node that is not honest): the time
// from the first sight, the scopes, MCP, the end by the user and the pause, the end of the grant, and no grant.
func TestDebugGrantConsent(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	a := newAgent(t.TempDir(), func() time.Time { return now })
	a.state = &State{DeviceID: "dev_1", UserDevice: true}
	q := func(scope, origin string) *apiv1.DebugQueryInfo {
		return &apiv1.DebugQueryInfo{Id: "dq_1", Scope: scope, Origin: origin}
	}
	check := func(name string, info *apiv1.DebugQueryInfo, want bool) {
		t.Helper()
		if _, err := a.debugData(t.Context(), info); (err == nil) != want {
			t.Errorf("%s: answered %v, want %v (%v)", name, err == nil, want, err)
		}
	}
	// The state has a session of an admin of 7 days with all scopes and MCP.
	session := &apiv1.WatchConfigResponse{DebugUntilMs: now.Add(7 * 24 * time.Hour).UnixMilli(),
		DebugScopes: []string{"logs", "metrics", "network", "state"}, DebugMcp: true, DebugAdmin: "alice",
		DebugAdminMs: now.UnixMilli()}
	a.answerDebug(t.Context(), nil, session)
	check("no grant", q("state", ""), false)
	if a.Status().GetDebugAdminUntilMs() != 0 {
		t.Error("a session of an admin without a grant in the status")
	}

	// The grant: 1 hour, the scopes state and network, no MCP, a pause of 2 hours. The agent sees the session again.
	a.state.Debug.Grant = &DebugGrant{DocumentID: "doc_1", Hash: []byte{1}, MaxSessionMs: time.Hour.Milliseconds(),
		Scopes: []string{"network", "state"}, PauseMs: 2 * time.Hour.Milliseconds(), AcceptedMs: now.UnixMilli()}
	a.answerDebug(t.Context(), nil, session)
	check("the scope of the grant", q("state", ""), true)
	check("a scope outside the grant", q("logs", ""), false)
	check("MCP outside the grant", q("state", "claude"), false)
	if until := a.Status().GetDebugAdminUntilMs(); until != now.Add(time.Hour).UnixMilli() {
		t.Errorf("the status: the session until %d", until)
	}
	if st := a.DebugStatus(); st.GetAdmin() != "alice" || st.GetGrant().GetDocumentId() != "doc_1" {
		t.Errorf("the debug status: %v", st)
	}
	// The scopes of the session limit too.
	session.DebugScopes = []string{"network"}
	a.answerDebug(t.Context(), nil, session)
	check("a scope of the grant outside the session", q("state", ""), false)
	session.DebugScopes = []string{"network", "state"}
	a.answerDebug(t.Context(), nil, session)

	// The time of the grant from the first sight, also when the state has a longer session.
	now = now.Add(time.Hour + time.Second)
	check("after the longest session of the grant", q("state", ""), false)

	// A new session; the user ends it: no answer before the report to the node, and a pause.
	session.DebugAdminMs = now.UnixMilli()
	a.answerDebug(t.Context(), nil, session)
	check("a new session", q("state", ""), true)
	a.endAdminLocally()
	check("the session that the user ended", q("state", ""), false)
	if st := a.DebugStatus(); st.GetPauseUntilMs() != now.Add(2*time.Hour).UnixMilli() {
		t.Errorf("the pause: %v", st.GetPauseUntilMs())
	}
	session.DebugAdminMs = now.Add(time.Minute).UnixMilli() // a node that starts a new one in the pause
	now = now.Add(time.Minute)
	a.answerDebug(t.Context(), nil, session)
	check("a session in the pause", q("state", ""), false)
	now = now.Add(2 * time.Hour)
	session.DebugAdminMs = now.UnixMilli()
	a.answerDebug(t.Context(), nil, session)
	check("a session after the pause", q("state", ""), true)

	// The end of the grant.
	a.state.Debug.Grant.EndMs = now.Add(time.Minute).UnixMilli()
	now = now.Add(2 * time.Minute)
	check("after the end of the grant", q("state", ""), false)
}

// TestDebugOffKeepsPause (release 0.40): debug off with a node that takes the report keeps the pause and the end of
// the session of an admin (the state after the report must not be the copy from before the end).
func TestDebugOffKeepsPause(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := newAgent(dir, nil)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	a.state.Debug.Grant = &DebugGrant{DocumentID: "doc_1", MaxSessionMs: time.Hour.Milliseconds(), Scopes: []string{"state"},
		PauseMs: 2 * time.Hour.Milliseconds(), AcceptedMs: now}
	a.state.Debug.AdminMs, a.state.Debug.AdminSeenMs = now, now
	a.debug.admin = adminSession{untilMs: now + time.Hour.Milliseconds(), scopes: []string{"state"}, admin: "alice", startMs: now}
	if err := a.SetDebug(ctx, &localv1.SetDebugRequest{}); err != nil {
		t.Fatalf("debug off: %v", err)
	}
	st := a.DebugStatus()
	if st.GetPauseUntilMs() < now+time.Hour.Milliseconds() || st.GetAdminUntilMs() != 0 {
		t.Fatalf("after debug off: the pause %d, the session of the admin until %d", st.GetPauseUntilMs(), st.GetAdminUntilMs())
	}
}

// TestGrantWithdrawWithoutNode (S-190, SR-2026-12-09): the withdrawal of the debug grant is local first: without a
// node, the agent drops its copy and answers no session of an admin.
func TestGrantWithdrawWithoutNode(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := newAgent(dir, nil)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	a.state.Debug.Grant = &DebugGrant{DocumentID: "doc_1", Hash: []byte{1}, MaxSessionMs: time.Hour.Milliseconds(),
		Scopes: []string{"state"}, PauseMs: time.Hour.Milliseconds(), AcceptedMs: now, UserID: "usr_1"}
	n.stop()
	n.stop = func() {}
	err := a.SetGrant(ctx, &localv1.SetGrantRequest{DocumentId: "doc_1"})
	if a.DebugStatus().GetGrant() != nil {
		t.Fatalf("the grant stays without a node (%v)", err)
	}
	if b := New(Options{Dir: dir, Log: quiet, DeadMan: -1}); b.Load() != nil || b.state.Debug.Grant != nil {
		t.Error("the withdrawal is not in the saved state")
	}
}
