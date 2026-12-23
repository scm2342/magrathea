package agent

import (
	"bytes"
	"math"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/adminsess"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/sign"
)

// adminStatement is a statement of two of three voters about the session.
func adminStatement(t *testing.T, s *signv1.AdminSessionStatement, at time.Time) (*signv1.Signed, *signv1.Manifest) {
	t.Helper()
	m := &signv1.Manifest{Version: 5}
	var signers []sign.Signer
	for _, id := range []string{"a", "b", "c"} {
		k, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, k)
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: id, Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: k.Public().Key})
	}
	body, err := adminsess.Body([]byte("fp"), 5, s, adminsess.Hour(at))
	if err != nil {
		t.Fatal(err)
	}
	state := []*signv1.AdminSessionStatement{s}
	return freshness.Merge(adminsess.Answer(signers[0], []byte("fp"), 5, state, at, body),
		adminsess.Answer(signers[1], []byte("fp"), 5, state, at, body)), m
}

// TestCheckAdminStatement (plan 65 §5, question 561): the agent takes the statement of the voters only for the
// session of the long-poll (its start) and the version of the grant that the device accepted.
func TestCheckAdminStatement(t *testing.T) {
	now := time.Date(2026, 12, 23, 20, 17, 0, 0, time.UTC)
	hash := bytes.Repeat([]byte{7}, 32)
	s := &signv1.AdminSessionStatement{DeviceId: "dev_1", StartMs: 1_800_000_000_000, UntilMs: math.MaxInt64,
		Scopes: []string{"network"}, GrantHash: hash}
	signed, m := adminStatement(t, s, now)
	g := &DebugGrant{Hash: hash, Generator: 3}
	if st, err := checkAdminStatement(signed, []byte("fp"), m, "dev_1", g, s.GetStartMs(), now); err != nil ||
		st.GetUntilMs() != math.MaxInt64 {
		t.Fatalf("a valid statement: %v %v", st, err)
	}
	if _, err := checkAdminStatement(signed, []byte("fp"), m, "dev_1", g, s.GetStartMs()+1, now); err == nil {
		t.Error("the statement of another session")
	}
	if _, err := checkAdminStatement(signed, []byte("fp"), m, "dev_1", &DebugGrant{Hash: []byte("other"), Generator: 3},
		s.GetStartMs(), now); err == nil {
		t.Error("the statement of another version of the grant")
	}
	if _, err := checkAdminStatement(signed, []byte("fp"), m, "dev_1", g, s.GetStartMs(), now.Add(4*time.Hour)); err == nil {
		t.Error("an old statement")
	}
}

// TestAdminUntilStatement (question 561): under a grant of the version 3 the agent answers in a session of an admin
// only with a statement of the voters of at most 3 hours, also between two long-polls; the end of the statement
// bounds the session. The grants of the older versions keep the rule of S-192.
func TestAdminUntilStatement(t *testing.T) {
	now := int64(1_800_000_000_000)
	hour := time.Hour.Milliseconds()
	g := &DebugGrant{NoSessionEnd: true, Generator: 3}
	st := DebugState{AdminMs: now - hour, AdminSeenMs: now - hour, Grant: g}
	s := adminSession{untilMs: math.MaxInt64, scopes: []string{"state"}, admin: "alice", startMs: now - hour}
	if got := adminUntil(st, s, now); got != 0 {
		t.Errorf("without a statement: %d", got)
	}
	s.stmt = &signv1.AdminSessionStatement{StartMs: now - hour, UntilMs: now + 2*hour, TimeMs: now - hour}
	if got := adminUntil(st, s, now); got != now+2*hour {
		t.Errorf("with a statement: %d, want its end", got)
	}
	s.stmt.UntilMs = math.MaxInt64
	if got := adminUntil(st, s, now+2*hour+1); got != 0 {
		t.Errorf("a statement older than 3 hours: %d", got)
	}
	s.stmt.StartMs = now
	if got := adminUntil(st, s, now); got != 0 {
		t.Errorf("the statement of another session: %d", got)
	}
	// The version 2: no statement needed.
	st.Grant = &DebugGrant{MaxSessionMs: 2 * hour, Generator: 2}
	if got := adminUntil(st, adminSession{untilMs: now + hour, admin: "alice", startMs: now - hour}, now); got != now+hour {
		t.Errorf("a grant of the version 2: %d", got)
	}
}

// TestNoteAdminSessionStatement (question 561): under a grant of the version 3 a new session counts only with a
// statement (then at once, without the wait of S-192), and never a session with an older start (no replay).
func TestNoteAdminSessionStatement(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	a := New(Options{Dir: t.TempDir(), Log: quiet, DeadMan: -1, Now: func() time.Time { return now }})
	ms := now.UnixMilli()
	a.state = &State{DeviceID: "dev_1", Debug: DebugState{AdminMs: ms - 1000, AdminSeenMs: ms - 1000,
		Grant: &DebugGrant{DocumentID: "doc_1", NoSessionEnd: true, Scopes: []string{"state"}, Generator: 3}}}
	s := adminSession{untilMs: math.MaxInt64, scopes: []string{"state"}, admin: "alice", startMs: ms}
	if a.noteAdminSession(s) {
		t.Error("a new session without a statement")
	}
	s.stmt = &signv1.AdminSessionStatement{StartMs: ms, UntilMs: math.MaxInt64, TimeMs: ms}
	if !a.noteAdminSession(s) || a.state.Debug.AdminMs != ms {
		t.Fatalf("a new session with a statement: %+v", a.state.Debug)
	}
	old := adminSession{untilMs: math.MaxInt64, admin: "alice", startMs: ms - 5000,
		stmt: &signv1.AdminSessionStatement{StartMs: ms - 5000, UntilMs: math.MaxInt64, TimeMs: ms}}
	if a.noteAdminSession(old) || a.state.Debug.AdminMs != ms {
		t.Errorf("the replay of an older session: %+v", a.state.Debug)
	}
}
