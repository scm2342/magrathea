package server

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestCountWaiting (plan 67 B7, question 586): the counts of the badge without the lists. Unimplemented before the
// gate; then the waiting devices with the visibility of ListDevices (an admin sees all, a user the own devices), and
// the proposed change sets that wait for the caller (not expired, not in conflict, without a decision of the caller).
func TestCountWaiting(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	owner := e.enroll(e.net.OwnerToken, "laptop")
	var ownerUser, netID string
	if err := e.state.QueryRow(`SELECT owner_user_id, network_id FROM devices WHERE id = ?`, owner.id).
		Scan(&ownerUser, &netID); err != nil {
		t.Fatal(err)
	}
	as := func(user string) context.Context {
		return context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	}
	count := func(user string) (*apiv1.CountWaitingResponse, error) {
		t.Helper()
		r, err := (&adminService{e.srv}).CountWaiting(as(user), connect.NewRequest(&apiv1.CountWaitingRequest{}))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}
	if _, err := count(ownerUser); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("before the gate: %v, want Unimplemented", err)
	}
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	bob := mustID(ids.User)
	if res := e.changeSet(owner, op(&raftv1.CreateUser{Id: bob, Login: "bob", DisplayName: "Bob"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.enroll(e.makeUserToken(owner, ownerUser, "approval"), "tablet") // pending, of the owner
	e.enroll(e.makeUserToken(owner, bob, "approval"), "phone")        // pending, of bob
	e.enroll(e.makeUserToken(owner, bob, "auto"), "desktop")          // active, of bob

	var current uint64
	if err := e.state.QueryRow(`SELECT max(number) FROM revisions`).Scan(&current); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	add := func(author string, base uint64, expires time.Time, approvedBy string) {
		t.Helper()
		id := mustID(ids.ChangeSet)
		hash := make([]byte, 32)
		_, _ = rand.Read(hash)
		if _, err := e.state.Exec(`INSERT INTO change_sets (id, network_id, base_revision, author_user_id, state, signed, hash,
			created_ms, expires_ms) VALUES (?, ?, ?, ?, 'proposed', X'00', ?, ?, ?)`, id, netID, base, author, hash,
			now.UnixMilli(), expires.UnixMilli()); err != nil {
			t.Fatal(err)
		}
		if approvedBy != "" {
			if _, err := e.state.Exec(`INSERT INTO change_set_approvals (change_set_id, user_id, decision, signed, time_ms)
				VALUES (?, ?, 'approve', X'00', ?)`, id, approvedBy, now.UnixMilli()); err != nil {
				t.Fatal(err)
			}
		}
	}
	later := now.Add(time.Hour)
	add(bob, current, later, "")                       // waits for the owner and for bob
	add(bob, current, later, ownerUser)                // the owner decided; waits for bob
	add(ownerUser, current, later, ownerUser)          // the owner decided; bob can not see it
	add(ownerUser, current, now.Add(-time.Second), "") // expired
	add(ownerUser, current-1, later, "")               // in conflict

	got, err := count(ownerUser)
	if err != nil {
		t.Fatal(err)
	}
	if got.GetWaitingDevices() != 2 || got.GetProposalsForYou() != 1 {
		t.Errorf("the owner: %d waiting devices, %d proposals; want 2 and 1", got.GetWaitingDevices(), got.GetProposalsForYou())
	}
	got, err = count(bob)
	if err != nil {
		t.Fatal(err)
	}
	if got.GetWaitingDevices() != 1 || got.GetProposalsForYou() != 2 {
		t.Errorf("bob (no read role): %d waiting devices, %d proposals; want 1 (own) and 2 (own proposals)",
			got.GetWaitingDevices(), got.GetProposalsForYou())
	}
	if _, err := (&adminService{e.srv}).CountWaiting(ctx, connect.NewRequest(&apiv1.CountWaitingRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("without a session: %v, want Unauthenticated", err)
	}
}
