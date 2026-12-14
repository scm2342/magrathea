package server

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestS316ChangeRateLimit (S-316, SR-2026-12-14): the change sets and the approvals of one user have a rate limit:
// a loop of proposals and withdrawals gets ResourceExhausted, before the state machine sees it.
func TestS316ChangeRateLimit(t *testing.T) {
	e := newEnv(t, 0)
	l := DefaultLimits()
	l.ChangeBurst, l.ChangeEvery = 2, time.Hour
	e.srv.limits = newLimiters(l)
	ctx := context.Background()
	owner := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	var base uint64
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if err := e.state.QueryRow(`SELECT max(number) FROM revisions`).Scan(&base); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	sctx := context.WithValue(context.WithValue(ctx, deviceKey{}, &device{id: owner.id}), sessionKey{},
		&signv1.Session{UserId: user, ExpiresMs: now.Add(time.Hour).UnixMilli()})
	submit := func(name string) error {
		t.Helper()
		cs := &raftv1.ChangeSet{Version: 1, Id: mustID(ids.ChangeSet), NetworkId: e.net.NetworkID, BaseRevision: base,
			Operations:   []*raftv1.Operation{op(&raftv1.CreateGroup{Id: mustID(ids.Group), Name: name})},
			AuthorUserId: user, CreatedMs: now.UnixMilli(), ExpiresMs: now.Add(time.Hour).UnixMilli()}
		scs, err := sign.SignMessage(sign.PurposeChangeSet, cs, owner.signer)
		if err != nil {
			t.Fatal(err)
		}
		_, err = (&changeService{e.srv}).SubmitChangeSet(sctx, connect.NewRequest(&apiv1.SubmitChangeSetRequest{ChangeSet: scs}))
		return err
	}
	for _, name := range []string{"a", "b"} {
		if err := submit(name); err != nil {
			t.Fatalf("submission %s: %v", name, err)
		}
	}
	if err := submit("c"); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("the third submission: %v, want the rate limit", err)
	}
	_, err := (&changeService{e.srv}).ApproveChangeSet(sctx, connect.NewRequest(&apiv1.ApproveChangeSetRequest{}))
	if connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("an approval after the limit: %v, want the rate limit", err)
	}
}
