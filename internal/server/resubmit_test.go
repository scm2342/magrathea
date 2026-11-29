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

// TestResubmitChangeSet (found by the chaos VM test, plan 30 M-04): a client that did not get the answer submits the
// same change set again. The second submission returns the state of the first one (here: proposed; applied with its
// revision in the VM test), not a refusal. A different change set with the same ID stays refused.
func TestResubmitChangeSet(t *testing.T) {
	e := newEnv(t, 0)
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
	csID := mustID(ids.ChangeSet)
	groupID := mustID(ids.Group)
	submit := func(name string) (*connect.Response[apiv1.SubmitChangeSetResponse], error) {
		t.Helper()
		cs := &raftv1.ChangeSet{Version: 1, Id: csID, NetworkId: e.net.NetworkID, BaseRevision: base,
			Operations:   []*raftv1.Operation{op(&raftv1.CreateGroup{Id: groupID, Name: name})},
			AuthorUserId: user, CreatedMs: now.UnixMilli(), ExpiresMs: now.Add(time.Hour).UnixMilli()}
		scs, err := sign.SignMessage(sign.PurposeChangeSet, cs, owner.signer)
		if err != nil {
			t.Fatal(err)
		}
		sctx := context.WithValue(context.WithValue(ctx, deviceKey{}, &device{id: owner.id}), sessionKey{},
			&signv1.Session{UserId: user, ExpiresMs: now.Add(time.Hour).UnixMilli()})
		return (&changeService{e.srv}).SubmitChangeSet(sctx, connect.NewRequest(&apiv1.SubmitChangeSetRequest{ChangeSet: scs}))
	}
	first, err := submit("eng") // without approvals: proposed
	if err != nil || first.Msg.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED {
		t.Fatalf("the first submission: %v %v", first, err)
	}
	again, err := submit("eng")
	if err != nil || again.Msg.GetState() != first.Msg.GetState() || again.Msg.GetChangeSetId() != first.Msg.GetChangeSetId() {
		t.Errorf("the same change set again: %v %v", again, err)
	}
	if _, err := submit("ops"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("another change set with the same ID: %v", err)
	}
}
