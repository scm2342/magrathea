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
)

// TestListRevisionsOperations (found by the user in the web GUI, 2026-11-29): the list of the revisions has the
// operations and the undo operations only when the request asks for them (the GUI shows them, and rolls back from
// them); without the option the list stays small.
func TestListRevisionsOperations(t *testing.T) {
	e := newEnv(t, 0)
	ctx := context.Background()
	owner := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(owner, op(&raftv1.CreateGroup{Id: mustID(ids.Group), Name: "eng"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	list := func(ops bool) *apiv1.Revision {
		t.Helper()
		resp, err := (&changeService{e.srv}).ListRevisions(sctx, connect.NewRequest(&apiv1.ListRevisionsRequest{Operations: ops}))
		if err != nil || len(resp.Msg.GetRevisions()) == 0 {
			t.Fatalf("the list: %v", err)
		}
		return resp.Msg.GetRevisions()[0] // the newest: the new group
	}
	if r := list(true); len(r.GetOperations()) != 1 || len(r.GetUndo()) == 0 {
		t.Errorf("with the operations: %d operations, %d undo", len(r.GetOperations()), len(r.GetUndo()))
	}
	if r := list(false); len(r.GetOperations()) != 0 {
		t.Errorf("without the option: %d operations", len(r.GetOperations()))
	}
}
