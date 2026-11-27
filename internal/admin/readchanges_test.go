package admin

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestReadChangeSetsNeedsRole (F02 of the security review of 0.11.0): a user without a reading role sees only the
// own change sets.
func TestReadChangeSetsNeedsRole(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	bob, _ := invite(t, alice, "bob")
	setupLogin(t, bob, "bob")
	gid, _ := alice.NewID(ids.Group)
	theirs, _, err := alice.ProposeOps(ctx, "mcp: test", Op(&raftv1.CreateGroup{Id: gid, Name: "ops"}))
	if err != nil {
		t.Fatal(err)
	}
	devs, err := alice.Hosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var bobDev string
	for _, d := range devs {
		if d.GetName() == "bob-pc" {
			bobDev = d.GetId()
		}
	}
	own, _, err := bob.ProposeOps(ctx, "mcp: test", Op(&raftv1.RenameDevice{DeviceId: bobDev, Name: "bob-laptop"}))
	if err != nil {
		t.Fatalf("bob proposes: %v", err)
	}
	if _, err := bob.ChangeSet(ctx, theirs); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("bob reads the change set of alice: %v", err)
	}
	if _, err := bob.ChangeSet(ctx, own); err != nil {
		t.Errorf("bob reads his change set: %v", err)
	}
	list, err := bob.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Errorf("bob lists %d change sets, want only his own", len(list))
	}
	if list, err = alice.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED); err != nil || len(list) != 2 {
		t.Errorf("alice lists %d change sets: %v", len(list), err)
	}
}
