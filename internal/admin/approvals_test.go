package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestApprovalRequirementsAPI (plan 50, ADR-0079) through the API: a stronger table makes a high change need two more
// owners or admins (one is not enough); a lowering waits and shows in GetApprovals; one admin cancels it alone; the
// offline root applies a lowering at once.
func TestApprovalRequirementsAPI(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	root := sign.NewEd25519Signer(priv)
	alice := ownerWith(t, root)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	dave, daveID := invite(t, alice, "dave")
	bob, _ := invite(t, alice, "bob", "admin")
	carolID, _ := alice.NewID(ids.User)
	if _, err := alice.Submit(ctx, Op(&raftv1.CreateUser{Id: carolID, Login: "carol", DisplayName: "Carol"})); err != nil {
		t.Fatal(err)
	}
	proposed := func(_ uint64, err error) string {
		t.Helper()
		var pe *ProposedError
		if !errors.As(err, &pe) {
			t.Fatalf("want a proposal: %v", err)
		}
		return pe.ID
	}
	// Dave becomes the third admin (critical: with two admins, bob approves).
	if _, err := bob.Decide(ctx, proposed(alice.Submit(ctx, Op(&raftv1.SetUserRoles{UserId: daveID,
		Roles: []string{"admin"}}))), true); err != nil {
		t.Fatal(err)
	}
	table := fsm.FloorTable()
	table.High.Approvers, table.Critical.Approvers = 2, 2
	// The way up: critical, under the table of before (a second owner or admin).
	id := proposed(alice.Submit(ctx, Op(&raftv1.SetApprovalRequirements{Requirements: table})))
	if _, err := bob.Decide(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	st, err := alice.Approvals(ctx)
	if err != nil || st.GetActive().GetHigh().GetApprovers() != 2 || !st.GetEnabled() {
		t.Fatalf("the active table: %v %v", st, err)
	}

	// A high change needs two more persons: the approval of bob alone does not apply it.
	_, err = alice.Submit(ctx, Op(&raftv1.SetUserState{UserId: carolID, State: "disabled"}))
	var pe *ProposedError
	if !errors.As(err, &pe) || pe.Needs() != "two more owners or admins" {
		t.Fatalf("a high change: %v", err)
	}
	if _, err := bob.Decide(ctx, pe.ID, true); err != nil {
		t.Fatal(err)
	}
	if cs, err := alice.ChangeSet(ctx, pe.ID); err != nil || !strings.Contains(strings.ToLower(cs.GetState().String()), "proposed") {
		t.Fatalf("after one more person: %v %v", cs.GetState(), err)
	}
	if _, err := dave.Decide(ctx, pe.ID, true); err != nil {
		t.Fatal(err)
	}

	// The way down waits, with the notice in GetApprovals; one admin cancels it alone.
	id = proposed(alice.Submit(ctx, Op(&raftv1.SetApprovalRequirements{Requirements: fsm.FloorTable()})))
	for _, c := range []*Client{bob, dave} {
		if _, err := c.Decide(ctx, id, true); err != nil {
			t.Fatal(err)
		}
	}
	if st, err := alice.Approvals(ctx); err != nil || st.GetPending() == nil || st.GetActive().GetHigh().GetApprovers() != 2 {
		t.Fatalf("the lowering does not wait: %v %v", st, err)
	}
	if _, err := dave.Submit(ctx, Op(&raftv1.CancelApprovalLowering{})); err != nil {
		t.Fatalf("the cancel by one admin: %v", err)
	}
	if st, err := alice.Approvals(ctx); err != nil || st.GetPending() != nil {
		t.Fatalf("after the cancel: %v %v", st, err)
	}

	// Break-glass: the offline root replaces the approvers and the waiting time.
	id = proposed(alice.Submit(ctx, Op(&raftv1.SetApprovalRequirements{Requirements: fsm.FloorTable()})))
	if _, err := alice.BreakGlass(ctx, id, root); err != nil {
		t.Fatal(err)
	}
	if st, err := alice.Approvals(ctx); err != nil || st.GetPending() != nil || st.GetActive().GetHigh().GetApprovers() != 1 {
		t.Fatalf("after break-glass: %v %v", st, err)
	}
}
