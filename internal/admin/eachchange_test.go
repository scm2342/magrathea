package admin

import (
	"context"
	"errors"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestStepUpEachChange (question 141): with auth.step_up.each_change, a change set without a step-up for it is
// refused (also a low one); the client asks for the password and the TOTP code (ChangeStepUp) and makes the
// step-up for the change set.
func TestStepUpEachChange(t *testing.T) {
	c := owner(t)
	ctx := context.Background()
	setupLogin(t, c, "alice")
	if _, err := c.Submit(ctx, Op(&raftv1.SetStepUpEachChange{Enabled: true})); err != nil {
		t.Fatalf("on: %v", err)
	}
	if who, err := c.WhoAmI(ctx); err != nil || !who.GetStepUpEachChange() {
		t.Fatalf("WhoAmI: %v %v", who.GetStepUpEachChange(), err)
	}
	group := func(name string) *raftv1.Operation {
		id, _ := c.NewID(ids.Group)
		return Op(&raftv1.CreateGroup{Id: id, Name: name})
	}
	if _, err := c.Submit(ctx, group("a")); err == nil || !strings.Contains(err.Error(), "each_change") {
		t.Fatalf("a change set without the step-up: %v", err)
	}
	asked := 0
	c.ChangeStepUp = func(context.Context) (string, string, error) {
		asked++
		return "a long password for alice", freshCode(t, c), nil
	}
	if _, err := c.Submit(ctx, group("b")); err != nil || asked != 1 {
		t.Fatalf("with the step-up for the change set: %v (asked %d)", err, asked)
	}
}

// TestRecommendEachChange (S-03 of the review of 2026-11-29): with two or more active owners and admins and without
// the step-up for each change set, WhoAmI recommends it; with one admin, or with the setting on, it does not.
func TestRecommendEachChange(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	if who, err := alice.WhoAmI(ctx); err != nil || who.GetRecommendEachChange() {
		t.Fatalf("one admin: %v %v", who.GetRecommendEachChange(), err)
	}
	bob, _ := invite(t, alice, "bob")
	uid, err := alice.UserID(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Submit(ctx, Op(&raftv1.SetUserRoles{UserId: uid, Roles: []string{"admin"}})); err != nil {
		t.Fatal(err)
	}
	setupLogin(t, bob, "bob")
	if who, err := alice.WhoAmI(ctx); err != nil || !who.GetRecommendEachChange() {
		t.Fatalf("two admins: %v %v", who.GetRecommendEachChange(), err)
	}
	alice.ChangeStepUp = func(context.Context) (string, string, error) {
		return "a long password for alice", freshCode(t, alice), nil
	}
	// Two admins: the change needs the approval of bob.
	_, err = alice.Submit(ctx, Op(&raftv1.SetStepUpEachChange{Enabled: true}))
	var pe *ProposedError
	if !errors.As(err, &pe) {
		t.Fatalf("on: %v, want a proposal", err)
	}
	if _, err := bob.Decide(ctx, pe.ID, true); err != nil {
		t.Fatal(err)
	}
	if who, _ := alice.WhoAmI(ctx); who.GetRecommendEachChange() {
		t.Fatal("the setting is on: no recommendation")
	}
}
