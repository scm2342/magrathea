package admin

import (
	"context"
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
