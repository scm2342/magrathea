package admin

import (
	"context"
	"net/http"
	"regexp"
	"testing"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestDisabledUserStopsDevices (F34 of the security review of 0.11.0): disabling a user suspends the devices of the
// user (no renewal of the operational certificate); enabling the user again makes them active again.
func TestDisabledUserStopsDevices(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	bob, bobID := invite(t, alice, "bob")
	bob.Session = nil // the agent renews without a session
	// The renewal of the agent itself: without an OS user (S-70: the node refuses an AgentService call of a frontend).
	agentOfBob := bob.dev.(*Direct).Agent
	renew := func() error {
		return agentOfBob.CallAs(ctx, "", "", func(h *http.Client, base string) error {
			_, err := apiv1connect.NewAgentServiceClient(h, base).Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
			return err
		})
	}
	state := func() string {
		devs, err := alice.Hosts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range devs {
			if d.GetName() == "bob-pc" {
				return d.GetState().String()
			}
		}
		return "missing"
	}
	if err := renew(); err != nil {
		t.Fatalf("an active device of an active user: %v", err)
	}
	if _, err := alice.Submit(ctx, Op(&raftv1.SetUserState{UserId: bobID, State: "disabled"})); err != nil {
		t.Fatalf("disable bob: %v", err)
	}
	if s := state(); !regexp.MustCompile("SUSPENDED").MatchString(s) {
		t.Fatalf("bob-pc after the disable: %s", s)
	}
	// A suspended device can not call the API at all (callerStates of the server).
	if err := renew(); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a renewal of a device of a disabled user: %v", err)
	}
	if _, err := alice.Submit(ctx, Op(&raftv1.SetUserState{UserId: bobID, State: "active"})); err != nil {
		t.Fatalf("enable bob: %v", err)
	}
	if s := state(); !regexp.MustCompile("ACTIVE").MatchString(s) {
		t.Fatalf("bob-pc after the enable: %s", s)
	}
	if err := renew(); err != nil {
		t.Fatalf("a renewal after the enable: %v", err)
	}
}
