package server

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestPresence (release 0.19, plan 33, question 206): the node reports the device of a tunnel and the device of a
// long-poll, not again within 4 minutes; the device list shows the time and the node; a user without a role sees only
// the own devices, with their presence; off hides it.
func TestPresence(t *testing.T) {
	e := newEnv(t, 0)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil { // the gate of command 39
		t.Fatal(err)
	}
	owner := e.enroll(e.net.OwnerToken, "laptop")
	var ownerUser string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&ownerUser); err != nil {
		t.Fatal(err)
	}
	bob := mustID(ids.User)
	if res := e.changeSet(owner, op(&raftv1.CreateUser{Id: bob, Login: "bob", DisplayName: "Bob"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	phone := e.enroll(e.makeUserToken(owner, bob, "auto"), "phone")
	var laptopIP string
	if err := e.state.QueryRow(`SELECT ip4 FROM devices WHERE id = ?`, owner.id).Scan(&laptopIP); err != nil {
		t.Fatal(err)
	}
	_, done := e.srv.polls.begin(phone.id) // the agent of the phone waits in a long-poll
	defer done()
	n, err := e.srv.ReportPresence(ctx, []netip.Addr{netip.MustParseAddr(laptopIP), netip.MustParseAddr("10.87.99.99")})
	if err != nil || n != 2 {
		t.Fatalf("the report: %d %v", n, err)
	}
	if n, err := e.srv.ReportPresence(ctx, []netip.Addr{netip.MustParseAddr(laptopIP)}); err != nil || n != 0 {
		t.Errorf("a report within 4 minutes: %d %v", n, err)
	}
	list := func(user string) map[string]*apiv1.Device {
		t.Helper()
		sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
		resp, err := (&adminService{e.srv}).ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{IncludeNodes: true}))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]*apiv1.Device{}
		for _, d := range resp.Msg.GetDevices() {
			out[d.GetName()] = d
		}
		return out
	}
	all := list(ownerUser)
	if d := all["laptop"]; d.GetLastSeenMs() == 0 || len(d.GetSeenVia()) != 1 || d.GetSeenVia()[0] != "n1" {
		t.Errorf("the laptop: %v %v", d.GetLastSeenMs(), d.GetSeenVia())
	}
	if all["phone"].GetLastSeenMs() == 0 {
		t.Error("the phone (a long-poll) is not seen")
	}
	mine := list(bob)
	if len(mine) != 1 || mine["phone"] == nil || mine["phone"].GetLastSeenMs() == 0 {
		t.Errorf("a user without a role: %v", mine)
	}
	// A revoked device is not shown as connected (its observation is from before the revocation).
	if res := e.changeSet(owner, op(&raftv1.SetDeviceState{DeviceId: phone.id, State: "revoked"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if d := list(ownerUser)["phone"]; d.GetLastSeenMs() != 0 || len(d.GetSeenVia()) != 0 {
		t.Errorf("a revoked device: %v %v", d.GetLastSeenMs(), d.GetSeenVia())
	}
	if res := e.changeSet(owner, op(&raftv1.SetPresence{On: false})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if d := list(ownerUser)["laptop"]; d.GetLastSeenMs() != 0 || len(d.GetSeenVia()) != 0 {
		t.Errorf("off: %v %v", d.GetLastSeenMs(), d.GetSeenVia())
	}
	if n, err := e.srv.ReportPresence(ctx, []netip.Addr{netip.MustParseAddr(laptopIP)}); err != nil || n != 0 {
		t.Errorf("a report when off: %d %v", n, err)
	}
}
