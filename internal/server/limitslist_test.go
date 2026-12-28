package server

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestLimitsInLists (plan 68 §4.10, §5, USE-14): the group list has the limits of the group layer, and the user list
// the effective limits of the user devices with their layers and the number of groups with a value.
func TestLimitsInLists(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	owner := e.enroll(e.net.OwnerToken, "laptop")
	var user, netID string
	if err := e.state.QueryRow(`SELECT owner_user_id, network_id FROM devices WHERE id = ?`, owner.id).
		Scan(&user, &netID); err != nil {
		t.Fatal(err)
	}
	for i, g := range []struct {
		name    string
		confirm int64
	}{{"contractors", 8 * 3600_000}, {"night", 10 * 3600_000}, {"plain", -1}} {
		id := mustID(ids.Group)
		var confirm any
		if g.confirm >= 0 {
			confirm = g.confirm
		}
		if _, err := e.state.Exec(`INSERT INTO groups (id, network_id, name, description, created_ms, confirm_ms)
			VALUES (?, ?, ?, '', ?, ?)`, id, netID, g.name, int64(i+1), confirm); err != nil {
			t.Fatal(err)
		}
		if _, err := e.state.Exec(`INSERT INTO user_groups (user_id, group_id) VALUES (?, ?)`, user, id); err != nil {
			t.Fatal(err)
		}
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	a := &adminService{e.srv}
	gs, err := a.ListGroups(sctx, connect.NewRequest(&apiv1.ListGroupsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][2]int64{}
	for _, g := range gs.Msg.GetGroups() {
		got[g.GetName()] = [2]int64{g.GetIdleMs(), g.GetConfirmMs()}
	}
	if got["contractors"] != [2]int64{-1, 8 * 3600_000} || got["plain"] != [2]int64{-1, -1} {
		t.Errorf("the limits of the groups: %v", got)
	}
	us, err := a.ListUsers(sctx, connect.NewRequest(&apiv1.ListUsersRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	var u *apiv1.User
	for _, x := range us.Msg.GetUsers() {
		if x.GetId() == user {
			u = x
		}
	}
	if u.GetEffectiveConfirmMs() != 8*3600_000 || u.GetEffectiveConfirmLayer() != "group:contractors" ||
		u.GetConfirmGroups() != 2 || u.GetEffectiveIdleMs() != 30*24*3600_000 || u.GetEffectiveIdleLayer() != "network" {
		t.Errorf("the effective limits of the user: %v", u)
	}
	// Plan 70 §10a: the devices of the user and the device limit, in the user list and for the own page.
	if u.GetDeviceCount() != 1 || u.GetDeviceLimit() != 20 || u.GetOwnDeviceLimit() != -1 {
		t.Errorf("the device limit of the user: %d of %d, own %d", u.GetDeviceCount(), u.GetDeviceLimit(), u.GetOwnDeviceLimit())
	}
	if _, err := e.state.Exec(`UPDATE users SET device_limit = 5 WHERE id = ?`, user); err != nil {
		t.Fatal(err)
	}
	who, err := (&authService{e.srv}).WhoAmI(context.WithValue(sctx, deviceKey{}, &device{id: owner.id}),
		connect.NewRequest(&apiv1.WhoAmIRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if who.Msg.GetDeviceCount() != 1 || who.Msg.GetDeviceLimit() != 5 {
		t.Errorf("whoami: %d of %d devices", who.Msg.GetDeviceCount(), who.Msg.GetDeviceLimit())
	}
	if who.Msg.GetDeviceLimitWaits() || u.GetDeviceLimitWaits() {
		t.Error("the limit waits with the gate open")
	}
	// S-612: without the gate, no node refuses a device; the frontends must not say that it is refused.
	if _, err := e.state.Exec(`DELETE FROM enabled_features WHERE feature = 'check/device-limit'`); err != nil {
		t.Fatal(err)
	}
	if who, err = (&authService{e.srv}).WhoAmI(context.WithValue(sctx, deviceKey{}, &device{id: owner.id}),
		connect.NewRequest(&apiv1.WhoAmIRequest{})); err != nil || !who.Msg.GetDeviceLimitWaits() {
		t.Errorf("whoami before the gate: waits %v, %v", who.Msg.GetDeviceLimitWaits(), err)
	}
	if us, err = a.ListUsers(sctx, connect.NewRequest(&apiv1.ListUsersRequest{})); err != nil ||
		!us.Msg.GetUsers()[0].GetDeviceLimitWaits() {
		t.Errorf("the users before the gate: %v, %v", us, err)
	}
	if ns, err := a.ListNodes(sctx, connect.NewRequest(&apiv1.ListNodesRequest{})); err != nil || !ns.Msg.GetDeviceLimitWaits() {
		t.Errorf("the nodes before the gate: %v", err)
	}
}
