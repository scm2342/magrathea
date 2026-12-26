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
}
