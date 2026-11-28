package server

import (
	"context"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestListProfiles (release 0.16): a profile has its groups (sorted names), strict outbound and the key rotation,
// for the edit form of the web GUI.
func TestListProfiles(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	owner := e.enroll(e.net.OwnerToken, "laptop")
	g1, g2 := &raftv1.CreateGroup{Id: mustID(ids.Group), Name: "web"}, &raftv1.CreateGroup{Id: mustID(ids.Group), Name: "db"}
	if res := e.changeSet(owner, op(g1), op(g2), op(&raftv1.PutProfile{Id: mustID(ids.Profile), Name: "servers",
		OutageBudgetMs: 72 * 3600_000, BootstrapLifetimeMs: 90 * 24 * 3600_000, ApprovalMode: "auto", StrictOutbound: true,
		KeyRotationMs: 30 * 24 * 3600_000, GroupIds: []string{g1.Id, g2.Id}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{e.srv}).ListProfiles(sctx, connect.NewRequest(&apiv1.ListProfilesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range resp.Msg.GetProfiles() {
		if p.GetName() == "servers" {
			if !slices.Equal(p.GetGroups(), []string{"db", "web"}) || !p.GetStrictOutbound() || p.GetKeyRotationMs() != 30*24*3600_000 {
				t.Errorf("profile: %v", p)
			}
			return
		}
	}
	t.Fatal("no profile servers")
}
