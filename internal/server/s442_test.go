package server

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestS442PendingNamesAPI (S-442, SR-2026-12-19): a host requests a service with a name directly in the zone outside
// the offer through RequestService; the service waits. The name is not reserved: CreateUser with that login passes.
// The list shows the requested name, so the approval from the list names it, and the approval is refused because the
// name is not free now. A waiting service whose name is still free gets it with the approval from the list.
func TestS442PendingNamesAPI(t *testing.T) {
	e, laptop, web, _ := serviceEnv(t)
	ctx := context.Background()
	var user, prf, share string
	if err := e.state.QueryRow(`SELECT (SELECT owner_user_id FROM devices WHERE id = ?1),
		(SELECT owner_profile_id FROM devices WHERE id = ?2), (SELECT id FROM groups WHERE name = 'share-git')`,
		laptop.id, web.id).Scan(&user, &prf, &share); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(laptop, op(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
		Groups: []string{share}, Max: 3, Approval: "none", ZoneNames: []string{"web*"}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	var at int64
	request := func(name, zone string) {
		t.Helper()
		at = max(at+1, time.Now().UnixMilli())
		s, err := sign.SignMessage(sign.PurposeServiceRequest, &signv1.DeviceServiceRequest{Version: 1,
			NetworkId: e.net.NetworkID, DeviceId: web.id, TimeMs: at, Name: name, Ports: []uint32{443},
			Groups: []string{"share-git"}, ZoneNames: []string{zone}}, web.signer)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := web.client.RequestService(ctx, connect.NewRequest(&apiv1.RequestServiceRequest{Request: s}))
		if err != nil || resp.Msg.GetState() != "pending" {
			t.Fatalf("the request of %s: %v %v", name, resp, err)
		}
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	approval := func(name string) *raftv1.ApproveService {
		t.Helper()
		r, err := (&adminService{e.srv}).ListDeviceServices(sctx, connect.NewRequest(&apiv1.ListDeviceServicesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range r.Msg.GetServices() {
			if s.GetName() == name {
				return &raftv1.ApproveService{Id: s.GetId(), Ports: s.GetPorts(), Groups: s.GetGroupIds(),
					ZoneNames: s.GetZoneNames()}
			}
		}
		t.Fatalf("no service %s in the list", name)
		return nil
	}

	request("shop", "bob")
	if res := e.changeSet(laptop, op(&raftv1.CreateUser{Id: mustID(ids.User), Login: "bob", DisplayName: "Bob"})); res.
		Rejected() {
		t.Fatalf("a new login with the name of a waiting service: %s", res.Reason)
	}
	shop := approval("shop")
	if !slices.Equal(shop.GetZoneNames(), []string{"bob"}) {
		t.Errorf("the list shows the names %v, want the requested name", shop.GetZoneNames())
	}
	if res := e.changeSet(laptop, op(shop)); !res.Rejected() || !strings.Contains(res.Reason, "bob") {
		t.Errorf("the approval of a name that is not free: %v", res.Reason)
	}

	request("docs", "manual")
	if res := e.changeSet(laptop, op(approval("docs"))); res.Rejected() {
		t.Fatalf("the approval from the list: %s", res.Reason)
	}
	var owner string
	if err := e.state.QueryRow(`SELECT s.name FROM service_names n JOIN services s ON s.id = n.service_id
		WHERE n.name = 'manual'`).Scan(&owner); err != nil || owner != "docs" {
		t.Errorf("the name manual after the approval: %q %v", owner, err)
	}
}
