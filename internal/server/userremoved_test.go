package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/pki"
)

// TestRemovedUserDevices (release 0.33.2): after the removal of a user with a device and an unmanaged device, the
// login of the user is its ID (not a valid login). The device list (each filter), the blocklist of the
// configuration and the issue log still operate; the devices of the removed user show the old login with a mark.
func TestRemovedUserDevices(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var owner string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	bob := mustID(ids.User)
	if res := e.changeSet(laptop, op(&raftv1.CreateUser{Id: bob, Login: "bob", DisplayName: "Bob"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	phone := e.enroll(e.makeUserToken(laptop, bob, "auto"), "phone")

	// An unmanaged device of bob with a certificate that is not expired (the blocklist reads its groups).
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	day := int64(24 * time.Hour / time.Millisecond)
	simon := mustID(ids.Device)
	if res := e.changeSet(laptop,
		&raftv1.Operation{Op: &raftv1.Operation_SetUnmanagedClients{SetUnmanagedClients: &raftv1.SetUnmanagedClients{MaxLifetimeMs: 90 * day}}},
		&raftv1.Operation{Op: &raftv1.Operation_AddUnmanagedDevice{AddUnmanagedDevice: &raftv1.AddUnmanagedDevice{DeviceId: simon,
			Name: "simon", OwnerUserId: bob, NebulaPubkey: pub, LifetimeMs: 30 * day}}},
		&raftv1.Operation{Op: &raftv1.Operation_AuthorizeUnmanagedCertificate{
			AuthorizeUnmanagedCertificate: &raftv1.AuthorizeUnmanagedCertificate{DeviceId: simon, LifetimeMs: 30 * day}}},
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: owner, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	svc := &adminService{e.srv}
	if _, err := svc.IssueUnmanagedCertificate(sctx, connect.NewRequest(&apiv1.IssueUnmanagedCertificateRequest{Device: "simon"})); err != nil {
		t.Fatal(err)
	}

	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_RemoveUser{RemoveUser: &raftv1.RemoveUser{UserId: bob}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// The issue log of the certificate of simon reaches the state machine after the removal.
	if _, err := e.srv.ReplicateIssueLogOnce(ctx); err != nil {
		t.Fatalf("the issue log after the removal: %v", err)
	}
	var logged int
	if err := e.state.QueryRow(`SELECT count(*) FROM issued_certs WHERE device_id = ?`, simon).Scan(&logged); err != nil ||
		logged != 1 {
		t.Errorf("the issue log of simon after the removal: %d lines, want 1 (%v)", logged, err)
	}
	if _, err := e.srv.blocklist(ctx); err != nil {
		t.Fatalf("the blocklist after the removal: %v", err)
	}
	for _, st := range []apiv1.DeviceState{apiv1.DeviceState_DEVICE_STATE_UNSPECIFIED, apiv1.DeviceState_DEVICE_STATE_ACTIVE,
		apiv1.DeviceState_DEVICE_STATE_REVOKED} {
		resp, err := svc.ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{State: st}))
		if err != nil {
			t.Fatalf("ListDevices %v: %v", st, err)
		}
		owners := map[string]string{}
		for _, d := range resp.Msg.GetDevices() {
			owners[d.GetId()] = d.GetOwner()
		}
		if st == apiv1.DeviceState_DEVICE_STATE_ACTIVE {
			if _, ok := owners[phone.id]; ok || owners[laptop.id] == "" {
				t.Errorf("ListDevices active: %v", owners)
			}
			continue
		}
		if owners[phone.id] != "bob (removed)" || owners[simon] != "bob (removed)" {
			t.Errorf("ListDevices %v: the owners %v, want bob (removed) for the devices of bob", st, owners)
		}
	}
}

// TestRemovedUserEnable (S-93, SR-2026-12-04): through the API of the node, a removed user can not be set active
// again, so it gets no token and no device that stops the policy model of the network.
func TestRemovedUserEnable(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	bob := mustID(ids.User)
	if res := e.changeSet(laptop, op(&raftv1.CreateUser{Id: bob, Login: "bob", DisplayName: "Bob"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_RemoveUser{RemoveUser: &raftv1.RemoveUser{UserId: bob}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_SetUserState{SetUserState: &raftv1.SetUserState{UserId: bob, State: "active"}}})
	if !res.Rejected() || !strings.Contains(res.Reason, "is removed") {
		t.Fatalf("a removed user set active again: rejected %v, %q", res.Rejected(), res.Reason)
	}
}
