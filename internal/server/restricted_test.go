package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
)

// TestRestrictedCertificate (release 0.17, plans/29): an auto-restricted device gets an operational certificate
// with only mg:new-device, and the device list has the end of the restriction; after the promotion, the
// certificate has the groups of the profile.
func TestRestrictedCertificate(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	owner := e.enroll(e.net.OwnerToken, "laptop")
	prf, grp := mustID(ids.Profile), &raftv1.CreateGroup{Id: mustID(ids.Group), Name: "kiosks"}
	value, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(value))
	if res := e.changeSet(owner, op(grp), op(&raftv1.PutProfile{Id: prf, Name: "kiosk", OutageBudgetMs: 24 * 3600_000,
		BootstrapLifetimeMs: 90 * 24 * 3600_000, ApprovalMode: "auto", GroupIds: []string{grp.Id}}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: prf,
			ApprovalMode: "auto-restricted", ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(value)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	kiosk := e.enroll(value, "kiosk-1")
	if kiosk.resp.GetState() != apiv1.DeviceState_DEVICE_STATE_ACTIVE {
		t.Fatalf("state %v", kiosk.resp.GetState())
	}
	if g := parseCert(t, kiosk.resp.GetCerts().GetOperationalCert()).Groups(); !slices.Equal(g, []string{policy.GroupNewDevice}) {
		t.Fatalf("the groups of the restricted certificate: %v", g)
	}
	// The server node accepts mg:new-device at the API port (its own configuration).
	nb, err := e.srv.NodeConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(nb.GetNebulaConfig()), policy.GroupNewDevice) {
		t.Errorf("the node configuration has no rule for %s:\n%s", policy.GroupNewDevice, nb.GetNebulaConfig())
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	list, err := (&adminService{e.srv}).ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range list.Msg.GetDevices() {
		if d.GetName() == "kiosk-1" && d.GetRestrictedUntilMs() == 0 {
			t.Error("the device list has no end of the restriction")
		}
	}
	if res := e.changeSet(owner, op(&raftv1.ApproveDevice{DeviceId: kiosk.id})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// After the promotion, the device still has its restricted certificate until it renews: the node keeps the rule
	// (while the gate is open), else the device can not reach the API to renew (the VM test auto-restricted).
	nb, err = e.srv.NodeConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(nb.GetNebulaConfig()), policy.GroupNewDevice) {
		t.Errorf("after the promotion, the node configuration has no rule for %s", policy.GroupNewDevice)
	}
	r, err := kiosk.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if err != nil {
		t.Fatal(err)
	}
	if g := parseCert(t, r.Msg.GetCerts().GetOperationalCert()).Groups(); !slices.Contains(g, policy.GroupMember) ||
		!slices.Contains(g, "kiosks") || slices.Contains(g, policy.GroupNewDevice) {
		t.Fatalf("the groups after the promotion: %v", g)
	}
}
