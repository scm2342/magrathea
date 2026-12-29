package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// TestWorkloadInstanceGuards (S-623): the class gives the name and the groups of an instance. A change set does not
// give an instance a device group (a source group), another name or a membership, and an instance is not the host
// of a service or of a WireGuard bridge.
func TestWorkloadInstanceGuards(t *testing.T) {
	e, laptop, class := workloadEnv(t)
	ctx := context.Background()
	e.classToken(laptop, class, "mgw_one", "", 1)
	req, _, _ := e.workloadRequest("mgw_one", "app", "web")
	resp, err := e.enrollClient().EnrollWorkload(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	dev := resp.Msg.GetEnrollment().GetDeviceId()
	staff := mustID(ids.Group)
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: staff, Name: "staff"}),
		&raftv1.Operation{Op: &raftv1.Operation_SetDeviceServices{SetDeviceServices: &raftv1.SetDeviceServices{Mode: "all"}}},
		admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	for name, o := range map[string]*raftv1.Operation{
		"SetDeviceGroups": op(&raftv1.SetDeviceGroups{DeviceId: dev, GroupIds: []string{staff}}),
		"SetGroupMembers": op(&raftv1.SetGroupMembers{GroupId: staff, DeviceIds: []string{dev}}),
		"RenameDevice":    op(&raftv1.RenameDevice{DeviceId: dev, Name: "foo"}),
		"PutService": {Op: &raftv1.Operation_PutService{PutService: &raftv1.PutService{Id: mustID(ids.DeviceService),
			Name: "svc", HostIds: []string{dev}, Ports: []uint32{443}}}},
		"PutWireGuardBridge": {Op: &raftv1.Operation_PutWireGuardBridge{PutWireGuardBridge: &raftv1.PutWireGuardBridge{
			Id: mustID(ids.WireGuardBridge), Name: "wg", DeviceId: dev, Endpoint: "wg.example:51820"}}},
	} {
		res := e.changeSet(laptop, o)
		if !res.Rejected() {
			t.Errorf("%s on an instance: accepted", name)
		} else if !strings.Contains(res.Reason, "instance") && !strings.Contains(res.Reason, "no agent of its own") {
			t.Errorf("%s: the reason %q does not name the instance", name, res.Reason)
		}
	}
}

// TestWorkloadSuspendedNoIssue (S-624): an instance of a suspended class gets no operational certificate on each path
// that issues (not only Renew), and its entitlement is not operational, so that the signer does not sign one.
func TestWorkloadSuspendedNoIssue(t *testing.T) {
	e, laptop, class := workloadEnv(t)
	ctx := context.Background()
	e.classToken(laptop, class, "mgw_one", "", 1)
	req, _, webKey := e.workloadRequest("mgw_one", "app", "web")
	resp, err := e.enrollClient().EnrollWorkload(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	dev := resp.Msg.GetEnrollment().GetDeviceId()
	if res := e.changeSet(laptop, op(&raftv1.SetWorkloadClassState{ClassId: class, State: "suspended"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	hc := apiclient.New([][]byte{e.net.TLSPin}, webKey, e.net.NodeID)
	if _, err := apiv1connect.NewAgentServiceClient(hc, e.url).Renew(ctx,
		connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err == nil {
		t.Error("Renew of an instance of a suspended class")
	}
	st, err := apiv1connect.NewEnrollServiceClient(hc, e.url).GetEnrollmentStatus(ctx,
		connect.NewRequest(&apiv1.GetEnrollmentStatusRequest{}))
	if err == nil && len(st.Msg.GetCerts().GetOperationalCert()) > 0 {
		t.Error("GetEnrollmentStatus issued an operational certificate to an instance of a suspended class")
	}
	ent, err := statemodel.Entitlement(ctx, e.state, dev)
	if err != nil {
		t.Fatal(err)
	}
	if ent.GetOperational() {
		t.Error("the entitlement of an instance of a suspended class is operational")
	}
}

// TestWorkloadRevokeDurable (S-625): after an admin revokes an instance, the same pod does not enroll again with its
// ServiceAccount token, and a token with the fixed name of the instance does not enroll again into that name. A new
// pod enrolls.
func TestWorkloadRevokeDurable(t *testing.T) {
	k := newK8sTestEnv(t)
	e, ctx := k.e, context.Background()
	prf, grp, class := mustID(ids.Profile), mustID(ids.Group), mustID(ids.WorkloadClass)
	if res := e.changeSet(k.owner, op(&raftv1.CreateGroup{Id: grp, Name: "app"}),
		op(&raftv1.PutProfile{Id: prf, Name: "app", OutageBudgetMs: 3600_000, BootstrapLifetimeMs: 600_000,
			ApprovalMode: "auto", GroupIds: []string{grp}, StrictOutbound: true}),
		op(&raftv1.PutWorkloadClass{Id: class, Name: "app", ProfileId: prf, MaxInstances: 3,
			K8SClusterId: k.cluster.Id, K8SNamespace: "apps", K8SServiceAccount: "api", K8SServiceAccountUid: "sa-2"}),
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	c := e.enrollClient()
	request := func(token string) *apiv1.EnrollWorkloadRequest {
		req, _, _ := e.workloadRequest("unused", "app", "")
		b := &apiv1.WorkloadEnrollBody{}
		if err := proto.Unmarshal(req.GetBody().GetBody(), b); err != nil {
			t.Fatal(err)
		}
		signer, _, _ := sign.GenerateEd25519()
		b.TokenHash, b.Keys, b.SigningPubkey = nil, "memory", signer.Public().Key
		signed, err := sign.SignMessage(sign.PurposeWorkloadEnroll, b, signer)
		if err != nil {
			t.Fatal(err)
		}
		return &apiv1.EnrollWorkloadRequest{Body: signed, K8SToken: token}
	}
	resp, err := c.EnrollWorkload(ctx, connect.NewRequest(request(k.kc.token("apps", "api", "sa-2"))))
	if err != nil {
		t.Fatal(err)
	}
	dev := resp.Msg.GetEnrollment().GetDeviceId()
	if res := e.changeSet(k.owner, op(&raftv1.SetDeviceState{DeviceId: dev, State: "revoked"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	k.kc.pod = 0 // the same pod again, with a newer token
	time.Sleep(1100 * time.Millisecond)
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(request(k.kc.token("apps", "api", "sa-2")))); err == nil ||
		!strings.Contains(err.Error(), "revoked") {
		t.Errorf("the revoked pod enrolls again: %v", err)
	}
	k.kc.pod = 1 // another pod
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(request(k.kc.token("apps", "api", "sa-2")))); err != nil {
		t.Errorf("a new pod: %v", err)
	}
}

// TestWorkloadRevokeFixedName (S-625): the admin revocation of an instance revokes the open tokens with its fixed
// name.
func TestWorkloadRevokeFixedName(t *testing.T) {
	e, laptop, class := workloadEnv(t)
	ctx := context.Background()
	e.classToken(laptop, class, "mgw_fixed", "web", 3)
	req, _, _ := e.workloadRequest("mgw_fixed", "app", "web")
	resp, err := e.enrollClient().EnrollWorkload(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(laptop, op(&raftv1.SetDeviceState{DeviceId: resp.Msg.GetEnrollment().GetDeviceId(),
		State: "revoked"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	req, _, _ = e.workloadRequest("mgw_fixed", "app", "web")
	if _, err := e.enrollClient().EnrollWorkload(ctx, connect.NewRequest(req)); err == nil {
		t.Error("the token with the fixed name of a revoked instance enrolls again")
	}
}
