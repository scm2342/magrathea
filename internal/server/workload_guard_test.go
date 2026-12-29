package server

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/ids"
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

