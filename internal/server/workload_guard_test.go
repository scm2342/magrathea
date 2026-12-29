package server

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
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
