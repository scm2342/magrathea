package admin

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// gkNode is a server node with the lists of the operations of the gatekeepers.
type gkNode struct {
	apiv1connect.UnimplementedAdminServiceHandler
	list *apiv1.ListGatekeepersResponse
}

func (n *gkNode) ListGatekeepers(context.Context, *connect.Request[apiv1.ListGatekeepersRequest]) (*connect.Response[apiv1.ListGatekeepersResponse], error) {
	return connect.NewResponse(n.list), nil
}

func (n *gkNode) ListGroups(context.Context, *connect.Request[apiv1.ListGroupsRequest]) (*connect.Response[apiv1.ListGroupsResponse], error) {
	return connect.NewResponse(&apiv1.ListGroupsResponse{Groups: []*apiv1.Group{{Id: "grp_1", Name: "managed"}}}), nil
}

func (n *gkNode) ListProfiles(context.Context, *connect.Request[apiv1.ListProfilesRequest]) (*connect.Response[apiv1.ListProfilesResponse], error) {
	return connect.NewResponse(&apiv1.ListProfilesResponse{Profiles: []*apiv1.Profile{{Id: "prf_1", Name: "laptops"}}}), nil
}

func (n *gkNode) ListDevices(context.Context, *connect.Request[apiv1.ListDevicesRequest]) (*connect.Response[apiv1.ListDevicesResponse], error) {
	return connect.NewResponse(&apiv1.ListDevicesResponse{Devices: []*apiv1.Device{{Id: "dev_1", Name: "laptop",
		State: apiv1.DeviceState_DEVICE_STATE_ACTIVE}}}), nil
}

// TestGatekeeperOps (plan 79 step f1): the operations of the frontends. A new gatekeeper gets the defaults of the
// frontends (the percents 2 and 5, which the state machine keeps as 0 without them), a new key and ID; a change keeps
// each value that the spec does not give (SetGatekeeper replaces all settings), also a percent of 0; the rotation
// makes a new key; the decision needs held entries or a brake; an exemption needs a reason and at most 7 days; a
// revoked gatekeeper has no operation.
func TestGatekeeperOps(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	wonko := &apiv1.GatekeeperInfo{Id: "gtk_1", Name: "wonko", Settings: &raftv1.GatekeeperSettings{ScopeKind: "group",
		ScopeId: "grp_1", Mode: "required", FreshMs: 3600_000, GraceMs: 86400_000, BrakeCount: 3, BrakePercent: 0,
		WindowCount: 9, WindowPercent: 0, Help: "Ask IT", ExpiresMs: now.Add(time.Hour).UnixMilli()}}
	old := &apiv1.GatekeeperInfo{Id: "gtk_2", Name: "old", RevokedMs: 1, Settings: &raftv1.GatekeeperSettings{ExpiresMs: 2}}
	node := &gkNode{list: &apiv1.ListGatekeepersResponse{Enabled: true, Gatekeepers: []*apiv1.GatekeeperInfo{wonko, old}}}
	_, h := apiv1connect.NewAdminServiceHandler(node)
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx := context.Background()
	c, err := New(ctx, nodeDev{url: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.Now = func() time.Time { return now }

	cr, seed, err := c.CreateGatekeeperOp(ctx, GatekeeperSpec{Name: "zaphod", Profile: "laptops"})
	if err != nil {
		t.Fatal(err)
	}
	st := cr.GetSettings()
	if !strings.HasPrefix(cr.GetId(), "gtk_") || len(cr.GetPublicKey()) != 32 || len(seed) != 32 ||
		st.GetScopeKind() != "profile" || st.GetScopeId() != "prf_1" || st.GetMode() != "verdict" ||
		st.GetBrakeCount() != 10 || st.GetBrakePercent() != 2 || st.GetWindowCount() != 30 || st.GetWindowPercent() != 5 ||
		st.GetFreshMs() != 24*3600_000 || st.GetGraceMs() != 7*24*3600_000 ||
		st.GetExpiresMs() != now.Add(90*24*time.Hour).UnixMilli() {
		t.Errorf("create: %v", cr)
	}
	zero := uint32(0)
	if cr, _, err = c.CreateGatekeeperOp(ctx, GatekeeperSpec{Name: "z", Group: "managed", BrakePercent: &zero}); err != nil ||
		cr.GetSettings().GetBrakePercent() != 0 || cr.GetSettings().GetScopeKind() != "group" {
		t.Errorf("create with the percent 0: %v %v", cr, err)
	}
	for _, bad := range []GatekeeperSpec{{Name: "z"}, {Name: "z", Group: "managed", Profile: "laptops"},
		{Name: "z", Group: "nothing"}, {Group: "managed"}, {Name: "z", Group: "managed", Mode: "strict"}} {
		if _, _, err := c.CreateGatekeeperOp(ctx, bad); err == nil {
			t.Errorf("create %+v: no error", bad)
		}
	}

	count, day := uint32(5), 24*time.Hour
	set, err := c.SetGatekeeperOp(ctx, "wonko", GatekeeperSpec{BrakeCount: &count, JoinGrace: &day})
	if err != nil {
		t.Fatal(err)
	}
	if s := set.GetSettings(); set.GetGatekeeperId() != "gtk_1" || s.GetBrakeCount() != 5 || s.GetJoinGraceMs() != 86400_000 ||
		s.GetMode() != "required" || s.GetWindowCount() != 9 || s.GetBrakePercent() != 0 || s.GetHelp() != "Ask IT" ||
		s.GetExpiresMs() != wonko.GetSettings().GetExpiresMs() || s.GetScopeId() != "grp_1" {
		t.Errorf("set: %v", set)
	}
	if _, err := c.SetGatekeeperOp(ctx, "old", GatekeeperSpec{BrakeCount: &count}); err == nil ||
		!strings.Contains(err.Error(), "revoked") {
		t.Errorf("set of a revoked gatekeeper: %v", err)
	}
	if _, err := c.SetGatekeeperOp(ctx, "gtk_1", GatekeeperSpec{Name: "other"}); err == nil {
		t.Error("set of the name: no error")
	}

	rot, seed2, err := c.RotateGatekeeperKeyOp(ctx, "gtk_1")
	if err != nil || rot.GetGatekeeperId() != "gtk_1" || len(rot.GetPublicKey()) != 32 || len(seed2) != 32 {
		t.Errorf("rotate: %v %v", rot, err)
	}
	for _, a := range []string{"pause", "resume", "revoke"} {
		if op, err := c.GatekeeperOp(ctx, "wonko", a); err != nil || op == nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	if _, err := c.GatekeeperOp(ctx, "wonko", "apply"); err == nil || !strings.Contains(err.Error(), "no brake") {
		t.Errorf("apply without held entries: %v", err)
	}
	wonko.Held = []*apiv1.HeldVerdict{{DeviceId: "dev_1"}}
	if op, err := c.GatekeeperOp(ctx, "wonko", "drop"); err != nil || op.GetDecideGatekeeperHold().GetApply() {
		t.Errorf("drop: %v %v", op, err)
	}
	if op, err := c.GatekeeperOp(ctx, "wonko", "apply"); err != nil || !op.GetDecideGatekeeperHold().GetApply() {
		t.Errorf("apply: %v %v", op, err)
	}

	ex, err := c.ExemptDeviceOp(ctx, "laptop", 0, " travel ")
	if err != nil || ex.GetDeviceId() != "dev_1" || ex.GetReason() != "travel" ||
		ex.GetUntilMs() != now.Add(24*time.Hour).UnixMilli() || ex.GetEnd() {
		t.Errorf("exempt: %v %v", ex, err)
	}
	if _, err := c.ExemptDeviceOp(ctx, "laptop", 8*24*time.Hour, "x"); err == nil {
		t.Error("an exemption of 8 days: no error")
	}
	if _, err := c.ExemptDeviceOp(ctx, "laptop", time.Hour, ""); err == nil {
		t.Error("an exemption without a reason: no error")
	}
	if un, err := c.UnexemptDeviceOp(ctx, "laptop"); err != nil || !un.GetEnd() || un.GetDeviceId() != "dev_1" {
		t.Errorf("unexempt: %v %v", un, err)
	}
}

func (n *gkNode) ListK8SClusters(context.Context, *connect.Request[apiv1.ListK8SClustersRequest]) (*connect.Response[apiv1.ListK8SClustersResponse], error) {
	return connect.NewResponse(&apiv1.ListK8SClustersResponse{Clusters: []*apiv1.K8SClusterInfo{{
		Cluster: &raftv1.PutK8SCluster{Id: "k8c_1", Name: "prod"},
		Publications: []*apiv1.K8SPublication{{Publication: &raftv1.PublishService{Id: "k8p_1", Namespace: "it",
			Service: "mdm"}}}}}}), nil
}

// TestGatekeeperDestinationsSpec (plan 79 step g): the right presence and the destinations for the repair. A
// destination is a device or a Kubernetes Service with a protocol and ports; a change without destinations keeps the
// destinations without the gone targets; "none" removes all; a wrong form or an unknown target is an error.
func TestGatekeeperDestinationsSpec(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	wonko := &apiv1.GatekeeperInfo{Id: "gtk_1", Name: "wonko", Settings: &raftv1.GatekeeperSettings{ScopeKind: "group",
		ScopeId: "grp_1", Mode: "verdict", ExpiresMs: now.Add(time.Hour).UnixMilli(), Presence: true,
		Destinations: []*raftv1.GatekeeperDestination{
			{TargetKind: "device", TargetId: "dev_1", Proto: "tcp", Ports: []uint32{443, 8443}},
			{TargetKind: "device", TargetId: "dev_9", Proto: "udp", Ports: []uint32{53}}}},
		DestinationNames: []string{"laptop", ""}}
	node := &gkNode{list: &apiv1.ListGatekeepersResponse{Enabled: true, Gatekeepers: []*apiv1.GatekeeperInfo{wonko}}}
	_, h := apiv1connect.NewAdminServiceHandler(node)
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx := context.Background()
	c, err := New(ctx, nodeDev{url: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.Now = func() time.Time { return now }

	if got := strings.Join(GatekeeperDestinations(wonko), " "); got != "laptop:tcp/443,8443 dev_9 (gone):udp/53" {
		t.Errorf("the text: %q", got)
	}
	yes := true
	cr, _, err := c.CreateGatekeeperOp(ctx, GatekeeperSpec{Name: "z", Group: "managed", Presence: &yes,
		Destinations: []string{"laptop:tcp/443, 8443", "prod/it/mdm:udp/1194"}})
	if err != nil {
		t.Fatal(err)
	}
	d := cr.GetSettings().GetDestinations()
	if !cr.GetSettings().GetPresence() || len(d) != 2 || d[0].GetTargetKind() != "device" || d[0].GetTargetId() != "dev_1" ||
		d[0].GetProto() != "tcp" || len(d[0].GetPorts()) != 2 || d[0].GetPorts()[1] != 8443 ||
		d[1].GetTargetKind() != "k8s-service" || d[1].GetTargetId() != "k8p_1" || d[1].GetProto() != "udp" {
		t.Errorf("create: %v", cr)
	}
	if cr, _, err = c.CreateGatekeeperOp(ctx, GatekeeperSpec{Name: "z", Group: "managed"}); err != nil ||
		cr.GetSettings().GetPresence() || len(cr.GetSettings().GetDestinations()) != 0 {
		t.Errorf("create without: %v %v", cr, err)
	}
	for _, bad := range []string{"laptop", "laptop:tcp", "laptop:icmp/1", "laptop:tcp/0", "laptop:tcp/65536",
		"laptop:tcp/x", "nothing:tcp/1", "prod/it:tcp/1", "prod/it/other:tcp/1", "dev/it/mdm:tcp/1", ":tcp/1"} {
		if _, _, err := c.CreateGatekeeperOp(ctx, GatekeeperSpec{Name: "z", Group: "managed",
			Destinations: []string{bad}}); err == nil {
			t.Errorf("the destination %q: no error", bad)
		}
	}

	set, err := c.SetGatekeeperOp(ctx, "wonko", GatekeeperSpec{Help: new(string)})
	if err != nil {
		t.Fatal(err)
	}
	if d := set.GetSettings().GetDestinations(); !set.GetSettings().GetPresence() || len(d) != 1 || d[0].GetTargetId() != "dev_1" {
		t.Errorf("set keeps the live destinations and the presence: %v", set)
	}
	no := false
	if set, err = c.SetGatekeeperOp(ctx, "wonko", GatekeeperSpec{Presence: &no, Destinations: []string{"none"}}); err != nil ||
		set.GetSettings().GetPresence() || len(set.GetSettings().GetDestinations()) != 0 {
		t.Errorf("set presence off and none: %v %v", set, err)
	}
	if set, err = c.SetGatekeeperOp(ctx, "wonko", GatekeeperSpec{Destinations: []string{"prod/it/mdm:tcp/443"}}); err != nil ||
		len(set.GetSettings().GetDestinations()) != 1 || set.GetSettings().GetDestinations()[0].GetTargetId() != "k8p_1" {
		t.Errorf("set replaces: %v %v", set, err)
	}
}

// TestGatekeeperState: the words of the state; an expired gatekeeper is a revoked one whose end is at or after its
// expiry (the step ends it, plan 79 step d).
func TestGatekeeperState(t *testing.T) {
	for _, c := range []struct {
		g    *apiv1.GatekeeperInfo
		want string
	}{
		{&apiv1.GatekeeperInfo{Settings: &raftv1.GatekeeperSettings{ExpiresMs: 10}}, "active"},
		{&apiv1.GatekeeperInfo{PausedMs: 1, BrakedMs: 1, RequiredStoppedMs: 1}, "active, paused, braked, required stopped"},
		{&apiv1.GatekeeperInfo{RevokedMs: 5, Settings: &raftv1.GatekeeperSettings{ExpiresMs: 10}}, "revoked"},
		{&apiv1.GatekeeperInfo{RevokedMs: 10, Settings: &raftv1.GatekeeperSettings{ExpiresMs: 10}}, "expired"},
	} {
		if got := GatekeeperState(c.g); got != c.want {
			t.Errorf("%v: %q, want %q", c.g, got, c.want)
		}
	}
	h := HeldText(&apiv1.HeldVerdict{DeviceName: "laptop", Reason: "disk", Text: "x\x1b[2J"})
	if !strings.Contains(h, "disk") || !strings.Contains(h, "not verified") || strings.Contains(h, "\x1b") {
		t.Errorf("HeldText: %q", h)
	}
	if h := HeldText(&apiv1.HeldVerdict{DeviceName: "laptop", Missing: true}); !strings.Contains(h, "no current report") {
		t.Errorf("HeldText of a missing verdict: %q", h)
	}
}
