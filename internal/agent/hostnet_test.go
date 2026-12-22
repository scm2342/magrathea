package agent

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/hostnet"
)

// TestDebugNetworkHost (question 535): the scope network has the host configuration: the routes, the excluded routes
// and the DNS that Magrathea set, the connected networks and the DNS servers of the underlay (with their path) and
// the overlaps. The platform can give its own (Android); else the agent reads the generation and the interfaces.
func TestDebugNetworkHost(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	dir := t.TempDir()
	report := &hostnet.Report{
		Magrathea: &hostnet.Config{Routes: []hostnet.Route{{Network: "192.168.0.0/16", Kind: hostnet.KindUnsafe, Installed: true}}},
		Underlay: hostnet.Underlay{Networks: []string{"192.168.1.0/24"},
			DNS: []hostnet.UnderlayDNS{{Server: "192.168.1.1"}}},
		Overlaps: []hostnet.Overlap{{Route: "192.168.0.0/16", Network: "192.168.1.0/24", Path: hostnet.PathUnderlay}},
	}
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1,
		Now: func() time.Time { return now }, HostNetwork: func() *hostnet.Report { return report }})
	a.state = &State{DeviceID: "dev_1", Debug: DebugState{UntilMs: now.Add(time.Hour).UnixMilli(), Scopes: []string{"network"}}}
	b, err := a.debugData(t.Context(), &apiv1.DebugQueryInfo{Id: "dq_1", Scope: "network"})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Host *hostnet.Report `json:"host"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Host == nil || len(got.Host.Overlaps) != 1 || got.Host.Underlay.DNS[0].Server != "192.168.1.1" ||
		got.Host.Magrathea.Routes[0].Network != "192.168.0.0/16" {
		t.Fatalf("host %s", b)
	}

	// Without the function of a platform: the agent reads the generation (none here: the error) and the interfaces.
	a = newAgent(dir, func() time.Time { return now })
	a.state = &State{DeviceID: "dev_1", Debug: DebugState{UntilMs: now.Add(time.Hour).UnixMilli(), Scopes: []string{"network"}}}
	b, err = a.debugData(t.Context(), &apiv1.DebugQueryInfo{Id: "dq_1", Scope: "network"})
	if err != nil {
		t.Fatal(err)
	}
	got.Host = nil
	if err := json.Unmarshal(b, &got); err != nil || got.Host == nil || got.Host.Error == "" {
		t.Fatalf("host without a generation: %s %v", b, err)
	}
}

// TestPostureRouteOverlaps (questions 534, 535): the posture has the overlaps without the local network, the local
// status with it; a change makes the next step send the posture.
func TestPostureRouteOverlaps(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	dir := t.TempDir()
	report := &hostnet.Report{Overlaps: []hostnet.Overlap{
		{Route: "192.168.0.0/16", Network: "192.168.1.0/24", Path: hostnet.PathUnderlay},
		{Route: "192.168.0.0/16", Network: "192.168.2.0/24", Path: hostnet.PathUnderlay},
	}}
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1,
		Now: func() time.Time { return now }, HostNetwork: func() *hostnet.Report { return report }})
	a.state = &State{DeviceID: "dev_1"}
	p := a.posture(1)
	if o := p.GetRouteOverlaps(); len(o) != 1 || o[0].GetRoute() != "192.168.0.0/16" || o[0].GetPath() != "underlay" ||
		o[0].GetNetwork() != "" {
		t.Fatalf("posture %v", o)
	}
	if o := a.Status().GetRouteOverlaps(); len(o) != 2 || o[1].GetNetwork() != "192.168.2.0/24" {
		t.Fatalf("status %v", o)
	}
	a.lastReport.Store(now.UnixMilli())
	a.checkHostFirewall()
	if a.lastReport.Load() == 0 {
		t.Fatal("no change, but a report")
	}
	report = &hostnet.Report{}
	a.checkHostFirewall()
	if a.lastReport.Load() != 0 {
		t.Fatal("a change of the overlaps does not make the next step send the report")
	}
}
