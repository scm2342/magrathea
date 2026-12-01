package server

import (
	"context"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/nebulactl"
)

// TestReportPaths (release 0.25, plan 34, ADR-0056): the node reports the path of its tunnel to a device; an unchanged
// path not again; the report of the device only when the setting is on.
func TestReportPathsNode(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var ip4, nodeIP string
	if err := e.state.QueryRow(`SELECT ip4 FROM devices WHERE id = ?`, owner.id).Scan(&ip4); err != nil {
		t.Fatal(err)
	}
	if err := e.state.QueryRow(`SELECT ip4 FROM nodes WHERE id = ?`, e.net.NodeID).Scan(&nodeIP); err != nil {
		t.Fatal(err)
	}
	tunnels := []nebulactl.Tunnel{{VpnAddrs: []string{ip4}, LocalIndex: 1, CurrentRemote: "192.0.2.9:4242"}}
	if n, err := e.srv.ReportPaths(ctx, tunnels); err != nil || n != 1 {
		t.Fatalf("the first report: %d %v", n, err)
	}
	if n, err := e.srv.ReportPaths(ctx, tunnels); err != nil || n != 0 {
		t.Errorf("an unchanged path: %d %v", n, err)
	}
	var kind, source string
	if err := e.state.QueryRow(`SELECT kind, source FROM host_paths WHERE from_id = ? AND to_id = ?`, e.net.NodeID, owner.id).
		Scan(&kind, &source); err != nil || kind != "direct" || source != "node" {
		t.Errorf("the path of the node: %s %s %v", kind, source, err)
	}
	// The report of the device: kept only when the setting is on.
	paths := []*apiv1.LocalPath{{Peer: nodeIP, Kind: "direct"}}
	if e.srv.pathReportsOn(ctx) {
		t.Fatal("the reports are on by default")
	}
	if res := e.changeSet(owner, op(&raftv1.SetPathReports{On: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.srv.keepDevicePaths(owner.id, paths)
	if n, err := e.srv.ReportPaths(ctx, nil); err != nil || n != 1 {
		t.Fatalf("the report of the device: %d %v", n, err)
	}
	if err := e.state.QueryRow(`SELECT source FROM host_paths WHERE from_id = ? AND to_id = ?`, owner.id, e.net.NodeID).
		Scan(&source); err != nil || source != "device" {
		t.Errorf("the path of the device: %s %v", source, err)
	}
}

// TestPathReportsReview (the security review of 0.25): the switch of the reports is in the bundle of the device (the
// configuration agreement covers it); a report kept while the setting is off does not come back after on.
func TestPathReportsReview(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var nodeIP string
	if err := e.state.QueryRow(`SELECT ip4 FROM nodes WHERE id = ?`, e.net.NodeID).Scan(&nodeIP); err != nil {
		t.Fatal(err)
	}
	bundle := func() *apiv1.ConfigBundle {
		t.Helper()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return e.srv.bundleFor(snap, owner.id)
	}
	if bundle().GetPathReports() {
		t.Fatal("the bundle asks for the paths while the setting is off")
	}
	if res := e.changeSet(owner, op(&raftv1.SetPathReports{On: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if !bundle().GetPathReports() {
		t.Error("the bundle does not ask for the paths")
	}
	// Off: a report that comes now is dropped at the next run, and does not come back after on.
	if res := e.changeSet(owner, op(&raftv1.SetPathReports{})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.srv.keepDevicePaths(owner.id, []*apiv1.LocalPath{{Peer: nodeIP, Kind: "direct"}})
	if n, err := e.srv.ReportPaths(ctx, nil); err != nil || n != 0 {
		t.Fatalf("off: %d %v", n, err)
	}
	if res := e.changeSet(owner, op(&raftv1.SetPathReports{On: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if n, err := e.srv.ReportPaths(ctx, nil); err != nil || n != 0 {
		t.Errorf("an old report came back after on: %d %v", n, err)
	}
}
