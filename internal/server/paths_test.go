package server

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"google.golang.org/protobuf/proto"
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

// TestReportPathsDirectWithRelay (the bug report of 2026-12-02): a tunnel that started through a relay and became
// direct keeps the relay in Nebula (RelaysToMe). The report of a device with such a tunnel must not stop the paths:
// the direct path is written without the relay, and the paths of the node in the same batch too.
func TestReportPathsDirectWithRelay(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	phone := e.enroll(e.makeUserToken(owner, user, "auto"), "phone")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var laptopIP, phoneIP, nodeIP string
	for _, q := range []struct {
		sql string
		id  string
		dst *string
	}{{`SELECT ip4 FROM devices WHERE id = ?`, owner.id, &laptopIP}, {`SELECT ip4 FROM devices WHERE id = ?`, phone.id, &phoneIP},
		{`SELECT ip4 FROM nodes WHERE id = ?`, e.net.NodeID, &nodeIP}} {
		if err := e.state.QueryRow(q.sql, q.id).Scan(q.dst); err != nil {
			t.Fatal(err)
		}
	}
	if res := e.changeSet(owner, op(&raftv1.SetPathReports{On: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// The laptop reports its tunnel to the phone: direct, but Nebula still names the relay n1.
	e.srv.keepDevicePaths(owner.id, []*apiv1.LocalPath{{Peer: phoneIP, Kind: "direct", Relays: []string{nodeIP}}})
	tunnels := []nebulactl.Tunnel{{VpnAddrs: []string{laptopIP}, LocalIndex: 1, CurrentRemote: "192.0.2.9:4242"}}
	if n, err := e.srv.ReportPaths(ctx, tunnels); err != nil || n != 2 {
		t.Fatalf("the report with a direct path that names a relay: %d %v", n, err)
	}
	var kind, relay string
	if err := e.state.QueryRow(`SELECT kind, relay_id FROM host_paths WHERE from_id = ? AND to_id = ?`, owner.id, phone.id).
		Scan(&kind, &relay); err != nil || kind != "direct" || relay != "" {
		t.Errorf("the direct path of the device: %q %q %v", kind, relay, err)
	}
}

// TestSameLAN (release 0.28, plan 36): the same public address, or both private in one /24 or /64.
func TestSameLAN(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"192.168.178.20", "192.168.178.37", true}, {"203.0.113.5", "203.0.113.5", true}, {"203.0.113.5", "203.0.113.6", false},
		{"192.168.178.20", "192.168.1.3", false}, {"10.0.0.1", "203.0.113.5", false}, {"fd00:1::1", "fd00:1::2", true},
		{"fd00:1::1", "fd00:2::1", false}, {"192.168.1.1", "fd00:1::1", false}} {
		if got := SameLAN(netip.MustParseAddr(c.a), netip.MustParseAddr(c.b)); got != c.want {
			t.Errorf("SameLAN(%s, %s) = %v", c.a, c.b, got)
		}
	}
	if SameLAN(netip.Addr{}, netip.MustParseAddr("192.168.1.1")) {
		t.Error("an unknown address")
	}
}

// TestReportPathsSameLAN (release 0.28, plan 36): a pair that this node relays, with both hosts in one LAN, is marked
// "should be direct".
func TestReportPathsSameLAN(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	phone := e.enroll(e.makeUserToken(owner, user, "auto"), "phone")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var laptopIP, phoneIP string
	if err := e.state.QueryRow(`SELECT ip4 FROM devices WHERE id = ?`, owner.id).Scan(&laptopIP); err != nil {
		t.Fatal(err)
	}
	if err := e.state.QueryRow(`SELECT ip4 FROM devices WHERE id = ?`, phone.id).Scan(&phoneIP); err != nil {
		t.Fatal(err)
	}
	tunnels := []nebulactl.Tunnel{
		{VpnAddrs: []string{laptopIP}, LocalIndex: 1, CurrentRemote: "192.168.178.20:4242", RelaysThroughMe: []string{phoneIP}},
		{VpnAddrs: []string{phoneIP}, LocalIndex: 2, CurrentRemote: "192.168.178.37:51820"},
	}
	if _, err := e.srv.ReportPaths(ctx, tunnels); err != nil {
		t.Fatal(err)
	}
	var kind string
	var sameLAN bool
	if err := e.state.QueryRow(`SELECT kind, same_lan FROM host_paths WHERE from_id = ? AND to_id = ?`, owner.id, phone.id).
		Scan(&kind, &sameLAN); err != nil || kind != "relay" || !sameLAN {
		t.Errorf("the relayed pair in one LAN: %s %v %v", kind, sameLAN, err)
	}
}

// countPaths is a Raft that counts the entries ReportPaths.
type countPaths struct {
	Raft
	n *int
}

func (r countPaths) Apply(ctx context.Context, entry []byte) (fsm.Result, error) {
	env := &raftv1.Envelope{}
	if proto.Unmarshal(entry, env) == nil && env.GetType() == raftv1.CommandType_COMMAND_TYPE_REPORT_PATHS {
		*r.n++
	}
	return r.Raft.Apply(ctx, entry)
}

// TestReportPathsDeviceRelay (S-35, SR-2026-12-02): a device report with a device as the relay, 500 times the same
// path, does not make the node submit each path alone: the node drops the path before the batch, the other paths go
// as one entry, and a report keeps at most maxDevicePaths paths.
func TestReportPathsDeviceRelay(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	phone := e.enroll(e.makeUserToken(owner, user, "auto"), "phone")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var laptopIP, phoneIP, nodeIP string
	for _, q := range []struct {
		sql string
		id  string
		dst *string
	}{{`SELECT ip4 FROM devices WHERE id = ?`, owner.id, &laptopIP}, {`SELECT ip4 FROM devices WHERE id = ?`, phone.id, &phoneIP},
		{`SELECT ip4 FROM nodes WHERE id = ?`, e.net.NodeID, &nodeIP}} {
		if err := e.state.QueryRow(q.sql, q.id).Scan(q.dst); err != nil {
			t.Fatal(err)
		}
	}
	if res := e.changeSet(owner, op(&raftv1.SetPathReports{On: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	var paths []*apiv1.LocalPath
	for range 500 { // the phone as the relay: the state machine accepts only a server node
		paths = append(paths, &apiv1.LocalPath{Peer: nodeIP, Kind: "relay", Relays: []string{phoneIP}})
	}
	paths = append(paths, &apiv1.LocalPath{Peer: phoneIP, Kind: "direct"})
	e.srv.keepDevicePaths(owner.id, paths)
	e.srv.paths.mu.Lock()
	kept := len(e.srv.paths.devices[owner.id].paths)
	e.srv.paths.mu.Unlock()
	if kept > maxDevicePaths {
		t.Errorf("%d paths of one report kept", kept)
	}
	// The kept report: the first maxDevicePaths paths (all with the phone as the relay) and one direct path.
	e.srv.keepDevicePaths(owner.id, append(paths[:3:3], &apiv1.LocalPath{Peer: phoneIP, Kind: "direct"}))
	var n int
	e.srv.cfg.Raft = countPaths{e.srv.cfg.Raft, &n}
	tunnels := []nebulactl.Tunnel{{VpnAddrs: []string{laptopIP}, LocalIndex: 1, CurrentRemote: "192.0.2.9:4242"}}
	sent, err := e.srv.ReportPaths(ctx, tunnels)
	if err != nil || sent != 2 {
		t.Errorf("the report: %d paths, %v; want the path of the node and the direct path of the laptop", sent, err)
	}
	if n != 1 {
		t.Errorf("%d entries ReportPaths, want 1", n)
	}
	if !strings.Contains(e.logBuf.String(), "device path dropped") {
		t.Error("no log line of the dropped path")
	}
}
