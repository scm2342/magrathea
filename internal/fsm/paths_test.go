package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestReportPaths (release 0.25, plan 34, ADR-0056): a node reports the paths of its own tunnels and the pairs that it
// relays; the reports of the devices only when the setting is on (off deletes them); only the current path of each
// pair without a history; the history keeps more.
func TestReportPaths(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	node, dev := n.nodeID(), n.owner.device
	report := func(paths ...*raftv1.HostPath) []byte {
		return n.nodeCommand(n.f.node, node, raftv1.CommandType_COMMAND_TYPE_REPORT_PATHS, &raftv1.ReportPaths{Paths: paths})
	}
	count := func(source string) int {
		t.Helper()
		var c int
		if err := n.db.QueryRow(`SELECT count(*) FROM host_paths WHERE source = ?`, source).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	own := &raftv1.HostPath{FromId: node, ToId: dev, Kind: "direct", SeenMs: n.now, Source: "node"}
	mustApply(t, n.apply(report(own)))
	// A path of another node is not the hostmap of this node.
	wantReject(t, n.apply(report(&raftv1.HostPath{FromId: dev, ToId: "nod_other", Kind: "direct", SeenMs: n.now, Source: "node"})),
		"this node")
	// A relay path through this node.
	mustApply(t, n.apply(report(&raftv1.HostPath{FromId: dev, ToId: node, Kind: "relay", RelayId: node, SeenMs: n.now, Source: "node"})))
	// The reports of the devices: off by default.
	fromDev := &raftv1.HostPath{FromId: dev, ToId: node, Kind: "direct", SeenMs: n.now, Source: "device"}
	wantReject(t, n.apply(report(fromDev)), "off")
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	mustApply(t, n.apply(change(&raftv1.SetPathReports{On: true})))
	mustApply(t, n.apply(report(fromDev)))
	// Without a history: a newer report replaces the path of the pair.
	n.now += 1000
	newer := &raftv1.HostPath{FromId: node, ToId: dev, Kind: "direct", SeenMs: n.now, Source: "node"}
	mustApply(t, n.apply(report(newer)))
	if c := count("node"); c != 2 {
		t.Errorf("node paths without a history: %d, want 2", c)
	}
	// With a history: an unchanged path moves the time of its row (release 0.25.1), a changed one adds a row.
	mustApply(t, n.apply(change(&raftv1.SetPathReports{On: true, HistoryMs: 3600_000})))
	n.now += 1000
	mustApply(t, n.apply(report(&raftv1.HostPath{FromId: node, ToId: dev, Kind: "direct", SeenMs: n.now, Source: "node"})))
	if c := count("node"); c != 2 {
		t.Errorf("node paths with a history, unchanged: %d, want 2", c)
	}
	wantPreviewReject := func(o any) {
		t.Helper()
		if _, err := Preview(t.Context(), n.db, n.owner.user, ops(o), n.now); err == nil {
			t.Errorf("accepted: %v", o)
		}
	}
	wantPreviewReject(&raftv1.SetPathReports{On: true, HistoryMs: 8 * 24 * 3600_000})
	// Off deletes the reports of the devices.
	mustApply(t, n.apply(change(&raftv1.SetPathReports{})))
	if c := count("device"); c != 0 {
		t.Errorf("device paths after off: %d", c)
	}
}

// TestReportPathsLimits (the security review of 0.25): unknown hosts are refused; with a history, an unchanged path
// updates its newest row (no new row each resend); a time far before the entry is refused.
func TestReportPathsLimits(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	node, dev := n.nodeID(), n.owner.device
	report := func(paths ...*raftv1.HostPath) []byte {
		return n.nodeCommand(n.f.node, node, raftv1.CommandType_COMMAND_TYPE_REPORT_PATHS, &raftv1.ReportPaths{Paths: paths})
	}
	wantReject(t, n.apply(report(&raftv1.HostPath{FromId: node, ToId: "dev_unknown", Kind: "direct", SeenMs: n.now, Source: "node"})),
		"unknown host")
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	mustApply(t, n.apply(change(&raftv1.SetPathReports{On: true, HistoryMs: 3600_000})))
	for i := range 3 {
		n.now += 60_000
		mustApply(t, n.apply(report(&raftv1.HostPath{FromId: node, ToId: dev, Kind: "direct", SeenMs: n.now, Source: "node"})))
		_ = i
	}
	var c int
	if err := n.db.QueryRow(`SELECT count(*) FROM host_paths`).Scan(&c); err != nil || c != 1 {
		t.Errorf("an unchanged path with a history: %d rows, want 1 (%v)", c, err)
	}
	n.now += 60_000
	mustApply(t, n.apply(report(&raftv1.HostPath{FromId: node, ToId: dev, Kind: "relay", RelayId: node, SeenMs: n.now, Source: "node"})))
	if err := n.db.QueryRow(`SELECT count(*) FROM host_paths`).Scan(&c); err != nil || c != 2 {
		t.Errorf("a changed path with a history: %d rows, want 2 (%v)", c, err)
	}
	wantReject(t, n.apply(report(&raftv1.HostPath{FromId: node, ToId: dev, Kind: "direct", SeenMs: n.now - 3600_000, Source: "node"})),
		"the time")
}
