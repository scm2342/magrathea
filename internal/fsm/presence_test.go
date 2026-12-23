package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

func (n *adminNet) presence(seen ...*raftv1.Presence) []byte {
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_REPORT_PRESENCE, &raftv1.ReportPresence{Seen: seen})
}

// TestPresence (release 0.19, plan 33, question 206): the observations of a node (the newest time stays), the checks
// (the way, a time after the entry, the batch), a revoked device is skipped; the switch (risk high) deletes them and
// refuses new ones; on again accepts them.
func TestPresence(t *testing.T) {
	n := newAdminNet(t)
	dev := n.owner.device
	mustApply(t, n.apply(n.report(n.f.node, n.nodeID(), &raftv1.ReportNodeVersion{NodeId: n.nodeID(), BinaryVersion: "0.19.0",
		Features: Features()}))) // the gate of command 39 and operation 58
	at := func() int64 {
		var ms int64
		if err := n.db.QueryRow(`SELECT seen_ms FROM device_presence WHERE device_id = ?`, dev).Scan(&ms); err != nil {
			return 0
		}
		return ms
	}
	mustApply(t, n.apply(n.presence(&raftv1.Presence{DeviceId: dev, SeenMs: n.now, Via: "tunnel"})))
	if got := at(); got != n.now {
		t.Fatalf("seen %d, want %d", got, n.now)
	}
	mustApply(t, n.apply(n.presence(&raftv1.Presence{DeviceId: dev, SeenMs: n.now - 1000, Via: "api"})))
	if got := at(); got != n.now {
		t.Errorf("an older observation replaced the newer one: %d", got)
	}
	wantReject(t, n.apply(n.presence(&raftv1.Presence{DeviceId: dev, SeenMs: n.now, Via: "radio"})), "the way")
	wantReject(t, n.apply(n.presence(&raftv1.Presence{DeviceId: dev, SeenMs: n.now + 3600_000, Via: "api"})), "after the time")
	wantReject(t, n.apply(n.presence()), "0 observations")
	// An unknown device is skipped, not an error (it can be gone since the observation).
	mustApply(t, n.apply(n.presence(&raftv1.Presence{DeviceId: "dev_gone", SeenMs: n.now, Via: "api"})))

	if r := (&changeSet{}).operationsRisk(ops(&raftv1.SetPresence{On: false})); r != RiskHigh {
		t.Errorf("risk %v", r)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPresence{On: false}), nil)))
	if c := count(t, n.db, "device_presence"); c != 0 {
		t.Errorf("off: %d observations stay", c)
	}
	wantReject(t, n.apply(n.presence(&raftv1.Presence{DeviceId: dev, SeenMs: n.now, Via: "api"})), "off")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPresence{On: true}), nil)))
	mustApply(t, n.apply(n.presence(&raftv1.Presence{DeviceId: dev, SeenMs: n.now + 5, Via: "api"})))
	if got := at(); got != n.now+5 {
		t.Errorf("on again: %d", got)
	}
}

// TestPresenceReportTime (plan 65 §3.4, A2-20): the time of the last report needs the gate cmd/68/1 (a node of an
// older release would drop it: the states would differ), is not after the observation, and the newest one stays.
func TestPresenceReportTime(t *testing.T) {
	n := newAdminNet(t)
	dev := n.owner.device
	var old []string
	for _, f := range Features() {
		if f != FeatureReportRead {
			old = append(old, f)
		}
	}
	mustApply(t, n.apply(n.report(n.f.node, n.nodeID(), &raftv1.ReportNodeVersion{NodeId: n.nodeID(), BinaryVersion: "0.52.0",
		Features: old})))
	wantReject(t, n.apply(n.presence(&raftv1.Presence{DeviceId: dev, SeenMs: n.now, Via: "api", ReportMs: n.now - 5})),
		"needs cmd/68/1")
	mustApply(t, n.apply(n.report(n.f.node, n.nodeID(), &raftv1.ReportNodeVersion{NodeId: n.nodeID(), BinaryVersion: "0.53.0",
		Features: Features()})))
	wantReject(t, n.apply(n.presence(&raftv1.Presence{DeviceId: dev, SeenMs: n.now, Via: "api", ReportMs: n.now + 5})),
		"the time of the report")
	mustApply(t, n.apply(n.presence(&raftv1.Presence{DeviceId: dev, SeenMs: n.now, Via: "api", ReportMs: n.now - 5})))
	mustApply(t, n.apply(n.presence(&raftv1.Presence{DeviceId: dev, SeenMs: n.now + 10, Via: "api"})))
	var ms int64
	if err := n.db.QueryRow(`SELECT report_ms FROM device_presence WHERE device_id = ?`, dev).Scan(&ms); err != nil ||
		ms != n.now-5 {
		t.Errorf("the last report: %d %v", ms, err)
	}
}
