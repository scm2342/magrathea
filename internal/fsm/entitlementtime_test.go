package fsm

import (
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// The time of an entitlement signature has an upper bound (S-691, SR-2027-01-02).

const tenYearsMs = int64(10 * 365 * 24 * 3600_000)

// signature is the current entitlement of the subject with the time ms, valid for one hour.
func (n *adminNet) signature(subject string, ms int64) *raftv1.Entitlement {
	n.t.Helper()
	e, err := statemodel.Entitlement(ctx, n.db, subject)
	if err != nil || e == nil {
		n.t.Fatalf("the entitlement of %s: %v %v", subject, e, err)
	}
	e.VoterId, e.TimeMs, e.ValidUntilMs = n.nodeID(), ms, ms+3600_000
	return e
}

// longestEnd is the largest end of a reduction of a device with an agent at the time of the state t, also with a
// stored signature that is ahead.
func longestEnd(t int64) int64 {
	return t + timeToleranceMs + entitlementLimitMs + pki.OperationalLifetime(pki.DefaultOutageBudget).Milliseconds() +
		clockToleranceMs + timeToleranceMs
}

// ownGroups are the groups of the stored signature of the node on the subject (nil: no signature).
func (n *adminNet) ownGroups(subject string) []string {
	n.t.Helper()
	own, err := OwnEntitlement(ctx, n.db, subject, n.nodeID())
	if err != nil {
		n.t.Fatal(err)
	}
	return own.GetGroups()
}

// TestEntitlementTimeAhead: a voter can not sign with a time ahead of the seal of its entry.
func TestEntitlementTimeAhead(t *testing.T) {
	n := newIdentityNet(t)
	dev := n.bob.device
	wantReject(t, n.apply(n.entitlements(n.f.node, n.signature(dev, n.now+tenYearsMs))), "more than the tolerance")
	mustApply(t, n.apply(n.entitlements(n.f.node, n.signature(dev, n.now))))
}

// TestEntitlementAheadBeforeGate: a node of an older release is there, so the state machine accepts the time ahead. The
// stored signature moves neither the warm-up nor an end of a reduction by more than the longest validity. At the gate
// it goes, and the voter signs the changed content.
func TestEntitlementAheadBeforeGate(t *testing.T) {
	n := &identityNet{adminNet: newAdminNet(t)}
	n.bob = n.addUser("bob", "admin")
	n.ops = n.group("ops")
	mustApply(t, n.apply(n.cs(ops(n.ops,
		&raftv1.SetDeviceGroups{DeviceId: n.bob.device, GroupIds: []string{n.ops.Id}}))))
	n.oldNode(FeatureFixes060, featureIdentityCert)
	dev := n.bob.device
	mustApply(t, n.apply(n.entitlements(n.f.node, n.signature(dev, n.now+tenYearsMs),
		n.signature(n.owner.device, n.now))))

	// Only the gate of the identity opens: the warm-up and the ends have their bound.
	n.oldNodeReports(FeatureFixes060)
	if !identityGateOn(n.db) {
		t.Fatal("the gate of the identity did not open")
	}
	at := n.stateTime()
	if got := n.warmUpEnd(); got > longestEnd(at) {
		t.Errorf("the warm-up ends %d days after the time of the state", (got-at)/86400_000)
	}
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dev}))))
	if end := n.reductions(dev)["ops"]; end == 0 || end > longestEnd(n.stateTime()) {
		t.Errorf("the reduction ends %d days after the time of the state", (end-at)/86400_000)
	}
	// The overwrite of the signature and a subject that can not be computed have the same bound.
	n.exec(`DELETE FROM identity_reductions`)
	mustApply(t, n.apply(n.entitlements(n.f.node, n.signature(dev, n.now+tenYearsMs+1000))))
	if end := n.reductions(dev)["ops"]; end == 0 || end > longestEnd(n.stateTime()) {
		t.Errorf("the overwritten signature: the reduction ends %d days after the time of the state", (end-at)/86400_000)
	}
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dev, GroupIds: []string{n.ops.Id}}))))

	// The gate of the fixes: the signature that is ahead goes, the other one stays.
	n.oldNodeReports()
	if got := n.ownGroups(dev); got != nil {
		t.Errorf("a signature ahead of the time of the state after the gate: %v", got)
	}
	if n.ownGroups(n.owner.device) == nil {
		t.Error("the gate removed a signature that is not ahead")
	}
	mustApply(t, n.apply(n.entitlements(n.f.node, n.signature(dev, n.now))))
	if n.ownGroups(dev) == nil {
		t.Error("the voter can not sign again")
	}
}

// TestEntitlementAfterClockAhead: the leader signs and seals with a clock that is ahead (no other node checks its
// seal). After the correction of the clock, its new signature replaces the one with the time ahead.
func TestEntitlementAfterClockAhead(t *testing.T) {
	n := newIdentityNet(t)
	n.oldNode() // two nodes: one node does not move the time of the state
	dev, now := n.bob.device, n.now
	n.now = now + tenYearsMs
	mustApply(t, n.apply(n.entitlements(n.f.node, n.signature(dev, n.now))))
	n.now = now
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dev}))))
	if end := n.reductions(dev)["ops"]; end == 0 || end > longestEnd(n.stateTime()) {
		t.Errorf("the reduction ends %d days after the time of the state", (end-now)/86400_000)
	}
	e := n.signature(dev, n.now)
	mustApply(t, n.apply(n.entitlements(n.f.node, e)))
	if own, _ := OwnEntitlement(ctx, n.db, dev, n.nodeID()); !statemodel.SameEntitlement(own, e) {
		t.Errorf("the stored signature has the old groups %v, want %v", own.GetGroups(), e.GetGroups())
	}
}

// oldNodeReports makes the node of oldNode a node that lacks only the features without.
func (n *adminNet) oldNodeReports(without ...string) {
	n.t.Helper()
	features := slices.DeleteFunc(Features(), func(f string) bool { return slices.Contains(without, f) })
	n.exec(`UPDATE node_versions SET features = ? WHERE node_id = 'nod_old01'`, strings.Join(features, "\n"))
	n.enableAll()
}

// TestRemovedNodeSignatures: the removal of a node deletes its signatures on the entitlements.
func TestRemovedNodeSignatures(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n.enableAll()
	sreq, req := n.newNodeRequest("n2")
	mustApply(t, n.apply(n.cs(ops(&raftv1.AddNode{Request: sreq, Role: "nonvoter",
		Manifest: n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_NONVOTER), n.f.root)}))))
	mustApply(t, n.apply(n.entitlements(n.f.node, n.signature(n.owner.device, n.now))))
	n.exec(`INSERT INTO entitlement_signatures (subject_id, node_id, time_ms, valid_until_ms, signed)
		SELECT subject_id, ?, time_ms, valid_until_ms, signed FROM entitlement_signatures`, req.GetNodeId())
	mustApply(t, n.apply(n.cs(ops(&raftv1.RemoveNode{NodeId: req.GetNodeId(),
		Manifest: n.nextManifest(func(m *signv1.Manifest) {
			m.Nodes = m.Nodes[:1]
			var fp []byte
			_ = n.db.QueryRow(`SELECT fingerprint FROM node_cas WHERE node_id = ?`, req.GetNodeId()).Scan(&fp)
			m.RemovedCaFingerprints = append(m.RemovedCaFingerprints, fp)
		}, n.f.root)}))))
	left, err := column(ctx, n.db, `SELECT node_id FROM entitlement_signatures`)
	if err != nil || len(left) != 1 || left[0] != n.nodeID() {
		t.Errorf("the signatures after the removal of a node: %v %v, want only %s", left, err, n.nodeID())
	}
}
