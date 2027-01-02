package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// The time of the state can be behind the real time in a quiet network (S-692, SR-2027-01-02): the ends of the
// reductions and the warm-up use the seal of the entry, with a bound.

// quiet makes a network of two nodes: the other node seals nothing, so the time of the state stays. The voters signed
// the time of the last consent step (one hour before), if step.
func (n *identityNet) quiet(hours int64, step bool) (state int64) {
	n.t.Helper()
	n.oldNode()
	state = n.stateTime()
	n.now += hours * 3600_000
	if step {
		n.exec(`UPDATE networks SET consent_step_ms = ?`, n.now-3600_000)
	}
	return state
}

// TestIdentityQuietReduction: a group goes after 20 quiet hours. A voter can have signed the old groups just before the
// entry, so the end covers a certificate from that signature.
func TestIdentityQuietReduction(t *testing.T) {
	n := newIdentityNet(t)
	dev := n.bob.device
	state := n.quiet(20, true)
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dev}))))
	if got := n.stateTime(); got != state {
		t.Fatalf("the time of the state moved by %d ms: the network is not quiet", got-state)
	}
	if end := n.reductions(dev)["ops"]; end < shortEnd(n.sealTime()) {
		t.Errorf("the reduction ends %d minutes too early", (shortEnd(n.sealTime())-end)/60_000)
	}
	var since int64
	if err := n.db.QueryRow(`SELECT since_ms FROM identity_reductions WHERE subject_id = ?`, dev).Scan(&since); err != nil {
		t.Fatal(err)
	}
	if since != state {
		t.Errorf("the start of the reduction %d, want the time of the state %d", since, state)
	}
}

// TestIdentityQuietBound: a smaller validity after quiet hours: the lost end has the old bound from the seal.
func TestIdentityQuietBound(t *testing.T) {
	n := newIdentityNet(t)
	n.quiet(20, true)
	n.exec(`UPDATE identity_bounds SET lost_end_ms = 0`)
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetReplicaStaleness{MaxStalenessMs: 3600_000}))))
	var lost int64
	if err := n.db.QueryRow(`SELECT lost_end_ms FROM identity_bounds WHERE kind = 'device'`).Scan(&lost); err != nil {
		t.Fatal(err)
	}
	if lost < shortEnd(n.sealTime()) {
		t.Errorf("the lost end is %d minutes too early", (shortEnd(n.sealTime())-lost)/60_000)
	}
}

// TestIdentityQuietWarmUp: the gate opens after quiet hours.
func TestIdentityQuietWarmUp(t *testing.T) {
	n := newIdentityNet(t)
	n.quiet(20, true)
	n.exec(`DELETE FROM enabled_features WHERE feature = ?`, featureIdentityCert)
	n.exec(`UPDATE networks SET identity_cert_from_ms = NULL`)
	n.enableAll()
	if !identityGateOn(n.db) {
		t.Fatal("the gate of the identity did not open")
	}
	if got := n.warmUpEnd(); got < longestEnd(n.sealTime()) {
		t.Errorf("the warm-up ends %d minutes too early", (longestEnd(n.sealTime())-got)/60_000)
	}
}

// TestIdentitySealAhead: one node seals its entry ten years ahead. The end moves by at most sealAheadMs after the time
// that a majority gave: the last consent step, or the time of the state.
func TestIdentitySealAhead(t *testing.T) {
	for _, step := range []bool{true, false} {
		n := newIdentityNet(t)
		dev := n.bob.device
		base := n.quiet(20, step)
		if step {
			base = n.now - 3600_000
		}
		n.now += tenYearsMs
		mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dev}))))
		if end := n.reductions(dev)["ops"]; end != shortEnd(base+sealAheadMs) {
			t.Errorf("step %t: the reduction ends at %d, want %d", step, end, shortEnd(base+sealAheadMs))
		}
	}
}

// TestIdentitySealBehind: a seal before the time of the state does not make an end earlier.
func TestIdentitySealBehind(t *testing.T) {
	n := newIdentityNet(t)
	dev := n.bob.device
	at := n.stateTime()
	n.now = at - timeToleranceMs/2
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dev}))))
	if end := n.reductions(dev)["ops"]; end < shortEnd(at) {
		t.Errorf("the reduction ends at %d, before %d", end, shortEnd(at))
	}
}
