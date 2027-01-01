package fsm

import (
	"fmt"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// benchIdentityNet is an admin network with the gate services/identity-cert and 20,000 devices of the profile fleet
// (direct rows: an enrollment of each one takes too long), without the parity hook.
func benchIdentityNet(b *testing.B, devices int) (*adminNet, *raftv1.PutProfile) {
	b.Helper()
	n := newAdminNet(b)
	n.noIdentityHook = true
	g := n.group("fleet")
	prf := n.profile("fleet", g.Id)
	mustApply(b, n.apply(n.changeSet(n.owner, ops(g, prf), nil)))
	n.exec(`WITH RECURSIVE c(i) AS (SELECT 1000 UNION ALL SELECT i + 1 FROM c WHERE i < 1000 + ? - 1)
		INSERT INTO devices (id, network_id, name, owner_profile_id, state, nebula_pubkey, signing_pubkey, signing_key_id,
			key_epoch, host_number, ip4, ip6, created_ms)
		SELECT printf('dev_%026d', i), (SELECT id FROM networks), 'b' || i, ?, 'active', randomblob(32), randomblob(32),
			randomblob(16), 0, i, '10.87.' || (i / 256) || '.' || (i % 256), printf('fd12:3456:789a::%x', i), ? FROM c`,
		devices, prf.Id, n.now)
	n.exec(`INSERT INTO ip_allocations (network_id, host_number, device_id) SELECT network_id, host_number, id FROM devices
		WHERE host_number >= 1000`)
	n.enableAll() // the start at the gate compares each subject once
	return n, prf
}

// BenchmarkLifecycleStep (plan 77 §4.2): a lifecycle step with 20,000 devices changes no identity column; the triggers
// mark no subject.
func BenchmarkLifecycleStep(b *testing.B) {
	n, _ := benchIdentityNet(b, 20000)
	b.ResetTimer()
	for i := range b.N {
		mustApply(b, n.apply(n.expiryStep(n.now+int64(i+1)*3600_000)))
	}
}

// BenchmarkRemoveProfileGroup20000 (plan 77 §4.2): the removal of a group from a profile with 20,000 devices (a
// reduction of each device; the limit is 2 seconds on the test host), and the group back (no reduction).
func BenchmarkRemoveProfileGroup20000(b *testing.B) {
	n, prf := benchIdentityNet(b, 20000)
	without := proto.Clone(prf).(*raftv1.PutProfile)
	without.GroupIds = nil
	b.ResetTimer()
	for range b.N {
		mustApply(b, n.apply(n.changeSet(n.owner, ops(without), nil)))
		b.StopTimer()
		mustApply(b, n.apply(n.changeSet(n.owner, ops(prf), nil)))
		b.StartTimer()
	}
	b.StopTimer()
	var c int
	if err := n.db.QueryRow(`SELECT count(*) FROM identity_reductions`).Scan(&c); err != nil || c < 20000 {
		b.Fatalf("%d reductions, %v", c, err)
	}
}

// BenchmarkEnroll (plan 77 §4.2): one enrollment with the gate (the new device is the only dirty subject).
func BenchmarkEnroll(b *testing.B) {
	n, prf := benchIdentityNet(b, 20000)
	mustApply(b, n.apply(n.changeSet(n.owner, ops(n.token("bench", "profile", prf.Id, "auto", 0)), nil)))
	b.ResetTimer()
	for i := range b.N {
		mustApply(b, n.apply(n.enroll("bench", fmt.Sprintf("e%d", i), nil)))
	}
}
