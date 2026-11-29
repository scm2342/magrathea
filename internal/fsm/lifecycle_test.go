package fsm

import (
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/sign"
)

// expiryStep is a DeviceExpiryStep of the node with a freshness statement for the hour of ms.
func (n *adminNet) expiryStep(ms int64) []byte {
	n.t.Helper()
	var version uint64
	if err := n.db.QueryRow(`SELECT max(version) FROM manifests`).Scan(&version); err != nil {
		n.t.Fatal(err)
	}
	body, _ := freshness.Body(n.m.cfg.NetworkFingerprint, version, freshness.Hour(time.UnixMilli(ms)))
	stmt, _ := sign.Sign(sign.PurposeFreshness, body, n.f.node)
	return n.nodeCommand(n.f.node, n.f.manifest.GetNodes()[0].GetId(), raftv1.CommandType_COMMAND_TYPE_DEVICE_EXPIRY_STEP,
		&raftv1.DeviceExpiryStep{Freshness: stmt})
}

func (n *adminNet) deviceRow(name string) (state string, until int64) {
	n.t.Helper()
	var u *int64
	if err := n.db.QueryRow(`SELECT state, restricted_until_ms FROM devices WHERE name = ? ORDER BY created_ms DESC LIMIT 1`,
		name).Scan(&state, &u); err != nil {
		n.t.Fatal(err)
	}
	if u != nil {
		until = *u
	}
	return state, until
}

// TestAutoRestricted (release 0.17, questions 136, 145): a token in the mode makes an active device with the end of
// the restriction; ApproveDevice promotes it; after the period, the step makes it pending; a pending device after
// the expiry is revoked; the settings and their checks; a user without a role only with restricted_for_users.
func TestAutoRestricted(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	prf := n.profile("kiosk")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf, n.token("restricted", "profile", prf.Id, "auto-restricted", 0)), nil)))
	mustApply(t, n.apply(n.enroll("restricted", "kiosk-1", nil)))
	mustApply(t, n.apply(n.enroll("restricted", "kiosk-2", nil)))
	st, until := n.deviceRow("kiosk-1")
	if st != "active" || until != n.now+7*24*3600_000 {
		t.Fatalf("kiosk-1: %s until %d (want active until %d)", st, until, n.now+7*24*3600_000)
	}
	// Promote kiosk-1: no longer restricted.
	var id1 string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'kiosk-1'`).Scan(&id1); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ApproveDevice{DeviceId: id1}), nil)))
	if st, until := n.deviceRow("kiosk-1"); st != "active" || until != 0 {
		t.Fatalf("after the promotion: %s %d", st, until)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ApproveDevice{DeviceId: id1}), nil)), "not pending")

	// The settings: checks, risk, then a pending expiry of 2 days.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceLifecycle{RestrictedMs: 60_000,
		PendingExpiryMs: 30 * 86400_000}), nil)), "restricted period")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceLifecycle{RestrictedMs: 7 * 86400_000,
		PendingExpiryMs: 3600_000}), nil)), "pending expiry")
	set := ops(&raftv1.SetDeviceLifecycle{RestrictedMs: 7 * 86400_000, PendingExpiryMs: 2 * 86400_000})
	if r := (&changeSet{net: &network{}}).operationsRisk(set); r != RiskHigh {
		t.Errorf("risk of the settings: %v", r)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, set, nil)))

	// The step before the end: no change; after it: kiosk-2 is pending; 2 days later: revoked.
	day := int64(24 * 3600_000)
	mustApply(t, n.apply(n.expiryStep(n.now+day)))
	if st, _ := n.deviceRow("kiosk-2"); st != "active" {
		t.Fatalf("kiosk-2 before the end: %s", st)
	}
	wantReject(t, n.apply(n.expiryStep(n.now+day)), "not newer")
	mustApply(t, n.apply(n.expiryStep(n.now+8*day)))
	if st, until := n.deviceRow("kiosk-2"); st != "pending" || until != 0 {
		t.Fatalf("kiosk-2 after the end: %s %d", st, until)
	}
	if st, _ := n.deviceRow("kiosk-1"); st != "active" {
		t.Fatalf("the promoted kiosk-1: %s", st)
	}
	mustApply(t, n.apply(n.expiryStep(n.now+9*day)))
	if st, _ := n.deviceRow("kiosk-2"); st != "pending" {
		t.Fatalf("kiosk-2 1 day after: %s", st)
	}
	mustApply(t, n.apply(n.expiryStep(n.now+10*day+3600_000)))
	if st, _ := n.deviceRow("kiosk-2"); st != "revoked" {
		t.Fatalf("kiosk-2 after the expiry: %s", st)
	}
	var free int
	if err := n.db.QueryRow(`SELECT count(*) FROM ip_allocations a JOIN devices d ON d.host_number = a.host_number
		WHERE d.name = 'kiosk-2' AND a.device_id IS NULL`).Scan(&free); err != nil || free != 1 {
		t.Errorf("the address of kiosk-2: %d free, %v", free, err)
	}

	// A user without a role: only approval, and auto-restricted when the network permits it.
	bob := n.addUser("bob")
	own := func(mode string) *raftv1.CreateToken {
		tok := n.token("bob-"+mode, "user", bob.user, mode, 1)
		return tok
	}
	wantReject(t, n.apply(n.changeSet(bob, ops(own("auto-restricted")), nil)), "when the network permits it")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceLifecycle{RestrictedMs: 7 * 86400_000,
		PendingExpiryMs: 30 * 86400_000, RestrictedForUsers: true}), nil)))
	mustApply(t, n.apply(n.changeSet(bob, ops(own("auto-restricted")), nil)))
	wantReject(t, n.apply(n.changeSet(bob, ops(own("auto")), nil)), "only a single-use token")
}
