package fsm

import (
	"context"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestServiceReporting (plan 65 §3.5, question 566): only an owner requests the reports of a service device (high),
// not of a device of a user, only while a reporting grant applies; the device then reports the current version, and
// the list of its grants has the grant (for an agent that knows it); off ends both.
func TestServiceReporting(t *testing.T) {
	ctx := context.Background()
	n := newAdminNet(t)
	n.enableAll()
	carol := n.addUser("carol", "admin")
	prf := n.profile("kiosk")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf, n.token("kiosk", "profile", prf.Id, "auto", 0)), nil)))
	mustApply(t, n.apply(n.enroll("kiosk", "kiosk-1", nil)))
	var kiosk string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'kiosk-1'`).Scan(&kiosk); err != nil {
		t.Fatal(err)
	}
	on := ops(&raftv1.SetServiceReporting{DeviceId: kiosk, On: true})
	if r := (&changeSet{}).operationsRisk(on); r != RiskHigh {
		t.Errorf("the risk of on: %v", r)
	}
	if r := (&changeSet{}).operationsRisk(ops(&raftv1.SetServiceReporting{DeviceId: kiosk})); r != RiskLow {
		t.Errorf("the risk of off: %v", r)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, on, nil)), "no reporting grant")
	doc := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: doc, Type: consent.TypeReporting,
		Title: "Diagnosis", Target: "network", Reporting: &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{
			{Name: consent.ClassHealth}}}}), nil)))
	wantReject(t, n.apply(n.changeSet(carol, on, nil)), "roles [owner]")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetServiceReporting{DeviceId: n.owner.device, On: true}), nil)),
		"device of a user")
	if acc, err := DeviceReporting(ctx, n.db, kiosk, n.now); err != nil || acc != nil {
		t.Fatalf("before the request: %v %v", acc, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, on, nil)))
	acc, err := DeviceReporting(ctx, n.db, kiosk, n.now)
	if err != nil || acc == nil || acc.DocumentID != doc || acc.UserID != "" || acc.AcceptedMs == 0 {
		t.Fatalf("the request: %+v %v", acc, err)
	}
	if _, err := n.db.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) VALUES (?, ?, ?, 1, 0, x'', ?)`, kiosk, n.f.payload.GetNetworkId(), n.nodeID(),
		DeviceFeatureReporting); err != nil {
		t.Fatal(err)
	}
	gs, err := DeviceGrants(ctx, n.db, kiosk, n.now)
	if err != nil || len(gs) != 1 || gs[0].GetDocument().GetId() != doc || gs[0].GetAcceptedMs() == 0 {
		t.Fatalf("the grants of the service device: %v %v", gs, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetServiceReporting{DeviceId: kiosk}), nil)))
	if acc, err := DeviceReporting(ctx, n.db, kiosk, n.now); err != nil || acc != nil {
		t.Fatalf("after off: %v %v", acc, err)
	}
	if gs, err := DeviceGrants(ctx, n.db, kiosk, n.now); err != nil || len(gs) != 0 {
		t.Fatalf("the grants after off: %v %v", gs, err)
	}
}
