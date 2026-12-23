package fsm

import (
	"slices"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestRequiredDebugGrant (plan 65 §5, §6, questions 548 and 564): a debug grant of the generator version 3 can be
// required, with the gate check/grant-required and the device feature device/debug-grant, only by owners; the gate
// restricts each device that did not accept it after the grace period, counted from the requirement; a withdrawal
// restricts at once; the requirement ends with the end of the grant.
func TestRequiredDebugGrant(t *testing.T) {
	hour := int64(3600_000)
	put := func(id string, g *signv1.DebugGrant, required bool) []*raftv1.Operation {
		return ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeDebugGrant, Title: "Help desk", Target: "network",
			DebugGrant: g, Required: required, GraceMs: 24 * hour})
	}
	limits := func() *signv1.DebugGrant {
		return &signv1.DebugGrant{MaxSessionMs: 2 * hour, PauseMs: 24 * hour, Scopes: []string{"network", "state"}}
	}

	t.Run("older node", func(t *testing.T) {
		n := newAdminNet(t)
		node := n.f.manifest.GetNodes()[0].GetId()
		older := slices.DeleteFunc(Features(), func(f string) bool { return f == featureGrantRequired })
		mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.52.1",
			Features: older})))
		mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureDebugGrant}), nil)))
		wantReject(t, n.apply(n.changeSet(n.owner, put(newID(t, ids.Document, n.f.now), limits(), true), nil)),
			"release 0.53")
	})

	// In the grace period, also when the clock of the device is ahead of the clock of the server (the VM test
	// debug-mode found it): the withdrawal restricts at once.
	t.Run("withdrawal in the grace period", func(t *testing.T) {
		n := newAdminNet(t)
		n.enableAll()
		bob := n.addUser("bob")
		mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureDebugGrant}), nil)))
		id := newID(t, ids.Document, n.f.now)
		mustApply(t, n.apply(n.changeSet(n.owner, put(id, limits(), true), nil)))
		d, _ := DocumentByHash(ctx, n.db, id, nil)
		n.now += 1000
		mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, 0)))
		n.now += 1000
		mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "withdraw", n.now+60_000, 0)))
		if !n.restricted(bob.device) {
			t.Fatal("not restricted at once after the withdrawal")
		}
		// A step has the time of the hour of its statement (S-123), before the withdrawal: it keeps the restriction.
		mustApply(t, n.apply(n.consentStep(n.now-n.now%hour)))
		if !n.restricted(bob.device) {
			t.Fatal("a step before the time of the withdrawal ended the restriction")
		}
	})

	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob")
	carol := n.addUser("carol", "admin")
	id := newID(t, ids.Document, n.f.now)
	wantReject(t, n.apply(n.changeSet(n.owner, put(id, limits(), true), nil)), DeviceFeatureDebugGrant)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureDebugGrant}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, put(id, limits(), false), nil)))
	ws, err := waiting(ctx, n.db, bob.device, n.now)
	if err != nil || len(ws) != 0 {
		t.Fatalf("an optional grant with the limits of today waits: %+v %v", ws, err)
	}
	wantReject(t, n.apply(n.changeSet(carol, ops(&raftv1.SetDocumentRequired{DocumentId: id, Required: true,
		GraceMs: 24 * hour}), nil)), "")
	tx, err := n.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	c := &changeSet{net: &network{}, apply: &apply{tx: tx}}
	if r := c.operationsRisk(ops(&raftv1.SetDocumentRequired{DocumentId: id, Required: true})); r != RiskCritical {
		t.Errorf("the risk of a required debug grant: %v", r)
	}
	_ = tx.Rollback()

	// A withdrawal before the requirement does not end the grace period (the VM test debug-mode found it).
	d0, _ := DocumentByHash(ctx, n.db, id, nil)
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d0.GetHash(), "accept", n.now, 0)))
	n.now += 1000
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d0.GetHash(), "withdraw", n.now, 0)))
	// The requirement: the grace period counts from now (S-218), for each device.
	n.now += 48 * hour
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDocumentRequired{DocumentId: id, Required: true,
		GraceMs: 24 * hour}), nil)))
	ws, err = waiting(ctx, n.db, bob.device, n.now)
	if err != nil || len(ws) != 1 || ws[0].typ != consent.TypeDebugGrant || !ws[0].required || ws[0].overdue ||
		ws[0].deadline != n.now+24*hour {
		t.Fatalf("waiting: %+v %v", ws, err)
	}
	// The bundle of the device (the time of the last step of the gate) has it.
	if wd, err := WaitingDocuments(ctx, n.db, bob.device); err != nil || len(wd) != 1 || wd[0].GetDeadlineMs() == 0 {
		t.Fatalf("the waiting documents of the bundle: %v %v", wd, err)
	}
	step := n.now - n.now%hour + hour
	mustApply(t, n.apply(n.consentStep(step)))
	if n.restricted(bob.device) {
		t.Fatal("restricted in the grace period")
	}
	step += 25 * hour
	mustApply(t, n.apply(n.consentStep(step)))
	if !n.restricted(bob.device) {
		t.Fatal("not restricted after the grace period")
	}
	d, err := DocumentByHash(ctx, n.db, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	n.now = step + 1000
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, 0)))
	if n.restricted(bob.device) {
		t.Fatal("still restricted after the acceptance")
	}
	// Question 564: the withdrawal restricts at once, not at the next step.
	n.now += 1000
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "withdraw", n.now, 0)))
	if !n.restricted(bob.device) {
		t.Fatal("not restricted at once after the withdrawal")
	}
	n.now += 1000
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, 0)))
	if n.restricted(bob.device) {
		t.Fatal("still restricted after the new acceptance")
	}

	// The end of the grant (R-03): after the date, the device has no grant and the requirement ends.
	n.now += 1000
	l := limits()
	l.EndMs = n.now + 2*hour
	mustApply(t, n.apply(n.changeSet(n.owner, put(id, l, true), nil)))
	d, _ = DocumentByHash(ctx, n.db, id, nil)
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, 0)))
	if g, err := deviceGrant(ctx, n.db, n.netID(), bob.device, n.now); err != nil || g == nil {
		t.Fatalf("the grant before its end: %v %v", g, err)
	}
	n.now += 3 * hour
	if g, err := deviceGrant(ctx, n.db, n.netID(), bob.device, n.now); err != nil || g != nil {
		t.Fatalf("the grant after its end: %v %v", g, err)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDebugSession{DeviceId: bob.device, UntilMs: n.now + hour,
		Scopes: []string{"state"}}), nil)), "did not accept")
	if ws, err := waiting(ctx, n.db, bob.device, n.now); err != nil || len(ws) != 0 {
		t.Fatalf("the requirement after the end of the grant: %+v %v", ws, err)
	}
	if gs, err := DeviceGrants(ctx, n.db, bob.device, n.now); err != nil || len(gs) != 1 || gs[0].GetEndMs() != 0 {
		t.Fatalf("the grants of the device after the end: %v %v", gs, err)
	}
}

// TestCriticalGrantWaits (plan 65 §5, question 559 (b)): a debug grant without the end of a session or without the
// end by the user waits on each device of the target that did not accept it, also when it is not required: the user
// gets a notice at the publication.
func TestCriticalGrantWaits(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob")
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeDebugGrant,
		Title: "Help desk", Target: "network", DebugGrant: &signv1.DebugGrant{MaxSessionMs: 3600_000, NoUserEnd: true,
			Scopes: []string{"state"}}}), nil)))
	ws, err := waiting(ctx, n.db, bob.device, n.now)
	if err != nil || len(ws) != 1 || ws[0].typ != consent.TypeDebugGrant || ws[0].required {
		t.Fatalf("waiting: %+v %v", ws, err)
	}
	d, _ := DocumentByHash(ctx, n.db, id, nil)
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, 0)))
	if ws, err := waiting(ctx, n.db, bob.device, n.now); err != nil || len(ws) != 0 {
		t.Fatalf("waiting after the acceptance: %+v %v", ws, err)
	}
}

// TestWithdrawalRestrictsAtOnce (question 564): the withdrawal of a required acknowledgement restricts the devices of
// the user at once (the gate check/grant-required; before it, at the next step).
func TestWithdrawalRestrictsAtOnce(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureConsent}), nil)))
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: DocumentTypeTerms,
		Title: "Terms", Text: "Be nice.", Target: "network", Required: true, GraceMs: 86400_000}), nil)))
	d, _ := DocumentByHash(ctx, n.db, id, nil)
	n.now += 1000
	mustApply(t, n.apply(n.consent(bob, id, d.GetHash(), "accept", n.now, nil)))
	n.now += 1000
	// In the grace period, with the clock of the device ahead of the clock of the server.
	mustApply(t, n.apply(n.consent(bob, id, d.GetHash(), "withdraw", n.now+60_000, nil)))
	if !n.restricted(bob.device) {
		t.Fatal("not restricted at once after the withdrawal")
	}
}

// TestRecordConsentOfGrant (S-495, SR-2026-12-23): the user path (RECORD_CONSENT) does not accept or withdraw a
// required grant (the list of the user has it); the device accepts it (RECORD_GRANT). A grant is in the list of the
// user only with the gates of release 0.53, so no older node takes it either.
func TestRecordConsentOfGrant(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureDebugGrant}), nil)))
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeDebugGrant,
		Title: "Help desk", Target: "network", Required: true, GraceMs: 24 * 3600_000, DebugGrant: &signv1.DebugGrant{
			MaxSessionMs: 3600_000, PauseMs: 3600_000, Scopes: []string{"state"}}}), nil)))
	d, _ := DocumentByHash(ctx, n.db, id, nil)
	n.now += 1000
	wantReject(t, n.apply(n.consent(bob, id, d.GetHash(), "accept", n.now, nil)), "grants of the device")
	wantReject(t, n.apply(n.consent(bob, id, d.GetHash(), "withdraw", n.now, nil)), "grants of the device")
}
