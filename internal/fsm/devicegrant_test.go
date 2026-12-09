package fsm

import (
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// deviceDoc returns the version of the device of the live document of the type (nil: none).
func (n *adminNet) deviceDoc(typ, device string) ([]byte, string) {
	n.t.Helper()
	g, err := loadGrantDoc(ctx, n.db, n.netID(), typ)
	if err != nil || g == nil {
		n.t.Fatalf("the %s document: %v %v", typ, g, err)
	}
	d, _, err := deviceVersion(ctx, n.db, n.netID(), g, device)
	if err != nil {
		n.t.Fatal(err)
	}
	if d == nil {
		return nil, ""
	}
	if err := consent.CheckDeviceGrant(d, device); err != nil {
		n.t.Fatal(err)
	}
	if string(consent.DocumentHash(n.netID(), d)) != string(d.GetHash()) {
		n.t.Fatal("the hash does not cover the version of the device")
	}
	return d.GetHash(), d.GetText()
}

// gateways returns the gateways of the route in the model of the compiler.
func (n *adminNet) gateways(route string) []string {
	n.t.Helper()
	rs, err := statemodel.Routes(ctx, n.db, n.netID())
	if err != nil {
		n.t.Fatal(err)
	}
	var out []string
	for _, r := range rs {
		if r.Name == route {
			for _, g := range r.Gateways {
				out = append(out, g.HostID)
			}
		}
	}
	return out
}

// TestCarrierGrant (release 0.40, plan 47 §6.2, question 423): the document (the gate, the target network, no end, one
// document, the device feature for required), the version of each device with its roles in the text and the hash, the
// acceptance of the current version, the filter of the compiler (also for a new route after the acceptance), and the
// withdrawal.
func TestCarrierGrant(t *testing.T) {
	n := newAdminNet(t)
	id := newID(t, ids.Document, n.f.now)
	put := func(edit func(*raftv1.PutDocument)) []*raftv1.Operation {
		p := &raftv1.PutDocument{DocumentId: id, Type: consent.TypeCarrier, Title: "Carry the traffic of others",
			Target: "network"}
		if edit != nil {
			edit(p)
		}
		return ops(p)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, put(nil), nil)), "needs a newer Magrathea")
	n.enableAll()
	bob := n.addUser("bob")
	lab := n.route("lab", []string{"10.1.0.0/24"}, bob.device)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(lab), nil)))
	if g := n.gateways("lab"); len(g) != 1 {
		t.Fatalf("without the document: gateways %v", g)
	}
	for want, edit := range map[string]func(*raftv1.PutDocument){
		"target of a carrier document": func(p *raftv1.PutDocument) { p.Target = "group:x" },
		"no end of the acceptance":     func(p *raftv1.PutDocument) { p.AcceptValidMs = 86400_000 },
		"device/carrier-grant":         func(p *raftv1.PutDocument) { p.Required = true },
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, put(edit), nil)), want)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, put(func(p *raftv1.PutDocument) { p.Text = "Our rule." }), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: newID(t, ids.Document, n.f.now),
		Type: consent.TypeCarrier, Title: "Second", Target: "network"}), nil)), "has a carrier document")
	// Not required: the compiler offers the roles as before.
	if g := n.gateways("lab"); len(g) != 1 {
		t.Fatalf("not required: gateways %v", g)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureCarrier}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDocumentRequired{DocumentId: id, Required: true}), nil)))
	if g := n.gateways("lab"); len(g) != 0 {
		t.Fatalf("required, not accepted: gateways %v", g)
	}
	if u, err := statemodel.UnsafeNetworks(ctx, n.db, bob.device); err != nil || len(u) != 0 {
		t.Fatalf("the unsafe networks before the acceptance: %v %v", u, err)
	}
	hash, text := n.deviceDoc(consent.TypeCarrier, bob.device)
	if hash == nil || !strings.HasPrefix(text, "Our rule.\n\n") || !strings.Contains(text, "the route lab") {
		t.Fatalf("the version of bob: %q", text)
	}
	if h, _ := n.deviceDoc(consent.TypeCarrier, n.owner.device); h != nil {
		t.Error("a version for a device without roles")
	}
	// The acceptance: the hash of the version of this device only.
	wantReject(t, n.apply(n.grant(bob, bob.key, id, []byte("x"), "accept", n.now, 0)), "not the hash of the current version")
	wantReject(t, n.apply(n.grant(bob, bob.key, id, hash, "accept", n.now, n.now+1000)), "has no end")
	mustApply(t, n.apply(n.grant(bob, bob.key, id, hash, "accept", n.now, 0)))
	if g := n.gateways("lab"); len(g) != 1 || g[0] != bob.device {
		t.Fatalf("after the acceptance: gateways %v", g)
	}
	// A new route: a new version; the accepted roles stay, the new one waits.
	n.now += 1000
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.route("office", []string{"10.2.0.0/24"}, bob.device)), nil)))
	if len(n.gateways("lab")) != 1 || len(n.gateways("office")) != 0 {
		t.Fatalf("a new route: lab %v, office %v", n.gateways("lab"), n.gateways("office"))
	}
	hash2, text2 := n.deviceDoc(consent.TypeCarrier, bob.device)
	if string(hash2) == string(hash) || !strings.Contains(text2, "the route office") {
		t.Fatalf("the new version: %q", text2)
	}
	gs, err := DeviceGrants(ctx, n.db, bob.device, n.now)
	if err != nil || len(gs) != 1 || gs[0].GetAcceptedMs() != 0 || len(gs[0].GetAcceptedCarrier().GetRoutes()) != 1 {
		t.Fatalf("ListGrants: %v %v", gs, err)
	}
	// The withdrawal ends all roles at once.
	n.now += 1000
	mustApply(t, n.apply(n.grant(bob, bob.key, id, hash, "withdraw", n.now, 0)))
	if len(n.gateways("lab")) != 0 {
		t.Fatalf("after the withdrawal: gateways %v", n.gateways("lab"))
	}
}

// TestLockedGrant (plan 47 §6.3): the locks of a device in its version (not the keys that are always locked), the
// gate after the grace period that starts at the first step that saw the version, the end of the restriction at the
// acceptance, and a new lock as a new version.
func TestLockedGrant(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob")
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureLocked}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeLockedSettings,
		Title: "Locked settings", Target: "network", Required: true, GraceMs: 86400_000}), nil)))
	if h, _ := n.deviceDoc(consent.TypeLockedSettings, bob.device); h != nil {
		t.Fatal("a version without locks")
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetSetting{Layer: "device", TargetId: bob.device, Key: "dns.mode",
		Value: `"full"`, Rule: "locked"}, &raftv1.SetSetting{Layer: "device", TargetId: bob.device, Key: "exit.mode",
		Value: `"optional"`, Rule: "locked"}), nil)))
	hash, text := n.deviceDoc(consent.TypeLockedSettings, bob.device)
	if hash == nil || !strings.Contains(text, `- dns.mode: "full"`) || strings.Contains(text, "exit.mode") {
		t.Fatalf("the version: %q", text)
	}
	ws, err := waiting(ctx, n.db, bob.device, n.now)
	if err != nil || len(ws) != 1 || ws[0].typ != consent.TypeLockedSettings || ws[0].overdue {
		t.Fatalf("waiting: %+v %v", ws, err)
	}
	restricted := func() bool {
		var r bool
		if err := n.db.QueryRow(`SELECT consent_restricted_ms IS NOT NULL FROM devices WHERE id = ?`, bob.device).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	hour := int64(3600_000)
	step := n.now - n.now%hour + hour
	mustApply(t, n.apply(n.consentStep(step)))
	if restricted() {
		t.Fatal("restricted in the grace period")
	}
	step += 25 * hour
	mustApply(t, n.apply(n.consentStep(step)))
	if !restricted() {
		t.Fatal("not restricted after the grace period")
	}
	// The locks of the version do not depend on the restriction (no oscillation).
	if h, _ := n.deviceDoc(consent.TypeLockedSettings, bob.device); string(h) != string(hash) {
		t.Fatal("the restriction changed the version")
	}
	n.now = step
	mustApply(t, n.apply(n.grant(bob, bob.key, id, hash, "accept", step, 0)))
	if restricted() {
		t.Fatal("still restricted after the acceptance")
	}
	g, err := statemodel.LoadGrants(ctx, n.db, n.netID())
	if err != nil || !g.LockApplies(bob.device, "dns.mode", `"full"`) || g.LockApplies(bob.device, "dns.mode", `"off"`) {
		t.Fatalf("the accepted locks: %v", err)
	}
	// A new lock: a new version; it waits with a new grace period.
	n.now = step + 1000
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetSetting{Layer: "device", TargetId: bob.device, Key: "tun.mtu",
		Value: "1400", Rule: "locked"}), nil)))
	step += hour
	mustApply(t, n.apply(n.consentStep(step)))
	if restricted() {
		t.Fatal("a new lock restricts at once")
	}
	if g, _ := statemodel.LoadGrants(ctx, n.db, n.netID()); g.LockApplies(bob.device, "tun.mtu", "1400") ||
		!g.LockApplies(bob.device, "dns.mode", `"full"`) {
		t.Fatal("the new lock applies before the acceptance, or the old one stopped")
	}
}
