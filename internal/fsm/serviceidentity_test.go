package fsm

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// TestServiceIdentityOption (plan 64 §7, §9, ADR-0095): the option identity of a service of an admin and of an offer
// is off by default, needs the gate services/identity (all server nodes), goes into the undo, and the review says
// what the host learns: the sources that the policy admits, not the members of the groups (S-471).
func TestServiceIdentityOption(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	web1, prf := n.serviceHost("web1", true)
	share := n.group("share-git")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
	id := newID(t, ids.DeviceService, n.f.now)
	svc := &raftv1.PutService{Id: id, Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{443},
		Groups: []string{share.Id}}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(svc), nil)))
	var on int
	if err := n.db.QueryRow(`SELECT identity FROM services WHERE id = ?`, id).Scan(&on); err != nil || on != 0 {
		t.Fatalf("the default of a service: identity %d, %v", on, err)
	}

	with := &raftv1.PutService{Id: id, Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{443},
		Groups: []string{share.Id}, Identity: true}
	rv, err := Preview(ctx, n.db, n.owner.user, ops(with), n.f.now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rv.Warnings, func(w string) bool { return strings.Contains(w, "learns the logins and devices") }) {
		t.Errorf("the review of a service with the identity: %v", rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(with), nil)))
	if err := n.db.QueryRow(`SELECT identity FROM services WHERE id = ?`, id).Scan(&on); err != nil || on != 1 {
		t.Fatalf("a service with the identity: %d, %v", on, err)
	}
	if u := n.lastUndo(); len(u) != 1 || u[0].GetPutService().GetIdentity() {
		t.Errorf("undo of the option: %v", u)
	}

	offer := &raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf, Groups: []string{share.Id}, Max: 3,
		Approval: "admin", Identity: true}
	rv, err = Preview(ctx, n.db, n.owner.user, ops(offer), n.f.now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rv.Warnings, func(w string) bool {
		return strings.Contains(w, "the host learns the logins and devices of each source that the policy admits to "+
			"these groups, also after a later change of the policy")
	}) {
		t.Errorf("the review of an offer with the identity: %v", rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(offer), nil)))
	if err := n.db.QueryRow(`SELECT identity FROM service_offers WHERE target_id = ?`, prf).Scan(&on); err != nil ||
		on != 1 {
		t.Fatalf("an offer with the identity: %d, %v", on, err)
	}
	offer.Identity = false
	mustApply(t, n.apply(n.changeSet(n.owner, ops(offer), nil)))
	if u := n.lastUndo(); len(u) != 1 || !u[0].GetPutServiceOffer().GetIdentity() {
		t.Errorf("undo of the offer: %v", u)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
		Clear: true, Identity: true}), nil)), "no other fields")
}

// TestServiceIdentityGate (plan 64 §9): with a server node that does not know services/identity, the option is
// refused; without the option, the service and the offer stay possible.
func TestServiceIdentityGate(t *testing.T) {
	n := newAdminNet(t)
	n.oldNode(FeatureServiceIdentity)
	web1, prf := n.serviceHost("web1", true)
	share := n.group("share-git")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
	svc := &raftv1.PutService{Id: newID(t, ids.DeviceService, n.f.now), Name: "gitlab", HostIds: []string{web1},
		Ports: []uint32{443}, Groups: []string{share.Id}, Identity: true}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(svc), nil)), FeatureServiceIdentity)
	offer := &raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf, Groups: []string{share.Id}, Max: 3,
		Approval: "admin", Identity: true}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(offer), nil)), FeatureServiceIdentity)
	svc.Identity, offer.Identity = false, false
	mustApply(t, n.apply(n.changeSet(n.owner, ops(svc, offer), nil)))
}

// TestServiceIdentityUnion (plan 64 §7, S-470): the union of the group offers of a user knows the option when one offer
// has it, but a service has the identity only when each of its groups comes from an offer with the option.
func TestServiceIdentityUnion(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	a, b := n.group("team-a"), n.group("team-b")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(a, b, &raftv1.SetDeviceServices{Mode: ServicesAll}), nil)))
	life := (time.Hour).Milliseconds()
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.PutServiceOffer{TargetKind: "group", TargetId: a.Id, Own: true, Max: 2, LifetimeMs: life,
			Approval: "admin"},
		&raftv1.PutServiceOffer{TargetKind: "group", TargetId: b.Id, Own: true, Max: 2, LifetimeMs: life,
			Approval: "admin", Identity: true}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetGroupMembers{GroupId: a.Id, UserIds: []string{n.owner.user}}),
		nil)))
	user := sql.NullString{String: n.owner.user, Valid: true}
	o, err := hostServiceOffer(context.Background(), n.db, n.netID(), sql.NullString{}, user)
	if err != nil || o == nil || o.identity {
		t.Fatalf("only the offer of a: %+v, %v", o, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetGroupMembers{GroupId: b.Id, UserIds: []string{n.owner.user}}),
		nil)))
	if o, err = hostServiceOffer(context.Background(), n.db, n.netID(), sql.NullString{}, user); err != nil || o == nil ||
		!o.identity {
		t.Fatalf("the offers of a and b: %+v, %v", o, err)
	}
	// S-470: the identity follows the groups of the service: each group must come from an offer with the option.
	sa, sb := n.group("share-a"), n.group("share-b")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(sa, sb,
		&raftv1.PutServiceOffer{TargetKind: "group", TargetId: a.Id, Groups: []string{sa.Id}, Max: 2, LifetimeMs: life,
			Approval: "none"},
		&raftv1.PutServiceOffer{TargetKind: "group", TargetId: b.Id, Groups: []string{sb.Id}, Max: 2, LifetimeMs: life,
			Approval: "admin", Identity: true}), nil)))
	if o, err = hostServiceOffer(context.Background(), n.db, n.netID(), sql.NullString{}, user); err != nil || o == nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		groups []string
		want   bool
	}{{[]string{sb.Id}, true}, {[]string{sa.Id}, false}, {[]string{sa.Id, sb.Id}, false}, {nil, true}} {
		if got := o.identityFor(c.groups); got != c.want {
			t.Errorf("identityFor(%v) = %v, want %v", c.groups, got, c.want)
		}
	}
}

// TestServiceIdentityDocument (plan 64 §7): the network document shows the option identity of a service and of an
// offer, and a document with it changes the state.
func TestServiceIdentityDocument(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	web1, prf := n.serviceHost("web1", true)
	share := n.group("share-git")
	svc := &raftv1.PutService{Id: newID(t, ids.DeviceService, n.f.now), Name: "gitlab", HostIds: []string{web1},
		Ports: []uint32{443}, Groups: []string{share.Id}, Identity: true}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles}, svc,
		&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf, Groups: []string{share.Id}, Max: 3,
			Approval: "admin"}), nil)))
	doc, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !doc.Services.Services["gitlab"].Identity || doc.Services.Offers[0].Identity {
		t.Fatalf("the export: %+v", doc.Services)
	}
	b, err := netdoc.Write(doc)
	if err != nil || !strings.Contains(string(b), "      identity: true\n") {
		t.Fatalf("the document text: %v\n%s", err, b)
	}
	doc.Services.Offers[0].Identity = true
	r, err := NewDocResolver(ctx, n.db, func() time.Time { return n.f.now })
	if err != nil {
		t.Fatal(err)
	}
	cur, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := netdoc.Diff(cur, doc, r)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, o := range p.Operations {
		if o.GetPutServiceOffer().GetIdentity() {
			found = true
		}
	}
	if !found {
		t.Errorf("the plan has no offer with the identity: %v", p.Operations)
	}
}
