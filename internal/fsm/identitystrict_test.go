package fsm

import (
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// TestIdentityStrict (plan 77 §4.6, ADR-0104 item 4): the option identity: strict of a service of an admin and of an
// offer needs the gate services/identity-cert and the option identity (an offer: or the audience own); the review
// text says what the host learns; the undo keeps it. The review refuses a change set that brings a strict service
// over the limit (a service that becomes strict, or more callers of a strict service); a service that is not strict
// only gets the warning.
func TestIdentityStrict(t *testing.T) {
	defer func(m int) { MaxIdentityCallers = m }(MaxIdentityCallers)
	MaxIdentityCallers = 2000
	setup := func(t *testing.T, n *adminNet) (string, *raftv1.CreateGroup, string) {
		t.Helper()
		web1, _ := n.serviceHost("web1", true)
		share := n.group("share-git")
		mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles},
			&raftv1.SetPolicy{Text: "allow from any to group:share-git tcp/443\n"}), nil)))
		return web1, share, newID(t, ids.DeviceService, n.f.now)
	}
	t.Run("before the gate", func(t *testing.T) {
		n := newAdminNet(t)
		n.oldNode(featureIdentityCert)
		web1, share, id := setup(t, n)
		wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutService{Id: id, Name: "gitlab",
			HostIds: []string{web1}, Ports: []uint32{443}, Groups: []string{share.Id}, Identity: true,
			IdentityStrict: true}), nil)), "identity: strict needs all server nodes with the feature "+featureIdentityCert)
	})

	n := newAdminNet(t)
	n.enableAll()
	web1, share, id := setup(t, n)
	svc := func(identity, strict bool) *raftv1.PutService {
		return &raftv1.PutService{Id: id, Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{443},
			Groups: []string{share.Id}, Identity: identity, IdentityStrict: strict}
	}
	wantReject(t, reviewed(n, ops(svc(false, true))), "identity: strict needs the option identity")
	rv, err := Preview(ctx, n.db, n.owner.user, ops(svc(true, true)), n.now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rv.Warnings, "\n"), "the service gitlab: the host learns the logins, the "+
		"devices and the keys of each source") {
		t.Errorf("the review text of identity: strict: %q", rv.Warnings)
	}
	mustApply(t, reviewed(n, ops(svc(true, true))))
	var strict bool
	if err := n.db.QueryRow(`SELECT identity_strict FROM services WHERE id = ?`, id).Scan(&strict); err != nil || !strict {
		t.Fatalf("the column identity_strict: %v %v", strict, err)
	}
	if old, err := serviceBefore(ctx, n.db, id); err != nil || !old.GetIdentityStrict() || !old.GetIdentity() {
		t.Errorf("the undo of the service: %v %v", old, err)
	}
	c := identityCallerCount(t, n)

	// Over the limit: a service that becomes strict is refused; one that is not strict gets the warning.
	mustApply(t, reviewed(n, ops(svc(true, false))))
	MaxIdentityCallers = c - 1
	wantReject(t, reviewed(n, ops(svc(true, true))), "identity: strict with")
	rv, err = Preview(ctx, n.db, n.owner.user, ops(svc(true, false)), n.now)
	if err != nil || len(rv.Warnings) == 0 {
		t.Fatalf("the review of a service that is not strict: %v %v", rv, err)
	}
	// A strict service over the limit (for example after new devices) does not block other change sets; a change
	// that adds callers to it is refused.
	MaxIdentityCallers = 2000
	mustApply(t, reviewed(n, ops(svc(true, true))))
	mustApply(t, reviewed(n, ops(&raftv1.SetPolicy{Text: "allow from any to any icmp\n"})))
	MaxIdentityCallers = c - 1
	mustApply(t, reviewed(n, ops(n.group("other"))))
	wantReject(t, reviewed(n, ops(&raftv1.SetPolicy{Text: "allow from any to group:share-git tcp/443\n"})),
		"identity: strict with")

	// The offers.
	MaxIdentityCallers = 2000
	grp := n.group("staff")
	mustApply(t, reviewed(n, ops(grp)))
	offer := &raftv1.PutServiceOffer{TargetKind: "group", TargetId: grp.Id, Groups: []string{share.Id}, Max: 1,
		Approval: "admin", LifetimeMs: time.Hour.Milliseconds(), IdentityStrict: true}
	wantReject(t, reviewed(n, ops(offer)), "identity: strict needs the option identity or the audience own")
	wantReject(t, reviewed(n, ops(&raftv1.PutServiceOffer{TargetKind: "group", TargetId: grp.Id,
		Clear: true, IdentityStrict: true})), "a clear has no other fields")
	offer.Own = true
	mustApply(t, reviewed(n, ops(offer)))
	if old, err := serviceOfferBefore(ctx, n.db, n.netID(), "group", grp.Id); err != nil || !old.GetIdentityStrict() {
		t.Errorf("the undo of the offer: %v %v", old, err)
	}
}

// TestIdentityReviewCertMode (plan 77 §4.3): in the mode certificate the review counts the rows, not the callers: the
// service of a host with the capability device/service-identity-cert after the warm-up gets no warning of the limit
// for the callers that have no row.
func TestIdentityReviewCertMode(t *testing.T) {
	defer func(m int) { MaxIdentityCallers = m }(MaxIdentityCallers)
	MaxIdentityCallers = 2000
	n := newAdminNet(t)
	n.enableAll()
	web1, _ := n.serviceHost("web1", true)
	share := n.group("share-git")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles},
		&raftv1.SetPolicy{Text: "allow from any to group:share-git tcp/443\n"}), nil)))
	id := newID(t, ids.DeviceService, n.f.now)
	svc := &raftv1.PutService{Id: id, Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{443},
		Groups: []string{share.Id}, Identity: true}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(svc), nil)))
	c := identityCallerCount(t, n)
	if c < 2 {
		t.Fatalf("%d callers: too few for the test", c)
	}
	MaxIdentityCallers = c // 100 %: the warning in the mode table
	// The warning needs more callers than before: make the service identity off, then on again in the preview.
	svc.Identity = false
	mustApply(t, n.apply(n.changeSet(n.owner, ops(svc), nil)))
	svc.Identity = true
	preview := func() bool {
		t.Helper()
		rv, err := Preview(ctx, n.db, n.owner.user, ops(svc), n.now)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(strings.Join(rv.Warnings, "\n"), "of the limit")
	}
	if !preview() {
		t.Fatal("the mode table: no warning at 100 % of the limit")
	}
	n.exec(`UPDATE device_postures SET features = features || ? WHERE device_id = ?`,
		"\n"+devfeature.ServiceIdentityCert, web1)
	n.exec(`UPDATE networks SET identity_cert_from_ms = 1`) // the end of the warm-up
	if preview() {
		t.Error("the mode certificate: a warning for the callers without a row")
	}
}

// reviewed applies a change set of version 2 with the review (Preview refuses what the review refuses).
func reviewed(n *adminNet, list []*raftv1.Operation) Result {
	if _, err := Preview(ctx, n.db, n.owner.user, list, n.now); err != nil {
		return Result{Reason: err.Error()}
	}
	return n.apply(n.changeSetV2(n.owner, list, v2{stepUp: true}))
}

// identityCallerCount is the number of the callers of the first identity with the option in the current state (the
// mode table).
func identityCallerCount(t *testing.T, n *adminNet) int {
	t.Helper()
	s, err := compileState(ctx, n.db, n.netID())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := statemodel.LoadCallerKeys(ctx, n.db)
	if err != nil {
		t.Fatal(err)
	}
	list, err := identityCallers(ctx, n.db, n.netID(), s, &identityModes{keys: keys})
	if err != nil || len(list) != 1 || list[0].n == 0 {
		t.Fatalf("the callers: %+v %v", list, err)
	}
	return list[0].n
}
