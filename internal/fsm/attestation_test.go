package fsm

import (
	"database/sql"
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// actingRoles returns the roles of the user that act.
func (n *adminNet) actingRoles(p party) []string {
	n.t.Helper()
	roles, err := column(ctx, n.db, `SELECT role FROM acting_roles WHERE user_id = ? ORDER BY role`, p.user)
	if err != nil {
		n.t.Fatal(err)
	}
	return roles
}

// TestRoleAttestation (release 0.40, plan 47 §7.1): the document (the gate, the target role:<role>, one for each role,
// the risk classes), a new role pending until the attestation, the lapse after a new version and its grace period at
// the step, the four-eyes count with a lapsed role, the attestation brings the role back, the last owner that acts
// never lapses, and the attestation off ends the states.
func TestRoleAttestation(t *testing.T) {
	n := newAdminNet(t)
	id := newID(t, ids.Document, n.f.now)
	put := func(edit func(*raftv1.PutDocument)) []*raftv1.Operation {
		p := &raftv1.PutDocument{DocumentId: id, Type: consent.TypeRole, Title: "The duties of an admin",
			Text: "Review each change.", Target: "role:admin", Required: true, GraceMs: 86400_000}
		if edit != nil {
			edit(p)
		}
		return ops(p)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, put(nil), nil)), "")
	n.enableAll()
	bob := n.addUser("bob", "admin")
	carol := n.addUser("carol")
	for want, edit := range map[string]func(*raftv1.PutDocument){
		"role:<role>":                func(p *raftv1.PutDocument) { p.Target = "network" },
		"no end of the acceptance":   func(p *raftv1.PutDocument) { p.AcceptValidMs = 86400_000 },
		"role:<role> (owner, admin,": func(p *raftv1.PutDocument) { p.Target = "role:king" },
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, put(edit), nil)), want)
	}
	// Two owners and admins: high needs a second; the owner and bob approve.
	n.approveAll(put(nil), bob)
	wantPreviewReject(t, n, n.owner, ops(&raftv1.PutDocument{DocumentId: newID(t, ids.Document, n.f.now),
		Type: consent.TypeRole, Title: "Second", Text: "x", Target: "role:admin"}), "has an attestation of the role admin")
	hash := n.docHash(id)
	if r := n.actingRoles(bob); !slices.Equal(r, []string{"admin"}) {
		t.Fatalf("an old holder before the grace period: %v", r)
	}
	// The grace period ends: bob did not attest; the role lapses at the step, and still counts for four-eyes.
	hour := int64(3600_000)
	step := n.now - n.now%hour + 25*hour
	n.now = step
	mustApply(t, n.apply(n.consentStep(step)))
	if r := n.actingRoles(bob); len(r) != 0 {
		t.Fatalf("not lapsed: %v", r)
	}
	var held int
	if err := n.db.QueryRow(`SELECT count(*) FROM user_roles WHERE user_id = ? AND role = 'admin'`, bob.user).Scan(&held); err != nil ||
		held != 1 {
		t.Fatalf("the lapsed role left user_roles (the four-eyes count): %d %v", held, err)
	}
	wantPreviewReject(t, n, bob, ops(n.group("ops")), "needs one of the roles")
	var state string
	if err := n.db.QueryRow(`SELECT state FROM role_states WHERE user_id = ? AND role = 'admin'`, bob.user).Scan(&state); err != nil ||
		state != "lapsed" {
		t.Fatalf("the state of the role: %q %v", state, err)
	}
	// The attestation of bob (with a step-up) brings the role back.
	mustApply(t, n.apply(n.consent(bob, id, hash, "accept", n.now, nil)))
	if r := n.actingRoles(bob); !slices.Equal(r, []string{"admin"}) {
		t.Fatalf("after the attestation: %v", r)
	}
	// A new role is pending until the attestation.
	n.approveAll(ops(&raftv1.SetUserRoles{UserId: carol.user, Roles: []string{"admin"}}), bob)
	if r := n.actingRoles(carol); len(r) != 0 {
		t.Fatalf("a new role acts before the attestation: %v", r)
	}
	n.now += 1000
	mustApply(t, n.apply(n.consent(carol, id, hash, "accept", n.now, nil)))
	if r := n.actingRoles(carol); !slices.Equal(r, []string{"admin"}) {
		t.Fatalf("carol after the attestation: %v", r)
	}
	// The last owner that acts never lapses.
	oid := newID(t, ids.Document, n.f.now)
	n.approveAll(ops(&raftv1.PutDocument{DocumentId: oid, Type: consent.TypeRole, Title: "Owners", Text: "Keep the root key.",
		Target: "role:owner", Required: true, GraceMs: 86400_000}), bob)
	step += 26 * hour
	n.now = step
	mustApply(t, n.apply(n.consentStep(step)))
	if r := n.actingRoles(n.owner); !slices.Contains(r, "owner") {
		t.Fatalf("the last owner lapsed: %v", r)
	}
	// The attestation off: critical, only owners; the states end.
	off := ops(&raftv1.SetDocumentRequired{DocumentId: id})
	tx := mustTx(t, n.db)
	if r := (&changeSet{net: &network{}, apply: &apply{tx: tx}}).operationsRisk(off); r != RiskCritical {
		t.Errorf("the risk of an attestation off: %v", r)
	}
	if on, err := ownerOperation(ctx, &apply{tx: tx}, n.netID(), off[0]); err != nil || !on {
		t.Errorf("only owners: %v %v", on, err)
	}
	_ = tx.Rollback()
	// A withdrawal of bob lapses the role at once; the attestation off ends the state.
	n.now += 1000
	mustApply(t, n.apply(n.consent(bob, id, hash, "withdraw", n.now, nil)))
	if r := n.actingRoles(bob); len(r) != 0 {
		t.Fatalf("after the withdrawal: %v", r)
	}
	if st := n.approveAll(off, carol); st != "applied" {
		t.Fatalf("the attestation off: %s", st)
	}
	if r := n.actingRoles(bob); !slices.Equal(r, []string{"admin"}) {
		t.Fatalf("after the attestation off: %v", r)
	}
}

// mustTx is a read transaction of the state (rolled back at the end of the test).
func mustTx(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

// wantPreviewReject checks that the state machine refuses the operations of the author (the preview runs them).
func wantPreviewReject(t *testing.T, n *adminNet, author party, list []*raftv1.Operation, want string) {
	t.Helper()
	if _, err := Preview(ctx, n.db, author.user, list, n.now); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("want a refusal with %q, got %v", want, err)
	}
}

// TestAccessReview (plan 47 §7.2): the generated list (a change of the roles is a new version), the confirmation of an
// owner (the current hash, an entry of the list, high and only owners), the lapse of an entry without a confirmation
// at the step after the period and the grace period (not the owners, once for each period), and only a confirmation
// brings it back.
func TestAccessReview(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	carol := n.addUser("carol", "admin")
	dave := n.addUser("dave", "viewer")
	id := newID(t, ids.Document, n.f.now)
	day := int64(86400_000)
	put := ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeAccessReview, Title: "Access review", Target: "network",
		Required: true, AcceptValidMs: 30 * day, GraceMs: day})
	wantPreviewReject(t, n, n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeAccessReview, Title: "x",
		Target: "network", AcceptValidMs: day}), "30 to 365 days")
	if st := n.approveAll(put, carol); st != "applied" {
		t.Fatalf("the review: %s", st)
	}
	d, err := DocumentByHash(ctx, n.db, id, nil)
	if err != nil || d.GetKind() != consent.KindAttestation || !strings.Contains(d.GetText(), "- carol: admin\n") ||
		!strings.Contains(d.GetText(), "- dave: viewer\n") {
		t.Fatalf("the review: %v %v", d, err)
	}
	confirm := func(p party, roles ...string) []*raftv1.Operation {
		return ops(&raftv1.ConfirmAccessEntry{DocumentId: id, Hash: n.docHash(id), UserId: p.user, Roles: roles})
	}
	wantPreviewReject(t, n, carol, confirm(dave, "viewer"), "needs one of the roles")
	wantPreviewReject(t, n, n.owner, confirm(dave, "admin"), "is not an entry of the review")
	if r := (&changeSet{net: &network{}}).operationsRisk(confirm(dave, "viewer")); r != RiskHigh {
		t.Errorf("the risk of a confirmation: %v", r)
	}
	if st := n.approveAll(confirm(carol, "admin"), carol); st != "applied" {
		t.Fatalf("confirm carol: %s", st)
	}
	// The period and the grace period end: dave lapses (no confirmation), carol and the owner do not.
	hour := int64(3600_000)
	step := n.now - n.now%hour + 32*day
	n.now = step
	mustApply(t, n.apply(n.consentStep(step)))
	if r := n.actingRoles(dave); len(r) != 0 {
		t.Fatalf("dave did not lapse: %v", r)
	}
	if r := n.actingRoles(carol); !slices.Equal(r, []string{"admin"}) {
		t.Fatalf("carol lapsed: %v", r)
	}
	if r := n.actingRoles(n.owner); !slices.Contains(r, "owner") {
		t.Fatalf("the owner lapsed: %v", r)
	}
	// Only a confirmation brings dave back; then the next step of the same period does not lapse him again.
	if st := n.approveAll(confirm(dave, "viewer"), carol); st != "applied" {
		t.Fatalf("confirm dave: %s", st)
	}
	n.now += hour
	mustApply(t, n.apply(n.consentStep(step+hour)))
	if r := n.actingRoles(dave); !slices.Equal(r, []string{"viewer"}) {
		t.Fatalf("dave after the confirmation: %v", r)
	}
	// A change of the roles is a new version: the old hash is refused.
	old := n.docHash(id)
	if st := n.approveAll(ops(&raftv1.SetUserRoles{UserId: dave.user, Roles: []string{"approver"}}), carol); st != "applied" {
		t.Fatalf("set roles: %s", st)
	}
	if string(n.docHash(id)) == string(old) {
		t.Fatal("no new version after a change of the roles")
	}
	wantPreviewReject(t, n, n.owner, ops(&raftv1.ConfirmAccessEntry{DocumentId: id, Hash: old, UserId: dave.user,
		Roles: []string{"approver"}}), "the list of the review changed")
}

// TestBreakGlassReason (plan 47 §7.3): with a required attestation break-glass, a root approval needs the hash of its
// current version and a reason of the owner (one line, at most 500 characters); without it the path is as before.
func TestBreakGlassReason(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n.enableAll()
	root := n.f.root
	bob := n.addUser("bob", "admin")
	carol := n.addUser("carol")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}, &raftv1.SetUserState{UserId: carol.user, State: "active"}), nil)))
	id := newID(t, ids.Document, n.f.now)
	if st := n.approveAll(ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeBreakGlass, Title: "Break-glass",
		Text: "I use break-glass only when no second admin is reachable.", Target: "network", Required: true}), bob); st != "applied" {
		t.Fatalf("the attestation: %s", st)
	}
	hash := n.docHash(id)
	data, cs := n.propose(n.owner, ops(&raftv1.SetUserState{UserId: carol.user, State: "disabled"}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	wantReject(t, n.apply(n.decideRoot(n.owner, cs, root, nil)), "requires the reason of the owner")
	wantReject(t, n.apply(n.decideRoot(n.owner, cs, root, func(a *raftv1.Approval) {
		a.BreakGlassHash, a.BreakGlassReason = []byte("old"), "the second admin is on a plane"
	})), "requires the reason")
	wantReject(t, n.apply(n.decideRoot(n.owner, cs, root, func(a *raftv1.Approval) {
		a.BreakGlassHash, a.BreakGlassReason = hash, "two\nlines"
	})), "the reason")
	mustApply(t, n.apply(n.decideRoot(n.owner, cs, root, func(a *raftv1.Approval) {
		a.BreakGlassHash, a.BreakGlassReason = hash, "the second admin is on a plane"
	})))
	if n.state(cs) != "applied" {
		t.Fatalf("break-glass with the reason: %s", n.state(cs))
	}
}

// TestApprovalAttestation (plan 47 §7.5): with a required attestation device-approval, ApproveDevice needs the hash of
// its current version and the verification code of the device.
func TestApprovalAttestation(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.token("t-pending", "user", bob.user, "approval", 1)), nil)))
	var dev string
	mustApply(t, n.apply(n.enroll("t-pending", "bob-tablet", func(p *raftv1.EnrollDevice) { dev = p.DeviceId })))
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeDeviceApproval,
		Title: "Approvals", Text: "I compared the verification code with the person.", Target: "network", Required: true}), nil)))
	hash := n.docHash(id)
	var nebula, signing []byte
	if err := n.db.QueryRow(`SELECT nebula_pubkey, signing_pubkey FROM devices WHERE id = ?`, dev).Scan(&nebula, &signing); err != nil {
		t.Fatal(err)
	}
	long, err := FeatureOn(ctx, n.db, FeatureFixes024)
	if err != nil {
		t.Fatal(err)
	}
	code := statemodel.VerificationCode(nebula, signing, long)
	approve := func(h []byte, c string) []byte {
		return n.changeSet(n.owner, ops(&raftv1.ApproveDevice{DeviceId: dev, AttestationHash: h, VerificationCode: c}), nil)
	}
	wantReject(t, n.apply(approve(nil, "")), "requires the attestation of the approval")
	wantReject(t, n.apply(approve(hash, "00000000")), "not the code of device")
	mustApply(t, n.apply(approve(hash, code)))
	var state string
	if err := n.db.QueryRow(`SELECT state FROM devices WHERE id = ?`, dev).Scan(&state); err != nil || state != "active" {
		t.Fatalf("the device: %q %v", state, err)
	}
}

// TestAccessReviewKeepsAttestation (S-221, SR-2026-12-09b): the confirmation of an entry after a lapse of the review
// does not give a role that the holder did not attest: the role waits for the attestation again. The retirement of
// the review ends the lapses of the review.
func TestAccessReviewKeepsAttestation(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	carol := n.addUser("carol", "admin")
	dave := n.addUser("dave", "viewer")
	day, hour := int64(86400_000), int64(3600_000)
	review, role := newID(t, ids.Document, n.f.now), newID(t, ids.Document, n.f.now)
	if st := n.approveAll(ops(&raftv1.PutDocument{DocumentId: role, Type: consent.TypeRole, Title: "The viewers",
		Text: "I keep the data private.", Target: "role:viewer", Required: true, GraceMs: day}), carol); st != "applied" {
		t.Fatalf("the role attestation: %s", st)
	}
	if st := n.approveAll(ops(&raftv1.PutDocument{DocumentId: review, Type: consent.TypeAccessReview, Title: "Access review",
		Target: "network", Required: true, AcceptValidMs: 30 * day, GraceMs: day}), carol); st != "applied" {
		t.Fatalf("the review: %s", st)
	}
	step := n.now - n.now%hour + 32*day
	n.now = step
	mustApply(t, n.apply(n.consentStep(step)))
	if r := n.actingRoles(dave); len(r) != 0 {
		t.Fatalf("dave did not lapse: %v", r)
	}
	if st := n.approveAll(ops(&raftv1.ConfirmAccessEntry{DocumentId: review, Hash: n.docHash(review), UserId: dave.user,
		Roles: []string{"viewer"}}), carol); st != "applied" {
		t.Fatalf("confirm dave: %s", st)
	}
	if r := n.actingRoles(dave); len(r) != 0 {
		t.Errorf("dave acts without the attestation of the role: %v", r)
	}
	// The next period ends without a confirmation of carol: her role lapses; the retirement of the review ends it.
	step += 31 * day
	n.now = step
	mustApply(t, n.apply(n.consentStep(step)))
	if r := n.actingRoles(carol); len(r) != 0 {
		t.Fatalf("carol did not lapse: %v", r)
	}
	if st := n.approveAll(ops(&raftv1.RetireDocument{DocumentId: review}), n.owner); st != "applied" {
		t.Fatalf("retire: %s", st)
	}
	if r := n.actingRoles(carol); !slices.Equal(r, []string{"admin"}) {
		t.Errorf("carol after the retirement of the review: %v", r)
	}
}

// TestAccessReviewOnePeriod (S-273, SR-2026-12-12): a confirmation counts for one period only. A confirmation in the
// grace period of a period counts for that period, not also for the next one.
func TestAccessReviewOnePeriod(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	carol := n.addUser("carol", "admin")
	id := newID(t, ids.Document, n.f.now)
	day, hour := int64(86400_000), int64(3600_000)
	created := n.now
	if st := n.approveAll(ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeAccessReview, Title: "Access review",
		Target: "network", Required: true, AcceptValidMs: 30 * day, GraceMs: 2 * day}), carol); st != "applied" {
		t.Fatalf("the review: %s", st)
	}
	// The confirmation is late: after the end of period 0, in its grace period.
	n.now = created + 30*day + 12*hour
	if st := n.approveAll(ops(&raftv1.ConfirmAccessEntry{DocumentId: id, Hash: n.docHash(id), UserId: carol.user,
		Roles: []string{"admin"}}), carol); st != "applied" {
		t.Fatalf("confirm carol: %s", st)
	}
	step := created - created%hour + 33*day
	n.now = step
	mustApply(t, n.apply(n.consentStep(step)))
	if r := n.actingRoles(carol); !slices.Equal(r, []string{"admin"}) {
		t.Fatalf("carol lapsed after period 0: %v", r)
	}
	// Period 1 ends with no new confirmation: carol lapses.
	step = created - created%hour + 63*day
	n.now = step
	mustApply(t, n.apply(n.consentStep(step)))
	if r := n.actingRoles(carol); len(r) != 0 {
		t.Fatalf("one confirmation counted for two periods: %v", r)
	}
}

// TestAccessReviewEachPeriod (S-294, SR-2026-12-13b): an owner who confirms once in each period keeps the roles, also
// when a confirmation is in the first days of a period (in the grace period of the period before).
func TestAccessReviewEachPeriod(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	carol := n.addUser("carol", "admin")
	id := newID(t, ids.Document, n.f.now)
	day, hour := int64(86400_000), int64(3600_000)
	created := n.now
	if st := n.approveAll(ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeAccessReview, Title: "Access review",
		Target: "network", Required: true, AcceptValidMs: 30 * day, GraceMs: 2 * day}), carol); st != "applied" {
		t.Fatalf("the review: %s", st)
	}
	confirm := func(at int64) {
		n.now = at
		if st := n.approveAll(ops(&raftv1.ConfirmAccessEntry{DocumentId: id, Hash: n.docHash(id), UserId: carol.user,
			Roles: []string{"admin"}}), carol); st != "applied" {
			t.Fatalf("confirm carol: %s", st)
		}
	}
	confirm(created + 10*day)           // period 0
	confirm(created + 30*day + 12*hour) // period 1, in the grace period of period 0
	for _, d := range []int64{33, 63} {
		step := created - created%hour + d*day
		n.now = step
		mustApply(t, n.apply(n.consentStep(step)))
		if r := n.actingRoles(carol); !slices.Equal(r, []string{"admin"}) {
			t.Fatalf("carol lapsed at day %d with a confirmation in each period: %v", d, r)
		}
	}
}
