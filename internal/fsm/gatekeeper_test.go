package fsm

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/store"
)

// gkNet is a network with the gates services/identity-cert and gatekeeper/verdicts (the parity hook of plan 77 runs),
// an active owner, the admin bob (device in ops), the user carol with a device in the group managed.
type gkNet struct {
	*identityNet
	carol   party
	managed string
}

func newGkNet(t testing.TB) *gkNet {
	t.Helper()
	n := &gkNet{identityNet: newIdentityNet(t)}
	n.carol = n.addUserV2("carol")
	g := n.group("managed")
	n.managed = g.Id
	mustApply(t, n.apply(n.cs(ops(g, &raftv1.SetDeviceGroups{DeviceId: n.carol.device, GroupIds: []string{g.Id}},
		&raftv1.SetUserState{UserId: n.owner.user, State: "active"}))))
	return n
}

// settings are the settings of a gatekeeper of the group.
func (n *gkNet) settings(group string) *raftv1.GatekeeperSettings {
	return &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: group, Mode: "verdict", BrakeCount: 10, BrakePercent: 2,
		WindowCount: 30, WindowPercent: 5, Help: "https://help.example.com", ExpiresMs: n.now + 90*86400_000}
}

// createGatekeeper makes a gatekeeper with a change set of the owner; it returns the ID and the key.
func (n *gkNet) createGatekeeper(name string, s *raftv1.GatekeeperSettings) (string, sign.Signer) {
	n.t.Helper()
	key, _, err := sign.GenerateEd25519()
	if err != nil {
		n.t.Fatal(err)
	}
	id := newID(n.t, ids.Gatekeeper, n.f.now)
	mustApply(n.t, n.apply(n.cs(ops(&raftv1.CreateGatekeeper{Id: id, Name: name, PublicKey: key.Public().Key,
		Settings: s}))))
	return id, key
}

// restrictRow writes a cause of the gatekeeper (the verdicts come with the command of the gatekeeper).
func (n *gkNet) restrictRow(gk, device string) {
	n.t.Helper()
	n.exec(`INSERT INTO device_restrictions VALUES (?, ?, 'verdict', ?, 0, 'no-agent', 'the agent is missing')`, device, gk,
		n.now)
}

// csBad is a change set of the owner without the preview (for a rejection).
func (n *gkNet) csBad(list []*raftv1.Operation) []byte {
	n.t.Helper()
	return n.changeSetV2(n.owner, list, v2{stepUp: true, effects: noPreview})
}

func (n *gkNet) groupsOf(device string) []string {
	n.t.Helper()
	e, err := statemodel.Entitlement(ctx, n.db, device)
	if err != nil {
		n.t.Fatal(err)
	}
	return e.GetGroups()
}

func (n *gkNet) isRestricted(device string) bool {
	return slices.Equal(n.groupsOf(device), []string{policy.GroupRestricted})
}

// TestGatekeeperGate (plan 79 §4.2): before the gate gatekeeper/verdicts each operation of a gatekeeper is refused.
func TestGatekeeperGate(t *testing.T) {
	n := newAdminNet(t)
	n.oldNode(featureGatekeeper)
	key, _, _ := sign.GenerateEd25519()
	g := newID(t, ids.Gatekeeper, n.f.now)
	for _, op := range ops(&raftv1.CreateGatekeeper{Id: g, Name: "wonko", PublicKey: key.Public().Key,
		Settings: &raftv1.GatekeeperSettings{}}, &raftv1.SetGatekeeper{GatekeeperId: g},
		&raftv1.RotateGatekeeperKey{GatekeeperId: g, PublicKey: key.Public().Key}, &raftv1.PauseGatekeeper{GatekeeperId: g},
		&raftv1.ResumeGatekeeper{GatekeeperId: g}, &raftv1.RevokeGatekeeper{GatekeeperId: g}) {
		wantReject(t, n.apply(n.changeSetV2(n.owner, ops(op), v2{stepUp: true, effects: make([]byte, 32)})),
			featureGatekeeper)
	}
}

// TestGatekeeperCreate (plan 79 §4.1, §4.7): the checks of CreateGatekeeper, the key of a device or of another machine
// identity, the limit of 8, and the class critical.
func TestGatekeeperCreate(t *testing.T) {
	n := newGkNet(t)
	pub := func() []byte { k, _, _ := sign.GenerateEd25519(); return k.Public().Key }
	bad := func(edit func(*raftv1.CreateGatekeeper), want string) {
		t.Helper()
		o := &raftv1.CreateGatekeeper{Id: newID(t, ids.Gatekeeper, n.f.now), Name: "wonko", PublicKey: pub(),
			Settings: n.settings(n.managed)}
		edit(o)
		wantReject(t, n.apply(n.changeSetV2(n.owner, ops(o), v2{stepUp: true, effects: noPreview})), want)
	}
	bad(func(o *raftv1.CreateGatekeeper) { o.Id = newID(t, ids.Proposer, n.f.now) }, "gatekeeper ID")
	bad(func(o *raftv1.CreateGatekeeper) { o.Name = "Bad Name" }, "DNS label")
	bad(func(o *raftv1.CreateGatekeeper) { o.PublicKey = o.PublicKey[:16] }, "Ed25519")
	bad(func(o *raftv1.CreateGatekeeper) { o.PublicKey = n.carol.key.Public().Key }, "in use")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.ScopeKind = "user" }, "a group or a profile")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.ScopeId = n.ops.Id + "x" }, "does not exist")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.Mode = "always" }, "verdict or required")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.FreshMs = 60_000 }, "the fresh time")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.GraceMs = 31 * 86400_000 }, "the grace period")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.JoinGraceMs = 8 * 86400_000 }, "after a join")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.BrakeCount = 101 }, "brake of one hour")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.BrakePercent = 21 }, "brake of one hour")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.WindowCount = 501 }, "brake of 72 hours")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.WindowPercent = 51 }, "brake of 72 hours")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.Help = strings.Repeat("x", 201) }, "help text")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.Help = "line\nline" }, "help text")
	bad(func(o *raftv1.CreateGatekeeper) { o.Settings.ExpiresMs = n.now + 400*86400_000 }, "at most")
	bad(func(o *raftv1.CreateGatekeeper) {
		o.Settings.Destinations = []*raftv1.GatekeeperDestination{{TargetKind: "device", TargetId: n.bob.device}}
	}, "tcp or udp")
	if r := (&changeSet{}).operationsRisk(ops(&raftv1.CreateGatekeeper{})); r != RiskCritical {
		t.Errorf("the risk of CreateGatekeeper: %v", r)
	}
	gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
	var kind string
	var scopeKind string
	var brake int64
	if err := n.db.QueryRow(`SELECT m.kind, g.scope_kind, g.brake_count FROM machine_identities m JOIN gatekeepers g
		ON g.id = m.id WHERE m.id = ?`, gk).Scan(&kind, &scopeKind, &brake); err != nil || kind != "gatekeeper" ||
		scopeKind != "group" || brake != 10 {
		t.Fatalf("the gatekeeper: %s %s %d %v", kind, scopeKind, brake, err)
	}
	// The key and the name of a gatekeeper are in use; a proposer can not have the key of a gatekeeper, and the reverse.
	bad(func(o *raftv1.CreateGatekeeper) { o.PublicKey = key.Public().Key }, "in use")
	bad(func(o *raftv1.CreateGatekeeper) {}, "the name wonko is in use")
	wantReject(t, n.apply(n.csBad(ops(&raftv1.CreateProposer{Id: newID(t, ids.Proposer, n.f.now), Name: "ci",
		PublicKey: key.Public().Key, Types: []string{"policy"}, ExpiresMs: n.now + 3600_000}))), "in use")
	prpKey := pub()
	mustApply(t, n.apply(n.cs(ops(&raftv1.CreateProposer{Id: newID(t, ids.Proposer, n.f.now), Name: "ci",
		PublicKey: prpKey, Types: []string{"policy"}, ExpiresMs: n.now + 3600_000}))))
	bad(func(o *raftv1.CreateGatekeeper) { o.Name = "other"; o.PublicKey = prpKey }, "in use")
	wantReject(t, n.apply(n.csBad(ops(&raftv1.RotateGatekeeperKey{GatekeeperId: gk, PublicKey: prpKey}))), "in use")
	// At most 8 gatekeepers that are not revoked.
	for i := range machine.MaxGatekeepers - 1 {
		n.createGatekeeper(fmt.Sprintf("gk%d", i), n.settings(n.managed))
	}
	bad(func(o *raftv1.CreateGatekeeper) { o.Name = "ninth" }, "at most 8")
	mustApply(t, n.apply(n.cs(ops(&raftv1.RevokeGatekeeper{GatekeeperId: gk}))))
	n.createGatekeeper("ninth", n.settings(n.managed))
}

// TestGatekeeperOwnerRule (plan 79 §4.7, G-10): the creation, the rotation and a larger power need an owner as the
// author or an approver, also with one owner; the approval of an admin is not sufficient.
func TestGatekeeperOwnerRule(t *testing.T) {
	for _, owners := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d owners", owners), func(t *testing.T) {
			n := newGkNet(t)
			dave := n.addUserV2("dave")
			list := ops(&raftv1.SetUserRoles{UserId: dave.user, Roles: []string{"admin"}},
				&raftv1.SetUserState{UserId: dave.user, State: "active"}, &raftv1.SetUserState{UserId: n.bob.user, State: "active"})
			var erin party
			if owners == 2 {
				erin = n.addUserV2("erin")
				list = append(list, ops(&raftv1.SetUserRoles{UserId: erin.user, Roles: []string{"owner"}},
					&raftv1.SetUserState{UserId: erin.user, State: "active"})...)
			}
			mustApply(t, n.apply(n.cs(list)))
			var active int
			if err := n.db.QueryRow(`SELECT count(*) FROM users u JOIN user_roles r ON r.user_id = u.id
				WHERE u.state = 'active' AND r.role = 'owner'`).Scan(&active); err != nil || active != owners {
				t.Fatalf("active owners: %d %v", active, err)
			}
			key, _, _ := sign.GenerateEd25519()
			create := ops(&raftv1.CreateGatekeeper{Id: newID(t, ids.Gatekeeper, n.f.now), Name: "wonko",
				PublicKey: key.Public().Key, Settings: n.settings(n.managed)})
			rv, err := Preview(ctx, n.db, n.bob.user, create, n.now)
			if err != nil || !slices.Contains(rv.Warnings, gatekeeperOwnerWarning) {
				t.Fatalf("the review: %v %v", rv, err)
			}
			// bob (admin) and dave (admin): no owner.
			data, id := n.propose(n.bob, create, v2{stepUp: true})
			mustApply(t, n.apply(data))
			mustApply(t, n.apply(n.decide(dave, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
			if n.state(id) != "proposed" {
				t.Fatalf("two admins without an owner: %s", n.state(id))
			}
			approver := n.owner
			if owners == 2 {
				approver = erin
			}
			mustApply(t, n.apply(n.decide(approver, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
			if n.state(id) != "applied" {
				t.Fatalf("with an owner as the approver: %s", n.state(id))
			}
			// A smaller power (a stronger brake) needs no owner: bob and dave apply it.
			var gk string
			_ = n.db.QueryRow(`SELECT id FROM gatekeepers`).Scan(&gk)
			s := n.settings(n.managed)
			s.BrakeCount = 5
			data, id = n.propose(n.bob, ops(&raftv1.SetGatekeeper{GatekeeperId: gk, Settings: s}), v2{stepUp: true})
			mustApply(t, n.apply(data))
			if n.state(id) != "applied" {
				mustApply(t, n.apply(n.decide(dave, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
			}
			if n.state(id) != "applied" {
				t.Fatalf("a stronger brake by two admins: %s", n.state(id))
			}
		})
	}
}

// TestGatekeeperClasses (plan 79 §4.7, question 663): the class of SetGatekeeper by its effect, and of the pause and
// the revocation by the active causes and the mode.
func TestGatekeeperClasses(t *testing.T) {
	n := newGkNet(t)
	gk, _ := n.createGatekeeper("wonko", n.settings(n.managed))
	other := n.group("other")
	mustApply(t, n.apply(n.cs(ops(other))))
	risk := func(o *raftv1.Operation) Risk {
		t.Helper()
		rv, err := Preview(ctx, n.db, n.owner.user, []*raftv1.Operation{o}, n.now)
		if err != nil {
			t.Fatal(err)
		}
		return rv.Risk
	}
	set := func(edit func(*raftv1.GatekeeperSettings)) *raftv1.Operation {
		s := n.settings(n.managed)
		edit(s)
		return ops(&raftv1.SetGatekeeper{GatekeeperId: gk, Settings: s})[0]
	}
	for name, c := range map[string]struct {
		edit func(*raftv1.GatekeeperSettings)
		want Risk
	}{
		"another scope":       {func(s *raftv1.GatekeeperSettings) { s.ScopeId = other.Id }, RiskCritical},
		"a larger count":      {func(s *raftv1.GatekeeperSettings) { s.BrakeCount = 11 }, RiskCritical},
		"a larger percent":    {func(s *raftv1.GatekeeperSettings) { s.WindowPercent = 6 }, RiskCritical},
		"the presence":        {func(s *raftv1.GatekeeperSettings) { s.Presence = true }, RiskCritical},
		"a later expiry":      {func(s *raftv1.GatekeeperSettings) { s.ExpiresMs += 1000 }, RiskCritical},
		"the mode required":   {func(s *raftv1.GatekeeperSettings) { s.Mode = "required" }, RiskCritical},
		"a longer join grace": {func(s *raftv1.GatekeeperSettings) { s.JoinGraceMs = 3600_000 }, RiskCritical},
		"a smaller count":     {func(s *raftv1.GatekeeperSettings) { s.BrakeCount = 9 }, RiskMedium},
		"the help text":       {func(s *raftv1.GatekeeperSettings) { s.Help = "ask the desk" }, RiskMedium},
		"an earlier expiry":   {func(s *raftv1.GatekeeperSettings) { s.ExpiresMs -= 1000 }, RiskMedium},
	} {
		if got := risk(set(c.edit)); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	// S-665: with an active cause, a change that ends or can end restrictions (an earlier expiry), or that holds the new
	// ones (a lower limit of the brake), has the class of the revocation and the pause; the longer times of the mode
	// required have no effect in the mode verdict.
	n.restrictRow(gk, n.carol.device)
	for name, c := range map[string]struct {
		edit func(*raftv1.GatekeeperSettings)
		want Risk
	}{
		"an earlier expiry":        {func(s *raftv1.GatekeeperSettings) { s.ExpiresMs = n.now + 1000 }, RiskHigh},
		"a smaller count":          {func(s *raftv1.GatekeeperSettings) { s.BrakeCount = 1 }, RiskHigh},
		"a smaller percent":        {func(s *raftv1.GatekeeperSettings) { s.BrakePercent = 0 }, RiskHigh},
		"a smaller window":         {func(s *raftv1.GatekeeperSettings) { s.WindowCount = 1 }, RiskHigh},
		"a smaller window percent": {func(s *raftv1.GatekeeperSettings) { s.WindowPercent = 0 }, RiskHigh},
		"a longer fresh time":      {func(s *raftv1.GatekeeperSettings) { s.FreshMs = 30 * 86400_000 }, RiskMedium},
		"the help text":            {func(s *raftv1.GatekeeperSettings) { s.Help = "ask the desk" }, RiskMedium},
	} {
		if got := risk(set(c.edit)); got != c.want {
			t.Errorf("with a cause, %s: %v, want %v", name, got, c.want)
		}
	}
	n.exec(`DELETE FROM device_restrictions`)
	pause, revoke := ops(&raftv1.PauseGatekeeper{GatekeeperId: gk})[0], ops(&raftv1.RevokeGatekeeper{GatekeeperId: gk})[0]
	resume := ops(&raftv1.ResumeGatekeeper{GatekeeperId: gk})[0]
	if risk(pause) != RiskLow || risk(revoke) != RiskLow {
		t.Errorf("without a cause: pause %v, revoke %v", risk(pause), risk(revoke))
	}
	n.restrictRow(gk, n.carol.device)
	if risk(pause) != RiskHigh || risk(revoke) != RiskHigh {
		t.Errorf("with a cause: pause %v, revoke %v", risk(pause), risk(revoke))
	}
	n.exec(`DELETE FROM device_restrictions`)
	mustApply(t, n.apply(n.cs(ops(set(func(s *raftv1.GatekeeperSettings) { s.Mode = "required" })))))
	if risk(pause) != RiskHigh || risk(revoke) != RiskHigh {
		t.Errorf("the mode required: pause %v, revoke %v", risk(pause), risk(revoke))
	}
	for name, c := range map[string]struct { // S-665: also without a cause
		edit func(*raftv1.GatekeeperSettings)
		want Risk
	}{
		"an earlier expiry":     {func(s *raftv1.GatekeeperSettings) { s.ExpiresMs -= 1000 }, RiskHigh},
		"a longer fresh time":   {func(s *raftv1.GatekeeperSettings) { s.FreshMs = 30 * 86400_000 }, RiskHigh},
		"a longer grace period": {func(s *raftv1.GatekeeperSettings) { s.GraceMs = 30 * 86400_000 }, RiskHigh},
		"a smaller count":       {func(s *raftv1.GatekeeperSettings) { s.BrakeCount = 1 }, RiskHigh},
		"a shorter fresh time":  {func(s *raftv1.GatekeeperSettings) { s.FreshMs = 3600_000 }, RiskMedium},
		"the help text":         {func(s *raftv1.GatekeeperSettings) { s.Help = "ask the desk" }, RiskMedium},
	} {
		if got := risk(set(func(s *raftv1.GatekeeperSettings) { s.Mode = "required"; c.edit(s) })); got != c.want {
			t.Errorf("the mode required, %s: %v, want %v", name, got, c.want)
		}
	}
	mustApply(t, n.apply(n.cs(ops(pause))))
	if risk(resume) != RiskHigh {
		t.Errorf("the resume: %v", risk(resume))
	}
	wantReject(t, n.apply(n.csBad(ops(pause))), "paused already")
	mustApply(t, n.apply(n.cs(ops(resume))))
	wantReject(t, n.apply(n.csBad(ops(resume))), "not paused")
}

// alone proposes the operations as the admin bob, with only the approval of bob, and returns the state of the change set.
func (n *gkNet) alone(list []*raftv1.Operation) string {
	n.t.Helper()
	data, id := n.propose(n.bob, list, v2{stepUp: true})
	mustApply(n.t, n.apply(data))
	return n.state(id)
}

// TestGatekeeperExpiryFourEyes (S-665): one admin alone can not end the restrictions of a gatekeeper with an earlier
// expiry, as with the revocation and the pause.
func TestGatekeeperExpiryFourEyes(t *testing.T) {
	n := newGkNet(t)
	gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
	mustApply(t, n.verdicts(gk, key, restrictV(n.carol.device)))
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetUserState{UserId: n.bob.user, State: "active"})))) // four-eyes
	s := n.settings(n.managed)
	s.ExpiresMs = n.now + 1000
	for name, op := range map[string][]*raftv1.Operation{
		"the revocation":    ops(&raftv1.RevokeGatekeeper{GatekeeperId: gk}),
		"the pause":         ops(&raftv1.PauseGatekeeper{GatekeeperId: gk}),
		"an earlier expiry": ops(&raftv1.SetGatekeeper{GatekeeperId: gk, Settings: s}),
	} {
		if got := n.alone(op); got != "proposed" {
			t.Errorf("one admin alone, %s: %s", name, got)
		}
	}
	n.step(n.now + 3600_000)
	if !n.isRestricted(n.carol.device) {
		t.Error("one admin alone ended the restriction")
	}
}

// TestGatekeeperComputedFourEyes (S-667, SR-2027-01-02): the computed cause (a new device of a required scope) ends with
// the same rules as a row: a change set that takes the device out of the scope is high and names the device, the own
// device needs an approver who is not the author (also when the cause is a row), and the switch from required to verdict
// has the class of the pause.
func TestGatekeeperComputedFourEyes(t *testing.T) {
	n := newGkNet(t)
	s := n.settings(n.managed)
	s.Mode = "required"
	gk, _ := n.createGatekeeper("wonko", s)
	set := func(dev string, groups ...string) []*raftv1.Operation {
		return ops(&raftv1.SetDeviceGroups{DeviceId: dev, GroupIds: groups})
	}
	dave := n.addUserV2("dave")
	mustApply(t, n.apply(n.cs(set(n.bob.device, n.ops.Id, n.managed))))
	mustApply(t, n.apply(n.cs(set(dave.device, n.managed))))
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetUserState{UserId: n.bob.user, State: "active"}))))
	if !n.isRestricted(n.bob.device) || !n.isRestricted(dave.device) || count(t, n.db, "device_restrictions") != 0 {
		t.Fatal("the devices have no computed cause")
	}
	rv, err := Preview(ctx, n.db, n.owner.user, set(dave.device), n.now)
	if err != nil || rv.Risk < RiskHigh || rv.OtherApprover || !slices.ContainsFunc(rv.Warnings, func(w string) bool {
		return strings.Contains(w, "leave the scope") && strings.Contains(w, "dave-pc")
	}) {
		t.Errorf("the review of a device with a computed cause that leaves the scope: %+v %v", rv, err)
	}
	rv, err = Preview(ctx, n.db, n.bob.user, set(n.bob.device, n.ops.Id), n.now)
	if err != nil || !rv.OtherApprover || !slices.Contains(rv.Warnings, leaveOwnWarning) {
		t.Errorf("the review of the own device that leaves the scope: %+v %v", rv, err)
	}
	off := n.settings(n.managed)
	off.ExpiresMs = s.ExpiresMs
	for name, op := range map[string][]*raftv1.Operation{
		"the exemption of the own device":       ops(&raftv1.ExemptDevice{DeviceId: n.bob.device, Reason: "x"}),
		"the own device leaves the scope":       set(n.bob.device, n.ops.Id),
		"the device of a user leaves the scope": set(dave.device),
		"the mode required off":                 ops(&raftv1.SetGatekeeper{GatekeeperId: gk, Settings: off}),
	} {
		if got := n.alone(op); got != "proposed" {
			t.Errorf("one admin alone, %s: %s", name, got)
		}
	}
	if !n.isRestricted(n.bob.device) || !n.isRestricted(dave.device) {
		t.Error("one admin alone ended a restriction")
	}
	// Other changes that do not end a cause are as before, and a device without a cause leaves the scope freely.
	if got := n.alone(set(n.carol.device)); got != "applied" {
		t.Errorf("a device without a cause leaves the scope: %s", got)
	}
}

// TestGatekeeperOwnLeavesV1 (S-667): a change set of version 1 that takes a restricted device of the author out of the
// scope needs another approver.
func TestGatekeeperOwnLeavesV1(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob", "admin")
	g := n.group("managed")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetUserState{UserId: bob.user, State: "active"},
		&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetDeviceGroups{DeviceId: bob.device, GroupIds: []string{g.Id}}), nil)))
	key, _, _ := sign.GenerateEd25519()
	gk := newID(t, ids.Gatekeeper, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.CreateGatekeeper{Id: gk, Name: "wonko",
		PublicKey: key.Public().Key, Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: g.Id, Mode: "verdict",
			ExpiresMs: n.now + 86400_000}}), nil)))
	n.exec(`INSERT INTO device_restrictions VALUES (?, ?, 'verdict', ?, 0, 'no-agent', '')`, bob.device, gk, n.now)
	leave := ops(&raftv1.SetDeviceGroups{DeviceId: bob.device})
	wantReject(t, n.apply(n.changeSet(bob, leave, nil)), leaveOwnWarning)
	mustApply(t, n.apply(n.changeSet(n.owner, leave, nil)))
}

// TestGatekeeperCauses (plan 79 §4.4): a row of device_restrictions gives mg:restricted; a cause wins over the
// auto-restriction; a consent cause and a gatekeeper cause end alone; a device that leaves the scope loses the cause,
// and the review of such a change is high; the server nodes accept mg:restricted at the API port.
func TestGatekeeperCauses(t *testing.T) {
	n := newGkNet(t)
	netID := n.f.payload.GetNetworkId()
	model := func() *policy.Model {
		t.Helper()
		m, err := statemodel.Model(ctx, n.db, netID, "", statemodel.CanonicalAPIPort)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if model().Consent {
		t.Fatal("the API port accepts mg:restricted without a document and a gatekeeper")
	}
	gk, _ := n.createGatekeeper("wonko", n.settings(n.managed))
	if !model().Consent {
		t.Error("G-01: a network with a gatekeeper and no document: the API port does not accept mg:restricted")
	}
	if n.isRestricted(n.carol.device) {
		t.Fatal("restricted without a cause")
	}
	n.restrictRow(gk, n.carol.device)
	if !n.isRestricted(n.carol.device) {
		t.Fatalf("a row of device_restrictions: %v", n.groupsOf(n.carol.device))
	}
	// G-06: the cause wins over the auto-restriction.
	n.exec(`UPDATE devices SET restricted_until_ms = ? WHERE id = ?`, n.now+86400_000, n.carol.device)
	if !n.isRestricted(n.carol.device) {
		t.Errorf("an auto-restricted device with a cause: %v", n.groupsOf(n.carol.device))
	}
	n.exec(`UPDATE devices SET restricted_until_ms = NULL WHERE id = ?`, n.carol.device)
	// A consent cause and a gatekeeper cause: each ends alone.
	n.exec(`UPDATE devices SET consent_restricted_ms = ? WHERE id = ?`, n.now, n.carol.device)
	n.exec(`DELETE FROM device_restrictions`)
	if !n.isRestricted(n.carol.device) {
		t.Error("the end of the gatekeeper cause ended the consent cause")
	}
	n.restrictRow(gk, n.carol.device)
	n.exec(`UPDATE devices SET consent_restricted_ms = NULL WHERE id = ?`, n.carol.device)
	if !n.isRestricted(n.carol.device) {
		t.Error("the end of the consent cause ended the gatekeeper cause")
	}
	// A pause keeps the causes.
	mustApply(t, n.apply(n.cs(ops(&raftv1.PauseGatekeeper{GatekeeperId: gk}))))
	if !n.isRestricted(n.carol.device) {
		t.Error("the pause ended the cause")
	}
	mustApply(t, n.apply(n.cs(ops(&raftv1.ResumeGatekeeper{GatekeeperId: gk}))))
	// A device that leaves the scope loses the cause; the review is high and names the device.
	leave := ops(&raftv1.SetDeviceGroups{DeviceId: n.carol.device})
	rv, err := Preview(ctx, n.db, n.owner.user, leave, n.now)
	if err != nil || rv.Risk < RiskHigh || !slices.ContainsFunc(rv.Warnings, func(w string) bool {
		return strings.Contains(w, "leave the scope") && strings.Contains(w, "carol-pc")
	}) {
		t.Fatalf("the review of a device that leaves the scope: %v %v", rv, err)
	}
	mustApply(t, n.apply(n.cs(leave)))
	if n.isRestricted(n.carol.device) {
		t.Error("a device outside the scope has the cause")
	}
	// Back into the scope: the row applies again (the step deletes it later).
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: n.carol.device, GroupIds: []string{n.managed}}))))
	if !n.isRestricted(n.carol.device) {
		t.Error("the cause of a device back in the scope")
	}
	// The scope through the owner: carol in managed as a user.
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: n.carol.device},
		&raftv1.SetGroupMembers{GroupId: n.managed, UserIds: []string{n.carol.user}}))))
	if !n.isRestricted(n.carol.device) {
		t.Error("the scope through the owner")
	}
}

// TestGatekeeperRequiredStart (plan 79 §4.6): the switch to the mode required writes pending for the devices of the
// scope and restricts nobody at once; a device that enters the scope later has the computed cause until its first
// ok, and it is a reduction of the entitlement (the parity hook checks the record).
func TestGatekeeperRequiredStart(t *testing.T) {
	n := newGkNet(t)
	s := n.settings(n.managed)
	s.Mode = "required"
	rv, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.CreateGatekeeper{Id: newID(t, ids.Gatekeeper, n.f.now),
		Name: "wonko", PublicKey: make([]byte, 32), Settings: s}), n.now)
	if err != nil || !slices.ContainsFunc(rv.Warnings, func(w string) bool { return strings.Contains(w, "no destination") }) {
		t.Errorf("the review of a required gatekeeper without a destination: %v %v", rv, err)
	}
	gk, _ := n.createGatekeeper("wonko", s)
	if n.isRestricted(n.carol.device) {
		t.Fatal("the start of the mode required restricted a device at once")
	}
	var state string
	if err := n.db.QueryRow(`SELECT state FROM gatekeeper_verdicts WHERE gatekeeper_id = ? AND device_id = ?`, gk,
		n.carol.device).Scan(&state); err != nil || state != "pending" {
		t.Fatalf("the row of the switch: %q %v", state, err)
	}
	// bob enters the scope: restricted until the first ok (the review names it).
	enter := ops(&raftv1.SetDeviceGroups{DeviceId: n.bob.device, GroupIds: []string{n.ops.Id, n.managed}})
	rv, err = Preview(ctx, n.db, n.owner.user, enter, n.now)
	if err != nil || !slices.ContainsFunc(rv.Warnings, func(w string) bool {
		return strings.Contains(w, "become restricted") && strings.Contains(w, "bob-pc")
	}) {
		t.Fatalf("the review: %v %v", rv, err)
	}
	mustApply(t, n.apply(n.cs(enter)))
	if !n.isRestricted(n.bob.device) {
		t.Fatalf("a device that entered a required scope: %v", n.groupsOf(n.bob.device))
	}
	if r := n.reductions(n.bob.device); len(r) == 0 {
		t.Error("the restriction of bob is not a reduction")
	}
	// The pause: no computed cause.
	mustApply(t, n.apply(n.cs(ops(&raftv1.PauseGatekeeper{GatekeeperId: gk}))))
	if n.isRestricted(n.bob.device) {
		t.Error("a paused gatekeeper gives the computed cause")
	}
	// The resume writes pending for the devices without a row.
	mustApply(t, n.apply(n.cs(ops(&raftv1.ResumeGatekeeper{GatekeeperId: gk}))))
	if n.isRestricted(n.bob.device) {
		t.Error("the resume restricted a device at once")
	}
	// The switch back to verdict deletes the pending rows.
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetGatekeeper{GatekeeperId: gk, Settings: n.settings(n.managed)}))))
	if c := count(t, n.db, "gatekeeper_verdicts"); c != 0 {
		t.Errorf("the pending rows after the mode verdict: %d", c)
	}
}

// TestGatekeeperRotateRevoke (plan 79 §4.7, question 659, 663): the rotation refuses the old key at once and keeps the
// causes; the revocation refuses the key, ends the causes with alert.gatekeeper_ended and gives the groups back.
func TestGatekeeperRotateRevoke(t *testing.T) {
	n := newGkNet(t)
	n.exec(`INSERT INTO webhooks (network_id, url, events, sealed_secret, set_ms, sealed_url)
		SELECT id, 'https://hooks.example.com', '', x'04', 1, x'05' FROM networks`)
	gk, key := n.createGatekeeper("wonko", n.settings(n.managed))
	n.restrictRow(gk, n.carol.device)
	lookup := func(k sign.Signer) (*machine.Identity, error) {
		return machine.Lookup(ctx, n.db, k.Public().ID(), n.now)
	}
	if m, err := lookup(key); err != nil || m.Kind != machine.Gatekeeper || m.ID != gk {
		t.Fatalf("the key of the gatekeeper: %v %v", m, err)
	}
	next, _, _ := sign.GenerateEd25519()
	mustApply(t, n.apply(n.cs(ops(&raftv1.RotateGatekeeperKey{GatekeeperId: gk, PublicKey: next.Public().Key}))))
	if _, err := lookup(key); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("the old key after the rotation: %v", err)
	}
	if m, err := lookup(next); err != nil || m.ID != gk {
		t.Errorf("the new key: %v %v", m, err)
	}
	if !n.isRestricted(n.carol.device) {
		t.Error("the rotation ended the cause")
	}
	// The key of a device can not be the new key.
	wantReject(t, n.apply(n.csBad(ops(&raftv1.RotateGatekeeperKey{GatekeeperId: gk, PublicKey: n.bob.key.Public().Key}))),
		"in use")
	mustApply(t, n.apply(n.cs(ops(&raftv1.RevokeGatekeeper{GatekeeperId: gk}))))
	if _, err := lookup(next); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("the key after the revocation: %v", err)
	}
	if n.isRestricted(n.carol.device) || count(t, n.db, "device_restrictions") != 0 {
		t.Error("the revocation did not end the cause")
	}
	var objects string
	if err := n.db.QueryRow(`SELECT objects FROM webhook_events WHERE kind = ?`, EventGatekeeperEnded).Scan(&objects); err != nil ||
		!strings.Contains(objects, gk) || !strings.Contains(objects, n.carol.device) {
		t.Errorf("the alert: %q %v", objects, err)
	}
	wantReject(t, n.apply(n.csBad(ops(&raftv1.RevokeGatekeeper{GatekeeperId: gk}))), "is revoked")
	wantReject(t, n.apply(n.csBad(ops(&raftv1.PauseGatekeeper{GatekeeperId: gk}))), "is revoked")
	if statemodelConsent(t, n) {
		t.Error("the API port accepts mg:restricted after the revocation of the only gatekeeper")
	}
}

func statemodelConsent(t *testing.T, n *gkNet) bool {
	t.Helper()
	m, err := statemodel.Model(ctx, n.db, n.f.payload.GetNetworkId(), "", statemodel.CanonicalAPIPort)
	if err != nil {
		t.Fatal(err)
	}
	return m.Consent
}

// TestGatekeeperTrafficRole (ADR-0105 item 2): a device in a scope can not be a gateway or an exit node; a gateway that
// enters a scope is not in it.
func TestGatekeeperTrafficRole(t *testing.T) {
	n := newGkNet(t)
	gk, _ := n.createGatekeeper("wonko", n.settings(n.managed))
	wantReject(t, n.apply(n.csBad(ops(n.route("lan", []string{"192.168.1.0/24"}, n.carol.device)))), "carries-traffic")
	wantReject(t, n.apply(n.csBad(ops(&raftv1.PutExitNode{Id: newID(t, ids.ExitNode, n.f.now), Name: "exit",
		DeviceId: n.carol.device}))), "carries-traffic")
	mustApply(t, n.apply(n.cs(ops(n.route("lan", []string{"192.168.1.0/24"}, n.bob.device)))))
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: n.bob.device, GroupIds: []string{n.managed}}))))
	n.restrictRow(gk, n.bob.device)
	if n.isRestricted(n.bob.device) {
		t.Error("a gateway in the scope")
	}
}

// TestGatekeeperReaders (plan 79 §4.4): a restricted host serves no device service (its identity has no entitlement);
// DeviceReporting refuses a device with a gatekeeper cause.
func TestGatekeeperReaders(t *testing.T) {
	n := newGkNet(t)
	// A service on the host web1 of its own profile.
	web1, key, identity := n.keyedService("web1", "gitlab")
	mustApply(t, n.apply(n.serviceKeysV2(web1, key, identity, bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{5}, 32),
		n.now)))
	if e, err := statemodel.Entitlement(ctx, n.db, identity); err != nil || e == nil {
		t.Fatalf("the service identity before the cause: %v %v", e, err)
	}
	var prf string
	if err := n.db.QueryRow(`SELECT owner_profile_id FROM devices WHERE id = ?`, web1).Scan(&prf); err != nil {
		t.Fatal(err)
	}
	// The reports of the device (a device of a profile with a reporting grant).
	mustApply(t, n.apply(n.cs(ops(&raftv1.PutDocument{DocumentId: newID(t, ids.Document, n.f.now), Type: consent.TypeReporting,
		Title: "Diagnosis", Target: "network", Reporting: &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{
			{Name: consent.ClassHealth}}}}))))
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetServiceReporting{DeviceId: web1, On: true}))))
	if acc, err := DeviceReporting(ctx, n.db, web1, n.now); err != nil || acc == nil {
		t.Fatalf("the reports before the cause: %v %v", acc, err)
	}
	s := n.settings("")
	s.ScopeKind, s.ScopeId = "profile", prf
	gk, _ := n.createGatekeeper("wonko", s)
	n.restrictRow(gk, web1)
	if e, err := statemodel.Entitlement(ctx, n.db, identity); err == nil && e != nil {
		t.Errorf("a restricted host has a service identity: %v", e)
	}
	if acc, err := DeviceReporting(ctx, n.db, web1, n.now); err != nil || acc != nil {
		t.Errorf("a device with a gatekeeper cause reports: %v %v", acc, err)
	}
}

// TestGatekeeperReplay: a snapshot and a replay of the log with gatekeepers give the same state.
func TestGatekeeperReplay(t *testing.T) {
	n := newGkNet(t)
	s := n.settings(n.managed)
	s.Mode = "required"
	gk, _ := n.createGatekeeper("wonko", s)
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: n.bob.device, GroupIds: []string{n.managed}}))))
	next, _, _ := sign.GenerateEd25519()
	mustApply(t, n.apply(n.cs(ops(&raftv1.PauseGatekeeper{GatekeeperId: gk},
		&raftv1.RotateGatekeeperKey{GatekeeperId: gk, PublicKey: next.Public().Key}))))
	mustApply(t, n.apply(n.cs(ops(&raftv1.ResumeGatekeeper{GatekeeperId: gk}))))
	n.createGatekeeper("other", n.settings(n.managed))
	mustApply(t, n.apply(n.cs(ops(&raftv1.RevokeGatekeeper{GatekeeperId: gk}))))
	want, err := StateHash(ctx, n.db)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := StateHash(ctx, replayDB(t, n.identityNet, len(n.log))); got != want {
		t.Fatal("a replay of the log gives another state")
	}
	for _, at := range []int{len(n.log) - 5, len(n.log) - 2} {
		path := filepath.Join(t.TempDir(), fmt.Sprintf("snap-%d.db", at))
		if _, err := replayDB(t, n.identityNet, at).Exec(`VACUUM INTO ?`, path); err != nil {
			t.Fatal(err)
		}
		cp, err := store.Open(context.Background(), path, store.KindState)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := New(cp, n.m.cfg)
		for i := at; i < len(n.log); i++ {
			if _, err := m.Apply(ctx, uint64(i+1), 1, n.log[i]); err != nil {
				t.Fatal(err)
			}
		}
		if got, _ := StateHash(ctx, cp); got != want {
			t.Errorf("a node from a snapshot at %d: the state hash differs", at)
		}
		cp.Close()
	}
}

// TestGatekeeperOwnerRuleV1 (plan 79 §4.7): a change set of version 1 that needs an owner is refused without an active
// owner among the author and the approvers.
func TestGatekeeperOwnerRuleV1(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob", "admin")
	g := n.group("managed")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetUserState{UserId: bob.user, State: "active"}), nil)))
	key, _, _ := sign.GenerateEd25519()
	create := ops(&raftv1.CreateGatekeeper{Id: newID(t, ids.Gatekeeper, n.f.now), Name: "wonko", PublicKey: key.Public().Key,
		Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: g.Id, Mode: "verdict", ExpiresMs: n.now + 86400_000}})
	wantReject(t, n.apply(n.changeSet(bob, create, nil)), gatekeeperOwnerWarning)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, create, nil)))
	if count(t, n.db, "gatekeepers") != 1 {
		t.Fatal("the gatekeeper of the owner")
	}
}
