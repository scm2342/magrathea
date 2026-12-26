package fsm

import (
	"regexp"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
)

const hour = int64(3600_000)

// sessionNet is a network after all gates where the owner has a password (question 603).
func sessionNet(t *testing.T) *adminNet {
	t.Helper()
	n := newAdminNet(t)
	n.enableAll()
	n.password(n.owner.user)
	return n
}

// password gives the user a credential of the type password.
func (n *adminNet) password(user string) {
	n.t.Helper()
	n.exec(`INSERT INTO credentials (id, user_id, type, data, created_ms, used_recovery_codes)
		VALUES ('crd_' || ?1, ?1, 'password', x'00', 0, 0)`, user)
}

// limit is a SetIdleLimit (-1: inherit).
func limit(subject string, idle, confirm int64) *raftv1.SetIdleLimit {
	return &raftv1.SetIdleLimit{SubjectId: subject, IdleMs: idle, ConfirmMs: confirm}
}

func warned(rv *Review, part string) bool {
	return strings.Contains(strings.Join(rv.Warnings, "\n"), part)
}

// TestSessionLimitGate (plan 68 §4.10): before the gate check/session-limit the old rules stay: the minimum of 7 days,
// a confirmation limit not shorter than the idle limit, no group subject, no group layer.
func TestSessionLimitGate(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	n.exec(`DELETE FROM enabled_features WHERE feature = ?`, featureSessionLimit)
	n.oldNode(featureSessionLimit)
	n.password(n.owner.user)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(limit(n.owner.user, -1, 8*hour)), nil)), "minimum of 7 days")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 8 * hour}),
		nil)), "minimum of 7 days")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(limit(n.owner.user, 30*day, 10*day)), nil)), "shorter than the idle limit")
	g := n.group("staff")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetGroupMembers{GroupId: g.Id,
		UserIds: []string{n.owner.user}}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(limit(g.Id, -1, 10*day)), nil)), "not a user, a profile or a device")
	n.exec(`UPDATE groups SET confirm_ms = ? WHERE id = ?`, 10*day, g.Id) // only a newer node writes it
	if d := n.idle(n.owner.device); d.Confirm != 180*24*time.Hour || d.ConfirmLayer != "network" {
		t.Errorf("the group layer before the gate: %+v", d)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(n.owner.user, 30*day, 30*day)), nil)))
}

// TestSessionLimitGroupLayer (plan 68 §4.1, questions 591 and 592): the minimum of 1 hour only for user devices; a
// confirmation limit shorter than the idle limit; the group layer (the shortest duration, off only alone, the user
// and the device win, a proposal gives no value, the two limits separately); the risk classes.
func TestSessionLimitGroupLayer(t *testing.T) {
	n := sessionNet(t)
	a, b, c := n.group("contractors"), n.group("staff"), n.group("trusted")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(a, b, c), nil)))

	// The values of a group: shorter than the network is low, longer or off is high.
	if rv := n.preview(ops(limit(a.Id, -1, 8*hour))); rv.Risk != RiskLow || !warned(rv, "group:contractors has no users") {
		t.Errorf("a shorter group value: %v %v", rv.Risk, rv.Warnings)
	}
	if rv := n.preview(ops(limit(c.Id, -1, 0))); rv.Risk != RiskHigh ||
		!warned(rv, "the confirmation limit of group:trusted is longer than the layer above: off (above: 180 days)") {
		t.Errorf("off on a group: %v %v", rv.Risk, rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(a.Id, -1, 8*hour), limit(b.Id, 14*day, 12*hour),
		limit(c.Id, -1, 0)), nil)))

	// The membership in the three groups: the shortest duration wins; the idle limit separately.
	set := func(g *raftv1.CreateGroup, users ...string) *raftv1.SetGroupMembers {
		return &raftv1.SetGroupMembers{GroupId: g.Id, UserIds: users}
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(set(a, n.owner.user), set(b, n.owner.user), set(c, n.owner.user)), nil)))
	// One member: "1 user", not "1 users" (the VM test wireguard found it).
	if rv := n.preview(ops(limit(a.Id, -1, 6*hour))); !warned(rv, "group:contractors: the limits apply to the "+
		"devices of 1 user: ") {
		t.Errorf("a group of one user: %v", rv.Warnings)
	}
	d := n.idle(n.owner.device)
	if d.Confirm != 8*time.Hour || d.ConfirmLayer != "group:contractors" || d.Idle != 14*24*time.Hour ||
		d.IdleLayer != "group:staff" || !d.Short() {
		t.Fatalf("three groups: %+v", d)
	}
	// The user leaves the group of 8 hours: high, with the warning (CON-07).
	rv := n.preview(ops(set(a)))
	if rv.Risk != RiskHigh || !warned(rv, "leaves the confirmation limit of 8 hours of group:contractors (now: 12 hours)") {
		t.Errorf("a user leaves the shortest group: %v %v", rv.Risk, rv.Warnings)
	}
	if rv := n.preview(ops(&raftv1.DeleteGroup{GroupId: a.Id})); rv.Risk != RiskHigh {
		t.Errorf("the deletion of the shortest group: %v %v", rv.Risk, rv.Warnings)
	}
	if rv := n.preview(ops(limit(a.Id, -1, 10*hour))); rv.Risk != RiskHigh || !warned(rv, "(now: 10 hours)") {
		t.Errorf("a longer group value: %v %v", rv.Risk, rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(set(a), set(b)), nil)))
	// Only the group with off: off (it is the only group with a value).
	if d := n.idle(n.owner.device); d.Confirm != 0 || d.ConfirmLayer != "group:trusted" || d.IdleLayer != "network" {
		t.Fatalf("off alone: %+v", d)
	}
	// A proposal of an IdP gives no value: only user_groups counts.
	n.exec(`INSERT INTO rule_memberships VALUES (?, ?, 'proposed', 0)`, n.owner.user, a.Id)
	if d := n.idle(n.owner.device); d.ConfirmLayer != "group:trusted" {
		t.Errorf("a proposal: %+v", d)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(set(a, n.owner.user)), nil)))
	if d := n.idle(n.owner.device); d.Confirm != 8*time.Hour {
		t.Fatalf("off beside a duration: %+v", d)
	}

	// The layer above of a user is the group layer (setIdleLimit); the user value wins over the groups.
	if rv := n.preview(ops(limit(n.owner.user, -1, 12*hour))); rv.Risk != RiskHigh ||
		!warned(rv, "is longer than the layer above: 12 hours (above: 8 hours)") {
		t.Errorf("a user value longer than the groups: %v %v", rv.Risk, rv.Warnings)
	}
	if rv := n.preview(ops(limit(n.owner.user, -1, 4*hour))); rv.Risk != RiskLow {
		t.Errorf("a user value shorter than the groups: %v %v", rv.Risk, rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(n.owner.user, 30*day, 4*hour)), nil)))
	if d := n.idle(n.owner.device); d.Confirm != 4*time.Hour || d.ConfirmLayer != "user" || d.Idle != 30*24*time.Hour {
		t.Errorf("the user value: %+v", d)
	}
	// The device wins; the minimum of 1 hour for a user device.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(limit(n.owner.device, -1, 30*60_000)), nil)), "minimum of 1 hour")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(n.owner.device, -1, hour)), nil)))
	if d := n.idle(n.owner.device); d.Confirm != time.Hour || d.ConfirmLayer != "device" {
		t.Errorf("the device value: %+v", d)
	}
	// Service devices keep the minimum of 7 days and the rule "not shorter than the idle limit".
	prf := n.profile("srv")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(limit(prf.Id, -1, 8*hour)), nil)), "minimum of 7 days")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(limit(prf.Id, 20*day, 10*day)), nil)), "shorter than the idle limit")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 180 * day,
		ConfirmServiceMs: 8 * hour}), nil)), "minimum of 7 days")
	// The network: hours for the user devices, shorter than the idle limit.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 10 * hour}),
		nil)))
	// The undo of a group value is the old value.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(b.Id, -1, -1)), nil)))
	if undo := n.lastUndo(); len(undo) != 1 || undo[0].GetSetIdleLimit().GetConfirmMs() != 12*hour ||
		undo[0].GetSetIdleLimit().GetIdleMs() != 14*day {
		t.Errorf("the undo of a group value: %v", undo)
	}
}

// TestSessionLimitFloor (question 602): a shorter limit gives each device whose due time gets earlier a due time of at
// least the time of the change plus the warning time (at most the old due time); a device whose due time passed stays
// ended; the next confirmation clears the floor; the risk class stays low.
func TestSessionLimitFloor(t *testing.T) {
	n := sessionNet(t)
	bob := n.addUser("bob")
	n.password(bob.user)
	// Both devices were confirmed 10 days ago; the confirmation of bob's device is due already (a device value).
	n.exec(`UPDATE devices SET confirmed_ms = ?, created_ms = ?`, n.now-10*day, n.now-10*day)
	n.exec(`UPDATE networks SET idle_start_ms = ?`, n.now-10*day)
	n.exec(`UPDATE devices SET confirm_ms = ? WHERE id = ?`, 9*day, bob.device)
	if d := n.idle(bob.device); d.ConfirmDueMs != n.now-day {
		t.Fatalf("bob before: %+v", d)
	}
	g := n.group("contractors")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetGroupMembers{GroupId: g.Id,
		UserIds: []string{n.owner.user, bob.user}}), nil)))
	set := ops(limit(g.Id, -1, 8*hour))
	rv := n.preview(set)
	if rv.Risk != RiskLow || !warned(rv, "1 device of 1 user is over this limit: its network access ends at "+
		timeText(n.now+2*hour)+" unless the user logs in") {
		t.Errorf("the review of the floor: %v %v", rv.Risk, rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, set, nil)))
	d := n.idle(n.owner.device)
	if d.FloorMs != n.now+2*hour || d.ConfirmDueMs != n.now+2*hour {
		t.Fatalf("the floor: %+v", d)
	}
	if d := n.idle(bob.device); d.FloorMs != 0 || d.ConfirmDueMs != n.now-day {
		t.Errorf("an ended device stays ended: %+v", d)
	}
	// An unrelated change keeps the floor; a still shorter limit makes it the earlier time.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.group("other")), nil)))
	if d := n.idle(n.owner.device); d.FloorMs != n.now+2*hour {
		t.Errorf("the floor after another change: %+v", d)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(g.Id, -1, 4*hour)), nil)))
	if d := n.idle(n.owner.device); d.FloorMs != n.now+hour {
		t.Errorf("the floor after a shorter limit: %+v", d)
	}
	// The login clears it.
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_CONFIRM_DEVICE_LOGIN,
		&raftv1.ConfirmDeviceLogin{DeviceId: n.owner.device, UserId: n.owner.user, TimeMs: n.now})))
	if d := n.idle(n.owner.device); d.FloorMs != 0 || d.ConfirmDueMs != n.now+4*hour {
		t.Errorf("after the login: %+v", d)
	}
}

// TestSessionLimitConfirmTime (plan 68 §4.3, SEC-05, question 605): the confirmation time is at most the time of the
// state plus the tolerance of the seal; the first login on the device is kept.
func TestSessionLimitConfirmTime(t *testing.T) {
	n := sessionNet(t)
	login := func(at int64) {
		t.Helper()
		mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_CONFIRM_DEVICE_LOGIN,
			&raftv1.ConfirmDeviceLogin{DeviceId: n.owner.device, UserId: n.owner.user, TimeMs: at})))
	}
	times := func() (confirmed, first int64) {
		t.Helper()
		if err := n.db.QueryRow(`SELECT confirmed_ms, login_confirmed_ms FROM devices WHERE id = ?`, n.owner.device).
			Scan(&confirmed, &first); err != nil {
			t.Fatal(err)
		}
		return confirmed, first
	}
	if _, first := times(); first != 0 {
		t.Fatalf("no login yet: %d", first)
	}
	hwm, err := StateTime(ctx, n.db)
	if err != nil {
		t.Fatal(err)
	}
	login(n.now + day) // a credential node with a clock one day ahead
	confirmed, first := times()
	if confirmed > hwm+timeToleranceMs+100 || confirmed < hwm || first != confirmed {
		t.Errorf("a clock ahead: confirmed %d, first %d, the time of the state %d", confirmed, first, hwm)
	}
	login(n.now)
	if _, again := times(); again != first {
		t.Errorf("the first login changed: %d %d", again, first)
	}
	// Question 599: an IdP login starts at auth_time.
	n.exec(`UPDATE devices SET confirmed_ms = 0 WHERE id = ?`, n.owner.device)
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_CONFIRM_DEVICE_LOGIN,
		&raftv1.ConfirmDeviceLogin{DeviceId: n.owner.device, UserId: n.owner.user, TimeMs: n.now, AuthMs: hwm - hour})))
	if confirmed, _ := times(); confirmed != hwm-hour {
		t.Errorf("the confirmation of an IdP login: %d, want auth_time %d", confirmed, hwm-hour)
	}
}

// TestSessionLimitCredentials (question 603): a change set that gives a short limit to a user without credentials is
// refused, with the names; an own value of the user or of the device, or credentials, permit it.
func TestSessionLimitCredentials(t *testing.T) {
	n := sessionNet(t)
	bob := n.addUser("bob")
	g := n.group("contractors")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetGroupMembers{GroupId: g.Id,
		UserIds: []string{n.owner.user, bob.user}}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(limit(g.Id, -1, 8*hour)), nil)), "the users bob have no credentials")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: day}), nil)),
		"the users bob have no credentials")
	// A limit of more than 24 hours is not a short limit.
	rv := n.preview(ops(limit(g.Id, -1, 36*hour)))
	if !warned(rv, "a confirmation limit of 36 hours is not a short limit") {
		t.Errorf("36 hours: %v", rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(bob.user, -1, 8*hour), limit(g.Id, -1, 8*hour)), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(bob.user, -1, -1), limit(bob.device, -1, 6*hour)), nil)))
	n.password(bob.user)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(bob.device, -1, -1)), nil)))
}

// goDuration is a duration in the format of time.Duration.String.
var goDuration = regexp.MustCompile(`\b\d+h\d+m\d+s\b`)

// TestSessionLimitReview (plan 68 §4.4): the review of a short limit: the effect, the quorum, the devices without a
// login on the device, the unmanaged devices of the users.
func TestSessionLimitReview(t *testing.T) {
	n := sessionNet(t)
	rv := n.preview(ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 8 * hour}))
	for _, want := range []string{
		"1 user devices get a confirmation limit of 24 hours or shorter: the limit is in effect for all of them after at most",
		"when the server nodes have no quorum, these users can not start their network access after its end",
		"1 of these user devices never had a login of the owner on the device: owner-laptop",
	} {
		if !warned(rv, want) {
			t.Errorf("no %q in %v", want, rv.Warnings)
		}
	}
	// Step (f): the operational lifetime in the words of the review ("32 h 3 min"), not in the Go format ("32h3m0s").
	for _, w := range rv.Warnings {
		if goDuration.MatchString(w) {
			t.Errorf("a Go duration in the review: %q", w)
		}
	}
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_CONFIRM_DEVICE_LOGIN,
		&raftv1.ConfirmDeviceLogin{DeviceId: n.owner.device, UserId: n.owner.user, TimeMs: n.now})))
	if rv := n.preview(ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 8 * hour})); warned(rv, "never had a login") {
		t.Errorf("after a login: %v", rv.Warnings)
	}
	// A longer limit is not a short one: no texts.
	if rv := n.preview(ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 90 * day})); warned(rv, "quorum") {
		t.Errorf("a long limit: %v", rv.Warnings)
	}
}

// TestSessionLimitIdpMembership (plan 68 §4.4): a user who comes into a group with a shorter limit through the identity
// rules (not a change set) gets the floor of the transition too.
func TestSessionLimitIdpMembership(t *testing.T) {
	n := sessionNet(t)
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	g := n.group("contractors")
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}}, g)))
	mustApply(t, n.apply(change(limit(g.Id, -1, 8*hour))))
	user := newID(t, ids.User, n.f.now)
	o := n.oidcDevice("corp", "laptop", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login, o.Email = idp, "sub-carol", user, true, "carol", "c@example.com"
	})
	mustApply(t, n.apply(n.enrollOidc(o)))
	dev := o.GetDevice().GetDeviceId()
	n.exec(`UPDATE devices SET confirmed_ms = ?, created_ms = ? WHERE id = ?`, n.now-10*day, n.now-10*day, dev)
	n.exec(`UPDATE networks SET idle_start_ms = ?`, n.now-10*day)
	if d := n.idle(dev); d.Confirm != 180*24*time.Hour {
		t.Fatalf("before the rules: %+v", d)
	}
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN,
		&raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", TimeMs: n.now,
			Rules: &raftv1.RuleGroups{Groups: []string{"contractors"}}})))
	if d := n.idle(dev); d.Confirm != 8*time.Hour || d.ConfirmLayer != "group:contractors" || d.FloorMs != n.now+2*hour {
		t.Errorf("after the rules: %+v", d)
	}
}

// TestSessionLimitTrustedGroup (plan 68 §4.1, the fail-closed pattern): a user who comes into a group with a longer
// value than the network gets a longer limit through the groups: high, with a warning.
func TestSessionLimitTrustedGroup(t *testing.T) {
	n := sessionNet(t)
	g := n.group("trusted")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 10 * hour},
		g, limit(g.Id, -1, 180*day)), nil)))
	rv := n.preview(ops(&raftv1.SetGroupMembers{GroupId: g.Id, UserIds: []string{n.owner.user}}))
	if rv.Risk != RiskHigh || !warned(rv, "gets the confirmation limit of 180 days of group:trusted (before: 10 hours)") {
		t.Errorf("a user comes into a group with a longer value: %v %v", rv.Risk, rv.Warnings)
	}
}

// TestSessionLimitIdpAuthTime (plan 68 §4.3 and §4.4, SEC-15): the state keeps whether the IdP sent auth_time in the
// last login of a user; the review of a short limit warns about an IdP without it.
func TestSessionLimitIdpAuthTime(t *testing.T) {
	n := sessionNet(t)
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}})))
	user := newID(t, ids.User, n.f.now)
	o := n.oidcDevice("corp", "laptop", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login, o.Email = idp, "sub-carol", user, true, "carol", "c@example.com"
	})
	mustApply(t, n.apply(n.enrollOidc(o)))
	login := func(auth int64) {
		t.Helper()
		mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN,
			&raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", TimeMs: n.now, AuthAtMs: auth})))
	}
	short := ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 8 * hour})
	const text = "the IdP corp did not send auth_time in the last login of 1 of these users (carol)"
	login(0)
	if rv := n.preview(short); !warned(rv, text) {
		t.Errorf("an IdP without auth_time: %v", rv.Warnings)
	}
	login(n.now - 1000)
	if rv := n.preview(short); warned(rv, "did not send auth_time") {
		t.Errorf("an IdP with auth_time: %v", rv.Warnings)
	}
}

// TestSessionLimitOwnToken (plan 68 §4.3, SEC-01): a user with a short limit needs a step-up for a join token of an
// own new device (the risk class medium), so that a stolen device with a valid login session can not make a new
// device with a new network access. Without a short limit the token stays low.
func TestSessionLimitOwnToken(t *testing.T) {
	n := sessionNet(t)
	bob := n.addUser("bob")
	n.password(bob.user)
	own := func() []*raftv1.Operation { return ops(n.token("t-bob-2", "user", bob.user, "approval", 1)) }
	if rv, err := Preview(ctx, n.db, bob.user, own(), n.now); err != nil || rv.Risk != RiskLow {
		t.Fatalf("a long limit: %+v %v", rv, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 8 * hour}),
		nil)))
	rv, err := Preview(ctx, n.db, bob.user, own(), n.now)
	if err != nil || rv.Risk != RiskMedium || rv.Needs != "step-up" ||
		!warned(rv, "a new device of bob gets a new network access (confirmation limit 8 hours)") {
		t.Fatalf("a short limit: %+v %v", rv, err)
	}
	wantReject(t, n.apply(n.changeSetV2(bob, own(), v2{})), "step-up")
	mustApply(t, n.apply(n.changeSetV2(bob, own(), v2{stepUp: true})))
}

// TestSessionLimitWireGuardPeers (plan 68 §4.4 and §4.7, questions 596 and 604): the review of a short limit gives the
// number of WireGuard peers that now end with the network access of their owners. A peer after the end of its
// network access is not ended in the state: one change set of the owner renews all own peers (high: one step-up) and
// starts a new network access of each.
func TestSessionLimitWireGuardPeers(t *testing.T) {
	n := sessionNet(t)
	bob := n.addUser("bob")
	n.password(bob.user)
	home := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	peer := func(name string, key byte) *raftv1.AddWireGuardPeer {
		return &raftv1.AddWireGuardPeer{Id: newID(t, ids.WireGuardPeer, n.f.now), BridgeId: home.Id, Name: name,
			OwnerUserId: bob.user, PublicKey: wgKey(key)}
	}
	phone, tablet := peer("phone", 1), peer("tablet", 2)
	g := n.group("contractors")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"},
		&raftv1.SetWireGuardGate{MaxLifetimeMs: 30 * day, PeersPerUser: 3}, home, phone, tablet, g,
		&raftv1.SetGroupMembers{GroupId: g.Id, UserIds: []string{bob.user}}), nil)))
	n.exec(`UPDATE wireguard_peers SET confirmed_ms = ?`, n.now-hour)
	n.exec(`UPDATE networks SET idle_start_ms = 1`) // the limits started before the peers

	rv := n.preview(ops(limit(g.Id, -1, 8*hour)))
	if !warned(rv, "2 WireGuard peers of 1 user end with the network access of their owners, the first at "+
		timeText(n.now+7*hour)) || !warned(rv, "magrathea wireguard renew -all") {
		t.Errorf("the review of a short limit: %v", rv.Warnings)
	}
	if rv := n.preview(ops(limit(g.Id, -1, 300*day))); warned(rv, "WireGuard peers") {
		t.Errorf("a limit after the end of the peers: %v", rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(g.Id, -1, 8*hour)), nil)))

	// The network access of the peers ended 1 hour ago: the peers stay, and the owner renews both in one change set.
	n.exec(`UPDATE wireguard_peers SET confirmed_ms = ?`, n.now-9*hour)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from any to any icmp\n"}),
		nil))) // a change set ends the peers after their end (endExpiredPeers)
	var active int
	if err := n.db.QueryRow(`SELECT count(*) FROM wireguard_peers WHERE state = 'active'`).Scan(&active); err != nil ||
		active != 2 {
		t.Fatalf("the peers after the end of their network access: %d active, %v", active, err)
	}
	renew := ops(&raftv1.RenewWireGuardPeer{Id: phone.Id}, &raftv1.RenewWireGuardPeer{Id: tablet.Id})
	if rv, err := Preview(ctx, n.db, bob.user, renew, n.now); err != nil || rv.Risk != RiskHigh {
		t.Errorf("renew all: %v %v", rv, err)
	}
	mustApply(t, n.apply(n.changeSet(bob, renew, nil)))
	ends, err := statemodel.PeerAccessEnds(ctx, n.db, n.f.payload.GetNetworkId())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{phone.Id, tablet.Id} {
		var confirmed int64
		if err := n.db.QueryRow(`SELECT confirmed_ms FROM wireguard_peers WHERE id = ?`, p).Scan(&confirmed); err != nil {
			t.Fatal(err)
		}
		if e := ends[p]; confirmed < n.now || e.AccessEndMs != confirmed+8*hour {
			t.Errorf("the network access of %s after the renewal: %+v, want the end %d", p, e, confirmed+8*hour)
		}
	}
}

// TestSessionLimitLongerEffect (S-547, SR-2026-12-26): a change set that makes the effective limit of a user device
// longer is high for each layer: inherit on a user or a device, or a longer value under a longer layer above. The
// network default keeps its own class.
func TestSessionLimitLongerEffect(t *testing.T) {
	n := sessionNet(t)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(n.owner.user, -1, 8*hour)), nil)))
	if rv := n.preview(ops(limit(n.owner.user, -1, -1))); rv.Risk != RiskHigh ||
		!warned(rv, "gets the confirmation limit of 180 days of network (before: 8 hours)") {
		t.Errorf("inherit on a user: %v %v", rv.Risk, rv.Warnings)
	}
	if rv := n.preview(ops(limit(n.owner.user, -1, 7*day))); rv.Risk != RiskHigh {
		t.Errorf("a longer user value under a longer network default: %v %v", rv.Risk, rv.Warnings)
	}
	if rv := n.preview(ops(limit(n.owner.user, -1, 4*hour))); rv.Risk != RiskLow {
		t.Errorf("a shorter user value: %v %v", rv.Risk, rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(n.owner.user, -1, -1), limit(n.owner.device, -1, 8*hour)), nil)))
	if rv := n.preview(ops(limit(n.owner.device, -1, -1))); rv.Risk != RiskHigh {
		t.Errorf("inherit on a device: %v %v", rv.Risk, rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(limit(n.owner.device, -1, -1),
		&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 10 * hour}), nil)))
	if rv := n.preview(ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 20 * hour})); rv.Risk != RiskCritical ||
		warned(rv, "gets the confirmation limit") {
		t.Errorf("a longer network default: %v %v", rv.Risk, rv.Warnings)
	}
}

// TestSessionLimitReviewKillSwitch (S-551, SR-2026-12-26): the review of a short limit warns when a device of an IdP
// user has exit.mode required (the kill switch): after the end of the network access, the browser on the device can
// not reach the IdP.
func TestSessionLimitReviewKillSwitch(t *testing.T) {
	n := sessionNet(t)
	bob := n.addUser("bob")
	n.password(bob.user)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetSetting{Layer: "device", TargetId: bob.device,
		Key: "exit.mode", Value: `"required"`, Rule: "locked"}), nil)))
	short := ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 8 * hour})
	if rv := n.preview(short); warned(rv, "kill switch") {
		t.Errorf("a user without an IdP: %v", rv.Warnings)
	}
	n.exec(`INSERT INTO idps (id, network_id, name, issuer, key_claim, login_claim, coupling, insecure_http, created_ms)
		VALUES ('idp_x', ?, 'corp', 'https://idp', 'sub', 'sub', 'account', 0, 0)`,
		n.netID())
	n.exec(`UPDATE users SET idp_id = 'idp_x', idp_key = 'bob' WHERE id = ?`, bob.user)
	if rv := n.preview(short); !warned(rv, "the kill switch") || !warned(rv, "bob-pc (bob)") ||
		!warned(rv, "-device") {
		t.Errorf("an IdP user with exit.mode required: %v", rv.Warnings)
	}
}

// TestSessionLimitReviewRoles (S-560, SR-2026-12-26): the review of a short limit warns about a WireGuard bridge, an
// exit node or a subnet gateway on a user device: it stops with the network access of the owner.
func TestSessionLimitReviewRoles(t *testing.T) {
	n := sessionNet(t)
	home := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	eu := &raftv1.PutExitNode{Id: newID(t, ids.ExitNode, n.f.now), Name: "eu-1", DeviceId: n.owner.device}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"},
		home, eu), nil)))
	rv := n.preview(ops(&raftv1.SetNetworkIdle{IdleUserMs: 30 * day, ConfirmUserMs: 8 * hour}))
	for _, want := range []string{"the WireGuard bridge home on owner-laptop", "the exit node eu-1 on owner-laptop",
		"stop at the end of the network access of the owners of their devices"} {
		if !warned(rv, want) {
			t.Errorf("no %q in %v", want, rv.Warnings)
		}
	}
}

// TestSessionLimitReviewGrammar (the gallery review L1): the warnings of a short limit for one and for more.
func TestSessionLimitReviewGrammar(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{roleText([]string{"the WireGuard bridge home on gw"}), "the WireGuard bridge home on gw stops at the end of " +
			"the network access of the owner of its device, for all its users, until the owner logs in on the " +
			"device: give such a device its own value or move it to a profile"},
		{roleText([]string{"a", "b"}), "a, b stop at the end of the network access of the owners of their " +
			"devices, for all their users, until the owner logs in on the device: give such a device its own value " +
			"or move it to a profile"},
		{floorText(1, 1, 0), "1 device of 1 user is over this limit: its network access ends at " +
			"1970-01-01 00:00 UTC unless the user logs in"},
		{floorText(3, 2, 0), "3 devices of 2 users are over this limit: their network access ends at " +
			"1970-01-01 00:00 UTC unless the users log in"},
		{serviceFloorText(1, 0), "1 service device is over this limit: its confirmation is due at " +
			"1970-01-01 00:00 UTC unless an admin confirms it"},
		{peerText(1, 1, 0), "1 WireGuard peer of 1 user ends with the network access of its owner, the first at " +
			"1970-01-01 00:00 UTC: the owner must renew it at each network access (magrathea wireguard renew -all)"},
	} {
		if c.got != c.want {
			t.Errorf("got  %q\nwant %q", c.got, c.want)
		}
	}
}

// TestSessionLimitGateTexts (S-553, SR-2026-12-26): before the gate check/session-limit, the rejection texts of
// SetIdleLimit and SetNetworkIdle are the texts of 0.54 (the table command_rejections is replicated).
func TestSessionLimitGateTexts(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	n.exec(`DELETE FROM enabled_features WHERE feature = ?`, featureSessionLimit)
	n.oldNode(featureSessionLimit)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(limit(n.owner.user, 240*hour, 200*hour)), nil)),
		"SetIdleLimit: the confirmation limit 200h0m0s is shorter than the idle limit 10 days")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNetworkIdle{IdleUserMs: 240 * hour, ConfirmUserMs: 200 * hour,
		IdleServiceMs: 30 * day, ConfirmServiceMs: 30 * day}), nil)),
		"SetNetworkIdle: the user devices: the confirmation limit 200h0m0s is shorter than the idle limit 10 days")
	// After the gate, the texts of the review ("200 hours").
	m := sessionNet(t)
	prf := m.profile("srv")
	mustApply(t, m.apply(m.changeSet(m.owner, ops(prf), nil)))
	wantReject(t, m.apply(m.changeSet(m.owner, ops(limit(prf.Id, 240*hour, 200*hour)), nil)),
		"the confirmation limit 200 hours is shorter than the idle limit 10 days")
}
