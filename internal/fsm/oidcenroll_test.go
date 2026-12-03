package fsm

import (
	"context"
	"slices"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// oidcDevice is an EnrollOidcDevice of a new device with its body for the IdP.
func (n *adminNet) oidcDevice(idp, name string, edit func(*raftv1.EnrollOidcDevice)) *raftv1.EnrollOidcDevice {
	t := n.t
	t.Helper()
	_, ip4, ip6, err := NextDeviceAddrs(ctx, n.db, n.f.payload.GetNetworkId(), n.now)
	if err != nil {
		t.Fatal(err)
	}
	p := &raftv1.EnrollDevice{DeviceId: newID(t, ids.Device, n.f.now), Name: name, NebulaPubkey: randKey(t),
		SigningPubkey: randKey(t), Ip4: ip4.String(), Ip6: ip6.String(), TimeMs: n.now}
	body, _ := proto.Marshal(&apiv1.EnrollBody{Version: 1, DeviceName: name, NebulaPubkey: p.NebulaPubkey,
		SigningPubkey: p.SigningPubkey, Idp: idp})
	p.EnrollBody = body
	o := &raftv1.EnrollOidcDevice{Device: p, Mode: "auto"}
	if edit != nil {
		edit(o)
	}
	return o
}

func (n *adminNet) enrollOidc(o *raftv1.EnrollOidcDevice) []byte {
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_ENROLL_OIDC_DEVICE, o)
}

// TestEnrollOidcDevice (release 0.21, plan 32 §5.3): the first login makes the user (kind oidc, the first free
// login, the groups of the rules); a second device of the account belongs to the same user; the checks of the
// node, the body, the IdP, the account and the mode.
func TestEnrollOidcDevice(t *testing.T) {
	n := newAdminNet(t)
	n.addUser("carol") // the login of the claim is in use: carol-2
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}}, n.group("developers"))))
	user := newID(t, ids.User, n.f.now)
	first := func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login, o.Email = idp, "sub-carol", user, true, "carol", "c@example.com"
	}
	wantReject(t, n.apply(n.enrollOidc(n.oidcDevice("other", "laptop", first))), "the body is for the IdP")
	wantReject(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "laptop", func(o *raftv1.EnrollOidcDevice) {
		first(o)
		o.Mode = "fast"
	}))), "the mode")
	wantReject(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "laptop", func(o *raftv1.EnrollOidcDevice) {
		first(o)
		o.Device.Name = "other-name"
	}))), "not for this device")
	withProof := func(o *raftv1.EnrollOidcDevice) {
		first(o)
		o.Proof = &raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", SealedRefreshToken: []byte("rt1"),
			TimeMs: n.now, AuthAtMs: n.now - 1000, Rules: &raftv1.RuleGroups{Groups: []string{"developers", "gone"}}}
	}
	mustApply(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "laptop", withProof))))
	var rt []byte
	var authAt int64
	if err := n.db.QueryRow(`SELECT refresh_token, auth_at_ms FROM idp_proofs WHERE user_id = ?`, user).Scan(&rt, &authAt); err != nil ||
		string(rt) != "rt1" || authAt != n.now-1000 {
		t.Errorf("the proof of the enrollment: %q %d %v", rt, authAt, err)
	}
	// A login renews the proof and resumes a lapse that a login resumes; scim stays.
	record := func(token string) []byte {
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN, &raftv1.RecordIdpLogin{
			UserId: user, IdpId: idp, ClientKind: "browser", SealedRefreshToken: []byte(token), TimeMs: n.now})
	}
	n.exec(`UPDATE idp_proofs SET lapse_reason = 'refused', lapse_ms = 1 WHERE user_id = ?`, user)
	mustApply(t, n.apply(record("rt2")))
	var reason *string
	if err := n.db.QueryRow(`SELECT refresh_token, lapse_reason FROM idp_proofs WHERE user_id = ?`, user).Scan(&rt, &reason); err != nil ||
		string(rt) != "rt2" || reason != nil {
		t.Errorf("a login after a refusal: %q %v %v", rt, reason, err)
	}
	// SCIM (release 0.23): no login while SCIM has active=false; after active=true, a login resumes the lapse scim.
	n.exec(`UPDATE idp_proofs SET lapse_reason = 'scim', lapse_ms = 1 WHERE user_id = ?`, user)
	n.exec(`INSERT INTO scim_users VALUES (?, ?, 'carol@example.com', 0, 1, 1)`, user, idp)
	wantReject(t, n.apply(record("rt3")), "deactivated the user through SCIM")
	n.exec(`UPDATE scim_users SET active = 1 WHERE user_id = ?`, user)
	mustApply(t, n.apply(record("rt3")))
	if err := n.db.QueryRow(`SELECT lapse_reason FROM idp_proofs WHERE user_id = ?`, user).Scan(&reason); err != nil ||
		reason != nil {
		t.Errorf("a login after scim active=true: %v %v", reason, err)
	}
	n.exec(`DELETE FROM scim_users WHERE user_id = ?`, user)
	n.exec(`UPDATE idp_proofs SET lapse_reason = NULL, lapse_ms = NULL WHERE user_id = ?`, user)
	var login, kind, state, owner, devState string
	var groups int
	if err := n.db.QueryRow(`SELECT login, kind, state, (SELECT count(*) FROM user_groups WHERE user_id = u.id) FROM users u
		WHERE id = ?`, user).Scan(&login, &kind, &state, &groups); err != nil {
		t.Fatal(err)
	}
	if login != "carol-2" || kind != "oidc" || state != "active" || groups != 1 {
		t.Errorf("the new user: %s %s %s, %d groups", login, kind, state, groups)
	}
	if err := n.db.QueryRow(`SELECT owner_user_id, state FROM devices WHERE name = 'laptop'`).Scan(&owner, &devState); err != nil ||
		owner != user || devState != "active" {
		t.Errorf("the device: %s %s %v", owner, devState, err)
	}
	// The account has a user now: a second new user is refused; a second device of the user is not.
	wantReject(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "phone", func(o *raftv1.EnrollOidcDevice) {
		first(o)
		o.UserId = newID(t, ids.User, n.f.now)
	}))), "has a user already")
	mustApply(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "phone", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.Mode = idp, "sub-carol", user, "approval"
	}))))
	if err := n.db.QueryRow(`SELECT state FROM devices WHERE name = 'phone'`).Scan(&devState); err != nil || devState != "pending" {
		t.Errorf("the second device: %s %v", devState, err)
	}
	wantReject(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "tablet", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId = idp, "sub-other", user
	}))), "not the user of the account")
	// A disabled user enrolls no device.
	mustApply(t, n.apply(change(&raftv1.SetUserState{UserId: user, State: "disabled"})))
	wantReject(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "tablet", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId = idp, "sub-carol", user
	}))), "not active")
	// Only a credential node.
	if _, err := n.db.Exec(`UPDATE nodes SET credentials = 0`); err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "tablet", first))), "only a credential node")
}

// TestLapse (release 0.21, plan 32 §2.4, §2.5): the results of the refresher lapse a user and make the active
// devices lapsed; a confirmed refresh resumes only the lapse unreachable (a refused token stays refused); a login
// resumes; a disable and an enable keep the lapse.
func TestLapse(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}})))
	user := newID(t, ids.User, n.f.now)
	mustApply(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "laptop", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login = idp, "sub-dave", user, true, "dave"
		o.Proof = &raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", TimeMs: n.now}
	}))))
	refresh := func(r *raftv1.IdpRefreshResult) []byte {
		r.UserId, r.IdpId = user, idp
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_REFRESH,
			&raftv1.RecordIdpRefresh{TimeMs: n.now, Results: []*raftv1.IdpRefreshResult{r}})
	}
	state := func() (string, string) {
		var dev string
		var reason *string
		if err := n.db.QueryRow(`SELECT d.state, p.lapse_reason FROM devices d JOIN idp_proofs p ON p.user_id = d.owner_user_id
			WHERE d.name = 'laptop'`).Scan(&dev, &reason); err != nil {
			t.Fatal(err)
		}
		if reason == nil {
			return dev, ""
		}
		return dev, *reason
	}
	wantReject(t, n.apply(refresh(&raftv1.IdpRefreshResult{Lapse: "refused"})), "refresher lease")
	lease := func(until int64) []byte {
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_TAKE_REFRESHER_LEASE,
			&raftv1.TakeRefresherLease{TimeMs: n.now, UntilMs: until})
	}
	wantReject(t, n.apply(lease(n.now+3600_000)), "5 minutes")
	mustApply(t, n.apply(lease(n.now+300_000)))
	wantReject(t, n.apply(refresh(&raftv1.IdpRefreshResult{Lapse: "bored"})), "the lapse")
	wantReject(t, n.apply(refresh(&raftv1.IdpRefreshResult{})), "neither")
	mustApply(t, n.apply(refresh(&raftv1.IdpRefreshResult{Lapse: "refused"})))
	if d, r := state(); d != "lapsed" || r != "refused" {
		t.Fatalf("after a refusal: %s %s", d, r)
	}
	mustApply(t, n.apply(refresh(&raftv1.IdpRefreshResult{Confirmed: true, Resume: true})))
	if d, r := state(); d != "lapsed" || r != "refused" {
		t.Errorf("a refused token stays refused: %s %s", d, r)
	}
	// A disable and an enable keep the lapse.
	mustApply(t, n.apply(change(&raftv1.SetUserState{UserId: user, State: "disabled"})))
	mustApply(t, n.apply(change(&raftv1.SetUserState{UserId: user, State: "active"})))
	if d, _ := state(); d != "lapsed" {
		t.Errorf("after a disable and an enable: %s", d)
	}
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN,
		&raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", TimeMs: n.now})))
	if d, r := state(); d != "active" || r != "" {
		t.Errorf("after a login: %s %s", d, r)
	}
	// unreachable resumes with a confirmed refresh.
	mustApply(t, n.apply(refresh(&raftv1.IdpRefreshResult{Lapse: "unreachable"})))
	mustApply(t, n.apply(refresh(&raftv1.IdpRefreshResult{Confirmed: true, Resume: true, SealedRefreshToken: []byte("new")})))
	if d, r := state(); d != "active" || r != "" {
		t.Errorf("after unreachable and a refresh: %s %s", d, r)
	}
}

// TestRuleGroups (release 0.21, plan 32 §11.6): the groups of the rules at each login, the proposals of approve, a
// membership of an admin stays, the IdP-managed groups from the stored values.
func TestRuleGroups(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	refused := func(o ...any) []byte {
		return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true, effects: make([]byte, 32)})
	}
	idp := newID(t, ids.Idp, n.f.now)
	dev, ops2, admins, vpn := n.group("developers"), n.group("ops"), n.group("admins"), n.group("vpn")
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}}, dev, ops2, admins, vpn)))
	user := newID(t, ids.User, n.f.now)
	mustApply(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "laptop", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login = idp, "sub-dave", user, true, "dave"
		o.Proof = &raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", TimeMs: n.now,
			Rules: &raftv1.RuleGroups{Groups: []string{"developers", "ops"}, Approve: []string{"ops"}, IdpValues: []string{"vpn-a"}}}
	}))))
	groupsOf := func() string {
		g, err := column(ctx, n.db, `SELECT g.name FROM user_groups ug JOIN groups g ON g.id = ug.group_id WHERE ug.user_id = ?
			ORDER BY g.name`, user)
		if err != nil {
			t.Fatal(err)
		}
		return joinStrings(g)
	}
	if g := groupsOf(); g != "developers" {
		t.Fatalf("after the enrollment: %s", g)
	}
	var state string
	if err := n.db.QueryRow(`SELECT state FROM rule_memberships WHERE group_id = ?`, ops2.Id).Scan(&state); err != nil || state != "proposed" {
		t.Fatalf("the proposal of approve: %s %v", state, err)
	}
	mustApply(t, n.apply(change(&raftv1.DecideRuleMembership{UserId: user, GroupId: ops2.Id, Approve: true})))
	wantReject(t, n.apply(refused(&raftv1.DecideRuleMembership{UserId: user, GroupId: ops2.Id})), "no proposal")
	// A membership of an admin; an IdP-managed group from the stored value.
	mustApply(t, n.apply(change(&raftv1.SetGroupMembers{GroupId: admins.Id, UserIds: []string{user}})))
	mustApply(t, n.apply(change(&raftv1.SetGroupIdp{GroupId: vpn.Id, IdpId: idp, IdpValue: "vpn-a"})))
	if g := groupsOf(); g != "admins,developers,ops,vpn" {
		t.Fatalf("after the approval and the IdP group: %s", g)
	}
	wantReject(t, n.apply(refused(&raftv1.SetGroupMembers{GroupId: vpn.Id})), "IdP-managed")
	wantReject(t, n.apply(refused(&raftv1.SetGroupIdp{GroupId: admins.Id, IdpId: idp, IdpValue: "x"})), "user members")
	wantReject(t, n.apply(refused(&raftv1.RemoveIdp{Id: idp})), "has users")
	// The next login: the rules give only developers; the IdP has no value: ops and vpn go, admins stays.
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN,
		&raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", TimeMs: n.now,
			Rules: &raftv1.RuleGroups{Groups: []string{"developers"}}})))
	if g := groupsOf(); g != "admins,developers" {
		t.Errorf("after the login with fewer groups: %s", g)
	}
	// A rejection stays while the rule gives the group.
	login := func(r *raftv1.RuleGroups) {
		t.Helper()
		mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN,
			&raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", TimeMs: n.now, Rules: r})))
	}
	login(&raftv1.RuleGroups{Groups: []string{"developers", "ops"}, Approve: []string{"ops"}})
	mustApply(t, n.apply(change(&raftv1.DecideRuleMembership{UserId: user, GroupId: ops2.Id})))
	login(&raftv1.RuleGroups{Groups: []string{"developers", "ops"}, Approve: []string{"ops"}})
	if err := n.db.QueryRow(`SELECT state FROM rule_memberships WHERE group_id = ?`, ops2.Id).Scan(&state); err != nil || state != "rejected" {
		t.Errorf("the rejection: %s %v", state, err)
	}
	if g := groupsOf(); g != "admins,developers" {
		t.Errorf("after the rejection: %s", g)
	}
}

// TestOidcDeviceWithProfile (question 195): a device of an enroll rule with a profile has the user as the owner and
// the profile: the groups of both, the settings of the profile.
func TestOidcDeviceWithProfile(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	office := n.group("office")
	prf := n.profile("office", office.Id)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}}, office, prf)))
	user := newID(t, ids.User, n.f.now)
	wantReject(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "laptop", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login, o.ProfileId = idp, "sub-erin", user, true, "erin", "prf_x"
	}))), "no profile")
	mustApply(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "laptop", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login, o.ProfileId = idp, "sub-erin", user, true, "erin", prf.Id
	}))))
	var id, owner, profile string
	if err := n.db.QueryRow(`SELECT id, owner_user_id, owner_profile_id FROM devices WHERE name = 'laptop'`).
		Scan(&id, &owner, &profile); err != nil || owner != user || profile != prf.Id {
		t.Fatalf("the owners: %s %s %v", owner, profile, err)
	}
	groups, err := statemodel.Groups(ctx, n.db, id, prf.Id, user, "erin", true)
	if err != nil || !slices.Contains(groups, "office") {
		t.Errorf("the groups of the profile: %v %v", groups, err)
	}
}

// TestLapseIsNoConfirmation (S-25, SR-2026-12-02): the end of a lapse (a refresh or a login on another device) does not
// start the idle time and the confirmation time of the devices again (gate check/fixes-0.30).
func TestLapseIsNoConfirmation(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}})))
	user := newID(t, ids.User, n.f.now)
	mustApply(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "laptop", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login = idp, "sub-dave", user, true, "dave"
		o.Proof = &raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", TimeMs: n.now}
	}))))
	var dev string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'laptop'`).Scan(&dev); err != nil {
		t.Fatal(err)
	}
	limits := func() *statemodel.Idle {
		t.Helper()
		d, err := statemodel.DeviceIdle(ctx, n.db, dev)
		if err != nil || d == nil || d.ConfirmDueMs == 0 {
			t.Fatalf("the limits: %+v %v", d, err)
		}
		return d
	}
	before := limits()
	n.now += (10 * 24 * time.Hour).Milliseconds()
	refresh := func(r *raftv1.IdpRefreshResult) []byte {
		r.UserId, r.IdpId = user, idp
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_REFRESH,
			&raftv1.RecordIdpRefresh{TimeMs: n.now, Results: []*raftv1.IdpRefreshResult{r}})
	}
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_TAKE_REFRESHER_LEASE,
		&raftv1.TakeRefresherLease{TimeMs: n.now, UntilMs: n.now + 300_000})))
	mustApply(t, n.apply(refresh(&raftv1.IdpRefreshResult{Lapse: "unreachable"})))
	mustApply(t, n.apply(refresh(&raftv1.IdpRefreshResult{Confirmed: true, Resume: true})))
	var state string
	if err := n.db.QueryRow(`SELECT state FROM devices WHERE id = ?`, dev).Scan(&state); err != nil || state != "active" {
		t.Fatalf("after the lapse: %s %v", state, err)
	}
	if after := limits(); after.ConfirmDueMs != before.ConfirmDueMs || after.IdleAtMs != before.IdleAtMs {
		t.Errorf("the end of the lapse moved the limits: confirmation %s → %s, idle %s → %s",
			time.UnixMilli(before.ConfirmDueMs), time.UnixMilli(after.ConfirmDueMs),
			time.UnixMilli(before.IdleAtMs), time.UnixMilli(after.IdleAtMs))
	}
}
