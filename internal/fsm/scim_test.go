package fsm

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestScimToken (release 0.23, plan 32 §13.1): the token of an IdP: critical, only a hash of 32 bytes, one IdP for a
// token, a new token replaces the old one, the undo, the removal.
func TestScimToken(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	refused := func(o ...any) []byte {
		return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true, effects: make([]byte, 32)})
	}
	idp := func(name, issuer string) string {
		id := newID(t, ids.Idp, n.f.now)
		mustApply(t, n.apply(change(&raftv1.PutIdp{Id: id, Name: name, Issuer: issuer, KeyClaim: "sub",
			LoginClaim: "preferred_username", Coupling: "account",
			Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}})))
		return id
	}
	a, b := idp("corp", "https://a.example.com"), idp("other", "https://b.example.com")
	h1, h2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if r := (&changeSet{}).operationsRisk(ops(&raftv1.SetScimToken{IdpId: a, TokenHash: h1})); r != RiskCritical {
		t.Errorf("risk %v", r)
	}
	wantReject(t, n.apply(refused(&raftv1.SetScimToken{IdpId: a, TokenHash: []byte{1}})), "32 bytes")
	wantReject(t, n.apply(refused(&raftv1.SetScimToken{IdpId: "idp_nope", TokenHash: h1})), "does not exist")
	mustApply(t, n.apply(change(&raftv1.SetScimToken{IdpId: a, TokenHash: h1})))
	if u := n.lastUndo(); len(u) != 1 || !u[0].GetSetScimToken().GetRemove() {
		t.Errorf("the undo of the first token: %v", u)
	}
	wantReject(t, n.apply(refused(&raftv1.SetScimToken{IdpId: b, TokenHash: h1})), "another IdP")
	mustApply(t, n.apply(change(&raftv1.SetScimToken{IdpId: a, TokenHash: h2})))
	if u := n.lastUndo(); len(u) != 1 || !bytes.Equal(u[0].GetSetScimToken().GetTokenHash(), h1) {
		t.Errorf("the undo of a new token: %v", u)
	}
	if id, err := ScimTokenIdp(ctx, n.db, h2); err != nil || id != a {
		t.Errorf("the IdP of the token: %q %v", id, err)
	}
	if id, _ := ScimTokenIdp(ctx, n.db, h1); id != "" {
		t.Errorf("the old token: %q", id)
	}
	mustApply(t, n.apply(change(&raftv1.SetScimToken{IdpId: a, Remove: true})))
	if c := count(t, n.db, "scim_tokens"); c != 0 {
		t.Errorf("%d tokens after the removal", c)
	}
}

// TestApplyScim (release 0.23, plan 32 §13.1, questions 214 to 216): a new user without devices; the adoption of the
// OIDC user of the same account; a request ID one time; the deactivation lapses the devices; a SCIM group is an IdP
// value: an adopted IdP-managed group gets its members, a removal and a deletion take them out; a local user is never
// a member.
func TestApplyScim(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "oid",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}})))
	req := 0
	scim := func(c any) []byte {
		req++
		o := &raftv1.ApplyScim{IdpId: idp, RequestId: fmt.Sprintf("req-%d", req), TimeMs: n.now}
		switch v := c.(type) {
		case *raftv1.ScimUserChange:
			o.Change = &raftv1.ApplyScim_User{User: v}
		case *raftv1.ScimGroupChange:
			o.Change = &raftv1.ApplyScim_Group{Group: v}
		}
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_APPLY_SCIM, o)
	}
	// A new user (question 214): the login from the user name, no devices.
	dana := newID(t, ids.User, n.f.now)
	mustApply(t, n.apply(scim(&raftv1.ScimUserChange{UserId: dana, Create: true, ExternalId: "oid-dana",
		UserName: "dana@corp.example", Login: "dana", DisplayName: "Dana", Email: "dana@corp.example"})))
	var login, kind, key string
	if err := n.db.QueryRow(`SELECT login, kind, idp_key FROM users WHERE id = ?`, dana).Scan(&login, &kind, &key); err != nil ||
		login != "dana" || kind != "oidc" || key != "oid-dana" {
		t.Errorf("the new user: %s %s %s %v", login, kind, key, err)
	}
	wantReject(t, n.apply(scim(&raftv1.ScimUserChange{UserId: newID(t, ids.User, n.f.now), Create: true,
		ExternalId: "oid-dana", UserName: "x"})), "belongs to user")
	wantReject(t, n.apply(scim(&raftv1.ScimUserChange{UserId: dana, Create: true, ExternalId: "oid-dana",
		UserName: "dana@corp.example"})), "uniqueness")
	// The same request ID a second time (req-1 made dana).
	req = 0
	wantReject(t, n.apply(scim(&raftv1.ScimUserChange{UserId: dana, SetActive: true, Active: true})), ErrScimDuplicate)
	req = 10
	// The OIDC user of a login (just in time): SCIM adopts it by the account.
	erin := newID(t, ids.User, n.f.now)
	mustApply(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "erin-pc", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login = idp, "oid-erin", erin, true, "erin"
	}))))
	mustApply(t, n.apply(scim(&raftv1.ScimUserChange{UserId: erin, Create: true, ExternalId: "oid-erin", UserName: "erin@corp"})))
	// SCIM never changes a local user.
	wantReject(t, n.apply(scim(&raftv1.ScimUserChange{UserId: n.owner.user, SetActive: true})), "no SCIM user")

	// A SCIM group is a candidate value; an adopted IdP-managed group gets its members.
	grp := newID(t, ids.Group, n.f.now)
	mustApply(t, n.apply(change(&raftv1.CreateGroup{Id: grp, Name: "eng"},
		&raftv1.SetGroupIdp{GroupId: grp, IdpId: idp, IdpValue: "Engineering"})))
	sg := newID(t, ids.ScimGroup, n.f.now)
	mustApply(t, n.apply(scim(&raftv1.ScimGroupChange{GroupId: sg, Create: true, DisplayName: "Engineering",
		Members: []string{dana, erin, n.owner.user}})))
	members := func() []string {
		t.Helper()
		l, err := column(ctx, n.db, `SELECT user_id FROM user_groups WHERE group_id = ? ORDER BY user_id`, grp)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	if m := members(); len(m) != 2 || slices.Contains(m, n.owner.user) {
		t.Errorf("the members after the create: %v", m)
	}
	mustApply(t, n.apply(scim(&raftv1.ScimGroupChange{GroupId: sg, RemoveMembers: []string{dana}})))
	if m := members(); len(m) != 1 || m[0] != erin {
		t.Errorf("the members after the removal: %v", m)
	}
	mustApply(t, n.apply(scim(&raftv1.ScimGroupChange{GroupId: sg, DisplayName: "Eng-old"})))
	if m := members(); len(m) != 0 {
		t.Errorf("the members after a rename: %v", m)
	}
	mustApply(t, n.apply(scim(&raftv1.ScimGroupChange{GroupId: sg, DisplayName: "Engineering", AddMembers: []string{dana}})))
	if m := members(); len(m) != 2 {
		t.Errorf("the members after the rename back: %v", m)
	}
	mustApply(t, n.apply(scim(&raftv1.ScimGroupChange{GroupId: sg, Delete: true})))
	if m := members(); len(m) != 0 {
		t.Errorf("the members after the deletion: %v", m)
	}

	// The deactivation: the devices lapse; no login; active=true then a login resumes.
	mustApply(t, n.apply(scim(&raftv1.ScimUserChange{UserId: erin, SetActive: true, Active: false})))
	var state string
	if err := n.db.QueryRow(`SELECT state FROM devices WHERE owner_user_id = ?`, erin).Scan(&state); err != nil || state != "lapsed" {
		t.Errorf("the device after the deactivation: %s %v", state, err)
	}
	record := n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN, &raftv1.RecordIdpLogin{
		UserId: erin, IdpId: idp, ClientKind: "browser", TimeMs: n.now})
	wantReject(t, n.apply(record), "through SCIM")
	mustApply(t, n.apply(scim(&raftv1.ScimUserChange{UserId: erin, SetActive: true, Active: true})))
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN,
		&raftv1.RecordIdpLogin{UserId: erin, IdpId: idp, ClientKind: "browser", TimeMs: n.now + 1})))
	if err := n.db.QueryRow(`SELECT state FROM devices WHERE owner_user_id = ?`, erin).Scan(&state); err != nil || state != "active" {
		t.Errorf("the device after active=true and a login: %s %v", state, err)
	}
}

// TestScimMassBrake (release 0.23, plan 32 §13.1, question 192): the deactivations over the limit are held (the user
// stays active), a decision applies or drops them; an IdP-managed group with approve gives proposals.
func TestScimMassBrake(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "oid",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients:  []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}},
		Settings: &raftv1.IdpSettings{ScimMassMin: 2, ScimMassPercent: 1}})))
	req := 0
	scim := func(c any) []byte {
		req++
		o := &raftv1.ApplyScim{IdpId: idp, RequestId: fmt.Sprintf("req-%d", req), TimeMs: n.now}
		switch v := c.(type) {
		case *raftv1.ScimUserChange:
			o.Change = &raftv1.ApplyScim_User{User: v}
		case *raftv1.ScimGroupChange:
			o.Change = &raftv1.ApplyScim_Group{Group: v}
		}
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_APPLY_SCIM, o)
	}
	var users []string
	for i := range 4 {
		u := newID(t, ids.User, n.f.now)
		users = append(users, u)
		mustApply(t, n.apply(scim(&raftv1.ScimUserChange{UserId: u, Create: true, ExternalId: fmt.Sprintf("oid-%d", i),
			UserName: fmt.Sprintf("u%d@corp", i), Login: fmt.Sprintf("u%d", i)})))
	}
	// The mark approve: a SCIM membership is a proposal.
	grp, sg := newID(t, ids.Group, n.f.now), newID(t, ids.ScimGroup, n.f.now)
	mustApply(t, n.apply(change(&raftv1.CreateGroup{Id: grp, Name: "admins"},
		&raftv1.SetGroupIdp{GroupId: grp, IdpId: idp, IdpValue: "Admins", Approve: true})))
	if u := n.lastUndo(); len(u) != 2 {
		t.Errorf("the undo: %v", u)
	}
	mustApply(t, n.apply(scim(&raftv1.ScimGroupChange{GroupId: sg, Create: true, DisplayName: "Admins",
		Members: []string{users[0]}})))
	var state string
	var direct int
	if err := n.db.QueryRow(`SELECT r.state, (SELECT count(*) FROM user_groups WHERE group_id = ?1) FROM rule_memberships r
		WHERE r.group_id = ?1`, grp).Scan(&state, &direct); err != nil || state != "proposed" || direct != 0 {
		t.Errorf("the membership of a group with approve: %s %d %v", state, direct, err)
	}
	// Two deactivations apply; the third is held.
	for _, u := range users[:3] {
		mustApply(t, n.apply(scim(&raftv1.ScimUserChange{UserId: u, SetActive: true, Active: false})))
	}
	held, err := ScimHeld(ctx, n.db, idp)
	if err != nil || len(held) != 1 || held[0] != users[2] {
		t.Fatalf("held: %v %v", held, err)
	}
	if ok, _ := ScimActive(ctx, n.db, users[2]); !ok {
		t.Error("a held user is not active")
	}
	if ok, _ := ScimActive(ctx, n.db, users[0]); ok {
		t.Error("a deactivated user is active")
	}
	if r := (&changeSet{}).operationsRisk(ops(&raftv1.DecideScimHold{IdpId: idp, Approve: true})); r != RiskHigh {
		t.Errorf("risk %v", r)
	}
	mustApply(t, n.apply(change(&raftv1.DecideScimHold{IdpId: idp, Approve: true})))
	if ok, _ := ScimActive(ctx, n.db, users[2]); ok {
		t.Error("after the approval the held user is active")
	}
	refused := n.changeSetV2(n.owner, ops(&raftv1.DecideScimHold{IdpId: idp}), v2{stepUp: true, effects: make([]byte, 32)})
	wantReject(t, n.apply(refused), "no held deactivations")
	// A rejection keeps the user active.
	n.exec(`DELETE FROM scim_deactivations`)
	n.exec(`INSERT INTO scim_deactivations VALUES (?, ?, ?), (?, ?, ?)`, idp, users[0], n.now, idp, users[1], n.now)
	mustApply(t, n.apply(scim(&raftv1.ScimUserChange{UserId: users[3], SetActive: true, Active: false})))
	mustApply(t, n.apply(change(&raftv1.DecideScimHold{IdpId: idp, Approve: false})))
	if ok, _ := ScimActive(ctx, n.db, users[3]); !ok {
		t.Error("after the rejection the user is not active")
	}
}
