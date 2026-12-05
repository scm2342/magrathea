package fsm

import (
	"context"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestLocalCredentials (release 0.36, plan 32 §2.11, questions 349 to 351): a network of an older release keeps
// permitted; refused refuses a password, TOTP secret or recovery codes for a user of an IdP and permits a passkey with
// a session; the risk classes and the warnings of the review; the removal of the local credentials; the undo.
func TestLocalCredentials(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp", "recovery")))
	if mode, err := OidcLocalCredentials(ctx, n.db, n.f.payload.GetNetworkId()); err != nil || mode != LocalCredentialsPermitted {
		t.Fatalf("an InitNetwork without the field: %q %v", mode, err)
	}
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	// refused: Preview refuses the operation too; the placeholder effects let the FSM decide at apply time.
	refused := func(o ...any) []byte {
		return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true, effects: make([]byte, 32)})
	}
	idp := newID(t, ids.Idp, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}},
		&raftv1.SetAuthMethods{Methods: []string{"password", "totp", "recovery", "webauthn"}})))

	// A local user (the owner without an IdP account): refused does not apply.
	mustApply(t, n.apply(change(&raftv1.SetOidcLocalCredentials{Mode: LocalCredentialsRefused})))
	mustApply(t, n.apply(n.credential(n.session(nil, nil), nil, "password")))
	wantReject(t, n.apply(refused(&raftv1.RemoveLocalCredentials{UserId: n.owner.user})), "no IdP account")

	// The owner gets an IdP account: no password, TOTP or recovery codes; a passkey with a session.
	mustApply(t, n.apply(change(&raftv1.SetUserIdp{UserId: n.owner.user, IdpId: idp, IdpKey: "sub-owner"})))
	for _, ty := range []string{"password", "totp", "recovery"} {
		wantReject(t, n.apply(n.credential(n.session(nil, nil), nil, ty)), "log in with corp")
	}
	mustApply(t, n.apply(n.credential(n.session(nil, nil), nil, "webauthn")))
	if c, err := IdpUsersWithLocalCredentials(ctx, n.db, n.f.payload.GetNetworkId()); err != nil || c != 1 {
		t.Fatalf("users of an IdP with local credentials: %d %v", c, err)
	}

	// The review: refused -> permitted is high with a warning; permitted -> refused is medium and warns about the
	// users with local credentials and about no local owner.
	rv := n.preview(ops(&raftv1.SetOidcLocalCredentials{Mode: LocalCredentialsPermitted}))
	if rv.Risk != RiskHigh || !strings.Contains(strings.Join(rv.Warnings, "\n"), "past the MFA") {
		t.Errorf("to permitted: %v %v", rv.Risk, rv.Warnings)
	}
	mustApply(t, n.apply(change(&raftv1.SetOidcLocalCredentials{Mode: LocalCredentialsPermitted})))
	rv = n.preview(ops(&raftv1.SetOidcLocalCredentials{Mode: LocalCredentialsRefused}))
	w := strings.Join(rv.Warnings, "\n")
	if rv.Risk != RiskMedium || !strings.Contains(w, "1 users of an IdP") || !strings.Contains(w, "no local user has the role owner") {
		t.Errorf("to refused: %v %v", rv.Risk, rv.Warnings)
	}
	wantReject(t, n.apply(refused(&raftv1.SetOidcLocalCredentials{Mode: "maybe"})), "refused or permitted")

	// The removal: the password, the TOTP secret and the recovery codes go; the passkey stays.
	mustApply(t, n.apply(change(&raftv1.RemoveLocalCredentials{UserId: n.owner.user})))
	var local, passkeys int
	if err := n.db.QueryRow(`SELECT count(*) FILTER (WHERE type != 'webauthn'), count(*) FILTER (WHERE type = 'webauthn')
		FROM credentials WHERE user_id = ?`, n.owner.user).Scan(&local, &passkeys); err != nil || local != 0 || passkeys != 1 {
		t.Errorf("after the removal: %d local, %d passkeys, %v", local, passkeys, err)
	}
	wantReject(t, n.apply(refused(&raftv1.RemoveLocalCredentials{UserId: n.owner.user})), "has no password")
}

// TestLocalCredentialsInit: a new network (server init) has refused.
func TestLocalCredentialsInit(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) {
		f.editPayload = func(p *raftv1.InitNetwork) { p.LocalCredentials = LocalCredentialsRefused }
	})
	if mode, err := OidcLocalCredentials(context.Background(), n.db, n.f.payload.GetNetworkId()); err != nil || mode != LocalCredentialsRefused {
		t.Fatalf("InitNetwork refused: %q %v", mode, err)
	}
}

// TestLocalOwnerWarning (S-133, SR-2026-12-05): with refused, the review warns at each change set that leaves no local
// user with the role owner, also at the link of the only owner to an IdP (a new network starts with refused).
func TestLocalOwnerWarning(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) {
		f.editPayload = func(p *raftv1.InitNetwork) { p.LocalCredentials = LocalCredentialsRefused }
	})
	n.enableAll()
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp", "recovery")))
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}})))
	rv := n.preview(ops(&raftv1.SetUserIdp{UserId: n.owner.user, IdpId: idp, IdpKey: "sub-owner"}))
	if !strings.Contains(strings.Join(rv.Warnings, "\n"), "no local user has the role owner") {
		t.Errorf("the link of the only owner: %v", rv.Warnings)
	}
	rv = n.preview(ops(&raftv1.RenameDevice{DeviceId: n.owner.device, Name: "laptop-2"}))
	if strings.Contains(strings.Join(rv.Warnings, "\n"), "no local user") {
		t.Errorf("a change set without a change of the users: %v", rv.Warnings)
	}
}

// TestLocalCredentialsSessions (S-135, SR-2026-12-05): the change to refused, and a new IdP account under refused, end
// the sessions of the users of an IdP with local credentials (a session of a login with a password); not the
// sessions of the author (its approvals of this change set need them).
func TestLocalCredentialsSessions(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp", "recovery")))
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	bob, carol := newID(t, ids.User, n.f.now), newID(t, ids.User, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}},
		&raftv1.CreateUser{Id: bob, Login: "bob", DisplayName: "Bob"}, &raftv1.CreateUser{Id: carol, Login: "carol", DisplayName: "Carol"},
		&raftv1.SetUserIdp{UserId: n.owner.user, IdpId: idp, IdpKey: "sub-owner"},
		&raftv1.SetUserIdp{UserId: bob, IdpId: idp, IdpKey: "sub-bob"})))
	// bob and carol have a password (a login with it gave them a session).
	for _, u := range []string{bob, carol} {
		if _, err := n.db.Exec(`INSERT INTO credentials VALUES (?, ?, 'password', x'00', 1, NULL, 0)`,
			newID(t, ids.Credential, n.f.now), u); err != nil {
			t.Fatal(err)
		}
	}
	after := func(u string) int64 {
		var ms int64
		if err := n.db.QueryRow(`SELECT sessions_after_ms FROM users WHERE id = ?`, u).Scan(&ms); err != nil {
			t.Fatal(err)
		}
		return ms
	}
	mustApply(t, n.apply(change(&raftv1.SetOidcLocalCredentials{Mode: LocalCredentialsRefused})))
	if after(bob) == 0 || after(n.owner.user) != 0 {
		t.Errorf("the change to refused: bob %d (want > 0), the author %d (want 0)", after(bob), after(n.owner.user))
	}
	mustApply(t, n.apply(change(&raftv1.SetUserIdp{UserId: carol, IdpId: idp, IdpKey: "sub-carol"})))
	if after(carol) == 0 {
		t.Error("a new IdP account under refused: the sessions of carol stay valid")
	}
}
