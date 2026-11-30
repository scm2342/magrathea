package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestIdp (release 0.21, plan 32 §11.1): an IdP with its clients (the checks of the issuer, the claims, the
// clients and the secrets), the link of a user to an account of the IdP (unique, the role owner for a user with a
// role), the removal only without users, the undo, the risk critical, the removal of a user frees the account.
func TestIdp(t *testing.T) {
	n := newAdminNet(t)
	alice := n.addUser("carol")
	bob := n.addUser("dave")
	admin := n.addUser("root2", "admin")
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	refused := func(o ...any) []byte {
		return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true, effects: make([]byte, 32)})
	}
	id := newID(t, ids.Idp, n.f.now)
	idp := func(edit func(*raftv1.PutIdp)) *raftv1.PutIdp {
		p := &raftv1.PutIdp{Id: id, Name: "corp", Issuer: "https://idp.example.com/realms/corp", KeyClaim: "sub",
			LoginClaim: "preferred_username", Coupling: "account",
			Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg-native", Auth: "none"}}}
		if edit != nil {
			edit(p)
		}
		return p
	}
	for _, c := range []struct {
		edit func(*raftv1.PutIdp)
		want string
	}{
		{func(p *raftv1.PutIdp) { p.Issuer = "http://idp.example.com" }, "insecure_http"},
		{func(p *raftv1.PutIdp) { p.Issuer = "https://idp.example.com/?a=b" }, "without a query"},
		{func(p *raftv1.PutIdp) { p.Issuer = "ftp://idp.example.com" }, "https"},
		{func(p *raftv1.PutIdp) { p.Name = "Corp" }, "DNS label"},
		{func(p *raftv1.PutIdp) { p.Name = "any" }, "any"},
		{func(p *raftv1.PutIdp) { p.KeyClaim = "" }, "key claim"},
		{func(p *raftv1.PutIdp) { p.Coupling = "loose" }, "coupling"},
		{func(p *raftv1.PutIdp) { p.Clients = nil }, "at least one client"},
		{func(p *raftv1.PutIdp) { p.Clients = append(p.Clients, p.Clients[0]) }, "two clients"},
		{func(p *raftv1.PutIdp) { p.Clients[0].Kind = "mobile" }, "client kind"},
		{func(p *raftv1.PutIdp) { p.Clients[0].SealedSecret = []byte("x") }, "has no secret"},
		{func(p *raftv1.PutIdp) { p.Clients[0].Auth = "secret" }, "sealed secret"},
		{func(p *raftv1.PutIdp) { p.Clients[0].ClientId = "a\nb" }, "control characters"},
		{func(p *raftv1.PutIdp) { p.Id = "idp_x" }, "IdP ID"},
		{func(p *raftv1.PutIdp) { p.Settings = &raftv1.IdpSettings{RefreshIntervalMs: 60_000} }, "refresh interval"},
		{func(p *raftv1.PutIdp) { p.Settings = &raftv1.IdpSettings{BrowserMaxAgeMs: -2} }, "browser max age"},
		{func(p *raftv1.PutIdp) { p.Settings = &raftv1.IdpSettings{LogoutEffect: "all"} }, "logout effect"},
	} {
		wantReject(t, n.apply(refused(idp(c.edit))), c.want)
	}
	if r := (&changeSet{}).operationsRisk(ops(idp(nil))); r != RiskCritical {
		t.Errorf("risk %v", r)
	}
	mustApply(t, n.apply(change(idp(func(p *raftv1.PutIdp) {
		p.Issuer, p.InsecureHttp = "http://idp.test:8080/realms/corp", true
	}))))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetRemoveIdp().GetId() != id {
		t.Errorf("the undo of a new IdP: %v", u)
	}
	mustApply(t, n.apply(change(idp(func(p *raftv1.PutIdp) {
		p.Clients = append(p.Clients, &raftv1.IdpClient{Kind: "device", ClientId: "mg-device", Auth: "secret",
			SealedSecret: []byte("sealed")})
	}))))
	if u := n.lastUndo(); len(u) != 1 || !u[0].GetPutIdp().GetInsecureHttp() || len(u[0].GetPutIdp().GetClients()) != 1 {
		t.Errorf("the undo of a changed IdP: %v", u)
	}
	if c := count(t, n.db, "idp_clients"); c != 2 {
		t.Errorf("%d clients", c)
	}
	// The defaults of the settings (plan 32 §2.9); the coupling session sets the logout effect devices.
	if st, err := LoadIdpSettings(ctx, n.db, id); err != nil || st.GetRefreshIntervalMs() != 3600_000 ||
		st.GetBrowserMaxAgeMs() != 30*24*3600_000 || st.GetLogoutEffect() != "sessions" || st.GetMaxIdpGroups() != 16 {
		t.Errorf("the defaults: %v %v", st, err)
	}
	mustApply(t, n.apply(change(idp(func(p *raftv1.PutIdp) {
		p.Issuer, p.InsecureHttp, p.Coupling = "http://idp.test:8080/realms/corp", true, "session"
		p.Clients = append(p.Clients, &raftv1.IdpClient{Kind: "device", ClientId: "mg-device", Auth: "secret",
			SealedSecret: []byte("sealed")})
		p.Settings = &raftv1.IdpSettings{BrowserMaxAgeMs: -1, UnreachableGraceMs: -1}
	}))))
	if st, _ := LoadIdpSettings(ctx, n.db, id); st.GetLogoutEffect() != "devices" || st.GetBrowserMaxAgeMs() != -1 {
		t.Errorf("the settings: %v", st)
	}
	if u := n.lastUndo(); u[0].GetPutIdp().GetSettings().GetLogoutEffect() != "sessions" {
		t.Errorf("the undo has the old settings: %v", u)
	}
	other := newID(t, ids.Idp, n.f.now)
	wantReject(t, n.apply(refused(idp(func(p *raftv1.PutIdp) { p.Id = other }))), "has the name or the issuer")

	// The link of a user.
	link := func(user string, key string) *raftv1.SetUserIdp {
		return &raftv1.SetUserIdp{UserId: user, IdpId: id, IdpKey: key}
	}
	mustApply(t, n.apply(change(link(alice.user, "sub-alice"))))
	wantReject(t, n.apply(refused(link(bob.user, "sub-alice"))), "belongs to the user carol")
	wantReject(t, n.apply(refused(link(bob.user, ""))), "the key is empty")
	wantReject(t, n.apply(refused(&raftv1.SetUserIdp{UserId: bob.user, IdpId: other, IdpKey: "x"})), "does not exist")
	// An admin links a user without a role, not a user with a role.
	wantReject(t, n.apply(n.changeSetV2(admin, ops(link(n.owner.user, "sub-owner")), v2{stepUp: true,
		effects: make([]byte, 32)})), "needs one of the roles [owner]")
	mustApply(t, n.apply(n.changeSetV2(admin, ops(link(bob.user, "sub-bob")), v2{stepUp: true})))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetUserIdp().GetIdpId() != "" {
		t.Errorf("the undo of a link: %v", u)
	}

	// The identity rules: the lines and the names; the CEL expressions are not checked here.
	g := n.group("developers")
	mustApply(t, n.apply(change(g)))
	wantReject(t, n.apply(refused(&raftv1.SetIdentityRules{Text: "enroll other mode auto\n"})), "no IdP other")
	wantReject(t, n.apply(refused(&raftv1.SetIdentityRules{Text: "grant corp give group:ops\n"})), "no group ops")
	wantReject(t, n.apply(refused(&raftv1.SetIdentityRules{Text: "enroll corp mode auto profile x\n"})), "not in this release")
	wantReject(t, n.apply(refused(&raftv1.SetIdentityRules{Text: "allow corp\n"})), "unknown rule")
	rulesText := "keep corp groups: list(string)\ngrant corp if '\"eng\" in claims.groups' give group:developers\n" +
		"enroll corp mode approval\n"
	if r := (&changeSet{}).operationsRisk(ops(&raftv1.SetIdentityRules{Text: rulesText})); r != RiskCritical {
		t.Errorf("risk of the rules %v", r)
	}
	mustApply(t, n.apply(change(&raftv1.SetIdentityRules{Text: rulesText})))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetIdentityRules() == nil || u[0].GetSetIdentityRules().GetText() != "" {
		t.Errorf("the undo of the rules: %v", u)
	}
	if text, err := IdentityRules(ctx, n.db, n.f.payload.GetNetworkId()); err != nil || text != rulesText {
		t.Errorf("the rules: %q %v", text, err)
	}

	// The issuer and the removal of an IdP with users.
	wantReject(t, n.apply(refused(idp(func(p *raftv1.PutIdp) { p.Issuer = "https://other.example.com" }))), "does not change")
	wantReject(t, n.apply(refused(&raftv1.RemoveIdp{Id: id})), "has users")
	mustApply(t, n.apply(change(&raftv1.RemoveUser{UserId: bob.user})))
	var linked int
	if err := n.db.QueryRow(`SELECT count(*) FROM users WHERE idp_id IS NOT NULL`).Scan(&linked); err != nil || linked != 1 {
		t.Errorf("after the removal of bob: %d linked users (%v)", linked, err)
	}
	mustApply(t, n.apply(change(&raftv1.SetUserIdp{UserId: alice.user})))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetUserIdp().GetIdpKey() != "sub-alice" {
		t.Errorf("the undo of an unlink: %v", u)
	}
	wantReject(t, n.apply(refused(&raftv1.RemoveIdp{Id: id})), "the identity rules name the IdP corp")
	mustApply(t, n.apply(change(&raftv1.SetIdentityRules{})))
	mustApply(t, n.apply(change(&raftv1.RemoveIdp{Id: id})))
	if u := n.lastUndo(); len(u) != 1 || len(u[0].GetPutIdp().GetClients()) != 2 ||
		string(u[0].GetPutIdp().GetClients()[1].GetSealedSecret()) != "sealed" {
		t.Errorf("the undo of a removal: %v", u)
	}
	if c := count(t, n.db, "idps") + count(t, n.db, "idp_clients"); c != 0 {
		t.Errorf("%d rows stay", c)
	}
}
