package fsm

import (
	"bytes"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestEdgeAttachment (release 0.22, plan 32 §4.4): the URLs, the pin, the undo, the risk high.
func TestEdgeAttachment(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	refused := func(o ...any) []byte {
		return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true, effects: make([]byte, 32)})
	}
	for _, c := range []struct {
		op   *raftv1.SetEdgeAttachment
		want string
	}{
		{&raftv1.SetEdgeAttachment{PublicUrl: "http://join.example.org/n/prod"}, "public URL"},
		{&raftv1.SetEdgeAttachment{PublicUrl: "https://join.example.org/prod"}, "public URL"},
		{&raftv1.SetEdgeAttachment{PublicUrl: "https://join.example.org/n/prod", RelayUrl: "https://relay/x"}, "relay URL"},
		{&raftv1.SetEdgeAttachment{PublicUrl: "https://join.example.org/n/prod", Spki: []byte{1}}, "32 bytes"},
		{&raftv1.SetEdgeAttachment{PublicUrl: "https://join.example.org/n/prod", Remove: true}, "does not exist"},
	} {
		wantReject(t, n.apply(refused(c.op)), c.want)
	}
	op := &raftv1.SetEdgeAttachment{PublicUrl: "https://join.example.org/apps/n/prod", RelayUrl: "https://10.0.0.5:8443"}
	if r := (&changeSet{}).operationsRisk(ops(op)); r != RiskHigh {
		t.Errorf("risk %v", r)
	}
	mustApply(t, n.apply(change(op)))
	if u := n.lastUndo(); len(u) != 1 || !u[0].GetSetEdgeAttachment().GetRemove() {
		t.Errorf("the undo: %v", u)
	}
	mustApply(t, n.apply(change(&raftv1.SetEdgeAttachment{PublicUrl: op.PublicUrl, Remove: true})))
	if c := count(t, n.db, "edge_attachments"); c != 0 {
		t.Errorf("%d attachments", c)
	}
}

// TestWebCodeAndLogout (release 0.22, plan 32 §12.3): a code of the flow web one time for each state; a logout token
// one time; the sessions end; with the logout effect devices, the user lapses.
func TestWebCodeAndLogout(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "session",
		Clients: []*raftv1.IdpClient{{Kind: "web", ClientId: "mg", Auth: "none"}}})))
	code := func(h byte) []byte {
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_WEB_CODE,
			&raftv1.RecordWebCode{StateHash: bytes.Repeat([]byte{h}, 32), IdpId: idp, SealedCode: []byte("c"), TimeMs: n.now})
	}
	begin := func(h byte) []byte {
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_WEB_CODE,
			&raftv1.RecordWebCode{StateHash: bytes.Repeat([]byte{h}, 32), IdpId: idp, Begin: true, TimeMs: n.now})
	}
	// S-11: a code only for a begun state.
	wantReject(t, n.apply(code(1)), "no web login began")
	mustApply(t, n.apply(begin(1)))
	wantReject(t, n.apply(begin(1)), "begun already")
	mustApply(t, n.apply(code(1)))
	wantReject(t, n.apply(code(1)), "has a code already")
	// The limit of the open web logins.
	for i := 1; i < MaxWebCodes; i++ { // one row is there
		h := make([]byte, 32)
		h[0], h[1], h[31] = byte(i>>8), byte(i), 0xee
		if _, err := n.db.Exec(`INSERT INTO oidc_web_codes VALUES (?, ?, X'', ?)`, h, idp, n.now+60_000); err != nil {
			t.Fatal(err)
		}
	}
	wantReject(t, n.apply(begin(3)), "the limit")
	user := newID(t, ids.User, n.f.now)
	mustApply(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "laptop", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login = idp, "sub-a", user, true, "anna"
		o.Proof = &raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "web", TimeMs: n.now}
	}))))
	logout := func(jti string) []byte {
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_LOGOUT,
			&raftv1.RecordLogout{IdpId: idp, Jti: jti, ExpiresMs: n.now + 60_000, UserIds: []string{user}, TimeMs: n.now})
	}
	mustApply(t, n.apply(logout("j1")))
	wantReject(t, n.apply(logout("j1")), "used already")
	var after int64
	var state string
	if err := n.db.QueryRow(`SELECT u.sessions_after_ms, d.state FROM users u JOIN devices d ON d.owner_user_id = u.id
		WHERE u.id = ?`, user).Scan(&after, &state); err != nil || after != n.now || state != "lapsed" {
		t.Errorf("after the logout (coupling session: devices): %d %s %v", after, state, err)
	}
}
