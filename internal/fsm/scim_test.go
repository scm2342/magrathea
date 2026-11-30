package fsm

import (
	"bytes"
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
