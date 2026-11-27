package fsm

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// withProof adds the EnrollBody of the enrollment and its signature with the key from the token value.
func proofOf(t testing.TB, token string, edit func(*apiv1.EnrollBody)) func(*raftv1.EnrollDevice) {
	return func(p *raftv1.EnrollDevice) {
		b := &apiv1.EnrollBody{Version: 1, TokenHash: p.GetTokenHash(), DeviceName: p.GetName(),
			NebulaPubkey: p.GetNebulaPubkey(), SigningPubkey: p.GetSigningPubkey(), TimeMs: p.GetTimeMs()}
		if edit != nil {
			edit(b)
		}
		raw, err := proto.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		s, err := sign.Sign(sign.PurposeEnrollToken, raw, joindesc.TokenProofKey(token))
		if err != nil {
			t.Fatal(err)
		}
		p.EnrollBody, p.TokenProof = raw, s.GetSignatures()
	}
}

// TestTokenProof (F21 of the security review of 0.11.0): a node knows the hash of each open token (the state). With
// the feature gate, a token has the public key from its value, and an enrollment needs a signature of it over the
// keys of the device: a node without the value can not enroll its own key. A token without the key (an older one)
// still enrolls until it expires.
func TestTokenProof(t *testing.T) {
	n := newAdminNet(t)
	tok := func(value string, proof bool) *raftv1.CreateToken {
		c := n.token(value, "user", n.owner.user, "auto", 5)
		c.ProofPubkey = nil
		if proof {
			c.ProofPubkey = joindesc.TokenProofKey(value).Public().Key
		}
		return c
	}
	// Without the gate: a token with a proof key is refused (an older node refuses the unknown field too).
	early := ops(tok("t-early", true))
	wantReject(t, n.apply(n.changeSetV2(n.owner, early, v2{stepUp: true, effects: make([]byte, 32)})), "newer Magrathea")
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(tok("t-old", false)), v2{stepUp: true})))

	n.enableAll()
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(tok("t-new", true)), v2{stepUp: true})))
	bad := *tok("t-bad", true)
	bad.ProofPubkey = []byte{1, 2, 3}
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(&bad), v2{stepUp: true, effects: make([]byte, 32)})), "proof key")
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(tok("t-none", false)), v2{stepUp: true, effects: make([]byte, 32)})),
		"proof key")

	wantReject(t, n.apply(n.enroll("t-new", "a", func(p *raftv1.EnrollDevice) { p.EnrollBody = []byte{} })), "proof")
	wantReject(t, n.apply(n.enroll("t-new", "b", proofOf(t, "t-wrong", nil))), "proof")
	wantReject(t, n.apply(n.enroll("t-new", "c", proofOf(t, "t-new", func(b *apiv1.EnrollBody) {
		b.SigningPubkey = randKey(t) // the proof is for other keys
	}))), "proof")
	mustApply(t, n.apply(n.enroll("t-new", "d", proofOf(t, "t-new", nil))))
	// An older token: no proof necessary.
	mustApply(t, n.apply(n.enroll("t-old", "e", nil)))
}
