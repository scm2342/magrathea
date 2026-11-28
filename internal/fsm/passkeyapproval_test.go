package fsm

import (
	"crypto/sha256"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/passkeytest"
	"google.golang.org/protobuf/proto"
)

// assertWith returns an approval hook that adds a passkey assertion of key over the approval (the challenge: the
// SHA-256 of the approval without the assertion); edit changes the challenge, the origin or the RP ID.
func assertWith(t *testing.T, key *passkeytest.Key, rpID, origin string, edit func([]byte) []byte) func(*raftv1.Approval) {
	return func(a *raftv1.Approval) {
		a.WebauthnAssertion = nil
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		ch := sha256.Sum256(body)
		challenge := ch[:]
		if edit != nil {
			challenge = edit(challenge)
		}
		auth, cd, sig, err := key.Assert(rpID, challenge, origin)
		if err != nil {
			t.Fatal(err)
		}
		a.WebauthnAssertion, _ = proto.Marshal(&raftv1.PasskeyAssertion{CredentialId: key.ID, AuthenticatorData: auth,
			ClientDataJson: cd, Signature: sig})
	}
}

// TestPasskeyAssertionInApproval (F21 of the security review of 0.11.0, question 150): a session is signed by a
// node, thus a compromised node can make a step-up for any user. With the gate and the policy webauthn, a critical
// approval contains a passkey assertion over the approval; the state machine checks it with the public key of the
// passkey in the state. The policy webauthn-high also includes the risk class high.
func TestPasskeyAssertionInApproval(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob") // before the first change set of version 2 (addUser makes version 1)
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp", "recovery")))
	key, err := passkeytest.New()
	if err != nil {
		t.Fatal(err)
	}
	plain := func(k *passkeytest.Key) func(*raftv1.CredentialChange) {
		return func(c *raftv1.CredentialChange) {
			c.Records[0].PasskeyCredentialId, c.Records[0].PasskeyPublicKey = k.ID, k.COSE()
		}
	}
	change := func(o any, edit func(*raftv1.Approval)) []byte {
		return n.changeSetV2(n.owner, ops(o), v2{stepUp: true, editAppr: edit})
	}
	mustApply(t, n.apply(change(&raftv1.SetAuthMethods{Methods: []string{"password", "totp", "recovery", "webauthn"}}, nil)))
	// With the gate, a new passkey has its public key in plain text.
	wantReject(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) {
		c.Records[0].PasskeyCredentialId, c.Records[0].PasskeyPublicKey = nil, nil
	}, "webauthn")), "public key")
	mustApply(t, n.apply(n.credential(n.session(nil, nil), plain(key), "webauthn")))
	mustApply(t, n.apply(change(&raftv1.SetStepUpCritical{Policy: StepUpWebAuthn}, nil)))

	// A critical change: without an assertion, with a wrong challenge, origin or RP ID, or another key: refused.
	back := &raftv1.SetStepUpCritical{Policy: StepUpAny}
	wantReject(t, n.apply(change(back, nil)), "passkey")
	wrong := func(c []byte) []byte { return append([]byte{c[0] ^ 1}, c[1:]...) } // always another challenge
	wantReject(t, n.apply(change(back, assertWith(t, key, "localhost", "http://localhost:4000", wrong))), "passkey")
	wantReject(t, n.apply(change(back, assertWith(t, key, "localhost", "https://evil.example", nil))), "passkey")
	wantReject(t, n.apply(change(back, assertWith(t, key, "evil.example", "http://localhost:4000", nil))), "passkey")
	other, _ := passkeytest.New()
	other.ID = key.ID // the ID of the registered passkey, another private key
	wantReject(t, n.apply(change(back, assertWith(t, other, "localhost", "http://localhost:4000", nil))), "passkey")
	noUV := *key
	noUV.UV = false
	wantReject(t, n.apply(change(back, assertWith(t, &noUV, "localhost", "http://localhost:4000", nil))), "passkey")
	// The valid assertion.
	mustApply(t, n.apply(change(&raftv1.SetStepUpCritical{Policy: StepUpWebAuthnHigh},
		assertWith(t, key, "localhost", "http://localhost:4000", nil))))

	// webauthn-high: also a high change needs it (the disable of a user is high).
	disable := &raftv1.SetUserState{UserId: bob.user, State: "disabled"}
	wantReject(t, n.apply(change(disable, nil)), "passkey")
	// The assertion is also the step-up of the approval: a session without a valid step-up is enough.
	oldStepUp := func(s *signv1.Session) { s.StepUpUntilMs = n.now - 1 }
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(disable), v2{stepUp: true, editSession: oldStepUp})), "step-up")
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(disable), v2{stepUp: true, editSession: oldStepUp,
		editAppr: assertWith(t, key, "localhost", "http://localhost:4000", nil)})))
}
