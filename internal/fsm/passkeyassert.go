package fsm

// The passkey in an approval (release 0.14, F21 of the security review, question 150): a session is signed by a
// node, thus a compromised node can make a step-up for any user. Under the policy webauthn (webauthn-high), the
// approval itself contains a WebAuthn assertion over the approval, and the state machine checks it with the public
// key of the passkey in the state (table passkey_keys).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// StepUpWebAuthnHigh: a passkey for the risk classes high and critical (question 150).
const StepUpWebAuthnHigh = "webauthn-high"

// passkeyRPID is the RP ID of the passkeys of the local GUI (plans/13).
const passkeyRPID = "localhost"

// passkeyOrigin: the local GUI (http://localhost with a port).
var passkeyOrigin = regexp.MustCompile(`^http://localhost(:[0-9]{1,5})?$`)

// passkeyPolicy reports whether the policy needs a passkey for the risk class.
func passkeyPolicy(policy string, risk Risk) bool {
	return (policy == StepUpWebAuthn && risk >= RiskCritical) || (policy == StepUpWebAuthnHigh && risk >= RiskHigh)
}

// needsPasskeys reports whether the policy needs passkeys at all (the rules of the removal and of the method).
func needsPasskeys(policy string) bool {
	return policy == StepUpWebAuthn || policy == StepUpWebAuthnHigh
}

// ApprovalChallenge is the WebAuthn challenge of an approval: the SHA-256 of its deterministic encoding without the
// assertion. The clients use it too.
func ApprovalChallenge(a *raftv1.Approval) ([]byte, error) {
	c := proto.Clone(a).(*raftv1.Approval)
	c.WebauthnAssertion = nil
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

// checkPasskeyAssertion checks the assertion of an approval.
func checkPasskeyAssertion(ctx context.Context, a *apply, ap approval) error {
	const need = "a passkey in the approval (the approval requirements of the network, magrathea admin approvals show): " +
		"approve it in the web GUI (magrathea gui)"
	raw := ap.body.GetWebauthnAssertion()
	if len(raw) == 0 {
		return reject("%s", need)
	}
	pa := &raftv1.PasskeyAssertion{}
	if err := proto.Unmarshal(raw, pa); err != nil {
		return reject("passkey assertion: malformed")
	}
	var key []byte
	err := a.tx.QueryRowContext(ctx, `SELECT public_key FROM passkey_keys WHERE user_id = ? AND credential_id = ?`,
		ap.user, pa.GetCredentialId()).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("passkey assertion: no passkey of the user with this ID and a public key in the state " +
			"(a passkey of an older release: register it again)")
	}
	if err != nil {
		return err
	}
	challenge, err := ApprovalChallenge(ap.body)
	if err != nil {
		return err
	}
	var cd struct {
		Type, Challenge, Origin string
	}
	if json.Unmarshal(pa.GetClientDataJson(), &cd) != nil {
		return reject("passkey assertion: malformed client data")
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	switch {
	case cd.Type != "webauthn.get":
		return reject("passkey assertion: type %q", cd.Type)
	case err != nil || !bytes.Equal(got, challenge):
		return reject("passkey assertion: the challenge is not this approval")
	case !passkeyOrigin.MatchString(cd.Origin):
		return reject("passkey assertion: origin %q (the local GUI: http://localhost)", cd.Origin)
	}
	auth := pa.GetAuthenticatorData()
	rp := sha256.Sum256([]byte(passkeyRPID))
	switch {
	case len(auth) < 37 || !bytes.Equal(auth[:32], rp[:]):
		return reject("passkey assertion: the RP ID is not %s", passkeyRPID)
	case auth[32]&0x01 == 0 || auth[32]&0x04 == 0:
		return reject("passkey assertion: needs the user present and verified")
	}
	pub, err := webauthncose.ParsePublicKey(key)
	if err != nil {
		return reject("passkey assertion: the public key in the state: %v", err)
	}
	cdh := sha256.Sum256(pa.GetClientDataJson())
	ok, err := webauthncose.VerifySignature(pub, append(append([]byte{}, auth...), cdh[:]...), pa.GetSignature())
	if err != nil || !ok {
		return reject("passkey assertion: the signature is not valid")
	}
	return nil
}
