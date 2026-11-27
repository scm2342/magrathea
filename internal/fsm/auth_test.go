package fsm

import (
	"github.com/scm2342/magrathea/internal/passkeytest"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// session makes a session token of the fixture node for the owner device. edit changes it before the signature.
func (n *adminNet) session(edit func(*signv1.Session), by sign.Signer) *signv1.Signed {
	t := n.t
	t.Helper()
	s := &signv1.Session{Version: 1, SessionId: newID(t, ids.Session, n.f.now), UserId: n.owner.user, DeviceId: n.owner.device,
		IssuerNodeId: n.f.manifest.GetNodes()[0].GetId(), IssuedMs: n.now, ExpiresMs: n.now + 12*3600_000,
		Auth: []string{"password", "totp"}, StepUpUntilMs: n.now + 600_000}
	if edit != nil {
		edit(s)
	}
	if by == nil {
		by = n.f.node
	}
	signed, err := sign.SignMessage(sign.PurposeSession, s, by)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// credential returns a SetOwnCredential entry of the owner with records of the types.
func (n *adminNet) credential(session *signv1.Signed, edit func(*raftv1.CredentialChange), types ...string) []byte {
	t := n.t
	t.Helper()
	c := &raftv1.CredentialChange{Version: 1, UserId: n.owner.user, DeviceId: n.owner.device, Session: session, CreatedMs: n.now}
	for _, ty := range types {
		r := &raftv1.CredentialRecord{Id: newID(t, ids.Credential, n.f.now), Type: ty, Data: []byte("sealed " + ty)}
		if ty == "webauthn" { // a passkey has its public key in plain text (F21); the edit can remove it
			k, err := passkeytest.New()
			if err != nil {
				t.Fatal(err)
			}
			r.PasskeyCredentialId, r.PasskeyPublicKey = k.ID, k.COSE()
		}
		c.Records = append(c.Records, r)
	}
	if edit != nil {
		edit(c)
	}
	signed, err := sign.SignMessage(sign.PurposeCredential, c, n.owner.key)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := proto.Marshal(&raftv1.SetOwnCredential{Change: signed, TimeMs: n.now})
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_SET_OWN_CREDENTIAL,
		Payload: payload, Signer: n.owner.user})
	return data
}

func (n *adminNet) userState() string {
	var s string
	if err := n.db.QueryRow(`SELECT state FROM users WHERE id = ?`, n.owner.user).Scan(&s); err != nil {
		n.t.Fatal(err)
	}
	return s
}

func TestSetOwnCredentialFirstSetup(t *testing.T) {
	n := newAdminNet(t)
	wantReject(t, n.apply(n.credential(nil, nil, "password")), "need a password and TOTP")
	stranger, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(n.credential(nil, func(c *raftv1.CredentialChange) { c.DeviceId = "dev_x" }, "password", "totp")), "not an active device")
	wantReject(t, n.apply(n.credential(nil, func(c *raftv1.CredentialChange) { c.CreatedMs -= 6 * 60_000 }, "password", "totp")), "not fresh")
	wantReject(t, n.apply(n.credential(nil, func(c *raftv1.CredentialChange) { c.Records[0].Type = "pin" }, "password", "totp")), "unknown")
	other := n.credential(nil, nil, "password", "totp")
	env := &raftv1.Envelope{}
	_ = proto.Unmarshal(other, env)
	p := &raftv1.SetOwnCredential{}
	_ = proto.Unmarshal(env.Payload, p)
	p.Change, _ = sign.Sign(sign.PurposeCredential, p.Change.Body, stranger)
	env.Payload, _ = proto.Marshal(p)
	bad, _ := proto.Marshal(env)
	wantReject(t, n.apply(bad), "signature")

	if n.userState() != "invited" {
		t.Fatal("owner not invited")
	}
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp", "recovery")))
	if n.userState() != "active" || count(t, n.db, "credentials") != 3 {
		t.Errorf("state %s, %d credentials", n.userState(), count(t, n.db, "credentials"))
	}
}

func TestSetOwnCredentialNeedsStepUp(t *testing.T) {
	n := newAdminNet(t)
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp")))
	wantReject(t, n.apply(n.credential(nil, nil, "password")), "session with a step-up is necessary")
	stranger, _, _ := sign.GenerateEd25519()
	cases := map[string]struct {
		edit func(*signv1.Session)
		by   sign.Signer
		want string
	}{
		"expired":            {func(s *signv1.Session) { s.ExpiresMs = n.now }, nil, "expired"},
		"step-up expired":    {func(s *signv1.Session) { s.StepUpUntilMs = n.now - 1 }, nil, "step-up"},
		"other device":       {func(s *signv1.Session) { s.DeviceId = "dev_x" }, nil, "another user or device"},
		"unknown node":       {func(s *signv1.Session) { s.IssuerNodeId = "nod_x" }, nil, "unknown node"},
		"signed by stranger": {nil, stranger, "session signature"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			wantReject(t, n.apply(n.credential(n.session(c.edit, c.by), nil, "password")), c.want)
		})
	}
	mustApply(t, n.apply(n.credential(n.session(nil, nil), nil, "password")))
	if count(t, n.db, "credentials") != 2 {
		t.Errorf("%d credentials after the replacement of the password", count(t, n.db, "credentials"))
	}
}

func TestRevokeSession(t *testing.T) {
	n := newAdminNet(t)
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp")))
	sess := n.session(nil, nil)
	body := &signv1.Session{}
	_ = proto.Unmarshal(sess.Body, body)
	logout := func(by sign.Signer) []byte {
		r, _ := sign.SignMessage(sign.PurposeLogout, &raftv1.SessionRevocation{Version: 1, SessionId: body.SessionId,
			UserId: n.owner.user, DeviceId: n.owner.device, ExpiresMs: body.ExpiresMs}, by)
		payload, _ := proto.Marshal(&raftv1.RevokeSession{Revocation: r, TimeMs: n.now})
		data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_REVOKE_SESSION,
			Payload: payload, Signer: n.owner.user})
		return data
	}
	stranger, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(logout(stranger)), "signature")
	mustApply(t, n.apply(logout(n.owner.key)))
	mustApply(t, n.apply(logout(n.owner.key))) // twice: no error
	wantReject(t, n.apply(n.credential(sess, nil, "password")), "revoked")
}

func TestRecordTOTPSteps(t *testing.T) {
	n := newAdminNet(t)
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp", "recovery")))
	var totp, rec string
	_ = n.db.QueryRow(`SELECT id FROM credentials WHERE type = 'totp'`).Scan(&totp)
	_ = n.db.QueryRow(`SELECT id FROM credentials WHERE type = 'recovery'`).Scan(&rec)
	record := func(by sign.Signer, steps ...*raftv1.TotpStep) []byte {
		s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RecordTOTPSteps{Steps: steps}, by)
		data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_RECORD_TOTP_STEPS,
			Payload: s.Body, Signer: n.f.manifest.GetNodes()[0].GetId(), Signatures: s.Signatures})
		return data
	}
	wantReject(t, n.apply(record(n.owner.key, &raftv1.TotpStep{CredentialId: totp, Step: 5})), "signature")
	mustApply(t, n.apply(record(n.f.node, &raftv1.TotpStep{CredentialId: totp, Step: 7},
		&raftv1.TotpStep{CredentialId: rec, UsedRecoveryCode: 3})))
	mustApply(t, n.apply(record(n.f.node, &raftv1.TotpStep{CredentialId: totp, Step: 5}, // older step: no change
		&raftv1.TotpStep{CredentialId: rec, UsedRecoveryCode: 1}, &raftv1.TotpStep{CredentialId: "crd_gone", Step: 9})))
	var step, used int64
	_ = n.db.QueryRow(`SELECT last_totp_step FROM credentials WHERE id = ?`, totp).Scan(&step)
	_ = n.db.QueryRow(`SELECT used_recovery_codes FROM credentials WHERE id = ?`, rec).Scan(&used)
	if step != 7 || used != 0b101 {
		t.Errorf("step %d, used %b", step, used)
	}
	wantReject(t, n.apply(record(n.f.node, &raftv1.TotpStep{CredentialId: rec, UsedRecoveryCode: 11})), "recovery code index")
}

func TestPasskeyRecords(t *testing.T) {
	n := newAdminNet(t)
	first := newAdminNet(t) // the first credentials can not remove anything
	first.enableAll()
	wantReject(t, first.apply(first.credential(nil, func(c *raftv1.CredentialChange) { c.RemoveIds = []string{"crd_x"} },
		"password", "totp")), "need a password and TOTP")
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp")))
	sess := n.session(nil, nil)
	// Not all nodes know passkeys yet (the feature gate), then the network does not permit them (auth.methods of an
	// InitNetwork of an older release: password, totp, recovery).
	wantReject(t, n.apply(n.credential(sess, nil, "webauthn")), "release 0.12 on all server nodes")
	n.enableAll()
	wantReject(t, n.apply(n.credential(sess, nil, "webauthn")), "passkeys are off")
	if _, err := n.db.Exec(`INSERT INTO network_auth_methods SELECT id, 'webauthn' FROM networks`); err != nil {
		t.Fatal(err)
	}

	// Passkeys are added, not replaced; at most 10.
	for i := 0; i < maxPasskeys; i++ {
		mustApply(t, n.apply(n.credential(sess, nil, "webauthn")))
	}
	wantReject(t, n.apply(n.credential(sess, nil, "webauthn")), "at most 10 passkeys")
	var pw, pk string
	if err := n.db.QueryRow(`SELECT (SELECT id FROM credentials WHERE type = 'password'),
		(SELECT id FROM credentials WHERE type = 'webauthn' LIMIT 1)`).Scan(&pw, &pk); err != nil {
		t.Fatal(err)
	}

	// Only passkeys can be removed (the password and TOTP stay as the fallback, question 140).
	remove := func(id string) func(*raftv1.CredentialChange) {
		return func(c *raftv1.CredentialChange) { c.RemoveIds = []string{id} }
	}
	wantReject(t, n.apply(n.credential(sess, remove(pw))), "no passkey")
	wantReject(t, n.apply(n.credential(nil, remove(pk))), "session with a step-up is necessary")
	wantReject(t, n.apply(n.credential(n.session(func(s *signv1.Session) { s.StepUpUntilMs = n.now - 1 }, nil), remove(pk))), "step-up")
	mustApply(t, n.apply(n.credential(sess, remove(pk))))
	// The same change again is a replay (F20); a new change for the removed passkey is refused.
	wantReject(t, n.apply(n.credential(sess, remove(pk))), "applied before")
	wantReject(t, n.apply(n.credential(sess, func(c *raftv1.CredentialChange) {
		c.RemoveIds, c.CreatedMs = []string{pk}, c.GetCreatedMs()+1
	})), "no passkey")
	var left int
	if err := n.db.QueryRow(`SELECT count(*) FROM credentials WHERE type = 'webauthn'`).Scan(&left); err != nil || left != maxPasskeys-1 {
		t.Fatalf("%d passkeys left (%v)", left, err)
	}
	if count(t, n.db, "credentials") != 2+maxPasskeys-1 {
		t.Fatalf("%d credentials", count(t, n.db, "credentials"))
	}
}
