package fsm

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Limits of credential changes.
const (
	maxCredentialRecords = 3
	maxCredentialData    = 4096
	credentialFreshMs    = 5 * 60 * 1000 // a credential change must be signed within ±5 minutes of time_ms
)

var credentialTypes = map[string]bool{"password": true, "totp": true, "recovery": true, "webauthn": true}

// maxPasskeys is the number of webauthn records of a user (plans/29).
const maxPasskeys = 10

// userDeviceKey returns the signing key of an active device of the user.
func userDeviceKey(ctx context.Context, a *apply, networkID, userID, deviceID string) (sign.PublicKey, error) {
	var key []byte
	var userState string
	err := a.tx.QueryRowContext(ctx, `SELECT d.signing_pubkey, u.state FROM devices d JOIN users u ON u.id = d.owner_user_id
		WHERE d.id = ? AND d.owner_user_id = ? AND d.network_id = ? AND d.state = 'active'`, deviceID, userID, networkID).
		Scan(&key, &userState)
	if errors.Is(err, sql.ErrNoRows) {
		return sign.PublicKey{}, reject("device %q is not an active device of user %q", deviceID, userID)
	}
	if err != nil {
		return sign.PublicKey{}, err
	}
	if userState == "disabled" {
		return sign.PublicKey{}, reject("user %s is disabled", userID)
	}
	return sign.DeviceKey(key), nil
}

// verifySession checks a session token (plans/13, plans/16): signed by an active node (purpose session), for the
// user and the device, not expired and not revoked at now. With stepUp, the step-up must be valid at now.
func verifySession(ctx context.Context, a *apply, s *signv1.Signed, userID, deviceID string, now int64, stepUp bool) error {
	sess := &signv1.Session{}
	if err := proto.Unmarshal(s.GetBody(), sess); err != nil {
		return reject("malformed session")
	}
	var key []byte
	err := a.tx.QueryRowContext(ctx, `SELECT api_pubkey FROM nodes WHERE id = ? AND state = 'active'`, sess.GetIssuerNodeId()).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("session of an unknown node")
	}
	if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeSession, s, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}); err != nil {
		// The change set of this entry rotated the keys of the node (F11c): its sessions are of the old key.
		old := a.rotated[sess.GetIssuerNodeId()]
		if old == nil || sign.VerifyAll(sign.PurposeSession, s, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
			Key: old}) != nil {
			return reject("session signature: %v", err)
		}
	}
	switch {
	case sess.GetVersion() != 1:
		return reject("session version %d", sess.GetVersion())
	case sess.GetUserId() != userID || sess.GetDeviceId() != deviceID:
		return reject("the session is for another user or device")
	case sess.GetExpiresMs() <= now:
		return reject("the session is expired")
	case stepUp && sess.GetStepUpUntilMs() < now:
		return reject("the step-up of the session is expired")
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM session_revocations WHERE session_id = ?`, sess.GetSessionId()).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return reject("the session is revoked")
	}
	// S-05 and S-02: a back-channel logout and a SCIM deactivation end the sessions before them, also in the state
	// machine (as at the HTTP check of the node).
	if fixed, err := fixes0231(ctx, a); err != nil {
		return err
	} else if fixed {
		var after int64
		if err := a.tx.QueryRowContext(ctx, `SELECT coalesce((SELECT sessions_after_ms FROM users WHERE id = ?), 0)`,
			sess.GetUserId()).Scan(&after); err != nil {
			return err
		}
		if sess.GetIssuedMs() < after {
			return reject("the session is older than the last logout of the user at the IdP")
		}
		if ok, err := ScimActive(ctx, a.tx, sess.GetUserId()); err != nil {
			return err
		} else if !ok {
			return reject("the IdP deactivated the user (SCIM)")
		}
	}
	// S-16: a session of an OIDC device that no approver confirmed does not count for a user with a role.
	return checkRoleDevice(ctx, a, sess.GetUserId(), sess.GetDeviceId())
}

// applySetOwnCredential sets credentials of the own user (plans/13, plans/15). The records are encrypted; the
// credential node checked their content before (minimum parameters, TOTP confirmation). The FSM checks the
// device signature, the freshness, and the step-up session. The first credentials of an invited user need no
// session, but must contain a password and TOTP; the user becomes active.
func applySetOwnCredential(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	p := &raftv1.SetOwnCredential{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed SetOwnCredential")
	}
	now := p.GetTimeMs()
	if now <= 0 {
		return reject("time_ms not set")
	}
	if err := a.fresh(now); err != nil {
		return err
	}
	c := &raftv1.CredentialChange{}
	if err := proto.Unmarshal(p.GetChange().GetBody(), c); err != nil {
		return reject("malformed credential change")
	}
	if a.env.GetSigner() != c.GetUserId() {
		return reject("envelope signer %q is not the user", a.env.GetSigner())
	}
	key, err := userDeviceKey(ctx, a, net.id, c.GetUserId(), c.GetDeviceId())
	if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeCredential, p.GetChange(), key); err != nil {
		return reject("signature: %v", err)
	}
	if c.GetVersion() != 1 {
		return reject("credential change version %d", c.GetVersion())
	}
	if d := c.GetCreatedMs() - now; d > credentialFreshMs || -d > credentialFreshMs {
		return reject("the credential change is not fresh")
	}
	if a.sealed { // F20: a credential change applies once (a node could submit it again inside the time window)
		d := sha256.Sum256(append([]byte("credential-change\x00"), p.GetChange().GetBody()...))
		if err := a.seen(ctx, d, now, "the credential change was applied before"); err != nil {
			return err
		}
	}
	if n := len(c.GetRecords()); (n == 0 && len(c.GetRemoveIds()) == 0) || n > maxCredentialRecords {
		return reject("%d records (1 to %d, or a removal)", n, maxCredentialRecords)
	}
	if len(c.GetRemoveIds()) > maxPasskeys {
		return reject("more than %d removals", maxPasskeys)
	}
	types := map[string]bool{}
	for _, r := range c.GetRecords() {
		switch {
		case !credentialTypes[r.GetType()] || types[r.GetType()]:
			return reject("record type %q unknown or twice", r.GetType())
		case !ids.Valid(ids.Credential, r.GetId()):
			return reject("credential ID %q invalid", r.GetId())
		case len(r.GetData()) == 0 || len(r.GetData()) > maxCredentialData:
			return reject("record data: empty or longer than %d bytes", maxCredentialData)
		}
		types[r.GetType()] = true
	}
	if types["webauthn"] { // passkeys (plans/29): the network must permit them (auth.methods)
		var on int
		if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM network_auth_methods WHERE network_id = ? AND method = 'webauthn'`,
			net.id).Scan(&on); err != nil {
			return err
		}
		if on == 0 {
			return reject("passkeys are off in this network (auth.methods)")
		}
	}

	var existing int
	var state string
	if err := a.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM credentials WHERE user_id = u.id), u.state
		FROM users u WHERE u.id = ?`, c.GetUserId()).Scan(&existing, &state); err != nil {
		return err
	}
	// Release 0.36 (plan 32 §2.11, questions 349 and 351): with oidc.local_credentials refused, a user of an IdP gets
	// no password, TOTP secret or recovery codes; passkeys (for the step-up) need a session of a login with the IdP.
	refused, idp, err := LocalCredentialsRefusedFor(ctx, a.tx, net.id, c.GetUserId())
	if err != nil {
		return err
	}
	if refused {
		for _, t := range localTypes {
			if types[t] {
				return reject("%s", RefusedText(idp))
			}
		}
	}
	if existing > 0 || refused {
		if c.GetSession() == nil {
			return reject("a session with a step-up is necessary")
		}
		if err := verifySession(ctx, a, c.GetSession(), c.GetUserId(), c.GetDeviceId(), now, true); err != nil {
			return err
		}
	} else if !types["password"] || !types["totp"] || len(c.GetRemoveIds()) > 0 {
		return reject("the first credentials need a password and TOTP")
	}

	// The approval requirements (plan 50 §5, S-173): a removal must not make a new problem of the table (also of a
	// lowering that waits). Without the gate: the rule of question 133.
	gate, err := gateOpen(ctx, a, featureApprovals)
	if err != nil {
		return err
	}
	var before []string
	if gate && len(c.GetRemoveIds()) > 0 {
		if before, err = tableProblems(ctx, a.tx, net.id); err != nil {
			return err
		}
	}
	// Only passkeys can be removed; the password and TOTP stay as the fallback (question 140).
	for _, id := range c.GetRemoveIds() {
		res, err := a.tx.ExecContext(ctx, `DELETE FROM credentials WHERE id = ? AND user_id = ? AND type = 'webauthn'`, id, c.GetUserId())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return reject("no passkey %q of this user", id)
		}
	}
	if len(c.GetRemoveIds()) > 0 && !types["webauthn"] && gate {
		after, err := tableProblems(ctx, a.tx, net.id)
		if err != nil {
			return err
		}
		if p := newProblem(before, after); p != "" {
			return reject("the last passkey of an owner or admin stays while the approval requirements need a passkey (%s)", p)
		}
	} else if len(c.GetRemoveIds()) > 0 && !types["webauthn"] {
		// The last passkey of an owner or admin stays while critical changes need it (question 133).
		policy, err := stepUpPolicy(ctx, a.tx, net.id)
		if err != nil {
			return err
		}
		if needsPasskeys(policy) {
			lack, err := adminsWithoutPasskey(ctx, a.tx, net.id)
			if err != nil {
				return err
			}
			if len(lack) > 0 {
				return reject("the last passkey of an owner or admin stays while critical changes need a passkey (%s)",
					strings.Join(lack, ", "))
			}
		}
	}
	for _, r := range c.GetRecords() {
		if r.GetType() == "webauthn" { // added, not replaced
			var n int
			if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM credentials WHERE user_id = ? AND type = 'webauthn'`,
				c.GetUserId()).Scan(&n); err != nil {
				return err
			}
			if n >= maxPasskeys {
				return reject("at most %d passkeys for each user", maxPasskeys)
			}
		} else if _, err := a.tx.ExecContext(ctx, `DELETE FROM credentials WHERE user_id = ? AND type = ?`, c.GetUserId(), r.GetType()); err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO credentials VALUES (?, ?, ?, ?, ?, NULL, 0)`, r.GetId(),
			c.GetUserId(), r.GetType(), r.GetData(), now); err != nil {
			return err
		}
		if err := storePasskeyKey(ctx, a, c.GetUserId(), r); err != nil {
			return err
		}
	}
	if state == "invited" {
		if _, err := a.tx.ExecContext(ctx, `UPDATE users SET state = 'active' WHERE id = ?`, c.GetUserId()); err != nil {
			return err
		}
	}
	return nil
}

// applyRevokeSession revokes a session of the user (logout, plans/13). The user's device signs it.
func applyRevokeSession(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	p := &raftv1.RevokeSession{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RevokeSession")
	}
	r := &raftv1.SessionRevocation{}
	if err := proto.Unmarshal(p.GetRevocation().GetBody(), r); err != nil {
		return reject("malformed session revocation")
	}
	if a.env.GetSigner() != r.GetUserId() || p.GetTimeMs() <= 0 {
		return reject("envelope signer is not the user, or no time")
	}
	key, err := userDeviceKey(ctx, a, net.id, r.GetUserId(), r.GetDeviceId())
	if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeLogout, p.GetRevocation(), key); err != nil {
		return reject("signature: %v", err)
	}
	if r.GetVersion() != 1 || !ids.Valid(ids.Session, r.GetSessionId()) {
		return reject("session revocation version or session ID invalid")
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO session_revocations VALUES (?, ?, ?, ?) ON CONFLICT (session_id) DO NOTHING`,
		r.GetSessionId(), net.id, p.GetTimeMs(), r.GetExpiresMs())
	return err
}

// applyRecordTOTPSteps records uses of credentials (plans/13): the last accepted TOTP step (it only increases) and
// used recovery codes. A node signs the batch (ADR-0027: a node-signed type).
func applyRecordTOTPSteps(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RecordTOTPSteps{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecordTOTPSteps")
	}
	// S-178: only a credential node checks the factors, and the values have bounds: else one node ends the TOTP
	// login of all local users.
	bounded, err := fixes0392(ctx, a)
	if err != nil {
		return err
	}
	if bounded {
		if err := verifyTOTPSteps(ctx, a, net.id, p); err != nil {
			return err
		}
	}
	for _, s := range p.GetSteps() {
		if s.GetUsedRecoveryCode() > 10 {
			return reject("recovery code index %d", s.GetUsedRecoveryCode())
		}
		var used uint32
		if s.GetUsedRecoveryCode() > 0 {
			used = 1 << (s.GetUsedRecoveryCode() - 1)
		}
		// Unknown credentials (replaced in the meantime) are ignored: the batch is asynchronous.
		if _, err := a.tx.ExecContext(ctx, `UPDATE credentials SET
				last_totp_step = CASE WHEN ? > coalesce(last_totp_step, 0) THEN ? ELSE last_totp_step END,
				used_recovery_codes = used_recovery_codes | ?
			WHERE id = ?`, s.GetStep(), s.GetStep(), used, s.GetCredentialId()); err != nil {
			return err
		}
	}
	return nil
}

// maxTOTPSteps is the largest number of steps in one RECORD_TOTP_STEPS (the server sends one).
const maxTOTPSteps = 100

// verifyTOTPSteps checks a RECORD_TOTP_STEPS with the gate check/fixes-0.39.2 (S-178): an active credential node signed
// it; at most maxTOTPSteps; a step at most 2 steps of 30 s after the time of the seal, and only for a credential totp;
// a recovery code only for a credential recovery. An unknown credential stays ignored (replaced in the meantime).
func verifyTOTPSteps(ctx context.Context, a *apply, networkID string, p *raftv1.RecordTOTPSteps) error {
	var cred bool
	if err := a.tx.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ? AND network_id = ?`,
		a.env.GetSigner(), networkID).Scan(&cred); err != nil {
		return err
	}
	if !cred {
		return reject("only a credential node records the use of a credential")
	}
	if len(p.GetSteps()) > maxTOTPSteps {
		return reject("%d steps in one command (at most %d)", len(p.GetSteps()), maxTOTPSteps)
	}
	limit := uint64(max(a.env.GetSubmittedMs(), 0)/30_000) + 2
	for _, s := range p.GetSteps() {
		if s.GetStep() > limit {
			return reject("the TOTP step %d is after the time of the seal (step %d)", s.GetStep(), limit-2)
		}
		var typ string
		err := a.tx.QueryRowContext(ctx, `SELECT type FROM credentials WHERE id = ?`, s.GetCredentialId()).Scan(&typ)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if s.GetStep() > 0 && typ != "totp" {
			return reject("the credential %s is not a TOTP credential", s.GetCredentialId())
		}
		if s.GetUsedRecoveryCode() > 0 && typ != "recovery" {
			return reject("the credential %s is not a recovery credential", s.GetCredentialId())
		}
	}
	return nil
}

// storePasskeyKey keeps the public key of a new passkey in plain text (F21, question 150): with the gate, each new
// passkey has it; the state machine checks the assertions of approvals with it. The node checked that it is the key
// of the registration.
func storePasskeyKey(ctx context.Context, a *apply, user string, r *raftv1.CredentialRecord) error {
	if r.GetType() != "webauthn" {
		return nil
	}
	id, key := r.GetPasskeyCredentialId(), r.GetPasskeyPublicKey()
	if len(id) == 0 || len(id) > 1023 || len(key) == 0 || len(key) > 1023 {
		return reject("a passkey needs its credential ID and its public key in plain text")
	}
	if _, err := webauthncose.ParsePublicKey(key); err != nil {
		return reject("the public key of the passkey: %v", err)
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM passkey_keys WHERE credential_id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return reject("a passkey with this credential ID exists")
	}
	_, err := a.tx.ExecContext(ctx, `INSERT INTO passkey_keys VALUES (?, ?, ?, ?)`, r.GetId(), user, id, key)
	return err
}
