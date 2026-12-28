package server

// Passkeys (plans/29, release 0.12; questions 138 to 140): the challenge of a ceremony, the registration, the login
// and the step-up with WebAuthn. The RP ID is localhost and the origin is http://localhost:<port> of the local web
// GUI (plans/13). The device signs each request, but the local caller selects the port: the origin does not show which
// program on the device made the request.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

const (
	webauthnRPID      = "localhost"
	webauthnLife      = 5 * time.Minute
	maxPasskeys       = 10 // for each user (the FSM checks the same)
	maxPasskeyName    = 64
	webauthnRegister  = "register"
	webauthnLogin     = "login"
	webauthnStepUp    = "step-up"
	maxWebAuthnAnswer = 64 << 10
)

// usedChallenges: a node accepts a challenge token only once (until it expires). Another node can accept it once
// more within its life, for the same device and operating-system user: the accepted risk of the TOTP replay.
type usedChallenges struct {
	mu   sync.Mutex
	seen map[string]int64 // the challenge: the end of its validity (unix ms)
}

func (u *usedChallenges) use(challenge string, expires, now int64) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.seen == nil {
		u.seen = map[string]int64{}
	}
	for c, e := range u.seen {
		if e < now {
			delete(u.seen, c)
		}
	}
	if _, ok := u.seen[challenge]; ok {
		return false
	}
	u.seen[challenge] = expires
	return true
}

// webauthnOrigin checks the origin of the local web GUI: http://localhost:<port>, nothing else.
func webauthnOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.Hostname() != "localhost" || u.Path != "" || u.RawQuery != "" ||
		u.User != nil || u.Fragment != "" {
		return invalid("the origin must be http://localhost:<port> (the local web GUI)")
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p < 1 || p > 65535 {
		return invalid("the origin must be http://localhost:<port> (the local web GUI)")
	}
	return nil
}

// newRelyingParty is the WebAuthn verifier for one ceremony: each local web GUI has its own port, thus its own
// origin.
func newRelyingParty(origin string) (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{RPID: webauthnRPID, RPDisplayName: "Magrathea", RPOrigins: []string{origin}})
}

// passkeyUser is a user for go-webauthn: the user ID is the user handle.
type passkeyUser struct {
	id, login string
	creds     []webauthn.Credential
}

func (u *passkeyUser) WebAuthnID() []byte                         { return []byte(u.id) }
func (u *passkeyUser) WebAuthnName() string                       { return u.login }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.login }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// passkey is a decrypted webauthn record.
type passkey struct {
	id      string // crd_…
	created int64
	c       *raftv1.WebAuthnCredential
}

// passkeys returns the passkeys of a user (this node has the credential key).
func (a *authService) passkeys(ctx context.Context, userID string) ([]passkey, error) {
	rows, err := a.s.cfg.State.QueryContext(ctx, `SELECT id, data, created_ms FROM credentials WHERE user_id = ? AND type = 'webauthn'
		ORDER BY created_ms, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []passkey
	for rows.Next() {
		var id string
		var data []byte
		var created int64
		if err := rows.Scan(&id, &data, &created); err != nil {
			return nil, err
		}
		sec, err := credential.Open(a.s.credentialPub(), a.s.credentialPriv(), data, userID, id)
		if err != nil || sec.GetWebauthn() == nil {
			a.s.log.Error("passkey record can not be read", "credential", id, "error", err)
			continue
		}
		out = append(out, passkey{id: id, created: created, c: sec.GetWebauthn()})
	}
	return out, rows.Err()
}

func toCredential(c *raftv1.WebAuthnCredential) webauthn.Credential {
	var tr []protocol.AuthenticatorTransport
	for _, t := range c.GetTransports() {
		tr = append(tr, protocol.AuthenticatorTransport(t))
	}
	return webauthn.Credential{ID: c.GetCredentialId(), PublicKey: c.GetPublicKey(), AttestationType: "none", Transport: tr,
		Flags: webauthn.CredentialFlags{UserPresent: true, UserVerified: true, BackupEligible: c.GetBackupEligible(),
			BackupState: c.GetBackupState()},
		Authenticator: webauthn.Authenticator{AAGUID: c.GetAaguid()}}
}

func (a *authService) passkeyUser(ctx context.Context, userID string) (*passkeyUser, []passkey, error) {
	var login string
	if err := a.s.cfg.State.QueryRowContext(ctx, `SELECT login FROM users WHERE id = ?`, userID).Scan(&login); err != nil {
		return nil, nil, err
	}
	pks, err := a.passkeys(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	u := &passkeyUser{id: userID, login: login}
	for _, p := range pks {
		u.creds = append(u.creds, toCredential(p.c))
	}
	return u, pks, nil
}

// webauthnEnabled: the network permits passkeys (auth.methods, plans/13).
func (a *authService) webauthnEnabled(ctx context.Context) error {
	var n int
	if err := a.s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM network_auth_methods WHERE method = 'webauthn'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("passkeys are off in this network (auth.methods without webauthn)"))
	}
	return nil
}

// BeginWebAuthn returns the options for the browser and the challenge token (plans/29).
func (a *authService) BeginWebAuthn(ctx context.Context, req *connect.Request[apiv1.BeginWebAuthnRequest]) (*connect.Response[apiv1.BeginWebAuthnResponse], error) {
	if err := a.credentialNode(); err != nil {
		return nil, err
	}
	d := deviceFrom(ctx)
	if d.state != "active" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("passkeys only from an active device"))
	}
	if err := a.webauthnEnabled(ctx); err != nil {
		return nil, err
	}
	origin, kind := req.Msg.GetOrigin(), req.Msg.GetKind()
	if err := webauthnOrigin(origin); err != nil {
		return nil, err
	}
	rp, err := newRelyingParty(origin)
	if err != nil {
		return nil, err
	}
	var userID string
	switch kind {
	case webauthnRegister, webauthnStepUp:
		sess, err := requireSession(ctx, false, a.s.cfg.Now())
		if err != nil {
			return nil, err
		}
		userID = sess.GetUserId()
	case webauthnLogin:
		err := a.s.cfg.State.QueryRowContext(ctx, `SELECT id FROM users WHERE login = ? AND state = 'active'`,
			req.Msg.GetLogin()).Scan(&userID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errLogin
		}
		if err != nil {
			return nil, err
		}
	default:
		return nil, invalid("kind: register, login or step-up")
	}
	user, pks, err := a.passkeyUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	var options any
	var data *webauthn.SessionData
	switch kind {
	case webauthnRegister:
		if len(pks) >= maxPasskeys {
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("at most %d passkeys for each user", maxPasskeys))
		}
		var exclude []protocol.CredentialDescriptor
		for _, c := range user.creds {
			exclude = append(exclude, c.Descriptor())
		}
		var creation *protocol.CredentialCreation
		creation, data, err = rp.BeginRegistration(user,
			webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
				ResidentKey: protocol.ResidentKeyRequirementPreferred, UserVerification: protocol.VerificationRequired}),
			webauthn.WithConveyancePreference(protocol.PreferNoAttestation), webauthn.WithExclusions(exclude))
		if creation != nil {
			options = creation.Response
		}
	default:
		if len(pks) == 0 {
			if kind == webauthnLogin {
				return nil, errLogin // no information about the passkeys of a login
			}
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("no passkey for this user"))
		}
		var assertion *protocol.CredentialAssertion
		assertion, data, err = rp.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
		if assertion != nil {
			options = assertion.Response
		}
	}
	if err != nil {
		return nil, err
	}
	opt, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}
	sd, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	now := a.s.cfg.Now()
	signed, err := sign.SignMessage(sign.PurposeWebAuthn, &signv1.WebAuthnChallenge{Version: 1, Kind: kind, UserId: userID,
		DeviceId: d.id, OsUser: d.osUser, Origin: origin, IssuerNodeId: a.s.cfg.NodeID,
		ExpiresMs: now.Add(webauthnLife).UnixMilli(), Session: sd}, a.s.signer)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.BeginWebAuthnResponse{Options: opt, Challenge: signed}), nil
}

// challenge checks the token of a ceremony: signed by an active node, for this kind, this device and this
// operating-system user, not expired, not used on this node.
func (a *authService) challenge(ctx context.Context, res *apiv1.WebAuthnResult, kind string) (*signv1.WebAuthnChallenge, *webauthn.SessionData, error) {
	bad := connect.NewError(connect.CodeUnauthenticated, errors.New("the passkey challenge is not valid (start again)"))
	ch := &signv1.WebAuthnChallenge{}
	if err := proto.Unmarshal(res.GetChallenge().GetBody(), ch); err != nil || len(res.GetResponse()) > maxWebAuthnAnswer {
		return nil, nil, bad
	}
	var key []byte
	if err := a.s.cfg.State.QueryRowContext(ctx, `SELECT api_pubkey FROM nodes WHERE id = ? AND state = 'active'`,
		ch.GetIssuerNodeId()).Scan(&key); err != nil {
		return nil, nil, bad
	}
	if err := sign.VerifyAll(sign.PurposeWebAuthn, res.GetChallenge(), sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}); err != nil {
		return nil, nil, bad
	}
	d := deviceFrom(ctx)
	now := a.s.cfg.Now().UnixMilli()
	if ch.GetVersion() != 1 || ch.GetKind() != kind || ch.GetDeviceId() != d.id || ch.GetOsUser() != d.osUser ||
		ch.GetExpiresMs() <= now {
		return nil, nil, bad
	}
	data := &webauthn.SessionData{}
	if err := json.Unmarshal(ch.GetSession(), data); err != nil {
		return nil, nil, bad
	}
	if !a.s.webauthnUsed.use(data.Challenge, ch.GetExpiresMs(), now) {
		return nil, nil, bad
	}
	return ch, data, nil
}

// verifyAssertion checks the response of a login or a step-up with a passkey of the user of the challenge.
func (a *authService) verifyAssertion(ctx context.Context, ch *signv1.WebAuthnChallenge, data *webauthn.SessionData, response []byte) error {
	user, _, err := a.passkeyUser(ctx, ch.GetUserId())
	if err != nil {
		return err
	}
	rp, err := newRelyingParty(ch.GetOrigin())
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return errLogin
	}
	// The sign counter is not recorded (plans/29): synced passkeys report 0, and a record needs Raft at each login.
	if _, err := rp.ValidateLogin(user, *data, parsed); err != nil {
		a.s.log.Info("passkey refused", "user", ch.GetUserId(), "error", webauthnReason(err))
		return errLogin
	}
	return nil
}

// webauthnReason is the text of an error of go-webauthn with its detail (for example the missing user
// verification).
func webauthnReason(err error) string {
	var p *protocol.Error
	if errors.As(err, &p) && p.DevInfo != "" {
		return p.Details + ": " + p.DevInfo
	}
	return err.Error()
}

// verifyRegistration checks the registration of a new passkey record (SetOwnCredential): the response of the
// browser for the challenge of this user and device, with user verification, and the same key as in the record.
func (a *authService) verifyRegistration(ctx context.Context, c *raftv1.CredentialChange, res *apiv1.WebAuthnResult, sec *raftv1.WebAuthnCredential) error {
	if res == nil {
		return invalid("a passkey record needs its registration")
	}
	if n := len(sec.GetName()); n == 0 || n > maxPasskeyName {
		return invalid(fmt.Sprintf("the name of a passkey: 1 to %d bytes", maxPasskeyName))
	}
	ch, data, err := a.challenge(ctx, res, webauthnRegister)
	if err != nil {
		return err
	}
	if ch.GetUserId() != c.GetUserId() {
		return invalid("the registration is for another user")
	}
	user, _, err := a.passkeyUser(ctx, c.GetUserId())
	if err != nil {
		return err
	}
	rp, err := newRelyingParty(ch.GetOrigin())
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(res.GetResponse())
	if err != nil {
		return invalid("the response of the browser: " + err.Error())
	}
	cred, err := rp.CreateCredential(user, *data, parsed)
	if err != nil {
		return invalid("the passkey: " + webauthnReason(err))
	}
	if !bytes.Equal(cred.ID, sec.GetCredentialId()) || !bytes.Equal(cred.PublicKey, sec.GetPublicKey()) ||
		cred.Flags.BackupEligible != sec.GetBackupEligible() || cred.Flags.BackupState != sec.GetBackupState() {
		return invalid("the record is not the registered passkey")
	}
	return nil
}

// ListOwnCredentials returns the credentials of the own user, without the secrets; the names of the passkeys.
func (a *authService) ListOwnCredentials(ctx context.Context, _ *connect.Request[apiv1.ListOwnCredentialsRequest]) (*connect.Response[apiv1.ListOwnCredentialsResponse], error) {
	if err := a.credentialNode(); err != nil {
		return nil, err
	}
	sess, err := requireSession(ctx, false, a.s.cfg.Now())
	if err != nil {
		return nil, err
	}
	rows, err := a.s.cfg.State.QueryContext(ctx, `SELECT id, type, created_ms FROM credentials WHERE user_id = ? AND type != 'webauthn'
		ORDER BY type`, sess.GetUserId())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListOwnCredentialsResponse{}
	for rows.Next() {
		c := &apiv1.OwnCredential{}
		if err := rows.Scan(&c.Id, &c.Type, &c.CreatedMs); err != nil {
			rows.Close()
			return nil, err
		}
		resp.Credentials = append(resp.Credentials, c)
	}
	rows.Close()
	pks, err := a.passkeys(ctx, sess.GetUserId())
	if err != nil {
		return nil, err
	}
	for _, p := range pks {
		resp.Credentials = append(resp.Credentials, &apiv1.OwnCredential{Id: p.id, Type: "webauthn", Name: p.c.GetName(), CreatedMs: p.created})
	}
	return connect.NewResponse(resp), nil
}
