package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Sessions (plans/13): signed by the node key, bound to the device and the operating-system user.
const (
	SessionHeader   = "Magrathea-Session"
	SessionLifetime = 12 * time.Hour
	StepUpLifetime  = 10 * time.Minute
)

var errLogin = connect.NewError(connect.CodeUnauthenticated, errors.New("login failed"))

type sessionKey struct{}

// signedSessionKey is the context key of the session header (the signed session; checked): the state machine checks
// it again in a DebugQuery.
type signedSessionKey struct{}

// signedSessionFrom returns the signed session of the request.
func signedSessionFrom(ctx context.Context) (*signv1.Signed, error) {
	v, _ := ctx.Value(signedSessionKey{}).(string)
	raw, err := base64.RawURLEncoding.DecodeString(v)
	signed := &signv1.Signed{}
	if err != nil || v == "" || proto.Unmarshal(raw, signed) != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("login necessary (magrathea login)"))
	}
	return signed, nil
}

func sessionFrom(ctx context.Context) *signv1.Session {
	s, _ := ctx.Value(sessionKey{}).(*signv1.Session)
	return s
}

// EncodeSession returns the value of the session header.
func EncodeSession(s *signv1.Signed) (string, error) { return apiclient.EncodeSession(s) }

// verifySessionHeader checks the session of a request (if the request has one): signed by an active node, for the
// device and the operating-system user of the request signature, not expired, not revoked, user not disabled.
func (s *Server) verifySessionHeader(r *http.Request, d *device) (*signv1.Session, error) {
	v := r.Header.Get(SessionHeader)
	if v == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(raw) > 4096 {
		return nil, errors.New("malformed session header")
	}
	signed := &signv1.Signed{}
	sess := &signv1.Session{}
	if err := proto.Unmarshal(raw, signed); err != nil || proto.Unmarshal(signed.GetBody(), sess) != nil {
		return nil, errors.New("malformed session")
	}
	ctx := r.Context()
	var key []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT api_pubkey FROM nodes WHERE id = ? AND state = 'active'`,
		sess.GetIssuerNodeId()).Scan(&key); err != nil {
		return nil, fmt.Errorf("session of an unknown node: %w", err)
	}
	if err := sign.VerifyAll(sign.PurposeSession, signed, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}); err != nil {
		return nil, err
	}
	switch {
	case sess.GetVersion() != 1:
		return nil, errors.New("session version")
	case sess.GetDeviceId() != d.id || sess.GetOsUser() != d.osUser:
		return nil, errors.New("the session is for another device or operating-system user")
	case sess.GetExpiresMs() <= s.cfg.Now().UnixMilli():
		return nil, errors.New("the session is expired")
	}
	var revoked int
	var state string
	var after int64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM session_revocations WHERE session_id = ?),
		coalesce((SELECT state FROM users WHERE id = ?), ''), coalesce((SELECT sessions_after_ms FROM users WHERE id = ?), 0)`,
		sess.GetSessionId(), sess.GetUserId(), sess.GetUserId()).Scan(&revoked, &state, &after); err != nil {
		return nil, err
	}
	// A back-channel logout of the IdP ends the sessions before it (release 0.22, plan 32 §12.3).
	if revoked != 0 || state != "active" || sess.GetIssuedMs() < after {
		return nil, errors.New("the session is revoked or the user is not active")
	}
	// S-16: the roles of a user have no effect on an OIDC device that no approver confirmed (release 0.24).
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureFixes024); err != nil {
		return nil, err
	} else if on {
		var held bool
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE id = ? AND oidc_unconfirmed = 1)
			AND EXISTS (SELECT 1 FROM user_roles WHERE user_id = ?)`, d.id, sess.GetUserId()).Scan(&held); err != nil {
			return nil, err
		}
		if held {
			return nil, errors.New("this OIDC device waits for the confirmation of an approver: the roles of the user " +
				"have no effect on it (magrathea admin device confirm-oidc)")
		}
	}
	// S-02: a user that SCIM deactivated has no session (a held deactivation is not applied yet).
	if ok, err := fsm.ScimActive(ctx, s.cfg.State, sess.GetUserId()); err != nil {
		return nil, err
	} else if !ok {
		return nil, errors.New("the IdP deactivated the user (SCIM)")
	}
	return sess, nil
}

// requireSession returns the session of the request, or an error that asks for a login.
// sessionRefusedKey is the context key of the reason why the server ignored the session header of a request.
type sessionRefusedKey struct{}

func requireSession(ctx context.Context, stepUp bool, now time.Time) (*signv1.Session, error) {
	sess := sessionFrom(ctx)
	if why, ok := ctx.Value(sessionRefusedKey{}).(string); sess == nil && ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("your session is not valid on this "+
			"device (%s): magrathea login", why))
	}
	if sess == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("login necessary (magrathea login)"))
	}
	if stepUp && sess.GetStepUpUntilMs() < now.UnixMilli() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("step-up necessary (magrathea login -step-up)"))
	}
	return sess, nil
}

type authService struct{ s *Server }

func (a *authService) credentialNode() error {
	if pub, priv := a.s.credentialKey(); pub == nil || priv == nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("this node has no credential key"))
	}
	return nil
}

func (a *authService) GetCredentialKey(context.Context, *connect.Request[apiv1.GetCredentialKeyRequest]) (*connect.Response[apiv1.GetCredentialKeyResponse], error) {
	if err := a.credentialNode(); err != nil {
		return nil, err
	}
	pub, _ := a.s.credentialKey()
	resp := &apiv1.GetCredentialKeyResponse{PublicKey: pub[:]}
	if get := a.s.credStatement.Load(); get != nil {
		resp.Statement = (*get)() // ADR-0078: the agent checks it; the frontends use only its key
	}
	return connect.NewResponse(resp), nil
}

// GetAttachmentStatement gives the newest statement of the voters about the document versions with attachments and
// its set (plan 60 §3.4): the agent checks it before it gives an attachment to a frontend.
func (a *authService) GetAttachmentStatement(context.Context, *connect.Request[apiv1.GetAttachmentStatementRequest]) (*connect.Response[apiv1.GetAttachmentStatementResponse], error) {
	resp := &apiv1.GetAttachmentStatementResponse{}
	if get := a.s.attStatement.Load(); get != nil {
		resp.Statement, resp.VersionHashes = (*get)()
	}
	return connect.NewResponse(resp), nil
}

// secrets returns the decrypted credentials of a user, by type, with their IDs and use counters.
type userSecret struct {
	id       string
	secret   *raftv1.CredentialSecret
	lastStep uint64
	used     uint32
}

func (a *authService) secrets(ctx context.Context, userID string) (map[string]userSecret, error) {
	rows, err := a.s.cfg.State.QueryContext(ctx, `SELECT id, type, data, coalesce(last_totp_step, 0), used_recovery_codes
		FROM credentials WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]userSecret{}
	for rows.Next() {
		var id, typ string
		var data []byte
		var us userSecret
		if err := rows.Scan(&id, &typ, &data, &us.lastStep, &us.used); err != nil {
			return nil, err
		}
		sec, err := credential.Open(a.s.credentialPub(), a.s.credentialPriv(), data, userID, id)
		if err != nil {
			a.s.log.Error("credential record can not be read", "credential", id, "error", err)
			continue
		}
		us.id, us.secret = id, sec
		out[typ] = us
	}
	return out, rows.Err()
}

// checkFactors verifies the password and the second factor (TOTP or a recovery code), and records the use of the
// second factor through Raft (replay protection, plans/13).
// verifyPassword checks a password against its Argon2id hash. Parallel Argon2id operations have a limit (plans/02):
// 64 MiB each.
func (a *authService) verifyPassword(ctx context.Context, h *raftv1.PasswordHash, password string) (bool, error) {
	if err := a.s.limits.argon2.Acquire(ctx); err != nil {
		return false, connect.NewError(connect.CodeDeadlineExceeded, err)
	}
	defer a.s.limits.argon2.Release()
	return credential.VerifyPassword(h, password), nil
}

// dummyHash is an Argon2id hash with the parameters of the passwords, of a random password (S-05 of the review of
// 2026-11-29): a login with an unknown name, or of a user without a password, checks it, so that the time of the
// answer does not show which logins exist.
var dummyHash = sync.OnceValue(func() *raftv1.PasswordHash {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	h, err := credential.HashPassword(base64.RawURLEncoding.EncodeToString(b), rand.Reader)
	if err != nil {
		panic(err) // only a failure of the random source of the system
	}
	return h
})

// dummyCheck takes the time of a password check and returns the error of a failed login.
func (a *authService) dummyCheck(ctx context.Context, password string) error {
	if _, err := a.verifyPassword(ctx, dummyHash(), password); err != nil {
		return err
	}
	return errLogin
}

func (a *authService) checkFactors(ctx context.Context, userID, password, totpCode, recoveryCode string) ([]string, error) {
	sec, err := a.secrets(ctx, userID)
	if err != nil {
		return nil, err
	}
	pw, ok := sec["password"]
	if !ok {
		return nil, a.dummyCheck(ctx, password) // S-05: the same time as a wrong password
	}
	match, err := a.verifyPassword(ctx, pw.secret.GetPassword(), password)
	if err != nil {
		return nil, err
	}
	if !match {
		return nil, errLogin
	}
	now := a.s.cfg.Now()
	use := &raftv1.TotpStep{}
	auth := []string{"password"}
	switch {
	case totpCode != "":
		t, ok := sec["totp"]
		if !ok {
			return nil, errLogin
		}
		a.s.totpMu.Lock()
		last := max(t.lastStep, a.s.totpSteps[t.id])
		step, ok := credential.VerifyTOTP(t.secret.GetTotpSeed(), totpCode, now, last)
		if ok {
			a.s.totpSteps[t.id] = step // before the replication: no second use on this node
		}
		a.s.totpMu.Unlock()
		if !ok {
			return nil, errLogin
		}
		use.CredentialId, use.Step = t.id, step
		auth = append(auth, "totp")
	case recoveryCode != "":
		r, ok := sec["recovery"]
		if !ok {
			return nil, errLogin
		}
		idx := credential.MatchRecovery(r.secret.GetRecovery(), recoveryCode, r.used)
		if idx == 0 {
			return nil, errLogin
		}
		use.CredentialId, use.UsedRecoveryCode = r.id, idx
		auth = append(auth, "recovery")
	default:
		return nil, errLogin
	}
	entry, err := nodeCommand(a.s.signer, a.s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_TOTP_STEPS,
		&raftv1.RecordTOTPSteps{Steps: []*raftv1.TotpStep{use}})
	if err != nil {
		return nil, err
	}
	if err := a.s.apply(ctx, entry); err != nil {
		return nil, err
	}
	return auth, nil
}

// logUser is the user in the operational log (F36 of the security review): the user ID of a known user, never a
// login that a device typed (a user can type the password into the field of the login). The audit log keeps its
// fields (F32: an unknown login is not copied there either).
func logUser(userKey string) string {
	if strings.HasPrefix(userKey, "login:") {
		return "(unknown login)"
	}
	return userKey
}

// limited runs check (a check of the credentials of a user) under the rate limits of plans/02: increasing delays
// for each user and each source address, no lockout, and a warning at many failures.
func (a *authService) limited(ctx context.Context, userKey, source string, check func() ([]string, error)) ([]string, error) {
	l := a.s.limits
	at, err := beginAttempt(a.s.cfg.Now, backoffKey{l.loginSource, source}, backoffKey{l.loginUser, userKey})
	if err != nil {
		a.s.log.Info("login delayed", "user", logUser(userKey), "source", source, "device", deviceFrom(ctx).id)
		a.s.metrics.limited.WithLabelValues("login").Inc()
		a.s.metrics.logins.WithLabelValues("rate_limited").Inc()
		return nil, err
	}
	auth, err := check()
	if n := at.end(err, errors.Is(err, errLogin)); n > 0 && l.cfg.AlertFailures > 0 && n%l.cfg.AlertFailures == 0 {
		a.s.log.Warn("alert: many failed logins", "user", logUser(userKey), "source", source, "device", deviceFrom(ctx).id,
			"failures", n)
		a.s.metrics.alerts.WithLabelValues("login_failures").Inc()
		a.s.audit(ctx, userKey, auditAlertLogins, deviceFrom(ctx).id, map[string]any{"source": source, "failures": n})
	}
	a.s.metrics.logins.WithLabelValues(result(err)).Inc()
	return auth, err
}

func (a *authService) issue(sess *signv1.Session) (*signv1.Signed, error) {
	return sign.SignMessage(sign.PurposeSession, sess, a.s.signer)
}

// Login checks password and TOTP (or a recovery code) and returns a session for this device and operating-system
// user (plans/13).
func (a *authService) Login(ctx context.Context, req *connect.Request[apiv1.LoginRequest]) (*connect.Response[apiv1.LoginResponse], error) {
	if err := a.credentialNode(); err != nil {
		return nil, err
	}
	d := deviceFrom(ctx)
	if d.state != "active" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("login only from an active device"))
	}
	var userID string
	login := req.Msg.GetLogin()
	check := func() ([]string, error) {
		if userID == "" {
			return nil, a.dummyCheck(ctx, req.Msg.GetPassword()) // S-05: the same time as a wrong password
		}
		return a.checkFactors(ctx, userID, req.Msg.GetPassword(), req.Msg.GetTotpCode(), req.Msg.GetRecoveryCode())
	}
	if w := req.Msg.GetWebauthn(); w != nil { // a passkey alone (question 138)
		if err := a.webauthnEnabled(ctx); err != nil {
			return nil, err
		}
		ch, data, err := a.challenge(ctx, w, webauthnLogin)
		if err != nil {
			return nil, err
		}
		login = ch.GetUserId()
		check = func() ([]string, error) {
			if userID == "" {
				return nil, errLogin
			}
			if err := a.verifyAssertion(ctx, ch, data, w.GetResponse()); err != nil {
				return nil, err
			}
			return []string{"webauthn"}, nil
		}
		err = a.s.cfg.State.QueryRowContext(ctx, `SELECT id FROM users WHERE id = ? AND state = 'active'`, ch.GetUserId()).Scan(&userID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	} else {
		err := a.s.cfg.State.QueryRowContext(ctx, `SELECT id FROM users WHERE login = ? AND state = 'active'`, login).Scan(&userID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if userID != "" {
		// Release 0.36 (plan 32 §2.11): a user of an IdP with oidc.local_credentials refused logs in only with the
		// IdP: no password, TOTP, recovery code or passkey login. S-134 (SR-2026-12-05): after the check of the
		// factors, so that a wrong factor stays a failure of the limits and the answer does not show the users of an
		// IdP.
		factors := check
		check = func() ([]string, error) {
			auth, err := factors()
			if err != nil {
				return nil, err
			}
			if err := a.localRefused(ctx, userID); err != nil {
				return nil, err
			}
			return auth, nil
		}
	}
	userKey, actor := userID, userID
	if userID == "" {
		// An unknown login has delays too. It is input of the device: it does not go into the audit log, and only
		// a valid login is a key of the limits (F32 of the security review).
		userKey, actor = "login:(invalid)", "login:(unknown)"
		if loginRE.MatchString(login) {
			userKey = "login:" + login
		}
	}
	auth, err := a.limited(ctx, userKey, sourceKey(req.Peer().Addr), check)
	if err != nil {
		a.s.log.Info("login failed", "user", logUser(userKey), "device", d.id)
		if connect.CodeOf(err) != connect.CodeResourceExhausted { // a delayed attempt is not a check
			a.s.audit(ctx, actor, auditLoginFailed, d.id, map[string]any{"source": req.Peer().Addr, "error": errText(err)})
		}
		return nil, err
	}
	now := a.s.cfg.Now()
	id, err := ids.New(ids.Session, now)
	if err != nil {
		return nil, err
	}
	signed, err := a.issue(&signv1.Session{Version: 1, SessionId: id, UserId: userID, DeviceId: d.id, OsUser: d.osUser,
		IssuerNodeId: a.s.cfg.NodeID, IssuedMs: now.UnixMilli(), ExpiresMs: now.Add(SessionLifetime).UnixMilli(),
		Auth: auth, StepUpUntilMs: now.Add(StepUpLifetime).UnixMilli(), StepUpAuth: auth})
	if err != nil {
		return nil, err
	}
	a.s.log.Info("login", "user", userID, "device", d.id, "session", id) // the operating-system user: in the audit log
	confirmation := a.s.confirmLogin(ctx, userID, d.id, 0, true)         // release 0.28 (plan 35), plan 68 §4.3
	a.s.audit(ctx, userID, auditLogin, id, map[string]any{"device": d.id, "os_user": d.osUser, "source": req.Peer().Addr,
		"factors": auth})
	return connect.NewResponse(&apiv1.LoginResponse{Session: signed, Confirmation: confirmation}), nil
}

// loginRE is the form of a login (a DNS label, plans/15).
var loginRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// StepUp checks the credentials again and returns the session with a new step-up time (plans/11).
func (a *authService) StepUp(ctx context.Context, req *connect.Request[apiv1.StepUpRequest]) (*connect.Response[apiv1.StepUpResponse], error) {
	if err := a.credentialNode(); err != nil {
		return nil, err
	}
	sess, err := requireSession(ctx, false, a.s.cfg.Now())
	if err != nil {
		return nil, err
	}
	if h := req.Msg.GetChangeSetHash(); len(h) != 0 && len(h) != 32 {
		return nil, invalid("change_set_hash: 32 bytes")
	}
	check := func() ([]string, error) {
		// Release 0.36 (plan 32 §2.11, question 351): a user of an IdP with refused: a passkey (below) or the IdP;
		// S-134: after the check of the factors.
		auth, err := a.checkFactors(ctx, sess.GetUserId(), req.Msg.GetPassword(), req.Msg.GetTotpCode(), "")
		if err != nil {
			return nil, err
		}
		if err := a.localRefused(ctx, sess.GetUserId()); err != nil {
			return nil, err
		}
		return auth, nil
	}
	if w := req.Msg.GetWebauthn(); w != nil { // a step-up with a passkey (question 138)
		if err := a.webauthnEnabled(ctx); err != nil {
			return nil, err
		}
		ch, data, err := a.challenge(ctx, w, webauthnStepUp)
		if err != nil {
			return nil, err
		}
		if ch.GetUserId() != sess.GetUserId() {
			return nil, errLogin
		}
		check = func() ([]string, error) {
			return []string{"webauthn"}, a.verifyAssertion(ctx, ch, data, w.GetResponse())
		}
	}
	factors, err := a.limited(ctx, sess.GetUserId(), sourceKey(req.Peer().Addr), check)
	if err != nil {
		if connect.CodeOf(err) != connect.CodeResourceExhausted {
			a.s.audit(ctx, sess.GetUserId(), auditStepUpFailed, sess.GetSessionId(), map[string]any{
				"source": req.Peer().Addr, "error": errText(err)})
		}
		return nil, err
	}
	next := proto.Clone(sess).(*signv1.Session)
	next.IssuerNodeId = a.s.cfg.NodeID
	next.StepUpUntilMs = a.s.cfg.Now().Add(StepUpLifetime).UnixMilli()
	next.StepUpAuth = factors                         // question 133: the factors of this step-up
	next.StepUpChangeSet = req.Msg.GetChangeSetHash() // F31: the step-up for this change set (or none)
	signed, err := a.issue(next)
	if err != nil {
		return nil, err
	}
	a.s.audit(ctx, sess.GetUserId(), auditStepUp, sess.GetSessionId(), map[string]any{"source": req.Peer().Addr})
	return connect.NewResponse(&apiv1.StepUpResponse{Session: signed}), nil
}

// Logout revokes the session through Raft. The device signs the revocation (plans/13).
func (a *authService) Logout(ctx context.Context, req *connect.Request[apiv1.LogoutRequest]) (*connect.Response[apiv1.LogoutResponse], error) {
	sess, err := requireSession(ctx, false, a.s.cfg.Now())
	if err != nil {
		return nil, err
	}
	r := &raftv1.SessionRevocation{}
	if err := proto.Unmarshal(req.Msg.GetRevocation().GetBody(), r); err != nil || r.GetSessionId() != sess.GetSessionId() ||
		r.GetUserId() != sess.GetUserId() || r.GetDeviceId() != sess.GetDeviceId() {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the revocation is not for this session"))
	}
	payload, err := proto.Marshal(&raftv1.RevokeSession{Revocation: req.Msg.GetRevocation(), TimeMs: a.s.cfg.Now().UnixMilli()})
	if err != nil {
		return nil, err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_REVOKE_SESSION,
		Payload: payload, Signer: sess.GetUserId()})
	if err != nil {
		return nil, err
	}
	if err := a.s.apply(ctx, entry); err != nil {
		return nil, err
	}
	a.s.audit(ctx, sess.GetUserId(), auditLogout, sess.GetSessionId(), nil)
	return connect.NewResponse(&apiv1.LogoutResponse{}), nil
}

// SetOwnCredential checks the content of the encrypted records (this node has the credential key) and applies the
// change through Raft. The FSM checks the device signature and the step-up session (plans/15).
func (a *authService) SetOwnCredential(ctx context.Context, req *connect.Request[apiv1.SetOwnCredentialRequest]) (*connect.Response[apiv1.SetOwnCredentialResponse], error) {
	if err := a.credentialNode(); err != nil {
		return nil, err
	}
	d := deviceFrom(ctx)
	c := &raftv1.CredentialChange{}
	if err := proto.Unmarshal(req.Msg.GetChange().GetBody(), c); err != nil {
		return nil, invalid("malformed credential change")
	}
	if c.GetDeviceId() != d.id {
		return nil, invalid("the change is for another device")
	}
	for _, r := range c.GetRecords() {
		if r.GetType() != "webauthn" {
			// Release 0.36 (plan 32 §2.11): the state machine refuses it too; the text here is for the user.
			if err := a.localRefused(ctx, c.GetUserId()); err != nil {
				return nil, err
			}
			break
		}
	}
	now := a.s.cfg.Now()
	for _, r := range c.GetRecords() {
		sec, err := credential.Open(a.s.credentialPub(), a.s.credentialPriv(), r.GetData(), c.GetUserId(), r.GetId())
		if err != nil {
			return nil, invalid("a record is not encrypted to the credential key of this network, or not for this user")
		}
		switch r.GetType() {
		case "password":
			if err := credential.CheckPassword(sec.GetPassword()); err != nil {
				return nil, invalid(err.Error())
			}
		case "totp":
			if len(sec.GetTotpSeed()) < 16 {
				return nil, invalid("TOTP seed too short")
			}
			if _, ok := credential.VerifyTOTP(sec.GetTotpSeed(), req.Msg.GetTotpConfirmationCode(), now, 0); !ok {
				return nil, invalid("the TOTP confirmation code is wrong: check the authenticator and the clock")
			}
		case "recovery":
			if len(sec.GetRecovery().GetHashes()) != credential.RecoveryCodes {
				return nil, invalid("recovery codes")
			}
		case "webauthn":
			if sec.GetWebauthn() == nil {
				return nil, invalid("a webauthn record without a passkey")
			}
			if err := a.webauthnEnabled(ctx); err != nil {
				return nil, err
			}
			if err := a.verifyRegistration(ctx, c, req.Msg.GetWebauthnRegistration(), sec.GetWebauthn()); err != nil {
				return nil, err
			}
			// The public key in plain text (F21): the same as in the record (which the registration checked).
			if (len(r.GetPasskeyCredentialId()) > 0 || len(r.GetPasskeyPublicKey()) > 0) &&
				(!bytes.Equal(r.GetPasskeyCredentialId(), sec.GetWebauthn().GetCredentialId()) ||
					!bytes.Equal(r.GetPasskeyPublicKey(), sec.GetWebauthn().GetPublicKey())) {
				return nil, invalid("the plain passkey key is not the key of the record")
			}
		default:
			return nil, invalid("record type")
		}
	}
	payload, err := proto.Marshal(&raftv1.SetOwnCredential{Change: req.Msg.GetChange(), TimeMs: now.UnixMilli()})
	if err != nil {
		return nil, err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_SET_OWN_CREDENTIAL,
		Payload: payload, Signer: c.GetUserId()})
	if err != nil {
		return nil, err
	}
	if err := a.s.apply(ctx, entry); err != nil {
		return nil, err
	}
	a.s.log.Info("credentials set", "user", c.GetUserId(), "device", d.id, "records", len(c.GetRecords()))
	a.s.audit(ctx, c.GetUserId(), auditCredentialSet, c.GetUserId(), map[string]any{"device": d.id, "records": len(c.GetRecords())})
	return connect.NewResponse(&apiv1.SetOwnCredentialResponse{}), nil
}

// WhoAmI returns the device, the user (of the session, else the owner of the device) and the session.
func (a *authService) WhoAmI(ctx context.Context, _ *connect.Request[apiv1.WhoAmIRequest]) (*connect.Response[apiv1.WhoAmIResponse], error) {
	d := deviceFrom(ctx)
	resp := &apiv1.WhoAmIResponse{DeviceId: d.id, OsUser: d.osUser, Session: sessionFrom(ctx)}
	if n, err := a.s.network(ctx); err == nil {
		resp.NetworkName = n.name
		if err := a.authSettings(ctx, n.id, resp); err != nil {
			return nil, err
		}
	}
	user := ""
	if resp.Session != nil {
		user = resp.Session.GetUserId()
	} else {
		var owner sql.NullString
		if err := a.s.cfg.State.QueryRowContext(ctx, `SELECT owner_user_id FROM devices WHERE id = ?`, d.id).Scan(&owner); err != nil {
			return nil, err
		}
		user = owner.String
	}
	if user != "" {
		var n int
		if err := a.s.cfg.State.QueryRowContext(ctx, `SELECT login, (SELECT count(*) FROM credentials WHERE user_id = ?)
			FROM users WHERE id = ?`, user, user).Scan(&resp.Login, &n); err != nil {
			return nil, err
		}
		resp.UserId, resp.HasCredentials = user, n > 0
		devices, err := fsm.ReadUserDevices(ctx, a.s.cfg.State, user) // release 0.57 (plan 70 §10a)
		if err != nil {
			return nil, err
		}
		resp.DeviceCount, resp.DeviceLimit = devices.Count, devices.Limit
		if resp.DeviceLimitWaits, err = fsm.DeviceLimitWaits(ctx, a.s.cfg.State); err != nil {
			return nil, err
		}
		// Release 0.36 (plan 32 §2.11): the IdP of the account, and the password, TOTP or recovery codes.
		idpAccount, err := fsm.UserIdp(ctx, a.s.cfg.State, user)
		if err != nil {
			return nil, err
		}
		resp.IdpAccount = idpAccount
		if err := a.s.cfg.State.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM credentials WHERE user_id = ?
			AND type IN ('password', 'totp', 'recovery'))`, user).Scan(&resp.HasLocalCredentials); err != nil {
			return nil, err
		}
		var seen, maxAge int64
		if err := a.s.cfg.State.QueryRowContext(ctx, `SELECT i.name, p.seen_at_ms, i.browser_max_age_ms,
				coalesce(p.lapse_reason, '') FROM idp_proofs p JOIN idps i ON i.id = p.idp_id WHERE p.user_id = ?`, user).
			Scan(&resp.Idp, &seen, &maxAge, &resp.IdpLapse); err == nil && maxAge > 0 {
			resp.IdpLoginDueMs = seen + maxAge
		}
		roles, err := column(ctx, a.s.cfg.State, `SELECT role FROM acting_roles WHERE user_id = ? ORDER BY role`, user)
		if err != nil {
			return nil, err
		}
		resp.Roles = roles
		if resp.Session != nil { // also a user without a role: "add device" is a change too
			if err := a.s.changeDevice(ctx, user); err != nil {
				var ce *connect.Error
				if !errors.As(err, &ce) || ce.Code() != connect.CodeFailedPrecondition {
					return nil, err
				}
				resp.ReadOnlyReason = ce.Message()
			}
		}
	}
	return connect.NewResponse(resp), nil
}

// authSettings fills the methods of the network, the step-up policy and the recommendation of question 133: the
// policy webauthn is possible (the method is on, each active owner and admin has a passkey) and not set.
func (a *authService) authSettings(ctx context.Context, networkID string, resp *apiv1.WhoAmIResponse) error {
	methods, err := column(ctx, a.s.cfg.State, `SELECT method FROM network_auth_methods WHERE network_id = ? ORDER BY method`, networkID)
	if err != nil {
		return err
	}
	resp.AuthMethods = methods
	idps, err := column(ctx, a.s.cfg.State, `SELECT name FROM idps WHERE network_id = ? ORDER BY name`, networkID)
	if err != nil {
		return err
	}
	resp.Idps = idps
	if resp.LocalCredentials, err = fsm.OidcLocalCredentials(ctx, a.s.cfg.State, networkID); err != nil {
		return err
	}
	var lack, admins int
	if err := a.s.cfg.State.QueryRowContext(ctx, `SELECT step_up_critical, step_up_each_change, restricted_for_users, (SELECT count(*) FROM users u
		WHERE u.network_id = n.id
		AND u.state = 'active' AND EXISTS (SELECT 1 FROM user_roles r WHERE r.user_id = u.id AND r.role IN ('owner', 'admin'))
		AND NOT EXISTS (SELECT 1 FROM credentials c WHERE c.user_id = u.id AND c.type = 'webauthn')),
		(SELECT count(*) FROM users u WHERE u.network_id = n.id AND u.state = 'active'
			AND EXISTS (SELECT 1 FROM user_roles r WHERE r.user_id = u.id AND r.role IN ('owner', 'admin')))
		FROM networks n WHERE n.id = ?`, networkID).Scan(&resp.StepUpCritical, &resp.StepUpEachChange, &resp.RestrictedForUsers,
		&lack, &admins); err != nil {
		return err
	}
	resp.RecommendEachChange = !resp.StepUpEachChange && admins >= 2 // S-03 of the review of 2026-11-29
	resp.RecommendPasskeyStepUp = resp.StepUpCritical == "any" && lack == 0 && slices.Contains(methods, "webauthn")
	return nil
}

// localRefused refuses the local credentials of a user of an IdP when oidc.local_credentials is refused (release
// 0.36, plan 32 §2.11): the error names the IdP.
func (a *authService) localRefused(ctx context.Context, userID string) error {
	n, err := a.s.network(ctx)
	if err != nil {
		return err
	}
	refused, idp, err := fsm.LocalCredentialsRefusedFor(ctx, a.s.cfg.State, n.id, userID)
	if err != nil {
		return err
	}
	if refused {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New(fsm.RefusedText(idp)))
	}
	return nil
}
