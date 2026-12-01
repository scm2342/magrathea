package server

import (
	"context"
	"crypto/sha256"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/oidctest"
)

// oidcEnv is a network with an IdP (a fake IdP), a SCIM token, and the OIDC user dana (account sub-dana) with an
// active device.
type oidcEnv struct {
	*scimEnv
	ip   *oidctest.IdP
	user string
	auth apiv1connect.AuthServiceClient
	hc   *http.Client // the client of the device of dana
}

func (e *oidcEnv) danaClient() *http.Client { return e.hc }

func newOidcEnv(t *testing.T) *oidcEnv { t.Helper(); return newOidcEnvKey(t, "sub") }

// newOidcEnvKey is newOidcEnv with another key claim (the fake IdP sends it with the value oid-dana) and two
// clients (browser mg, web mg-web).
func newOidcEnvKey(t *testing.T, keyClaim string) *oidcEnv {
	t.Helper()
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := credential.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	e.srv.credMu.Lock()
	e.srv.cfg.CredentialPub, e.srv.cfg.CredentialPriv = pub, priv
	e.srv.credMu.Unlock()
	ip := oidctest.New("mg")
	t.Cleanup(ip.Close)
	idp := mustID(ids.Idp)
	token := "mgscim_test-token"
	sum := sha256.Sum256([]byte(token))
	if keyClaim != "sub" {
		ip.Claims = map[string]any{keyClaim: "oid-dana"}
	}
	if res := e.changeSet(owner, op(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: ip.Issuer, InsecureHttp: true, KeyClaim: keyClaim,
		LoginClaim: "preferred_username", Coupling: "account", Clients: []*raftv1.IdpClient{{Kind: "browser",
			ClientId: "mg", Auth: "none"}, {Kind: "web", ClientId: "mg-web", Auth: "none"}}}), op(&raftv1.SetIdentityRules{Text: "enroll corp mode auto\n"}),
		op(&raftv1.SetScimToken{IdpId: idp, TokenHash: sum[:]})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// The OIDC user dana enrolls a device (the first login makes the user).
	ip.Subject = "sub-dana"
	req, signer, _ := e.enrollRequest("", "dana-pc", func(b *apiv1.EnrollBody) { b.TokenHash, b.Idp = nil, "corp" })
	ec := e.enrollClient()
	begin, err := ec.BeginOidcEnroll(ctx, connect.NewRequest(&apiv1.BeginOidcEnrollRequest{Body: req.GetBody(), Flow: "device"}))
	if err != nil {
		t.Fatal(err)
	}
	ip.Approve(begin.Msg.GetBegin().GetUserCode())
	en, err := ec.CompleteOidcEnroll(ctx, connect.NewRequest(&apiv1.CompleteOidcEnrollRequest{
		Challenge: begin.Msg.GetBegin().GetChallenge(), Body: req.GetBody()}))
	if err != nil {
		t.Fatal(err)
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, en.Msg.GetEnrollment().GetDeviceId()).
		Scan(&user); err != nil {
		t.Fatal(err)
	}
	hc := apiclient.New([][]byte{e.net.TLSPin}, signer, e.net.NodeID)
	return &oidcEnv{scimEnv: &scimEnv{env: e, owner: owner, idp: idp, token: token}, ip: ip, user: user,
		auth: apiv1connect.NewAuthServiceClient(hc, e.url), hc: hc}
}

// login is an OIDC login with the device grant through the API; with a session: a step-up of it.
func (e *oidcEnv) login(session *signv1.Signed) (*signv1.Signed, error) {
	ctx := context.Background()
	breq := connect.NewRequest(&apiv1.BeginOidcLoginRequest{Idp: "corp", Flow: "device", StepUp: session != nil})
	e.withSession(breq.Header(), session)
	begin, err := e.auth.BeginOidcLogin(ctx, breq)
	if err != nil {
		return nil, err
	}
	e.ip.Approve(begin.Msg.GetUserCode())
	creq := connect.NewRequest(&apiv1.CompleteOidcLoginRequest{Challenge: begin.Msg.GetChallenge()})
	e.withSession(creq.Header(), session)
	resp, err := e.auth.CompleteOidcLogin(ctx, creq)
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetSession(), nil
}

func (e *oidcEnv) withSession(h http.Header, s *signv1.Signed) {
	if s == nil {
		return
	}
	v, err := EncodeSession(s)
	if err != nil {
		e.t.Fatal(err)
	}
	h.Set(SessionHeader, v)
}

// whoAmI reports whether the node accepts the session.
func (e *oidcEnv) sessionValid(s *signv1.Signed) bool {
	e.t.Helper()
	req := connect.NewRequest(&apiv1.WhoAmIRequest{})
	e.withSession(req.Header(), s)
	resp, err := e.auth.WhoAmI(context.Background(), req)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp.Msg.GetSession() != nil
}

// TestScimDeactivatedNoSession (S-02, finding 8 of the assessment of 2026-12-01): a user that SCIM deactivated gets
// no session and no step-up, and the sessions before the deactivation end; a held deactivation (the mass brake) is
// not applied; SCIM active again permits the login. Through the API: the SCIM requests of the edge and the OIDC
// login of the device.
func TestScimDeactivatedNoSession(t *testing.T) {
	e := newOidcEnv(t)
	u := e.scimDo(t, http.MethodPost, "/Users", `{"externalId":"sub-dana","userName":"dana@corp.example","active":true}`, 201)
	if u["id"] != e.user {
		t.Fatalf("SCIM did not adopt the owner: %v", u)
	}
	before, err := e.login(nil)
	if err != nil {
		t.Fatalf("the login of an active user: %v", err)
	}
	if !e.sessionValid(before) {
		t.Fatal("the session is not valid")
	}

	e.scimDo(t, http.MethodPatch, "/Users/"+e.user, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 200)
	if _, err := e.login(nil); connect.CodeOf(err) != connect.CodeUnauthenticated || !strings.Contains(err.Error(), "SCIM") {
		t.Errorf("the login of a deactivated user: %v", err)
	}
	if e.sessionValid(before) {
		t.Error("a session from before the deactivation is valid")
	}
	if _, err := e.login(before); err == nil {
		t.Error("a step-up of a deactivated user")
	}

	// Active again: the login resumes the lapse scim.
	e.scimDo(t, http.MethodPatch, "/Users/"+e.user, `{"Operations":[{"op":"replace","path":"active","value":true}]}`, 200)
	again, err := e.login(nil)
	if err != nil {
		t.Fatalf("the login after the reactivation: %v", err)
	}
	if _, err := e.login(again); err != nil {
		t.Errorf("a step-up after the reactivation: %v", err)
	}
	if e.sessionValid(before) {
		t.Error("a session from before the deactivation is valid after the reactivation")
	}

	// A held deactivation (the mass brake): not applied, the user stays active.
	if _, err := e.state.Exec(`INSERT INTO scim_held VALUES (?, ?, ?)`, e.user, e.idp, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE scim_users SET active = 0 WHERE user_id = ?`, e.user); err != nil {
		t.Fatal(err)
	}
	if _, err := e.login(nil); err != nil {
		t.Errorf("the login with a held deactivation: %v", err)
	}
	if !e.sessionValid(again) {
		t.Error("a session with a held deactivation is not valid")
	}
}

// TestOidcRoleDeviceSession (S-16, ADR-0057): a session of an OIDC device that no approver confirmed does not count
// for a user with a role; the confirmation makes it count.
func TestOidcRoleDeviceSession(t *testing.T) {
	e := newOidcEnv(t)
	var device string
	if err := e.state.QueryRow(`SELECT id FROM devices WHERE owner_user_id = ? AND oidc_unconfirmed = 1`, e.user).
		Scan(&device); err != nil {
		t.Fatalf("the mark of the OIDC device: %v", err)
	}
	s, err := e.login(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !e.sessionValid(s) {
		t.Fatal("a user without a role: the session is not valid")
	}
	if res := e.changeSet(e.owner, op(&raftv1.SetUserRoles{UserId: e.user, Roles: []string{"viewer"}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if e.sessionValid(s) {
		t.Error("a user with a role on an OIDC device that no approver confirmed: the session is valid")
	}
	if res := e.changeSet(e.owner, op(&raftv1.ConfirmOidcDevice{DeviceId: device})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if !e.sessionValid(s) {
		t.Error("after the confirmation: the session is not valid")
	}
}

// TestChangeFromForeignDevice (a bug report of 2026-12-01): a session of a user on a device of another owner can
// read, but the preview, the submit and the approval of a change set fail at once with the reason, not only at the
// apply in the state machine.
func TestChangeFromForeignDevice(t *testing.T) {
	e := newOidcEnv(t)
	ctx := context.Background()
	// dana logs in on the laptop of the owner.
	hc := apiclient.New([][]byte{e.net.TLSPin}, e.owner.signer, e.net.NodeID)
	auth := apiv1connect.NewAuthServiceClient(hc, e.url)
	begin, err := auth.BeginOidcLogin(ctx, connect.NewRequest(&apiv1.BeginOidcLoginRequest{Idp: "corp", Flow: "device"}))
	if err != nil {
		t.Fatal(err)
	}
	e.ip.Approve(begin.Msg.GetUserCode())
	done, err := auth.CompleteOidcLogin(ctx, connect.NewRequest(&apiv1.CompleteOidcLoginRequest{Challenge: begin.Msg.GetChallenge()}))
	if err != nil {
		t.Fatal(err)
	}
	foreign := done.Msg.GetSession()
	preview := func(c *http.Client, s *signv1.Signed) error {
		req := connect.NewRequest(&apiv1.PreviewChangeSetRequest{Operations: []*raftv1.Operation{
			{Op: &raftv1.Operation_CreateGroup{CreateGroup: &raftv1.CreateGroup{Id: mustID(ids.Group), Name: "g"}}}}})
		e.withSession(req.Header(), s)
		_, err := apiv1connect.NewChangeServiceClient(c, e.url).PreviewChangeSet(ctx, req)
		return err
	}
	if err := preview(hc, foreign); connect.CodeOf(err) != connect.CodeFailedPrecondition ||
		!strings.Contains(err.Error(), "this device belongs to alice") || !strings.Contains(err.Error(), "can only read") {
		t.Errorf("a preview on the device of the owner: %v", err)
	}
	// The session can read.
	req := connect.NewRequest(&apiv1.WhoAmIRequest{})
	e.withSession(req.Header(), foreign)
	if resp, err := auth.WhoAmI(ctx, req); err != nil || resp.Msg.GetSession() == nil {
		t.Errorf("the session on the device of the owner: %v", err)
	} else if r := resp.Msg.GetReadOnlyReason(); !strings.Contains(r, "this device belongs to alice") {
		t.Errorf("WhoAmI on the device of the owner: the reason %q (release 0.27: the frontends are read-only)", r)
	}
	// On the own device: no such refusal (the state machine checks the roles).
	own, err := e.login(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := preview(e.danaClient(), own); err != nil && strings.Contains(err.Error(), "belongs to") {
		t.Errorf("a preview on the own device: %v", err)
	}
	req = connect.NewRequest(&apiv1.WhoAmIRequest{})
	e.withSession(req.Header(), own)
	if resp, err := apiv1connect.NewAuthServiceClient(e.danaClient(), e.url).WhoAmI(ctx, req); err != nil ||
		resp.Msg.GetReadOnlyReason() != "" {
		t.Errorf("WhoAmI on the own device: %q %v", resp.Msg.GetReadOnlyReason(), err)
	}
}
