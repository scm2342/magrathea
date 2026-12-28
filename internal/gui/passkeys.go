package gui

// Passkeys in the web GUI (plans/29, release 0.12; questions 138 to 140): the script of the GUI calls the WebAuthn
// API of the browser; the GUI server keeps the challenge token of the node and calls the client library.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/devclient"
)

// ceremonyLife is the time of a passkey ceremony in the GUI (the token of the node is valid for 5 minutes).
const ceremonyLife = 5 * time.Minute

// ceremony is a passkey ceremony between /webauthn/begin and /webauthn/finish.
type ceremony struct {
	kind      string
	review    string // the review of a step-up for a change set (F31)
	challenge *signv1.Signed
	created   time.Time
}

func (s *Server) passkeyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /account", s.accountPage)
	s.credentialRoutes(mux)
	mux.HandleFunc("POST /account/step-up", s.accountStepUp)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("POST /account/passkeys/{id}/remove", s.removePasskey)
	if !s.o.InApp { // plan 46 §3.8: no passkeys in the WebView
		mux.HandleFunc("POST /webauthn/begin", s.webauthnBegin)
		mux.HandleFunc("POST /webauthn/finish", s.webauthnFinish)
	}
	mux.HandleFunc("GET /done", s.donePage)
}

// origin is the origin of the GUI for the passkeys: the RP ID is localhost (plans/13).
func (s *Server) origin() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return "http://localhost:" + strconv.Itoa(s.port)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// webauthnBegin starts a ceremony: {"kind": "register"|"login"|"step-up"} → {"id", "options"}.
func (s *Server) webauthnBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind   string `json:"kind"`
		Review string `json:"review"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		jsonError(w, http.StatusBadRequest, "malformed request")
		return
	}
	switch in.Kind {
	case "register", "login", "step-up", "approve":
	default:
		jsonError(w, http.StatusBadRequest, "kind: register, login, step-up or approve")
		return
	}
	if r.Host != "localhost:"+strconv.Itoa(s.port) {
		jsonError(w, http.StatusBadRequest, "passkeys need the address http://localhost:"+strconv.Itoa(s.port)+
			" (the RP ID of the passkeys is localhost)")
		return
	}
	if in.Kind == "approve" {
		s.beginApproval(w, r, in.Review)
		return
	}
	var options []byte
	var ch *signv1.Signed
	err := s.do(r, func(ctx context.Context) error {
		login := ""
		if in.Kind == "login" {
			who, err := s.b.WhoAmI(ctx)
			if err != nil && connect.CodeOf(err) != connect.CodeUnauthenticated {
				return err
			}
			login = who.GetLogin()
		}
		var err error
		options, ch, err = s.b.BeginWebAuthn(ctx, in.Kind, login, s.origin())
		return err
	})
	if err != nil {
		jsonError(w, http.StatusConflict, passkeyError(in.Kind, err))
		return
	}
	id := randomToken()[:16]
	s.mu.Lock()
	now := s.o.Now()
	for k, c := range s.ceremonies {
		if now.Sub(c.created) > ceremonyLife {
			delete(s.ceremonies, k)
		}
	}
	s.ceremonies[id] = &ceremony{kind: in.Kind, review: in.Review, challenge: ch, created: now}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "options": json.RawMessage(options)})
}

// passkeyError is the message for the user: without the codes of the API.
func passkeyError(kind string, err error) string {
	var ce *connect.Error
	if errors.As(err, &ce) {
		if kind == "login" && ce.Code() == connect.CodeUnauthenticated {
			return "No passkey of this user, or the login failed."
		}
		return ce.Message()
	}
	return err.Error()
}

// webauthnFinish ends a ceremony: {"id", "response", "name"} → {"next"}.
func (s *Server) webauthnFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID       string          `json:"id"`
		Response json.RawMessage `json:"response"`
		Name     string          `json:"name"`
		Next     string          `json:"next"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		jsonError(w, http.StatusBadRequest, "malformed request")
		return
	}
	s.mu.Lock()
	c := s.ceremonies[in.ID]
	delete(s.ceremonies, in.ID) // single use
	s.mu.Unlock()
	if c == nil || s.o.Now().Sub(c.created) > ceremonyLife {
		jsonError(w, http.StatusConflict, "The passkey request is no longer valid; try again.")
		return
	}
	next := safeNext(in.Next)
	notice, res := "", loginResult{}
	if c.kind == "approve" {
		s.finishApproval(w, c, in.Response, next)
		return
	}
	err := s.do(r, func(ctx context.Context) error {
		switch c.kind {
		case "register":
			return s.b.RegisterPasskey(ctx, in.Name, c.challenge, in.Response)
		case "login":
			if err := s.b.LoginWebAuthn(ctx, c.challenge, in.Response); err != nil {
				return err
			}
			s.loggedIn(ctx)
			res = s.loginNotice(ctx) // plan 68 §4.6
			notice = res.notice
		default:
			var rv *review
			if c.review != "" {
				rv = s.getReview(c.review)
			}
			if rv != nil && rv.stepUpFor != nil {
				if err := s.b.StepUpWebAuthnFor(ctx, rv.stepUpFor, c.challenge, in.Response); err != nil {
					return err
				}
				s.mu.Lock()
				rv.passkeyDone = true
				s.mu.Unlock()
			} else if err := s.b.StepUpWebAuthn(ctx, c.challenge, in.Response); err != nil {
				return err
			}
		}
		if s.o.OnLogin != nil {
			return s.o.OnLogin()
		}
		return nil
	})
	if err != nil {
		jsonError(w, http.StatusConflict, passkeyError(c.kind, err))
		return
	}
	if s.o.LoginOnly && c.kind == "login" {
		next = "/done"
	} else if notice != "" && notice != "Logged in." { // the page with the passkey shows "Logged in." itself
		next = withQuery(next, "notice="+urlQuery(notice))
	}
	if !s.o.LoginOnly || c.kind != "login" {
		next = res.path(next)
	}
	writeJSON(w, http.StatusOK, map[string]string{"next": s.url(next)})
}

// ---- Account (plans/29): the credentials of the own user, the passkeys.

type accountView struct {
	Off          bool // passkeys are off in the network (auth.methods)
	Recommend    bool // owner or admin: the step-up policy webauthn is possible (question 133)
	EachChange   bool // owner or admin: two or more admins, and no step-up for each change set (S-03)
	Policy       string
	StepUp       bool // the step-up of the session is valid
	StepUpUntil  string
	Passkeys     []*apiv1.OwnCredential
	Others       []*apiv1.OwnCredential
	CanAdd       bool
	Idps         []string // a step-up with an identity provider (release 0.21)
	DeviceNotice string   // from 80 % of the device limit (plan 70 §10a)
	IdpNotice    string   // a lapse, or a browser login at the IdP that is due (plan 32 §2.3)
	Idp          string   // the IdP of the account of the user
	// Access is the network access of this device in the warning or ended, with "Log in" (plan 68 §4.5, §4.8).
	Access devclient.Access
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "account", "Account")
	if !d.LoggedIn {
		http.Redirect(w, r, "/login?next=/account", http.StatusSeeOther)
		return
	}
	v := &accountView{Off: !slices.Contains(d.Who.GetAuthMethods(), "webauthn"), Policy: d.Who.GetStepUpCritical(),
		Recommend: d.Who.GetRecommendPasskeyStepUp() && slices.ContainsFunc(d.Who.GetRoles(), func(r string) bool {
			return r == "owner" || r == "admin"
		})}
	v.EachChange = d.Who.GetRecommendEachChange() && slices.ContainsFunc(d.Who.GetRoles(), func(r string) bool {
		return r == "owner" || r == "admin"
	})
	now := s.o.Now()
	if until := time.UnixMilli(d.Who.GetSession().GetStepUpUntilMs()); until.After(now.Add(30 * time.Second)) {
		v.StepUp, v.StepUpUntil = true, until.Local().Format("15:04")
	}
	var creds []*apiv1.OwnCredential
	if err := s.do(r, func(ctx context.Context) (err error) { creds, err = s.b.OwnCredentials(ctx); return err }); err != nil {
		d.Error = addErr(d.Error, "credentials", err)
	}
	for _, c := range creds {
		if c.GetType() == "webauthn" {
			v.Passkeys = append(v.Passkeys, c)
		} else {
			v.Others = append(v.Others, c)
		}
	}
	v.CanAdd = len(v.Passkeys) < 10
	v.Idps, v.Idp = d.Who.GetIdps(), d.Who.GetIdp()
	if l := d.Who.GetIdpLapse(); l != "" {
		v.IdpNotice = "Your account at the IdP " + d.Who.GetIdp() + " lapsed (" + l + "): your devices are off the " +
			"network until a login with the IdP."
	} else if due := d.Who.GetIdpLoginDueMs(); due > 0 && time.UnixMilli(due).Sub(now) < 3*24*time.Hour {
		v.IdpNotice = "A login at the IdP " + d.Who.GetIdp() + " is due before " +
			time.UnixMilli(due).Local().Format(time.DateTime) + "."
	}
	v.DeviceNotice = admin.DeviceLimitNotice(d.Who)          // plan 70 §10a
	if st, err := s.b.LocalStatus(r.Context()); err == nil { // plan 68 §5: the state also on Account
		if a := devclient.AccessOf(st, now.Local(), d.Who.GetLogin()); a.State == devclient.AccessWarning ||
			a.State == devclient.AccessEnded {
			v.Access = a
		}
	}
	d.Page = v
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "account", d, http.StatusOK)
}

// accountStepUp renews the step-up with the password and TOTP (a passkey: the script, kind step-up).
func (s *Server) accountStepUp(w http.ResponseWriter, r *http.Request) {
	err := s.do(r, func(ctx context.Context) error {
		if err := s.b.StepUp(ctx, r.PostFormValue("password"), r.PostFormValue("code")); err != nil {
			return err
		}
		if s.o.OnLogin != nil {
			return s.o.OnLogin()
		}
		return nil
	})
	if err != nil {
		fail(w, r, "/account", "Step-up: "+errText(err))
		return
	}
	redirect(w, r, "/account", "Step-up done.")
}

// logout ends the session of the user on this device (magrathea logout; plan 55 §6) and stores the session file
// without it.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.endSession() // also when the node does not answer: the person leaves the GUI
	err := s.do(r, func(ctx context.Context) error {
		if err := s.b.Logout(ctx); err != nil {
			return err
		}
		if s.o.OnLogin != nil {
			return s.o.OnLogin()
		}
		return nil
	})
	if err != nil {
		fail(w, r, "/account", "Log out: "+errText(err))
		return
	}
	redirect(w, r, "/login", "Logged out.")
}

// endSession ends the session of the GUI (S-536): it deletes the reviews (their results have join texts, tokens and
// keys), the new TOTP secrets that wait for their code, the passkey ceremonies and the last identity. A review that a
// request of the old session adds later is not valid (sessionGen).
func (s *Server) endSession() {
	s.mu.Lock()
	s.sessionGen++
	clear(s.reviews)
	clear(s.pendingCreds)
	clear(s.ceremonies)
	s.mu.Unlock()
	s.whoMu.Lock()
	s.who = nil
	s.whoMu.Unlock()
}

// loggedIn is called in s.do after a login. A login of another user than the last identity (a user switch, or an
// unknown last identity) ends the session of the GUI before it (endSession); a new login of the same user (an expired
// session) keeps the reviews.
func (s *Server) loggedIn(ctx context.Context) {
	s.whoMu.Lock()
	before := s.who.GetUserId()
	s.whoMu.Unlock()
	who, err := s.b.WhoAmI(ctx)
	if err != nil || before == "" || who.GetUserId() != before {
		s.endSession()
	}
	if err == nil {
		s.keepWho(who)
	}
}

// removePasskey removes a passkey of the own user (question 140; the node needs the step-up).
func (s *Server) removePasskey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.do(r, func(ctx context.Context) error { return s.b.RemovePasskey(ctx, id) })
	if err != nil {
		fail(w, r, "/account", "Remove the passkey: "+passkeyError("register", err))
		return
	}
	redirect(w, r, "/account", "The passkey is removed.")
}

// donePage ends `magrathea login -webauthn` (Options.LoginOnly).
func (s *Server) donePage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "done", "Logged in")
	s.pages.renderStatus(w, r, "done", d, http.StatusOK)
	if s.o.LoginOnly && d.LoggedIn && s.o.Done != nil {
		go func() {
			time.Sleep(500 * time.Millisecond) // the page is sent first
			s.o.Done()
		}()
	}
}

// beginApproval starts the passkey of an approval (F21, question 150): the review makes the approval; its hash is
// the challenge. The options are those of navigator.credentials.get for the passkeys of the GUI (RP ID localhost).
func (s *Server) beginApproval(w http.ResponseWriter, r *http.Request, reviewID string) {
	rv := s.getReview(reviewID)
	if rv == nil || !rv.passkeyApprove || rv.passkeyBegin == nil {
		jsonError(w, http.StatusConflict, reviewExpired)
		return
	}
	var challenge []byte
	if err := s.do(r, func(ctx context.Context) (err error) { challenge, err = rv.passkeyBegin(ctx); return err }); err != nil {
		jsonError(w, http.StatusConflict, passkeyError("approve", err))
		return
	}
	options, err := json.Marshal(map[string]any{"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"rpId": "localhost", "userVerification": "required", "timeout": int(ceremonyLife / time.Millisecond)})
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := randomToken()[:16]
	s.mu.Lock()
	s.ceremonies[id] = &ceremony{kind: "approve", review: reviewID, created: s.o.Now()}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "options": json.RawMessage(options)})
}

// finishApproval keeps the assertion of the browser in the review; the script then applies the review.
func (s *Server) finishApproval(w http.ResponseWriter, c *ceremony, response json.RawMessage, next string) {
	rv := s.getReview(c.review)
	if rv == nil {
		jsonError(w, http.StatusConflict, reviewExpired)
		return
	}
	var resp struct {
		RawID    string `json:"rawId"`
		Response struct {
			AuthenticatorData string `json:"authenticatorData"`
			ClientDataJSON    string `json:"clientDataJSON"`
			Signature         string `json:"signature"`
		} `json:"response"`
	}
	dec := func(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); return b }
	if json.Unmarshal(response, &resp) != nil {
		jsonError(w, http.StatusBadRequest, "malformed passkey response")
		return
	}
	pa := &raftv1.PasskeyAssertion{CredentialId: dec(resp.RawID), AuthenticatorData: dec(resp.Response.AuthenticatorData),
		ClientDataJson: dec(resp.Response.ClientDataJSON), Signature: dec(resp.Response.Signature)}
	s.mu.Lock()
	rv.assertion = pa
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"next": s.url(next)})
}
