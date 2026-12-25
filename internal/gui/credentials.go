package gui

// The credentials of the own user in the GUI (release 0.16.1, plans/29; the decision of the user 2026-11-29): the
// first setup (password, TOTP, recovery codes) without a session, and the changes with a session (the server checks
// the step-up, as for the CLI). Mitigations of the browser: no-store (all pages), autocomplete="new-password", no
// secret in a URL, the TOTP secret only in the memory of the GUI until the confirmation (10 minutes), the recovery
// codes only in the answer of the confirmation, and a note about browser extensions.

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"github.com/scm2342/magrathea/internal/localcred"
	"html/template"
	"net/http"
	"time"

	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/credential"
)

// totpLife is the time of a new TOTP secret in the memory of the GUI before its confirmation.
const totpLife = 10 * time.Minute

// pendingCredentials is a change that waits for the code of the authenticator (its TOTP secret).
type pendingCredentials struct {
	password string
	seed     []byte
	setup    bool // the first setup: also the recovery codes
	created  time.Time
}

type credentialsView struct {
	// RefusedIdp (release 0.36, plan 32 §2.11): the network refuses a password and TOTP for this user of an IdP: the
	// page offers no setup and names the IdP.
	RefusedIdp               string
	HasCredentials, LoggedIn bool
	Login, Account           string
	MinPassword              int
	// The second step: the QR code and the text of the new TOTP secret.
	ID     string
	QR     template.HTML
	Secret string
	// The result: the recovery codes (once).
	Codes []string
	Done  string
}

func (s *Server) credentialRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /credentials", s.credentialsPage)
	mux.HandleFunc("POST /credentials/start", s.credentialsStart)
	mux.HandleFunc("POST /credentials/confirm", s.credentialsConfirm)
	mux.HandleFunc("POST /credentials/password", s.credentialsPassword)
	mux.HandleFunc("POST /credentials/recovery", s.credentialsRecovery)
}

func (s *Server) credentialsView(r *http.Request) (*pageData, *credentialsView) {
	d := s.base(r, "credentials", "Credentials")
	v := &credentialsView{HasCredentials: d.Who.GetHasCredentials(), LoggedIn: d.LoggedIn, Login: d.Who.GetLogin(),
		MinPassword: credential.MinPassword, Account: d.Who.GetLogin()}
	if d.Who.GetNetworkName() != "" {
		v.Account += "@" + d.Who.GetNetworkName()
	}
	if d.Who.GetLocalCredentials() == localcred.Refused {
		v.RefusedIdp = d.Who.GetIdpAccount()
	}
	return d, v
}

func (s *Server) credentialsPage(w http.ResponseWriter, r *http.Request) {
	d, v := s.credentialsView(r)
	d.Page = v
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "credentials", d, http.StatusOK)
}

// newPassword checks the two fields of a new password; problem is the text for the page.
func newPassword(r *http.Request) (password, problem string) {
	p := r.PostFormValue("password")
	switch {
	case p != r.PostFormValue("password2"):
		return "", "The two passwords are not the same"
	case len(p) < credential.MinPassword:
		return "", fmt.Sprintf("The password needs at least %d characters", credential.MinPassword)
	}
	return p, ""
}

// credentialsStart makes a new TOTP secret: the first setup (with the new password) or a new TOTP. The page shows it
// for the authenticator; the confirmation with a code sets the credentials.
func (s *Server) credentialsStart(w http.ResponseWriter, r *http.Request) {
	const back = "/credentials"
	d, v := s.credentialsView(r)
	p := &pendingCredentials{setup: !v.HasCredentials, created: s.o.Now()}
	switch {
	case v.RefusedIdp != "":
		fail(w, r, back, localcred.RefusedText(v.RefusedIdp)+"; nothing changed.")
		return
	case v.HasCredentials && !v.LoggedIn:
		fail(w, r, "/login?next=/credentials", "Log in first: you have credentials already.")
		return
	case p.setup:
		var problem string
		if p.password, problem = newPassword(r); problem != "" {
			fail(w, r, back, problem+"; nothing changed.")
			return
		}
	}
	seed, err := credential.NewTOTPSeed(rand.Reader)
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	p.seed = seed
	s.mu.Lock()
	if s.pendingCreds == nil {
		s.pendingCreds = map[string]*pendingCredentials{}
	}
	for id, old := range s.pendingCreds {
		if s.o.Now().Sub(old.created) > totpLife {
			delete(s.pendingCreds, id)
		}
	}
	v.ID = randomToken()[:16]
	s.pendingCreds[v.ID] = p
	s.mu.Unlock()
	v.Secret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed)
	if v.QR, err = qrSVG(credential.TOTPURI(seed, "Magrathea", v.Account)); err != nil {
		d.Error = addErr(d.Error, "QR code", err)
	}
	d.Page = v
	s.pages.renderStatus(w, r, "credentials", d, http.StatusOK)
}

// credentialsConfirm sets the credentials with the code of the authenticator for the new secret.
func (s *Server) credentialsConfirm(w http.ResponseWriter, r *http.Request) {
	const back = "/credentials"
	id := r.PostFormValue("id")
	s.mu.Lock()
	p := s.pendingCreds[id]
	if p != nil && s.o.Now().Sub(p.created) > totpLife {
		delete(s.pendingCreds, id)
		p = nil
	}
	s.mu.Unlock()
	if p == nil {
		fail(w, r, back, "The new TOTP secret is no longer valid (10 minutes); start again.")
		return
	}
	cr := admin.Credentials{Password: p.password, TOTPSeed: p.seed, TOTPCode: r.PostFormValue("code"),
		NewRecoveryCodes: p.setup}
	done := "The credentials are set."
	if !p.setup {
		done = "The new authenticator is set: the old TOTP secret does not work any more."
	}
	s.finishCredentials(w, r, cr, done, func() {
		s.mu.Lock()
		delete(s.pendingCreds, id)
		s.mu.Unlock()
	})
}

// credentialsPassword changes the password (a session with a step-up).
func (s *Server) credentialsPassword(w http.ResponseWriter, r *http.Request) {
	p, problem := newPassword(r)
	if problem != "" {
		fail(w, r, "/credentials", problem+"; nothing changed.")
		return
	}
	s.finishCredentials(w, r, admin.Credentials{Password: p}, "The password is changed.", nil)
}

// credentialsRecovery makes new recovery codes (a session with a step-up); the old ones end.
func (s *Server) credentialsRecovery(w http.ResponseWriter, r *http.Request) {
	s.finishCredentials(w, r, admin.Credentials{NewRecoveryCodes: true},
		"New recovery codes are set: the old ones do not work any more.", nil)
}

// finishCredentials sets the credentials and shows the result text (the recovery codes once, in this answer only).
func (s *Server) finishCredentials(w http.ResponseWriter, r *http.Request, cr admin.Credentials, result string, done func()) {
	var codes []string
	err := s.do(r, func(ctx context.Context) (err error) { codes, err = s.b.SetCredentials(ctx, cr); return err })
	if err != nil {
		fail(w, r, "/credentials", withHint("The credentials: "+errText(err), " (a change needs a session with a step-up: "+
			"Account)"))
		return
	}
	if done != nil {
		done()
	}
	d, v := s.credentialsView(r)
	v.Codes, v.Done = codes, result
	d.Page = v
	s.pages.renderStatus(w, r, "credentials", d, http.StatusOK)
}
