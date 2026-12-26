package tui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/localcred"
)

// loginForm asks for the password and the TOTP code (or a recovery code). The input is not visible.
type loginForm struct {
	login    string
	fields   [2]textinput.Model // password, code
	focus    int
	recovery bool
	stepUp   bool // the step-up of the session: password and TOTP code, no recovery code
	// forChange: the step-up for one change set (the step-up for each change, question 141)
	forChange bool
	idpOnly   bool // the user can log in only with the IdP: no password fields; enter starts the IdP login
	busy      bool
	err       string
	// OIDC (release 0.21, plan 32): the identity providers, the selected one, and the device grant that runs.
	idps     []string
	idp      int
	userCode string
	verify   string
	cancel   context.CancelFunc
}

func newLoginForm(login string, idps []string) *loginForm {
	f := &loginForm{login: login, idps: slices.Clone(idps)}
	for i := range f.fields {
		t := newInput()
		t.EchoMode = textinput.EchoPassword
		t.EchoCharacter = '•'
		t.Prompt = ""
		f.fields[i] = t
	}
	// The TOTP code is visible (valid only once and for 30 s); a recovery code is not.
	f.fields[1].EchoMode = textinput.EchoNormal
	f.fields[0].Focus()
	return f
}

func (f *loginForm) codeLabel() string {
	if f.recovery {
		return "Recovery code"
	}
	return "TOTP code"
}

// title is the first line of the form.
func (f *loginForm) title() string {
	if f.forChange {
		return "Step-up for " + f.login + ": this change needs a step-up for it"
	}
	if f.stepUp {
		return "Step-up for " + f.login + ": this change needs a login in the last 10 minutes"
	}
	return "Log in as " + f.login
}

func (f *loginForm) view() []string {
	out := append([]string{stTitle.Render(f.title()), ""}, f.fieldLines()...)
	return append(out, "", stDim.Render("  Without a login, only the view \"This device\" has data."))
}

// newLogin is the login form (or the step-up form) of the user: the IdP of the account first; only the IdP when the
// user can not use a password and a TOTP code.
func (m *model) newLogin(stepUp bool) *loginForm {
	w := m.data.who
	f := newLoginForm(w.GetLogin(), w.GetIdps())
	f.stepUp = stepUp
	if i := slices.Index(f.idps, w.GetIdpAccount()); i >= 0 {
		f.idp = i
	}
	f.idpOnly = idpOnly(w) && len(f.idps) > 0
	return f
}

// idpOnly: the user has an account of an IdP and no password and TOTP code that Magrathea accepts (the setting
// refuses the local credentials, or the user has none).
func idpOnly(w *apiv1.WhoAmIResponse) bool {
	return localcred.IdpOnly(w.GetIdpAccount(), w.GetLocalCredentials(), w.GetHasLocalCredentials())
}

// fieldLines are the IdP, the fields and the state of the form (also in the step-up box of the review).
func (f *loginForm) fieldLines() []string {
	var out []string
	if len(f.idps) > 0 && f.userCode == "" {
		line := "  ctrl+o: log in with " + f.idps[f.idp] + " (a code to type in a browser on any device)"
		if f.idpOnly {
			line = "  enter: log in with " + f.idps[f.idp] + " (a code to type in a browser on any device)"
		}
		if len(f.idps) > 1 {
			line += " · ctrl+n: the next IdP"
		}
		if f.idpOnly {
			out = append(out, line, "")
		} else {
			out = append(out, stDim.Render(line), "")
		}
	}
	if !f.idpOnly {
		out = append(out,
			"  Password:      "+f.fields[0].View(),
			"  "+pad(f.codeLabel()+":", 15)+f.fields[1].View(),
			"",
		)
	}
	switch {
	case f.userCode != "":
		out = append(out, "  Open "+f.verify+" in a browser and type the code "+stTitle.Render(f.userCode),
			stDim.Render("  Type the code only for a login that you started here. Waiting for the IdP … (esc: stop)"))
	case f.busy:
		out = append(out, stDim.Render("  logging in …"))
	case f.err != "":
		out = append(out, stErr.Render("  "+f.err))
	}
	if !f.stepUp && !f.recovery && !f.idpOnly {
		out = append(out, stDim.Render("  ctrl+r: a recovery code instead of the TOTP code"))
	}
	return out
}

func pad(s string, n int) string {
	for len(s) < n {
		s += " "
	}
	return s
}

// loginDoneMsg ends a login; notice: the result of the confirmation of this device (plan 68 §4.6).
type loginDoneMsg struct {
	err    error
	notice string
	warn   bool // the notice is a warning (loginNotice)
}

// accessBackend is a Backend that knows the confirmation of this device at the last login and can let the agent renew
// at once (plan 68 §4.6; the client library). A backend without it gives no notice.
type accessBackend interface {
	LoginConfirmation() *apiv1.DeviceConfirmation
	RenewNow(ctx context.Context) (bool, error)
}

// loginNotice is the result of the confirmation of this device after a login, and the renewal at once (plan 68 §4.6).
// deviceFlow: the login was the device grant of an IdP. warn: the confirmation failed; the status line shows the
// notice as a warning, apart from "Logged in." (the gallery review H1).
func loginNotice(ctx context.Context, b Backend, now time.Time, deviceFlow bool) (notice string, warn bool) {
	ab, ok := b.(accessBackend)
	if !ok {
		return "", false
	}
	c := ab.LoginConfirmation()
	n := admin.ConfirmationText(c, now.Local(), deviceFlow)
	if c.GetResult() == "failed" && n != "" {
		return "Logged in. ⚠ " + n, true
	}
	if devclient.LoginClearsMark(c) { // S-550: also without a confirmation (the mark of connection.end_session)
		if _, err := ab.RenewNow(ctx); err == nil && admin.RenewAfterLogin(c) {
			n = strings.TrimSpace(n + " The agent renews the network access now.")
		}
	}
	if wb, ok := b.(wireguardBackend); ok && c.GetResult() == "confirmed" { // as the CLI (the gallery review M6)
		who, err := b.WhoAmI(ctx)
		if v, err2 := wb.WireGuard(ctx); err == nil && err2 == nil {
			n = strings.TrimSpace(n + " " + admin.PeersLoginText(v, who.GetLogin()))
		}
	}
	return n, false
}

// wireguardBackend is a Backend that reads the WireGuard peers of the user (the admin client).
type wireguardBackend interface {
	WireGuard(ctx context.Context) (*apiv1.ListWireGuardResponse, error)
}

func (m *model) updateLogin(msg tea.Msg) (tea.Model, tea.Cmd) {
	f := m.login
	if k, ok := msg.(tea.KeyPressMsg); ok {
		if f.busy {
			return m, f.stopOidc(k)
		}
		switch {
		case k.String() == "esc":
			m.login, m.skipped = nil, true
			return m, nil
		case k.String() == "enter" && f.focus == 1:
			f.busy, f.err = true, ""
			b, ctx, timeout, onLogin, now := m.b, m.ctx, m.o.Timeout, m.o.OnLogin, m.o.Now
			login, password, code, recovery := f.login, f.fields[0].Value(), f.fields[1].Value(), f.recovery
			return m, func() tea.Msg {
				ctx, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()
				var err error
				if recovery {
					err = b.Login(ctx, login, password, "", code)
				} else {
					err = b.Login(ctx, login, password, code, "")
				}
				notice, warn := "", false
				if err == nil {
					notice, warn = loginNotice(ctx, b, now(), false)
				}
				if err == nil && onLogin != nil {
					err = onLogin()
				}
				return loginDoneMsg{err, notice, warn}
			}
		default:
			return m.formKey(f, k)
		}
	}
	var cmd tea.Cmd
	f.fields[f.focus], cmd = f.fields[f.focus].Update(msg)
	return m, cmd
}

func (m *model) loginDone(msg loginDoneMsg) (tea.Model, tea.Cmd) {
	f := m.login
	if f == nil {
		return m, nil
	}
	f.busy, f.userCode, f.cancel = false, "", nil
	if msg.err != nil {
		f.err = msg.err.Error()
		f.fields[1].SetValue("")
		return m, nil
	}
	m.login, m.noAuth = nil, false
	if msg.notice != "" {
		m.errLine, m.notice = "", msg.notice
		if msg.warn {
			m.warnNotice = msg.notice
		}
	}
	return m, m.refresh()
}

// stopOidc stops a device grant that runs (esc).
func (f *loginForm) stopOidc(k tea.KeyPressMsg) tea.Cmd {
	if k.String() == "esc" && f.cancel != nil {
		f.cancel()
	}
	return nil
}

// oidcBegunMsg is the answer of BeginOidcLogin (the device grant).
type oidcBegunMsg struct {
	f     *loginForm
	begin *apiv1.BeginOidcLoginResponse
	err   error
}

// startOidc begins the device grant with the selected IdP; a step-up is for the change set forCS (or none).
func (m *model) startOidc(f *loginForm, forCS []byte) tea.Cmd {
	f.busy, f.err = true, ""
	ctx, cancel := context.WithTimeout(m.ctx, 11*time.Minute)
	f.cancel = cancel
	b, timeout := m.b, m.o.Timeout
	req := &apiv1.BeginOidcLoginRequest{Idp: f.idps[f.idp], Flow: "device", StepUp: f.stepUp, ChangeSetHash: forCS}
	return func() tea.Msg {
		c, stop := context.WithTimeout(ctx, timeout)
		defer stop()
		begin, err := b.BeginOidc(c, req)
		return oidcBegunMsg{f: f, begin: begin, err: err}
	}
}

// oidcBegun shows the user code and polls until the user confirmed it at the IdP.
func (m *model) oidcBegun(msg oidcBegunMsg) (tea.Model, tea.Cmd) {
	f := msg.f
	done := func(err error) tea.Msg {
		if f.stepUp {
			return stepUpDoneMsg{err}
		}
		return loginDoneMsg{err: err}
	}
	if msg.err != nil {
		f.cancel()
		f.cancel = nil
		return m, func() tea.Msg { return done(msg.err) }
	}
	f.userCode, f.verify = msg.begin.GetUserCode(), msg.begin.GetVerificationUri()
	b, onLogin, cancel, now := m.b, m.o.OnLogin, f.cancel, m.o.Now
	ctx := m.ctx
	begin := msg.begin
	return m, func() tea.Msg {
		defer cancel()
		interval := time.Duration(max(begin.GetIntervalMs(), 10)) * time.Millisecond // the node gives 5 s without a value
		for {
			select {
			case <-ctx.Done():
				return done(ctx.Err())
			case <-time.After(interval):
			}
			if time.Now().UnixMilli() > begin.GetExpiresMs() {
				return done(errors.New("the code expired: start again"))
			}
			pending, err := b.CompleteOidc(ctx, &apiv1.CompleteOidcLoginRequest{Challenge: begin.GetChallenge()})
			if err != nil {
				return done(err)
			}
			if !pending {
				notice, warn := "", false
				if !f.stepUp {
					notice, warn = loginNotice(ctx, b, now(), true) // plan 68 §4.6
				}
				if onLogin != nil {
					err = onLogin()
				}
				if err == nil && notice != "" {
					return loginDoneMsg{notice: notice, warn: warn}
				}
				return done(err)
			}
		}
	}
}

// formKey handles the keys of a login or step-up form, except esc and the submit.
func (m *model) formKey(f *loginForm, k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := k.String()
	if f.idpOnly && key == "enter" {
		key = "ctrl+o"
	}
	switch key {
	case "ctrl+o":
		if len(f.idps) == 0 {
			return m, nil
		}
		var forCS []byte
		if f.stepUp && m.rev != nil {
			forCS = m.rev.forCS
		}
		return m, m.startOidc(f, forCS)
	case "ctrl+n":
		if len(f.idps) > 1 {
			f.idp = (f.idp + 1) % len(f.idps)
		}
		return m, nil
	case "ctrl+r":
		if !f.stepUp {
			f.recovery = !f.recovery
			f.fields[1].SetValue("")
			f.fields[1].EchoMode = map[bool]textinput.EchoMode{true: textinput.EchoPassword, false: textinput.EchoNormal}[f.recovery]
		}
		return m, nil
	case "tab", "shift+tab", "up", "down", "enter":
		f.fields[f.focus].Blur()
		f.focus = 1 - f.focus
		return m, f.fields[f.focus].Focus()
	}
	var cmd tea.Cmd
	f.fields[f.focus], cmd = f.fields[f.focus].Update(k)
	return m, cmd
}
