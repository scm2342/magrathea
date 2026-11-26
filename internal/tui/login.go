package tui

import (
	"context"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

// loginForm asks for the password and the TOTP code (or a recovery code). The input is not visible.
type loginForm struct {
	login    string
	fields   [2]textinput.Model // password, code
	focus    int
	recovery bool
	stepUp   bool // the step-up of the session: password and TOTP code, no recovery code
	busy     bool
	err      string
}

func newLoginForm(login string) *loginForm {
	f := &loginForm{login: login}
	for i := range f.fields {
		t := textinput.New()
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

func (f *loginForm) view() []string {
	title := "Log in as " + f.login
	if f.stepUp {
		title = "Step-up for " + f.login + ": this change needs a login in the last 10 minutes"
	}
	out := []string{
		stTitle.Render(title),
		"",
		"  Password:      " + f.fields[0].View(),
		"  " + pad(f.codeLabel()+":", 15) + f.fields[1].View(),
		"",
	}
	switch {
	case f.busy:
		out = append(out, stDim.Render("  logging in …"))
	case f.err != "":
		out = append(out, stErr.Render("  "+f.err))
	}
	if f.stepUp {
		return append(out, "", stDim.Render("  enter: step-up and apply · esc: back to the review"))
	}
	return append(out, "", stDim.Render("  Without a login, only the view \"This device\" has data."))
}

func pad(s string, n int) string {
	for len(s) < n {
		s += " "
	}
	return s
}

type loginDoneMsg struct{ err error }

func (m *model) updateLogin(msg tea.Msg) (tea.Model, tea.Cmd) {
	f := m.login
	if k, ok := msg.(tea.KeyMsg); ok {
		if f.busy {
			return m, nil
		}
		switch {
		case k.String() == "esc":
			m.login, m.skipped = nil, true
			return m, nil
		case k.String() == "enter" && f.focus == 1:
			f.busy, f.err = true, ""
			b, ctx, timeout, onLogin := m.b, m.ctx, m.o.Timeout, m.o.OnLogin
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
				if err == nil && onLogin != nil {
					err = onLogin()
				}
				return loginDoneMsg{err}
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
	f.busy = false
	if msg.err != nil {
		f.err = msg.err.Error()
		f.fields[1].SetValue("")
		return m, nil
	}
	m.login, m.noAuth = nil, false
	return m, m.refresh()
}

// formKey handles the keys of a login or step-up form, except esc and the submit.
func (m *model) formKey(f *loginForm, k tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch k.String() {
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
