package tui

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// Pending is a change set after the review of the node and before the signature (admin.Prepared).
type Pending interface {
	Submit(ctx context.Context) (uint64, error)
}

// review is the review screen of one change set (plans/20): the effects, then y signs (with a step-up if the risk
// class needs one), n or esc cancels.
type review struct {
	title   string
	note    string // for example: "A revocation can not be rolled back."
	effects *apiv1.Effects
	pending Pending
	stepUp  *loginForm // password and TOTP code, when the step-up is necessary and not valid
	busy    bool
	err     string
}

// prompt asks for one line (for example the new name of a device).
type prompt struct {
	label string
	input textinput.Model
	done  func(string) []*raftv1.Operation
	title func(string) string
}

type preparedMsg struct {
	title, note string
	effects     *apiv1.Effects
	pending     Pending
	err         error
}

type submittedMsg struct {
	revision uint64
	err      error
}

type stepUpDoneMsg struct{ err error }

// change asks the node for the review of the operations, then shows the review screen.
func (m *model) change(title, note string, ops ...*raftv1.Operation) tea.Cmd {
	b, ctx, timeout := m.b, m.ctx, m.o.Timeout
	m.notice, m.errLine = "", ""
	m.loading = true
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		e, p, err := b.Prepare(ctx, ops...)
		return preparedMsg{title: title, note: note, effects: e, pending: p, err: err}
	}
}

func (m *model) prepared(msg preparedMsg) (tea.Model, tea.Cmd) {
	m.loading = false
	if msg.err != nil {
		m.errLine = msg.title + ": " + msg.err.Error()
		return m, nil
	}
	m.rev = &review{title: msg.title, note: msg.note, effects: msg.effects, pending: msg.pending}
	return m, nil
}

// needsStepUp: an approval of class medium or higher needs a valid step-up (plans/19).
func (m *model) needsStepUp(e *apiv1.Effects) bool {
	if e.GetRiskClass() < apiv1.RiskClass_RISK_CLASS_MEDIUM {
		return false
	}
	until := m.data.who.GetSession().GetStepUpUntilMs()
	// A margin, so that the step-up is still valid when the node applies the change set.
	return time.UnixMilli(until).Before(m.o.Now().Add(30 * time.Second))
}

func (m *model) updateReview(msg tea.Msg) (tea.Model, tea.Cmd) {
	r := m.rev
	if r.stepUp != nil {
		return m.updateStepUp(msg)
	}
	k, ok := msg.(tea.KeyMsg)
	if !ok || r.busy {
		return m, nil
	}
	switch k.String() {
	case "n", "esc", "q":
		m.rev = nil
		m.notice = "Cancelled; nothing changed."
	case "y":
		if m.needsStepUp(r.effects) {
			r.stepUp = newLoginForm(m.data.who.GetLogin())
			r.stepUp.stepUp = true
			return m, textinput.Blink
		}
		return m, m.submit()
	}
	return m, nil
}

func (m *model) submit() tea.Cmd {
	r := m.rev
	r.busy, r.err = true, ""
	ctx, timeout, p := m.ctx, m.o.Timeout, r.pending
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		rev, err := p.Submit(ctx)
		return submittedMsg{rev, err}
	}
}

func (m *model) submitted(msg submittedMsg) (tea.Model, tea.Cmd) {
	r := m.rev
	if r == nil {
		return m, nil
	}
	var proposed *admin.ProposedError
	switch {
	case errors.As(msg.err, &proposed):
		m.notice = fmt.Sprintf("%s: proposed as %s; it waits for a second approval.", r.title, proposed.ID)
	case msg.err != nil:
		r.busy, r.err = false, msg.err.Error()
		return m, nil
	default:
		m.notice = fmt.Sprintf("%s: applied, revision %d.", r.title, msg.revision)
	}
	m.rev = nil
	return m, m.refresh()
}

func (m *model) updateStepUp(msg tea.Msg) (tea.Model, tea.Cmd) {
	r := m.rev
	f := r.stepUp
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		var cmd tea.Cmd
		f.fields[f.focus], cmd = f.fields[f.focus].Update(msg)
		return m, cmd
	}
	if f.busy {
		return m, nil
	}
	if k.String() == "esc" {
		r.stepUp = nil
		return m, nil
	}
	if k.String() != "enter" || f.focus == 0 {
		return m.formKey(f, k)
	}
	f.busy, f.err = true, ""
	b, ctx, timeout, onLogin := m.b, m.ctx, m.o.Timeout, m.o.OnLogin
	password, code := f.fields[0].Value(), f.fields[1].Value()
	return m, func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		err := b.StepUp(ctx, password, code)
		if err == nil && onLogin != nil {
			err = onLogin()
		}
		return stepUpDoneMsg{err}
	}
}

func (m *model) stepUpDone(msg stepUpDoneMsg) (tea.Model, tea.Cmd) {
	r := m.rev
	if r == nil || r.stepUp == nil {
		return m, nil
	}
	f := r.stepUp
	f.busy = false
	if msg.err != nil {
		f.err = msg.err.Error()
		f.fields[1].SetValue("")
		return m, nil
	}
	r.stepUp = nil
	return m, m.submit()
}

func (m *model) reviewView() []string {
	r := m.rev
	out := []string{stTitle.Render(r.title), ""}
	for i, l := range admin.ReviewLines(r.effects) {
		if i == 0 {
			l = riskStyle[admin.RiskName(r.effects)].Render(l)
		}
		out = append(out, l)
	}
	if r.note != "" {
		out = append(out, "", stWarn.Render(r.note))
	}
	out = append(out, "")
	switch {
	case r.stepUp != nil:
		out = append(out, r.stepUp.view()...)
	case r.busy:
		out = append(out, stDim.Render("signing and submitting …"))
	default:
		if r.err != "" {
			out = append(out, stErr.Render("error: "+r.err), "")
		}
		q := "Apply this change? y yes · n no"
		if m.needsStepUp(r.effects) {
			q = "Apply this change? y yes (asks for the step-up: password and TOTP code) · n no"
		}
		out = append(out, stHeader.Render(q))
	}
	return out
}

// openPrompt asks for one line, then prepares the operations of done.
func (m *model) openPrompt(label, value string, title func(string) string, done func(string) []*raftv1.Operation) tea.Cmd {
	t := textinput.New()
	t.Prompt = ""
	t.SetValue(value)
	t.CursorEnd()
	m.prm = &prompt{label: label, input: t, done: done, title: title}
	return m.prm.input.Focus()
}

func (m *model) updatePrompt(msg tea.Msg) (tea.Model, tea.Cmd) {
	p := m.prm
	if k, ok := msg.(tea.KeyMsg); ok {
		switch k.String() {
		case "esc":
			m.prm = nil
			return m, nil
		case "enter":
			v := p.input.Value()
			if v == "" {
				return m, nil
			}
			m.prm = nil
			return m, m.change(p.title(v), "", p.done(v)...)
		}
	}
	var cmd tea.Cmd
	p.input, cmd = p.input.Update(msg)
	return m, cmd
}

func (m *model) promptView() []string {
	return []string{stTitle.Render(m.prm.label), "", "  " + m.prm.input.View(), "",
		stDim.Render("  enter: show the review · esc: cancel")}
}

// action runs the key of a row action (plans/20, question 83). The server and the FSM check each change.
func (m *model) action(key string) tea.Cmd {
	switch m.active {
	case tabDevices:
		d := m.selectedDevice()
		if d == nil {
			return nil
		}
		name, id := d.GetName(), d.GetId()
		state := d.GetState()
		switch key {
		case "a":
			if state != apiv1.DeviceState_DEVICE_STATE_PENDING && state != apiv1.DeviceState_DEVICE_STATE_QUARANTINED {
				m.notice = name + " does not wait for an approval."
				return nil
			}
			note := ""
			if c := d.GetVerificationCode(); c != "" {
				note = "Compare the verification code with the code on the device: " + c
			}
			return m.change("Approve device "+name, note, admin.Op(&raftv1.ApproveDevice{DeviceId: id}))
		case "x":
			if state != apiv1.DeviceState_DEVICE_STATE_PENDING && state != apiv1.DeviceState_DEVICE_STATE_QUARANTINED {
				m.notice = name + " does not wait for an approval (to remove it: R revoke)."
				return nil
			}
			return m.change("Reject device "+name, "A rejection revokes the device; it can not be rolled back.",
				admin.Op(&raftv1.SetDeviceState{DeviceId: id, State: "revoked"}))
		case "R":
			if state == apiv1.DeviceState_DEVICE_STATE_REVOKED {
				m.notice = name + " is revoked already."
				return nil
			}
			return m.change("Revoke device "+name, "A revocation can not be rolled back; the device must join again.",
				admin.Op(&raftv1.SetDeviceState{DeviceId: id, State: "revoked"}))
		case "n":
			return m.openPrompt("New name of "+name, name, func(v string) string { return "Rename device " + name + " to " + v },
				func(v string) []*raftv1.Operation {
					return []*raftv1.Operation{admin.Op(&raftv1.RenameDevice{DeviceId: id, Name: v})}
				})
		}
	case tabUsers:
		u := m.selectedUser()
		if u == nil {
			return nil
		}
		switch key {
		case "d":
			if u.GetState() == "disabled" {
				m.notice = u.GetLogin() + " is disabled already."
				return nil
			}
			return m.change("Disable user "+u.GetLogin(), "", admin.Op(&raftv1.SetUserState{UserId: u.GetId(), State: "disabled"}))
		case "e":
			if u.GetState() == "active" {
				m.notice = u.GetLogin() + " is active already."
				return nil
			}
			return m.change("Enable user "+u.GetLogin(), "", admin.Op(&raftv1.SetUserState{UserId: u.GetId(), State: "active"}))
		}
	}
	return nil
}

// actionKeys are the keys of the row actions of each tab, for the footer.
var actionKeys = map[tab]string{
	tabDevices: "a approve · x reject · R revoke · n rename",
	tabUsers:   "d disable · e enable",
}

func (m *model) selectedDevice() *apiv1.Device {
	rows := m.rows()
	c := m.cursor[m.active]
	if c < 0 || c >= len(rows) {
		return nil
	}
	d, _ := rows[c].item.(*apiv1.Device)
	return d
}

func (m *model) selectedUser() *apiv1.User {
	rows := m.rows()
	c := m.cursor[m.active]
	if c < 0 || c >= len(rows) {
		return nil
	}
	u, _ := rows[c].item.(*apiv1.User)
	return u
}
