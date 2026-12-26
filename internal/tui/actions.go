package tui

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// Pending is a change set after the review of the node and before the signature (admin.Prepared).
type Pending interface {
	Submit(ctx context.Context) (uint64, error)
}

// Staged is a signed change set before its approval (admin.PreparedSubmit): the step-up for each change
// (question 141) needs its hash before the submit.
type Staged interface {
	ChangeSetHash() []byte
	Submit(ctx context.Context, assertion *raftv1.PasskeyAssertion) (uint64, error)
}

var _ Staged = (*admin.PreparedSubmit)(nil)

// stage signs the change set of p before the step-up for it: *admin.Prepared through Begin, or a Pending with Stage.
func stage(ctx context.Context, p Pending) (Staged, error) {
	switch p := p.(type) {
	case interface {
		Stage(ctx context.Context) (Staged, error)
	}:
		return p.Stage(ctx)
	case interface {
		Begin(ctx context.Context) (*admin.PreparedSubmit, error)
	}:
		q, err := p.Begin(ctx)
		if err != nil {
			return nil, err
		}
		return q, nil
	}
	return nil, errors.New("this change set needs a step-up for it (the approval requirements): " +
		"make this change in the command palette (:), magrathea gui or the CLI")
}

// stagedMsg is the change set signed for the step-up for each change.
type stagedMsg struct {
	staged Staged
	err    error
}

// review is the review screen of one change set (plans/20): the effects, then y signs (with a step-up if the risk
// class needs one), n or esc cancels.
type review struct {
	title   string
	note    string // for example: "A revocation can not be rolled back."
	effects *apiv1.Effects
	run     func(context.Context) (result, error) // signs and submits
	noStep  bool                                  // no step-up (the author rejects the own proposal)
	reject  bool                                  // a rejection: a step-up without a passkey (F17)
	forCS   []byte                                // an MCP proposal: the step-up for this change set (F31)
	own     bool                                  // an own change set (not the decision on a proposal)
	author  bool                                  // the user is the author (the requirement of the author, S-171)
	ask     string                                // the question; default "Apply this change?"
	stepUp  *loginForm                            // password and TOTP code, when the step-up is necessary and not valid
	cs      *admin.Decoded                        // a proposal: the review shows its operations and approvals
	pending Pending                               // an own change set: signed before the step-up for each change
	// noEach: the next step when the change needs the step-up for each change and the TUI can not make it
	noEach string
	// object is the name of the object; typed is its input when a critical change has no other confirmation
	// (question 581: checklist rule 6 of plan 53).
	object string
	typed  *textinput.Model
	scroll int // the first line of the review on the screen (j/k)
	busy   bool
	err    string
}

// prompt asks for one line (for example the new name of a device).
type prompt struct {
	label  string
	ask    string // the instruction what to type, on its own line (for example "Type yes to delete:")
	input  textinput.Model
	done   func(string) []*raftv1.Operation
	title  func(string) string
	local  func(string) tea.Cmd // a local action of this device instead of a change set (release 0.28)
	object string               // the name of the object of the change (question 581)
}

type preparedMsg struct {
	object      string // the name of the object: a critical change without governance needs it typed (question 581)
	title, note string
	effects     *apiv1.Effects
	pending     Pending                               // a change set; or:
	run         func(context.Context) (result, error) // another signature after the review
	noEach      string                                // review.noEach
	err         error
}

// result is the result of a review: the text for the status line, or the join text of "add device".
type result struct {
	notice   string
	joinText string
	mode     string
}

type submittedMsg struct {
	res result
	err error
}

type stepUpDoneMsg struct{ err error }

// busy is a long action that runs (plan 67 B9, R2): its text shows on the status line at once, the other keys wait
// until it ends (no type-ahead into the next screen), and esc stops the wait when cancel is set.
type busy struct {
	id     int
	text   string
	cancel context.CancelFunc // nil: esc can not stop it (a change on this device that the agent finishes anyway)
}

// busyDoneMsg is the result of a long action; a stopped action has another id, and its result is dropped.
type busyDoneMsg struct {
	id  int
	msg tea.Msg
}

// longAction starts the long action f with the deadline timeout. stoppable: esc stops the wait, and the TUI drops
// the result (only for the reads and the reviews: they change nothing).
func (m *model) longAction(text string, stoppable bool, timeout time.Duration, f func(ctx context.Context) tea.Msg) tea.Cmd {
	m.busySeq++
	ctx, cancel := context.WithTimeout(m.ctx, timeout)
	m.busy = &busy{id: m.busySeq, text: text}
	if stoppable {
		m.busy.cancel = cancel
	}
	m.notice, m.errLine = "", ""
	id := m.busySeq
	return func() tea.Msg {
		defer cancel()
		return busyDoneMsg{id, f(ctx)}
	}
}

// busyKey handles a key while a long action runs: esc stops a stoppable one; each other key is dropped.
func (m *model) busyKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	b := m.busy
	if k.String() != "esc" {
		return m, nil
	}
	if b.cancel == nil {
		m.notice = b.text + ": esc can not stop it."
		return m, nil
	}
	b.cancel()
	m.busy = nil
	m.notice = "Stopped: " + b.text + "."
	return m, nil
}

// statusText is the text of the status line while a long action runs.
func (b *busy) statusText() string {
	if b.cancel != nil {
		return "… " + b.text + " · esc: stop"
	}
	return "… " + b.text
}

// change asks the node for the review of the operations, then shows the review screen.
// readOnly is true when the node says that the user can not change the network from this device (release 0.27:
// a login on a device of another user); it sets the notice with the reason. The node refuses each change anyway.
func (m *model) readOnly() bool {
	r := m.data.who.GetReadOnlyReason()
	if r == "" || !m.loggedIn() {
		return false
	}
	m.notice = "Read only: " + r
	return true
}

func (m *model) change(object, title, note string, ops ...*raftv1.Operation) tea.Cmd {
	if m.readOnly() {
		return nil
	}
	b := m.b
	return m.longAction(reviewWait, true, m.o.Timeout, func(ctx context.Context) tea.Msg {
		e, p, err := b.Prepare(ctx, ops...)
		return preparedMsg{object: object, title: title, note: note, effects: e, pending: p, err: err}
	})
}

// reviewWait is the text while a server node makes the review of a change.
const reviewWait = "Asking a server node for the review"

func (m *model) prepared(msg preparedMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		if m.pol != nil { // a syntax error or a rejection of the edited policy: edit again or cancel
			m.pol.err = errText(msg.err)
			return m, nil
		}
		m.errLine = msg.title + ": " + errText(msg.err)
		return m, nil
	}
	title, p, run := msg.title, msg.pending, msg.run
	if run == nil {
		run = func(ctx context.Context) (result, error) {
			rev, err := p.Submit(ctx)
			return submitResult(title, rev, err)
		}
	}
	m.rev = &review{title: title, note: msg.note, effects: msg.effects, run: run, own: msg.run == nil, author: true,
		pending: p, noEach: msg.noEach, object: msg.object}
	return m, nil
}

// submitResult is the text of the result of an own change set: applied, or proposed for a second approval.
func submitResult(title string, rev uint64, err error) (result, error) {
	var proposed *admin.ProposedError
	if errors.As(err, &proposed) {
		return result{notice: fmt.Sprintf("%s: proposed as %s; it waits for a second approval.", title, proposed.ID)}, nil
	}
	if err != nil {
		return result{}, err
	}
	return result{notice: fmt.Sprintf("%s: applied, revision %d.", title, rev)}, nil
}

// eachChange: the approval of this own change set needs a step-up for its hash (question 141, plan 67 B15).
func (m *model) eachChange(r *review) bool {
	return r.own && admin.NeedsStepUpForChange(r.effects, true, m.data.who.GetStepUpEachChange())
}

// stageChange signs the own change set, so that the step-up can be for its hash (as the CLI does).
func (m *model) stageChange() tea.Cmd {
	r := m.rev
	r.busy, r.err = true, ""
	ctx, timeout, p := m.ctx, m.o.Timeout, r.pending
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		st, err := stage(ctx, p)
		return stagedMsg{st, err}
	}
}

// staged opens the step-up for the signed change set; its submit then uses this signature.
func (m *model) staged(msg stagedMsg) (tea.Model, tea.Cmd) {
	r := m.rev
	if r == nil {
		return m, nil
	}
	r.busy = false
	if msg.err != nil {
		r.err = errText(msg.err)
		return m, nil
	}
	st, title := msg.staged, r.title
	r.forCS = st.ChangeSetHash()
	r.run = func(ctx context.Context) (result, error) {
		rev, err := st.Submit(ctx, nil)
		return submitResult(title, rev, err)
	}
	r.stepUp = m.newLogin(true)
	r.stepUp.forChange = true
	return m, textinput.Blink
}

// needsStepUp: the approval needs a valid step-up (the requirement of the node for the author or an approver, S-171;
// an older node: medium or higher, plans/19).
func (m *model) needsStepUp(e *apiv1.Effects, author bool) bool {
	if !admin.NeedsStepUp(e, author) {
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
	if r.typed != nil {
		return m.updateTyped(msg)
	}
	k, ok := msg.(tea.KeyPressMsg)
	if !ok || r.busy {
		return m, nil
	}
	switch k.String() {
	case "j", "down":
		r.scroll = min(r.scroll+1, m.reviewMaxScroll())
	case "k", "up":
		r.scroll = max(r.scroll-1, 0)
	case "pgdown", "ctrl+d", "space":
		r.scroll = min(r.scroll+m.bodyHeight()/2, m.reviewMaxScroll())
	case "pgup", "ctrl+u":
		r.scroll = max(r.scroll-m.bodyHeight()/2, 0)
	case "n", "esc", "q":
		m.rev = nil
		if m.pol != nil {
			m.keepPolicyEdit()
			return m, nil
		}
		m.notice = "Cancelled; nothing changed."
	case "e": // plan 67 B12 (TUI-07): the review of a policy edit, also after a refused submit
		if m.pol != nil {
			m.rev = nil
			return m, m.edit()
		}
	case "y":
		if m.needsTypedName(r) {
			t := newInput()
			t.Prompt = ""
			r.typed, r.err = &t, ""
			return m, r.typed.Focus()
		}
		return m.confirmReview()
	}
	return m, nil
}

// needsTypedName: an own critical change that neither a second approver (four-eyes) nor a step-up question at this
// change confirms needs the name of its object typed (question 581, checklist rule 6 of plan 53).
func (m *model) needsTypedName(r *review) bool {
	e := r.effects
	if !r.own || r.object == "" || e.GetRiskClass() < apiv1.RiskClass_RISK_CLASS_CRITICAL {
		return false
	}
	if e.GetSecondOwner() || e.GetRequirement().GetApprovers() > 0 {
		return false
	}
	return !m.eachChange(r) && r.forCS == nil && !admin.NeedsPasskey(e, true, m.data.who.GetStepUpCritical()) &&
		!m.needsStepUp(e, true)
}

// updateTyped is the input of the name of the object: enter with the right name continues as y; esc goes back.
func (m *model) updateTyped(msg tea.Msg) (tea.Model, tea.Cmd) {
	r := m.rev
	if k, ok := msg.(tea.KeyPressMsg); ok {
		switch k.String() {
		case "esc":
			r.typed, r.err = nil, ""
			return m, nil
		case "enter":
			if strings.TrimSpace(r.typed.Value()) != r.object {
				r.err = "The name does not match " + r.object + "; nothing changed."
				return m, nil
			}
			r.typed, r.err = nil, ""
			return m.confirmReview()
		}
	}
	var cmd tea.Cmd
	*r.typed, cmd = r.typed.Update(msg)
	return m, cmd
}

// confirmReview is y in the review: the step-up when the change needs one, then the signature and the submit.
func (m *model) confirmReview() (tea.Model, tea.Cmd) {
	r := m.rev
	if r.noEach != "" && admin.NeedsStepUpForChange(r.effects, true, m.data.who.GetStepUpEachChange()) {
		r.err = "this change needs a step-up for it: " + r.noEach
		return m, nil
	}
	if m.eachChange(r) && r.forCS == nil {
		// Question 141 (plan 67 B15): the step-up for an own change set needs its hash, so the TUI signs the
		// change set first; nothing is sent before the step-up.
		return m, m.stageChange()
	}
	if !r.noStep && !r.reject && admin.NeedsPasskey(r.effects, r.author, m.data.who.GetStepUpCritical()) {
		// Question 150 (F21): the approval itself needs a passkey assertion; the TUI has no passkeys (no cgo).
		r.err = "this change needs a passkey in the approval (the policy of the network): approve it in magrathea gui"
		return m, nil
	}
	if r.forCS != nil || !r.noStep && m.needsStepUp(r.effects, r.author) {
		r.stepUp = m.newLogin(true)
		return m, textinput.Blink
	}
	return m, m.submit()
}

func (m *model) submit() tea.Cmd {
	r := m.rev
	r.busy, r.err = true, ""
	ctx, timeout, run := m.ctx, m.o.Timeout, r.run
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		res, err := run(ctx)
		return submittedMsg{res, err}
	}
}

func (m *model) submitted(msg submittedMsg) (tea.Model, tea.Cmd) {
	r := m.rev
	if r == nil {
		return m, nil
	}
	if msg.err != nil {
		r.busy, r.err = false, errText(msg.err)
		return m, nil
	}
	m.notice = msg.res.notice
	if msg.res.joinText != "" {
		m.showAdded(msg.res)
		m.notice = "Token created."
	}
	m.rev = nil
	m.endPolicyEdit()
	return m, m.refresh()
}

func (m *model) updateStepUp(msg tea.Msg) (tea.Model, tea.Cmd) {
	r := m.rev
	f := r.stepUp
	k, ok := msg.(tea.KeyPressMsg)
	if !ok {
		var cmd tea.Cmd
		f.fields[f.focus], cmd = f.fields[f.focus].Update(msg)
		return m, cmd
	}
	if f.busy {
		return m, f.stopOidc(k)
	}
	if k.String() == "esc" {
		r.stepUp = nil
		return m, nil
	}
	if k.String() != "enter" || f.focus == 0 {
		return m.formKey(f, k)
	}
	f.busy, f.err = true, ""
	b, ctx, timeout, onLogin, forCS := m.b, m.ctx, m.o.Timeout, m.o.OnLogin, r.forCS
	password, code := f.fields[0].Value(), f.fields[1].Value()
	return m, func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		err := b.StepUpFor(ctx, forCS, password, code)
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
	f.busy, f.userCode, f.cancel = false, "", nil
	if msg.err != nil {
		f.err = errText(msg.err)
		f.fields[1].SetValue("")
		return m, nil
	}
	r.stepUp = nil
	return m, m.submit()
}

// openPrompt asks for one line, then prepares the operations of done.
func (m *model) openPrompt(object, label, value string, title func(string) string, done func(string) []*raftv1.Operation) tea.Cmd {
	t := newInput()
	t.Prompt = ""
	t.SetValue(value)
	t.CursorEnd()
	m.prm = &prompt{object: object, label: label, input: t, done: done, title: title}
	return m.prm.input.Focus()
}

func (m *model) updatePrompt(msg tea.Msg) (tea.Model, tea.Cmd) {
	p := m.prm
	if k, ok := msg.(tea.KeyPressMsg); ok {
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
			if p.local != nil {
				return m, p.local(v)
			}
			ops := p.done(v)
			if len(ops) == 0 { // done refused the input and set the notice
				return m, nil
			}
			return m, m.change(p.object, p.title(v), "", ops...)
		}
	}
	var cmd tea.Cmd
	p.input, cmd = p.input.Update(msg)
	return m, cmd
}

// promptView wraps the question to the width: each word of a confirmation must be visible.
func (m *model) promptView() []string {
	var out []string
	for _, l := range wrap(m.prm.label, max(m.w-4, 20)) {
		out = append(out, stTitle.Render(l))
	}
	if m.prm.ask != "" {
		out = append(out, "")
		out = append(out, wrap(m.prm.ask, max(m.w-4, 20))...)
	}
	next := "enter: show the review · esc: cancel"
	if m.prm.local != nil {
		next = "enter: continue · esc: cancel"
	}
	return append(out, "", "  "+m.prm.input.View(), "", stDim.Render("  "+next))
}

// action runs the key of a row action (plans/20, question 83). The server and the FSM check each change.
func (m *model) action(key string) tea.Cmd {
	if m.readOnly() {
		return nil
	}
	switch m.active {
	case tabDevices:
		d := m.selectedDevice()
		if d == nil {
			return nil
		}
		if d.GetServerNode() { // plan 26: a server node is a host, not a device
			return m.nodeAction(key, d)
		}
		name, id := d.GetName(), d.GetId()
		state := d.GetState()
		switch key {
		case "a":
			if d.GetRestrictedUntilMs() > 0 { // auto-restricted (release 0.17): the approval promotes it
				return m.change(name, "Promote device "+name, "The device gets the groups of its owner or profile.",
					admin.Op(&raftv1.ApproveDevice{DeviceId: id}))
			}
			if state != apiv1.DeviceState_DEVICE_STATE_PENDING && state != apiv1.DeviceState_DEVICE_STATE_QUARANTINED {
				m.notice = name + " does not wait for an approval."
				return nil
			}
			note := ""
			if c := d.GetVerificationCode(); c != "" {
				note = "Compare the verification code with the code on the device: " + c
			}
			// Plan 47 §7.5, plan 55 §5: with a required attestation device-approval, the approver types the code that
			// they compared with the person; the operation has the code and the hash of the attestation.
			if att := m.data.approval; att != nil {
				label := "Verification code of " + name + " (" + att.GetTitle() + "; the device shows " +
					d.GetVerificationCode() + "): compare it with the person and type it"
				return m.openPrompt(name, label, "", func(string) string { return "Approve device " + name },
					func(v string) []*raftv1.Operation {
						return []*raftv1.Operation{admin.Op(&raftv1.ApproveDevice{DeviceId: id,
							AttestationHash: att.GetHash(), VerificationCode: statemodel.NormalCode(v)})}
					})
			}
			return m.change(name, "Approve device "+name, note, admin.Op(&raftv1.ApproveDevice{DeviceId: id}))
		case "x":
			if state != apiv1.DeviceState_DEVICE_STATE_PENDING && state != apiv1.DeviceState_DEVICE_STATE_QUARANTINED {
				m.notice = name + " does not wait for an approval (to remove it: R revoke)."
				return nil
			}
			return m.change(name, "Reject device "+name, "A rejection revokes the device; it can not be rolled back.",
				admin.Op(&raftv1.SetDeviceState{DeviceId: id, State: "revoked"}))
		case "R":
			if state == apiv1.DeviceState_DEVICE_STATE_REVOKED {
				m.notice = name + " is revoked already."
				return nil
			}
			return m.change(name, "Revoke device "+name, "A revocation can not be rolled back; the device must join again.",
				admin.Op(&raftv1.SetDeviceState{DeviceId: id, State: "revoked"}))
		case "c": // release 0.28 (plan 35): an idle service device, or one with a confirmation due
			if !strings.HasPrefix(d.GetOwner(), "profile:") {
				m.notice = name + " is a user device: a login of its owner on the device confirms it."
				return nil
			}
			return m.change(name, "Confirm the device "+name, "The idle time and the confirmation time start again. Confirm "+
				"only a device that is still in use and in its place.", admin.Op(&raftv1.ConfirmDevice{DeviceId: id}))
		case "n":
			return m.openPrompt(name, "New name of "+name, name, func(v string) string { return "Rename device " + name + " to " + v },
				func(v string) []*raftv1.Operation {
					return []*raftv1.Operation{admin.Op(&raftv1.RenameDevice{DeviceId: id, Name: v})}
				})
		}
	case tabChanges:
		d := m.selectedChange()
		if d == nil || (key != "a" && key != "x") {
			return nil
		}
		if !d.WaitsFor(m.data.who.GetUserId()) {
			m.notice = "You decided on " + d.CS.GetId() + " already."
			if d.CS.GetAuthorUserId() == m.data.who.GetUserId() {
				m.notice = "You are the author of " + d.CS.GetId() + ". To withdraw it: magrathea change reject " +
					d.CS.GetId()
			}
			return nil
		}
		return m.decide(d, key == "a")
	case tabGroups:
		g := m.selectedGroup()
		if g == nil || (key != "u" && key != "c") {
			return nil
		}
		if key == "c" { // plan 68 §4.1: the limits of the group layer (admin group idle)
			return m.openPrompt(g.GetName(), "Limits of the group "+g.GetName()+": idle and confirmation (for example "+
				"inherit 8h; a duration, off or inherit)", limitWord(g.GetIdleMs())+" "+limitWord(g.GetConfirmMs()),
				func(string) string { return "The limits of the group " + g.GetName() },
				func(v string) []*raftv1.Operation {
					f := strings.Fields(v)
					if len(f) != 2 {
						m.notice = "Two values: the idle limit and the confirmation limit; nothing changed."
						return nil
					}
					idle, err1 := admin.ParseLimit(f[0], true)
					confirm, err2 := admin.ParseLimit(f[1], true)
					if err1 != nil || err2 != nil {
						m.notice = "The limits: a duration (for example 60d, or 8h), off or inherit; nothing changed."
						return nil
					}
					return []*raftv1.Operation{admin.Op(&raftv1.SetIdleLimit{SubjectId: g.GetId(), IdleMs: idle,
						ConfirmMs: confirm})}
				})
		}
		return m.openPrompt(g.GetName(), "Users of the group "+g.GetName()+" (logins, separated by spaces; - for none)",
			listValue(g.GetUsers()), func(string) string { return "Users of the group " + g.GetName() },
			func(v string) []*raftv1.Operation {
				op := &raftv1.SetGroupMembers{GroupId: g.GetId()}
				for _, login := range listInput(v) {
					id := m.userID(login)
					if id == "" {
						m.notice = "No user " + login + "; nothing changed."
						return nil
					}
					op.UserIds = append(op.UserIds, id)
				}
				// SetGroupMembers replaces both lists: the device members stay.
				for _, name := range g.GetDevices() {
					for _, d := range m.data.devices {
						if d.GetName() == name && !d.GetServerNode() {
							op.DeviceIds = append(op.DeviceIds, d.GetId())
						}
					}
				}
				return []*raftv1.Operation{admin.Op(op)}
			})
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
			return m.change(u.GetLogin(), "Disable user "+u.GetLogin(), "", admin.Op(&raftv1.SetUserState{UserId: u.GetId(), State: "disabled"}))
		case "e":
			if u.GetState() == "active" {
				m.notice = u.GetLogin() + " is active already."
				return nil
			}
			return m.change(u.GetLogin(), "Enable user "+u.GetLogin(), "", admin.Op(&raftv1.SetUserState{UserId: u.GetId(), State: "active"}))
		case "R": // question 176: a tombstone; the login is free again
			return m.change(u.GetLogin(), "Remove user "+u.GetLogin(), "The devices and open tokens of the user are revoked and the "+
				"credentials deleted; this can not be rolled back. The login is free for a new user.",
				admin.Op(&raftv1.RemoveUser{UserId: u.GetId()}))
		}
	}
	return nil
}

// actionKeys are the keys of the row actions of each tab, for the footer.
var actionKeys = map[tab][]chip{
	tabUsers:   {{"d", "disable"}, {"e", "enable"}, {"R", "remove"}},
	tabGroups:  {{"u", "users"}},
	tabChanges: {{"a", "approve"}, {"x", "reject"}},
	// The key screens (plan 55 §4).
	tabMonitor:  {{"o", "logs"}, {"t", "traces"}},
	tabDebug:    {{"Q", "query (debugger)"}},
	tabDocs:     {{"w", "who accepted"}, {"A", "accept"}},
	tabConfig:   {{"p", "plan a file"}},
	tabSettings: {{"e", "set"}, {"u", "reset"}, {"v", "advanced mode"}},
}

// deviceKeys are the keys of the selected device in the tab Devices, for the footer: only the keys that do
// something for this row (the same conditions as action).
func (m *model) deviceKeys(d *apiv1.Device) []chip {
	if d == nil {
		return nil
	}
	var cs []chip
	state := d.GetState()
	switch {
	case d.GetRestrictedUntilMs() > 0:
		cs = append(cs, chip{"a", "promote"})
	case state == apiv1.DeviceState_DEVICE_STATE_PENDING || state == apiv1.DeviceState_DEVICE_STATE_QUARANTINED:
		cs = append(cs, chip{"a", "approve"}, chip{"x", "reject"})
	}
	if state != apiv1.DeviceState_DEVICE_STATE_REVOKED {
		cs = append(cs, chip{"R", "revoke"})
	}
	cs = append(cs, chip{"n", "rename"})
	if strings.HasPrefix(d.GetOwner(), "profile:") && admin.IdleText(d, m.o.Now()) != "" {
		cs = append(cs, chip{"c", "confirm idle"})
	}
	return cs
}

// nodeKeys are the keys of a server node in the tab Devices (plan 26).
var nodeKeys = []chip{{"m", "groups"}, {"o", "strict outbound"}}

// decide shows the review of a proposal, then signs the decision (plans/19). A rejection ends the proposal; the
// rejection of a proposal of another user needs a step-up for the risk medium and higher (F17), without a passkey.
func (m *model) decide(d *admin.Decoded, approve bool) tea.Cmd {
	b, id := m.b, d.CS.GetId()
	title, ask := "Approve change set "+id, "Approve this change set?"
	if !approve {
		title, ask = "Reject change set "+id, "Reject this change set?"
	}
	own := d.CS.GetAuthorUserId() == m.data.who.GetUserId()
	m.rev = &review{title: title, ask: ask, noStep: !approve && own, author: own,
		reject: !approve, effects: d.GetEffects(), cs: d,
		forCS: changeSetFor(d, approve, admin.NeedsStepUpForChange(d.GetEffects(), own, m.data.who.GetStepUpEachChange())),
		run: func(ctx context.Context) (result, error) {
			resp, err := b.DecideReviewed(ctx, id, d.BodyHash(), approve)
			if err != nil {
				return result{}, err
			}
			switch resp.GetState() {
			case apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED:
				res := result{notice: fmt.Sprintf("%s: applied, revision %d.", title, resp.GetRevision())}
				// A join token of an MCP proposal: its value is on this device; show the join text (plans/22).
				for _, op := range d.CS.GetOperations() {
					if t := op.GetCreateToken(); t != nil {
						if text, ok := b.JoinTexts(ctx, d)[t.GetId()]; ok {
							res.joinText, res.mode = text, t.GetApprovalMode()
							break
						}
					}
				}
				return res, nil
			case apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED:
				return result{notice: title + ": rejected."}, nil
			case apiv1.ChangeSetState_CHANGE_SET_STATE_SIGNING:
				return result{notice: title + ": approved; the cluster manifest waits for the signatures of the voter nodes."}, nil
			}
			if g := admin.GuardOf(d.GetEffects()); g != "" { // plan 43 §7, plan 50 §5
				return result{notice: title + ": recorded, but it does not apply: " + g + "."}, nil
			}
			return result{notice: title + ": recorded; it waits for more approvals."}, nil
		}}
	return nil
}

func (m *model) selectedChange() *admin.Decoded {
	rows := m.rows()
	c := m.cursor[m.active]
	if c < 0 || c >= len(rows) {
		return nil
	}
	d, _ := rows[c].item.(*admin.Decoded)
	return d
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

// exitChoices are the selections of the exit node: the default of the mode, the offered exit nodes, and off (not
// for the mode required).
func exitChoices(e *localv1.LocalExit) []string {
	out := append([]string{"default"}, e.GetExitNodes()...)
	if e.GetMode() != "required" {
		out = append(out, "off")
	}
	return out
}

// choice is a list of values: j/k move, enter applies the selected one, esc cancels (plan 67 B23, TUI-18: the exit
// node is one selection, not a cycle that applies each step).
type choice struct {
	title  string
	items  []string
	marks  map[string]string // a text after an item (for example "in use")
	sel    int
	apply  func(string) tea.Cmd
	cancel string // the notice after esc
}

// selectExit opens the list of the exit nodes of this device (plans/24, question 104).
func (m *model) selectExit() tea.Cmd {
	e := m.data.status.GetExit()
	if e == nil || len(e.GetExitNodes()) == 0 {
		return nil
	}
	choices := exitChoices(e)
	cur := e.GetSelection()
	if cur == "" {
		cur = "default"
	}
	marks := map[string]string{cur: "the selection now"}
	if a := e.GetActive(); a != "" && a != cur {
		marks[a] = "in use"
	}
	m.choice = &choice{title: "Select the exit node of this device (mode " + e.GetMode() + ")", items: choices,
		marks: marks, sel: max(slices.Index(choices, cur), 0), cancel: "Exit node: nothing changed.",
		apply: func(next string) tea.Cmd {
			b := m.b
			return m.longAction("Selecting the exit node "+next, false, 10*time.Second, func(ctx context.Context) tea.Msg {
				_, err := b.SetExit(ctx, next)
				return exitSetMsg{next, err}
			})
		}}
	return nil
}

func (m *model) updateChoice(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	c := m.choice
	switch k.String() {
	case "j", "down":
		c.sel = min(c.sel+1, len(c.items)-1)
	case "k", "up":
		c.sel = max(c.sel-1, 0)
	case "enter":
		m.choice = nil
		return m, c.apply(c.items[c.sel])
	case "esc", "q":
		m.choice, m.notice = nil, c.cancel
	}
	return m, nil
}

func (m *model) choiceView() []string {
	c := m.choice
	out := []string{stTitle.Render(c.title), ""}
	for i, it := range c.items {
		line := "  " + it
		if i == c.sel {
			line = stCursor.Render("› " + it)
		}
		if mk := c.marks[it]; mk != "" {
			line += stDim.Render("  (" + mk + ")")
		}
		out = append(out, line)
	}
	return append(out, "", stDim.Render("  enter: select · esc: cancel · j/k: move"))
}

// forgotMsg is the result of "Forget network" (release 0.33, plan 41 §2.2).
type forgotMsg struct {
	network string
	res     *localv1.ForgetResponse
	err     error
}

// promptForget asks for the name of the network (the key F in This device).
func (m *model) promptForget() tea.Cmd {
	t := newInput()
	t.Prompt = ""
	network := m.data.status.GetNetworkName()
	m.prm = &prompt{label: "Forget the network " + network + ": the device is revoked, and the agent deletes its " +
		"state. Routes through this host stop.", ask: "Type the name of the network (" + network + ") to continue:", input: t,
		local: func(v string) tea.Cmd { return m.forget(strings.TrimSpace(v), false) }}
	return m.prm.input.Focus()
}

// forget calls the agent (it can wait for a node and for a password dialog of polkit).
func (m *model) forget(network string, localOnly bool) tea.Cmd {
	b := m.b
	text := "Forgetting the network " + network + ", up to 2 minutes (polkit can ask for a password)"
	return m.longAction(text, false, 2*time.Minute, func(ctx context.Context) tea.Msg {
		res, err := b.Forget(ctx, network, localOnly)
		return forgotMsg{network, res, err}
	})
}

// forgot shows the result; when no node took the self-revocation, it asks the second question.
func (m *model) forgot(msg forgotMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		m.errLine = errText(msg.err)
		return m, nil
	}
	res := msg.res
	if !res.GetDeleted() {
		m.errLine, m.leaveText = "The revocation was not sent: "+res.GetError(), res.GetStatement()
		t := newInput()
		t.Prompt = ""
		m.prm = &prompt{label: "Delete the network on this device only? The device stays in the network until an admin " +
			"revokes it (give the text below to an admin).", ask: "Type yes to delete:", input: t,
			local: func(v string) tea.Cmd {
				if strings.TrimSpace(v) != "yes" {
					m.notice = "Nothing deleted."
					return nil
				}
				return m.forget(msg.network, true)
			}}
		return m, m.prm.input.Focus()
	}
	m.errLine = ""
	m.notice = "Deleted: the state of the network on this device; the agent starts again in the mode \"not joined\"."
	if res.GetRevoked() {
		m.notice, m.leaveText = "Revoked: the device left the network. "+m.notice, ""
	}
	if j := res.GetJoinFile(); j != "" {
		m.notice += " Root must delete the join file " + j + "."
	}
	if res.GetHostRulesStay() {
		m.notice += " " + gateway.HostRulesStayText
	}
	return m, m.refresh()
}

// connectedMsg is the result of a connect or a disconnect (release 0.33, ADR-0066).
type connectedMsg struct {
	on  bool
	err error
}

// toggleConnected disconnects this device when it is connected and the setting permits it, else it connects it
// (release 0.33, ADR-0066). The agent decides again; the key only does what the status shows.
func (m *model) toggleConnected(confirmed bool) tea.Cmd {
	st := m.data.status
	on := st.GetDisconnectedMs() > 0
	if !on && !st.GetDisconnectPermitted() {
		m.errLine = "This device is always on (the setting connection.user_disconnect of your admin)."
		return nil
	}
	if !on && !confirmed { // plan 67 B23 (TUI-18): a disconnect is a moderate action: it asks and names the effect
		m.ask = &yesNo{lines: []string{"Disconnect this device?", "Nebula stops, and the agent does not contact the " +
			"network until you connect again, also after a reboot. When you use this terminal through the overlay " +
			"(for example SSH), the session ends."},
			yes: func() tea.Cmd { return m.toggleConnected(true) }, no: "Nothing changed; the device stays connected."}
		return nil
	}
	b := m.b
	text := "Disconnecting, up to 60 s"
	if on {
		text = "Connecting, up to 60 s"
	}
	return m.longAction(text, false, 60*time.Second, func(ctx context.Context) tea.Msg {
		return connectedMsg{on, b.SetConnected(ctx, on)}
	})
}

// tunnelClosedMsg is the result of closing tunnels (release 0.28, plan 36).
type tunnelClosedMsg struct {
	closed []string
	err    error
}

// closeTunnel closes the tunnel to peer, or all tunnels but the ones to the server nodes: the next packet builds it
// again, with a new choice of the path (release 0.28, plan 36 §6).
func (m *model) closeTunnel(peer string, all bool) tea.Cmd {
	b := m.b
	return m.longAction("Closing the tunnels", false, 10*time.Second, func(ctx context.Context) tea.Msg {
		closed, err := b.CloseTunnel(ctx, peer, all)
		return tunnelClosedMsg{closed, err}
	})
}

// promptTunnel asks for the peer of the tunnel to close (the key t in This device).
func (m *model) promptTunnel() tea.Cmd {
	t := newInput()
	t.Prompt = ""
	m.prm = &prompt{label: "Reconnect the tunnel to (a device name or an overlay address)", input: t,
		local: func(v string) tea.Cmd { return m.closeTunnel(strings.TrimSpace(v), false) }}
	return m.prm.input.Focus()
}

// yesNo is a question that y answers (the action) and n or esc cancels.
type yesNo struct {
	lines []string
	yes   func() tea.Cmd
	no    string // the notice after n
}

func (m *model) updateAsk(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	a := m.ask
	switch k.String() {
	case "y":
		m.ask = nil
		return m, a.yes()
	case "n", "esc", "q":
		m.ask, m.notice = nil, a.no
	}
	return m, nil
}

func (m *model) askView() []string {
	var out []string
	for i, l := range m.ask.lines {
		for _, w := range wrap(l, max(m.w-4, 20)) {
			if i == 0 {
				w = stTitle.Render(w)
			}
			out = append(out, w)
		}
	}
	return append(out, "", stDim.Render("  y: yes · n: no"))
}

// toggleDebug turns the debug session of this device on (4 hours, all scopes, without MCP) after a question, or off
// at once (release 0.17; question 430).
func (m *model) toggleDebug() tea.Cmd {
	// S-200 (SR-2026-12-09): during a session of an admin under the debug grant, D ends it (the safe direction).
	on := m.data.debug.GetUntilMs() == 0 && m.data.debug.GetAdminUntilMs() <= m.o.Now().UnixMilli()
	if !on && m.data.debug.GetUntilMs() == 0 && m.data.debug.GetGrant().GetLimits().GetNoUserEnd() {
		// Plan 65 §5: only the withdrawal of the grant ends this session (the agent refuses debug off).
		m.errLine = "Only the withdrawal of the debug grant ends this session: magrathea debug grant withdraw"
		return nil
	}
	if !on {
		return m.setDebug(false)
	}
	// S-467: the question names the data of each scope (the words of the current text of the debug grant).
	lines := []string{"Turn on the debug mode for 4 hours?", "A debugger can read all scopes of this device:"}
	for _, sc := range consent.GrantScopes {
		lines = append(lines, "- "+consent.ScopeWords(sc))
	}
	m.ask = &yesNo{lines: append(lines, "D turns it off again. magrathea debug on has the other options."),
		yes: func() tea.Cmd { return m.setDebug(true) }, no: "Debug mode: nothing changed."}
	return nil
}

// setDebug turns the debug session of this device on or off.
func (m *model) setDebug(on bool) tea.Cmd {
	req := &localv1.SetDebugRequest{On: on}
	what := "off"
	if on {
		req.ForMs, what = (4 * time.Hour).Milliseconds(), "on for 4 hours, all scopes"
	}
	b := m.b
	return m.longAction("Turning the debug mode "+map[bool]string{true: "on", false: "off"}[on], false, 10*time.Second,
		func(ctx context.Context) tea.Msg {
			_, err := b.SetLocalDebug(ctx, req)
			return debugSetMsg{what, err}
		})
}

// debugSetMsg is the result of a change of the debug mode.
type debugSetMsg struct {
	what string
	err  error
}

// exitSetMsg is the result of a selection of the exit node.
type exitSetMsg struct {
	selection string
	err       error
}

// nodeAction is a row action on a server node of the device tab (plan 26): its groups (m, membership; g is the first
// row) and strict outbound (o).
// The device actions do not apply to a node.
func (m *model) nodeAction(key string, d *apiv1.Device) tea.Cmd {
	name, id := d.GetName(), d.GetId()
	switch key {
	case "m":
		var own []string
		for _, g := range d.GetGroups() {
			if !strings.HasPrefix(g, "mg:") {
				own = append(own, g)
			}
		}
		return m.openPrompt(name, "Groups of the server node "+name+" (separated by spaces; - for none)", listValue(own),
			func(string) string { return "Groups of the server node " + name },
			func(v string) []*raftv1.Operation {
				op := &raftv1.SetNodeGroups{NodeId: id}
				for _, g := range listInput(v) {
					gid := m.groupID(g)
					if gid == "" {
						m.notice = "No group " + g + "; nothing changed."
						return nil
					}
					op.GroupIds = append(op.GroupIds, gid)
				}
				return []*raftv1.Operation{admin.Op(op)}
			})
	case "o":
		return m.openPrompt(name, "Strict outbound rules of the server node "+name+" (on or off)", "on",
			func(v string) string { return "Strict outbound of the server node " + name + ": " + v },
			func(v string) []*raftv1.Operation {
				if v != "on" && v != "off" {
					m.notice = "Strict outbound: on or off; nothing changed."
					return nil
				}
				return []*raftv1.Operation{admin.Op(&raftv1.SetNodeStrictOutbound{NodeId: id, Strict: v == "on"})}
			})
	case "a", "x", "R", "n":
		m.notice = name + " is a server node, not a device: m groups · o strict outbound."
	}
	return nil
}

func (m *model) selectedGroup() *apiv1.Group {
	rows := m.rows()
	c := m.cursor[m.active]
	if c < 0 || c >= len(rows) {
		return nil
	}
	g, _ := rows[c].item.(*apiv1.Group)
	return g
}

func (m *model) groupID(name string) string {
	for _, g := range m.data.groups {
		if g.GetName() == name {
			return g.GetId()
		}
	}
	return ""
}

func (m *model) userID(login string) string {
	for _, u := range m.data.users {
		if u.GetLogin() == login {
			return u.GetId()
		}
	}
	return ""
}

// listValue is a list for a prompt ("-" for none); listInput reads it back.
func listValue(l []string) string {
	if len(l) == 0 {
		return "-"
	}
	return strings.Join(l, " ")
}

func listInput(v string) []string {
	if strings.TrimSpace(v) == "-" {
		return nil
	}
	return strings.Fields(strings.ReplaceAll(v, ",", " "))
}

// changeSetFor is the hash of a proposal with an origin (MCP) for the step-up of its approval (F31), else nil.
func changeSetFor(d *admin.Decoded, approve, eachChange bool) []byte {
	if !approve || (d.CS.GetOrigin() == "" && !eachChange) { // eachChange: auth.step_up.each_change (question 141)
		return nil
	}
	h := sha256.Sum256(d.GetChangeSet().GetBody())
	return h[:]
}

// limitWord is a limit as one word for a prompt: inherit, off, 30d, 8h or 90m.
func limitWord(ms int64) string {
	switch {
	case ms < 0:
		return "inherit"
	case ms == 0:
		return "off"
	case ms%86400_000 == 0:
		return fmt.Sprintf("%dd", ms/86400_000)
	case ms%3600_000 == 0:
		return fmt.Sprintf("%dh", ms/3600_000)
	}
	return fmt.Sprintf("%dm", ms/60_000)
}
