package tui

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/onboard"
	"github.com/scm2342/magrathea/internal/privfile"
	"github.com/scm2342/magrathea/internal/qrtext"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// addDeviceValid is the validity of an "add device" token (plans/20).
const addDeviceValid = 24 * time.Hour

// added is the screen with the join text of a new token: the QR code and the MGJ1 text.
type added struct {
	text   string
	mode   string
	invite bool // an invitation without a token (key i, plan 40 §3.5): not a secret
	qr     []string
	file   string // the join file, after w
	err    string
	// closing: the first esc on a token without a join file; the second esc closes it (plan 67 B23, TUI-21)
	closing bool
}

// qrLines renders the text as a QR code (internal/qrtext).
func qrLines(text string) ([]string, error) { return qrtext.Lines(text) }

// addDevice starts "add device" (key a in the view This device): the review of the token, then the QR code.
func (m *model) addDevice() tea.Cmd {
	if !m.loggedIn() {
		if canLogin(m.data.who) {
			m.login, m.skipped = m.newLogin(false), false
			m.notice = "\"Add device\" needs a login."
		} else {
			m.notice = "\"Add device\" needs credentials: magrathea credential setup"
		}
		return nil
	}
	if m.readOnly() {
		return nil
	}
	b := m.b
	login := m.data.who.GetLogin()
	return m.longAction(reviewWait, true, m.o.Timeout, func(ctx context.Context) tea.Msg {
		e, mode, create, err := b.PrepareAddDevice(ctx, addDeviceValid)
		title := "Add a device: a token for one new device of " + login + ", valid 24 hours"
		note := "The new device is active at once (mode auto)."
		if mode == "approval" {
			note = "The new device waits until an admin approves it (mode approval)."
		}
		// The TUI can not make the step-up for this change set: the token is signed in the client library.
		noEach := "create the token with the command palette (: admin token create) or magrathea admin token create"
		return preparedMsg{title: title, note: note, effects: e, err: err, noEach: noEach, run: func(ctx context.Context) (result, error) {
			text, err := create(ctx)
			return result{joinText: text, mode: mode}, err
		}}
	})
}

type invitedMsg struct {
	text string
	err  error
}

// invite shows the invitation without a token (key i): the link of the edge or the join descriptor of an IdP.
func (m *model) invite() tea.Cmd {
	if !m.loggedIn() {
		m.notice = "The invitations need a login."
		return nil
	}
	b := m.b
	return m.longAction("Loading the invitation", true, m.o.Timeout, func(ctx context.Context) tea.Msg {
		text, err := b.Invitation(ctx)
		return invitedMsg{text, err}
	})
}

func (m *model) showAdded(r result) {
	a := &added{text: r.joinText, mode: r.mode}
	lines, err := qrLines(r.joinText)
	if err != nil {
		a.err = "QR code: " + errText(err)
	}
	a.qr = lines
	m.add = a
}

// writeJoinFile writes the text to add-device-<time>.mgjoin in the current directory (mode 0600).
func (m *model) writeJoinFile() {
	a := m.add
	name := "add-device-" + m.o.Now().Format("20060102-150405") + ".mgjoin"
	// S-326: a new file (O_EXCL): a link with this name does not send the token to another file.
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		err = privfile.Restrict(name) // S-386: the mode is no protection on Windows
		if err == nil {
			_, err = f.WriteString(a.text + "\n")
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		a.err = errText(err)
		return
	}
	if abs, err := filepath.Abs(name); err == nil {
		name = abs
	}
	a.file, a.err = name, ""
}

func (m *model) updateAdded(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	a := m.add
	switch k.String() {
	case "w":
		m.writeJoinFile()
	case "esc", "q", "enter":
		// Plan 67 B23 (TUI-21): the token is a secret that the TUI shows only now; only esc closes it, and without a
		// join file only a second esc. The invitation is not a secret.
		if !a.invite && (k.String() != "esc" || a.file == "" && !a.closing) {
			a.closing = k.String() == "esc"
			return m, nil
		}
		m.add = nil
	}
	return m, nil
}

// addedView is the whole screen: the QR code needs more lines than the body has.
func (m *model) addedView() string {
	a := m.add
	var out []string
	if a.invite {
		out = append(out, stTitle.Render("Invitation")+stDim.Render(" · without a token: the login at the IdP or an access request; not a secret"))
	} else {
		out = append(out, stTitle.Render("Add a device")+stDim.Render(" · scan the code with the new device, or use the text"))
	}
	if a.qr != nil && len(a.qr)+8 <= m.h && lipgloss.Width(a.qr[0]) <= m.w {
		out = append(out, a.qr...)
	} else if a.qr != nil {
		out = append(out, stWarn.Render(fmt.Sprintf("The QR code needs %d lines and %d columns; the terminal has %d and %d. "+
			"Make the terminal larger, or use the text.", len(a.qr)+8, lipgloss.Width(a.qr[0]), m.h, m.w)))
	}
	out = append(out, "On the new device: sudo magrathea up '<text>', or magrathea-join with the join file (w).")
	if fp, err := hex.DecodeString(m.data.status.GetNetworkFingerprint()); err == nil && len(fp) > 0 {
		// Plan 67 B11 (DOCS-FLOWS-02): the new device shows the fingerprint before it joins; its user compares it.
		out = append(out, "The fingerprint of the network (give it with the invitation): "+onboard.Fingerprint(fp))
	}
	switch {
	case a.invite:
		out = append(out, "The device of a user joins with it through the login at the IdP or an access request.")
	case a.mode == "approval":
		out = append(out, stWarn.Render("The new device waits until an admin approves it."))
	default:
		out = append(out, "The new device is active at once. The token is valid for 24 hours and for one device.")
	}
	if !a.invite {
		out = append(out, stWarn.Render("This text is a secret: whoever has it can add one device as you. It is shown "+
			"only now."))
	}
	out = append(out, stDim.Render("Text (one line, without line breaks):"))
	for t := a.text; t != ""; {
		n := min(len(t), max(m.w, 20))
		out = append(out, t[:n])
		t = t[n:]
	}
	switch {
	case a.err != "":
		out = append(out, stErr.Render("error: "+a.err))
	case a.file != "":
		out = append(out, "Join file: "+a.file)
	}
	switch {
	case a.invite:
		out = append(out, stDim.Render("w write the join file (mode 0600) · esc close"))
	case a.closing && a.file == "":
		out = append(out, stWarn.Render("The token is not saved: esc again: close (the token is lost) · w: write the join file"))
	default:
		out = append(out, stDim.Render("w write the join file (mode 0600) · esc close"))
	}
	return strings.Join(out, "\n")
}
