// Package tui is `magrathea tui` (plans/20): a terminal frontend for the daily tasks, on the client library.
// The TUI adds no control; the server node and the FSM check each request (ADR-0014).
package tui

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/labels"
)

// Options configure the TUI.
type Options struct {
	Interval time.Duration    // time between two refreshes; 0: only at the start, after actions and with "r"
	OnLogin  func() error     // stores the new session (the session file of the CLI)
	Now      func() time.Time // default time.Now
	Timeout  time.Duration    // of each refresh and action; default 20 s
	// RunEditor starts the editor for the file (default: $VISUAL, $EDITOR or vi in the terminal; tests replace it).
	RunEditor func(path string) tea.Cmd
	// Commands are the commands of the CLI in the command palette (the key :, plan 55 §4). RunRead runs a read in
	// the process and returns its output and exit code; Exec gives the terminal to the CLI for a change (default:
	// this binary through /bin/sh, which waits for Enter at the end; tests replace it).
	Commands []Command
	RunRead  func(ctx context.Context, argv []string) (string, int)
	Exec     func(argv []string, done func(error) tea.Msg) tea.Cmd
}

// Run runs the TUI in the terminal until the user stops it.
func Run(ctx context.Context, b Backend, o Options) error {
	asciiMode = asciiFromEnv(os.Getenv)
	_, err := tea.NewProgram(newModel(ctx, b, o), tea.WithContext(ctx)).Run()
	return err
}

type model struct {
	ctx  context.Context
	b    Backend
	o    Options
	w, h int

	data snapshot // the merged data of all refreshes
	// errLine is the error of the last action; it stays until the next action or r (plan 67 B12, TUI-02). loadErr is
	// the error of the last refresh.
	errLine string
	loadErr string
	// leaveText is the signed self-revocation that no node took ("Forget network", P-12): for an admin.
	leaveText string
	noAuth    bool // the server refused the session: the admin views need a login
	loading   bool
	// busy is the long action that runs (plan 67 B9, R2); busySeq numbers them, so that the result of a stopped one
	// is dropped.
	busy    *busy
	busySeq int
	// gen counts the messages and the merges; rows() makes the rows once for each (R8).
	gen       uint64
	rowsKey   rowsKey
	rowsMemo  []row
	rowsOK    bool
	rowsBuilt int // the number of buildRows calls (a test)
	// Plan 67 B4: fetching is true while a server refresh runs; again asks for one more after it; errLocal and
	// errRemote are the errors of the last local and server refresh; fails counts the failed server refreshes in a
	// row, and nextRemote is the time of the next server refresh of a tick (R4).
	fetching   bool
	again      bool
	errLocal   string
	errRemote  string
	fails      int
	nextRemote time.Time
	// R6 (TUI-11): lastInput is the time of the last key; lastRemote the start of the last server refresh; hidden:
	// the terminal does not have the focus.
	lastInput  time.Time
	lastRemote time.Time
	hidden     bool
	active     tab
	cursor     [numTabs]int
	scroll     [numTabs]int
	details    bool // the details of the selected row
	help       bool
	helpTop    int // the first line of the help on the screen (j/k)
	filter     textinput.Model
	filterOn   bool
	state      int // the state filter of Devices and Certificates (release 0.27): an index of stateCycle
	login      *loginForm
	skipped    bool    // the user closed the login form: no automatic login form again
	rev        *review // the review screen of a change
	prm        *prompt // a question for one line (rename)
	ask        *yesNo  // a question with y or n (the debug mode on)
	choice     *choice // a list of values (the exit node; plan 67 B23)
	notice     string  // the result of the last action
	warnNotice string  // the notice is a warning while it is equal to notice (a failed confirmation of a login)
	pol        *policyEdit
	keptPolicy string     // the file of a cancelled policy edit: the next e continues it (plan 67 B12, TUI-07)
	add        *added     // the join text of a new token
	pal        *palette   // the command palette (plan 55 §4)
	form       *cmdForm   // the form of a command of the palette
	out        *cmdOutput // the output of a read of the palette
}

type refreshMsg struct{ s *snapshot }
type localMsg struct{ s *snapshot } // the local part of a refresh (plan 67 B4)
type tickMsg struct{}

// refreshTimeout is the deadline of one refresh (plan 67 R3); maxWait is the longest wait after failed refreshes
// (R4). After idleAfter without a key, the server refresh runs only each idleEvery (R6: an idle TUI makes at most 2
// server calls in a minute; one refresh has about 5 to 8 calls).
const (
	refreshTimeout = 10 * time.Second
	maxWait        = 60 * time.Second
	idleAfter      = time.Minute
	idleEvery      = 5 * time.Minute
)

func newModel(ctx context.Context, b Backend, o Options) *model {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Timeout == 0 {
		o.Timeout = 20 * time.Second
	}
	f := newInput()
	f.Prompt = "/"
	return &model{ctx: ctx, b: b, o: o, w: 100, h: 30, filter: f, data: snapshot{fetched: map[string]bool{}},
		lastInput: o.Now()}
}

func (m *model) Init() tea.Cmd { return tea.Batch(m.refresh(), m.tick(), tea.RequestBackgroundColor) }

func (m *model) tick() tea.Cmd {
	if m.o.Interval <= 0 {
		return nil
	}
	return tea.Tick(m.o.Interval, func(time.Time) tea.Msg { return tickMsg{} })
}

// loggedIn tells if the user has a session (the server can still refuse it: noAuth).
func (m *model) loggedIn() bool { return m.data.who.GetSession() != nil && !m.noAuth }

// refresh reads the local state and the data of the server nodes. The local state comes as its own message, so that
// it does not wait for the server nodes (plan 67 B4). While a server refresh runs, a second one waits for its end.
func (m *model) refresh() tea.Cmd {
	local := m.refreshLocal()
	if m.fetching {
		m.again = true
		return local
	}
	m.loading, m.fetching = true, true
	b, t, now := m.b, m.active, m.o.Now()
	m.lastRemote = now
	ctx, timeout := m.ctx, min(m.o.Timeout, refreshTimeout)
	return tea.Batch(local, func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return refreshMsg{fetchRemote(ctx, b, t, now)}
	})
}

// refreshLocal reads only the state of this device from the agent.
func (m *model) refreshLocal() tea.Cmd {
	b, t, now := m.b, m.active, m.o.Now()
	ctx, timeout := m.ctx, min(m.o.Timeout, refreshTimeout)
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return localMsg{fetchLocal(ctx, b, t, now)}
	}
}

// idle: no server refresh at this tick (R6): the terminal does not have the focus, or no key came for idleAfter and
// the last server refresh is younger than idleEvery.
func (m *model) idle() bool {
	now := m.o.Now()
	return m.hidden || now.Sub(m.lastInput) >= idleAfter && now.Before(m.lastRemote.Add(idleEvery))
}

// wake refreshes the server data after the idle time or the focus, when it is older than the interval.
func (m *model) wake() tea.Cmd {
	if m.o.Interval <= 0 || m.login != nil || m.o.Now().Sub(m.lastRemote) < m.o.Interval {
		return nil
	}
	return m.refresh()
}

// waited records the result of a server refresh for the next tick: after a failure the wait doubles, up to
// maxWait (plan 67 R4).
func (m *model) waited(failed bool) {
	if !failed || m.o.Interval <= 0 {
		m.fails, m.nextRemote = 0, time.Time{}
		return
	}
	m.fails++
	wait := maxWait
	if m.fails < 8 {
		wait = min(m.o.Interval<<m.fails, maxWait)
	}
	m.nextRemote = m.o.Now().Add(wait)
}

// tabs are the tabs that the roles of the user can read (plans/20). A user without a role sees only the client
// view.
func (m *model) tabs() []tab {
	roles := m.data.who.GetRoles()
	out := []tab{tabDevice}
	if canRead(roles) {
		for t := tabDevices; t <= tabPaths; t++ {
			out = append(out, t)
		}
	}
	// The key screens (plan 55 §4): the roles monitor and debugger get their screens without a read role.
	if hasAny(roles, monitorRoles...) {
		out = append(out, tabMonitor)
	}
	if hasAny(roles, debugRoles...) {
		out = append(out, tabDebug)
	}
	if canRead(roles) || m.data.who.GetSession() != nil {
		out = append(out, tabDocs)
	}
	if canRead(roles) {
		out = append(out, tabConfig)
	}
	return append(out, tabSettings)
}

func (m *model) merge(s *snapshot) {
	key, name := m.selectedKey()
	defer func() {
		m.gen++ // the new data: the rows again (R8)
		m.follow(key, name)
	}()
	d := &m.data
	if !s.local && s.err == nil { // the age of the data: from a good server refresh (plan 67 B4, TUI-04)
		d.at = s.at
	}
	if s.who != nil {
		d.who = s.who
	}
	if s.debug != nil {
		d.debug = s.debug
	}
	if s.status != nil {
		d.status = s.status
	}
	for name, ok := range s.fetched {
		if !ok {
			continue
		}
		d.fetched[name] = true
		switch name {
		case "devices":
			d.devices, d.services, d.svcErr = s.devices, s.services, s.svcErr // plan 61 §10: the identities too
		case "change sets":
			d.changes = s.changes
		case "nodes":
			d.nodes = s.nodes
		case "users":
			d.users = s.users
		case "groups":
			d.groups = s.groups
		case "policy":
			d.policy = s.policy
		case "features":
			d.feats, d.backups, d.approvals = s.feats, s.backups, s.approvals // plan 67 B1 (TUI-01)
		case "paths":
			d.paths = s.paths
		case "approval attestation":
			d.approval = s.approval
		case "audit":
			d.audit = s.audit
		case "monitor":
			d.top = s.top
		case "debug sessions":
			d.sessions = s.sessions
		case "documents":
			d.docs, d.ownDocs = s.docs, s.ownDocs
		case "configuration":
			d.config = s.config
		case "local settings":
			d.settings = s.settings
		}
	}
	e := ""
	if s.err != nil {
		e = errText(s.err)
	}
	if s.local {
		m.errLocal = e
	} else {
		m.errRemote, m.noAuth = e, s.noAuth
	}
	m.loadErr = m.errLocal // the agent first: without it, the server errors follow from it
	if m.loadErr == "" {
		m.loadErr = m.errRemote
	}
}

// selectedKey is the key of the object of the selected row (rowKey) and its first cell; "" outside a list.
func (m *model) selectedKey() (key, name string) {
	if !m.isList() {
		return "", ""
	}
	rows, c := m.rows(), m.cursor[m.active]
	if c < 0 || c >= len(rows) {
		return "", ""
	}
	if len(rows[c].cells) > 0 {
		name = rows[c].cells[0]
	}
	return rowKey(rows[c]), name
}

// follow puts the cursor on the row of the object key after a refresh: new rows before it do not move the selection
// to another object. When the object is gone, an open details view closes (plan 67 B12, TUI-09).
func (m *model) follow(key, name string) {
	if key == "" || !m.isList() {
		return
	}
	for i, r := range m.rows() {
		if rowKey(r) == key {
			m.cursor[m.active] = i
			return
		}
	}
	if m.details {
		m.details, m.scroll[m.active] = false, 0
		m.notice = name + " is gone: the details closed."
	}
}

// rowKey identifies the object of a row across refreshes: its ID, else its name.
func rowKey(r row) string {
	switch it := r.item.(type) {
	case *admin.Decoded:
		return it.CS.GetId()
	case *apiv1.Device:
		if it.GetId() == "" {
			return it.GetName() + "\x00" + it.GetOwner()
		}
		return it.GetId()
	case interface{ GetId() string }:
		if it.GetId() != "" {
			return it.GetId()
		}
	case interface {
		GetFrom() string
		GetTo() string
	}:
		return it.GetFrom() + "\x00" + it.GetTo()
	}
	if len(r.cells) == 0 {
		return ""
	}
	return r.cells[0]
}

// needLogin tells if the TUI should show the login form: the user has credentials and a read role, and no valid
// session.
func (m *model) needLogin() bool {
	w := m.data.who
	return w != nil && canLogin(w) && (canRead(w.GetRoles()) || hasAny(w.GetRoles(), "monitor", "debugger")) &&
		!m.loggedIn()
}

// canLogin: the user has credentials, or an IdP account (release 0.36, plan 32 §2.11: with oidc.local_credentials
// refused, the login with the IdP is the only one).
func canLogin(w *apiv1.WhoAmIResponse) bool {
	return w.GetHasCredentials() || w.GetIdpAccount() != ""
}

// Update handles one message. The status line shows the newest result of an action: a new notice removes the error of
// an older action, and a new error removes an older notice (plan 67 B12, TUI-02).
func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	m.gen++
	notice, errLine := m.notice, m.errLine
	var wake tea.Cmd
	switch msg.(type) {
	case tea.KeyPressMsg, tea.PasteMsg: // R6: the first key after the idle time refreshes
		if m.o.Now().Sub(m.lastInput) >= idleAfter {
			wake = m.wake()
		}
		m.lastInput = m.o.Now()
	}
	model, cmd := m.update(msg)
	if wake != nil {
		cmd = tea.Batch(cmd, wake)
	}
	switch {
	case m.errLine != "" && m.errLine != errLine:
		m.notice = ""
	case m.notice != "" && m.notice != notice:
		m.errLine = ""
	}
	return model, cmd
}

func (m *model) update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		return m, nil
	case tea.BlurMsg: // R6: no server calls without the focus
		m.hidden = true
		return m, nil
	case tea.FocusMsg:
		m.hidden = false
		return m, m.wake()
	case tea.BackgroundColorMsg:
		setTheme(backgroundTheme(msg))
		m.filter.SetStyles(textinput.DefaultStyles(darkBackground)) // made before the answer (TUI-20)
		return m, nil
	case tea.PasteMsg: // a paste is not a key: the filter gets it here, the forms below
		if m.busy != nil {
			return m, nil
		}
		if m.filterOn && m.login == nil && m.rev == nil && m.prm == nil && m.ask == nil && m.add == nil {
			var cmd tea.Cmd
			m.filter, cmd = m.filter.Update(msg)
			return m, cmd
		}
	case tickMsg:
		switch {
		case m.login != nil:
			return m, m.tick()
		case m.loading || m.fetching || m.o.Now().Before(m.nextRemote) || m.idle(): // only the local state (B4, R4, R6)
			return m, tea.Batch(m.refreshLocal(), m.tick())
		}
		return m, tea.Batch(m.refresh(), m.tick())
	case localMsg:
		m.merge(msg.s)
		return m, nil
	case refreshMsg:
		m.loading, m.fetching = false, false
		m.merge(msg.s)
		m.waited(msg.s.err != nil)
		var again tea.Cmd
		if m.again {
			m.again = false
			again = m.refresh()
		}
		if m.needLogin() && m.login == nil && !m.skipped {
			m.login = m.newLogin(false)
			return m, tea.Batch(again, textinput.Blink)
		}
		if !slices.Contains(m.tabs(), m.active) {
			m.active = tabDevice
		}
		return m, again
	case loginDoneMsg:
		return m.loginDone(msg)
	case oidcBegunMsg:
		return m.oidcBegun(msg)
	case preparedMsg:
		return m.prepared(msg)
	case debugSetMsg:
		if msg.err != nil {
			m.errLine = errText(msg.err)
			return m, nil
		}
		m.errLine, m.notice = "", "Debug mode: "+msg.what
		return m, m.refresh()
	case tunnelClosedMsg: // release 0.28 (plan 36)
		if msg.err != nil {
			m.errLine = errText(msg.err)
			return m, nil
		}
		m.errLine, m.notice = "", "No tunnel to close (the tunnels to the server nodes stay)."
		if len(msg.closed) > 0 {
			m.notice = "Closed: " + strings.Join(msg.closed, ", ") + ". The tunnel is built again at the next packet."
		}
		return m, m.refresh()
	case forgotMsg: // release 0.33 (plan 41 §2.2)
		return m.forgot(msg)
	case connectedMsg: // release 0.33 (ADR-0066)
		if msg.err != nil {
			m.errLine = errText(msg.err)
			return m, nil
		}
		m.errLine, m.notice = "", "Disconnected: Nebula stopped; the agent does not contact the network until you connect "+
			"again (also after a reboot)."
		if msg.on {
			m.notice = "Connected: the agent renews and gets the configuration, then Nebula starts."
		}
		return m, m.refresh()
	case exitSetMsg:
		if msg.err != nil {
			m.errLine = errText(msg.err)
			return m, nil
		}
		m.errLine, m.notice = "", "Exit node selection: "+msg.selection
		return m, m.refresh()
	case busyDoneMsg:
		if m.busy == nil || m.busy.id != msg.id { // stopped with esc: drop the result
			return m, nil
		}
		m.busy = nil
		return m.update(msg.msg)
	case submittedMsg:
		return m.submitted(msg)
	case stagedMsg:
		return m.staged(msg)
	case stepUpDoneMsg:
		return m.stepUpDone(msg)
	case editorDoneMsg:
		return m.editorDone(msg)
	case screenOutMsg:
		return m.screenOut(msg)
	case attachMsg:
		return m.attachDone(msg)
	case readDoneMsg:
		return m.readDone(msg)
	case execDoneMsg:
		return m.execDone(msg)
	case invitedMsg:
		if msg.err != nil {
			m.errLine = "invitation: " + errText(msg.err)
			return m, nil
		}
		m.showAdded(result{joinText: msg.text})
		m.add.invite = true
		return m, nil
	case tea.KeyPressMsg:
		if msg.String() == "ctrl+c" {
			return m, tea.Quit
		}
		if m.busy != nil { // plan 67 B9: no type-ahead into the screen of the result
			return m.busyKey(msg)
		}
		if m.add != nil {
			return m.updateAdded(msg)
		}
		if m.login == nil && m.rev == nil && m.out != nil && m.form == nil && m.pal == nil {
			return m.updateOutput(msg)
		}
		if m.login == nil && m.rev == nil && m.pol != nil && m.pol.err != "" {
			return m.updatePolicyError(msg)
		}
		if m.login == nil && m.rev == nil && m.prm == nil && m.ask != nil {
			return m.updateAsk(msg)
		}
		if m.login == nil && m.rev == nil && m.prm == nil && m.choice != nil {
			return m.updateChoice(msg)
		}
		if m.login == nil && m.rev == nil && m.prm == nil && m.filterOn {
			return m.updateFilter(msg)
		}
		if m.login == nil && m.rev == nil && m.prm == nil && m.pal == nil && m.form == nil {
			return m.updateKey(msg)
		}
	}
	switch {
	case m.login != nil:
		return m.updateLogin(msg)
	case m.form != nil:
		return m.updateForm(msg)
	case m.pal != nil:
		return m.updatePalette(msg)
	case m.rev != nil:
		return m.updateReview(msg)
	case m.prm != nil:
		return m.updatePrompt(msg)
	}
	return m, nil
}

func (m *model) updateKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	tabs := m.tabs()
	key := k.String()
	if m.help {
		return m.updateHelp(key)
	}
	if c, ok := m.screenKey(key); ok { // the keys of the key screens (plan 55 §4)
		return m, c
	}
	switch key {
	case "q":
		if m.details { // TUI-16 (plan 67 B14): q closes the details view, as each other screen
			m.details = false
			return m, nil
		}
		return m, tea.Quit
	case "?":
		m.help, m.helpTop = true, 0
	case ":": // plan 55 §4: the command palette
		if m.filterOn {
			break
		}
		return m, m.openPalette()
	case "r":
		m.notice, m.errLine = "", ""
		return m, m.refresh()
	case "L":
		if canLogin(m.data.who) {
			m.login, m.skipped = m.newLogin(false), false
			return m, textinput.Blink
		}
	case "tab", "right", "l", "shift+tab", "left", "h":
		i := slices.Index(tabs, m.active)
		if key == "shift+tab" || key == "left" || key == "h" {
			i = (i + len(tabs) - 1) % len(tabs)
		} else {
			i = (i + 1) % len(tabs)
		}
		return m.switchTab(tabs[i])
	case "1", "2", "3", "4", "5", "6", "7", "8", "9", "0":
		t := tab(key[0] - '1')
		if key == "0" {
			t = tabPaths
		}
		if slices.Contains(tabs, t) {
			return m.switchTab(t)
		}
	case "down", "j":
		m.move(1)
	case "up", "k":
		m.move(-1)
	case "pgdown", "ctrl+d":
		m.move(m.bodyHeight() / 2)
	case "pgup", "ctrl+u":
		m.move(-m.bodyHeight() / 2)
	case "home", "g":
		m.move(-1 << 20)
	case "end", "G":
		m.move(1 << 20)
	case "enter":
		if len(m.rows()) > 0 {
			m.details, m.scroll[m.active] = true, 0
		}
	case "esc":
		switch {
		case m.details:
			m.details = false
		case m.filter.Value() != "":
			m.filter.SetValue("")
			m.cursor[m.active] = 0
		}
	case "/":
		if m.isList() && !m.details {
			m.filterOn = true
			m.filter.Focus()
			return m, textinput.Blink
		}
	case "x":
		if m.active == tabDevice { // x rejects in the lists; the exit node of this device is e
			if e := m.data.status.GetExit(); e != nil && len(e.GetExitNodes()) > 0 {
				m.notice = "e selects the exit node."
			}
			return m, nil
		}
		if m.isList() && m.loggedIn() {
			return m, m.action(key)
		}
	case "s": // the state filter of the devices (release 0.27)
		if (m.active == tabDevices || m.active == tabCerts) && !m.details {
			m.state = (m.state + 1) % len(stateCycle)
			m.cursor[tabDevices], m.cursor[tabCerts] = 0, 0
			return m, nil
		}
	case "D":
		if m.active == tabDevice {
			return m, m.toggleDebug()
		}
	case "t": // release 0.28 (plan 36): close a tunnel of this device
		if m.active == tabDevice {
			return m, m.promptTunnel()
		}
	case "T":
		if m.active == tabDevice {
			return m, m.closeTunnel("", true)
		}
	case "F": // release 0.33 (plan 41 §2.2): "Forget network"
		if m.active == tabDevice {
			return m, m.promptForget()
		}
	case "C": // release 0.33 (ADR-0066): connect or disconnect this device
		if m.active == tabDevice {
			return m, m.toggleConnected(false)
		}
	case "i": // plan 40 §3.5: the invitation without a token
		return m, m.invite()
	case "a":
		if m.active == tabDevice {
			return m, m.addDevice()
		}
		if m.isList() && m.loggedIn() {
			return m, m.action(key)
		}
	case "e":
		if m.active == tabDevice {
			return m, m.selectExit()
		}
		if m.active == tabPolicy && m.loggedIn() && m.pol == nil {
			return m, m.startPolicyEdit()
		}
		if m.isList() && m.loggedIn() {
			return m, m.action(key)
		}
	default: // TUI-06 (plan 67 B14): the keys of a row also work in its details view
		if m.isList() && m.loggedIn() {
			return m, m.action(key)
		}
	}
	return m, nil
}

func (m *model) switchTab(t tab) (tea.Model, tea.Cmd) {
	if t == m.active {
		return m, nil
	}
	m.active, m.details = t, false
	m.filter.SetValue("")
	return m, m.refresh()
}

func (m *model) updateFilter(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch k.String() {
	case "enter":
		m.filterOn = false
		m.filter.Blur()
		return m, nil
	case "esc":
		m.filterOn = false
		m.filter.Blur()
		m.filter.SetValue("")
		return m, nil
	}
	var cmd tea.Cmd
	m.filter, cmd = m.filter.Update(k)
	m.cursor[m.active] = 0
	return m, cmd
}

// move moves the cursor of a list, or scrolls a text view.
func (m *model) move(n int) {
	if m.isList() && !m.details {
		c := m.cursor[m.active] + n
		c = min(c, len(m.rows())-1)
		m.cursor[m.active] = max(c, 0)
		return
	}
	// TUI-05 (plan 67 B14): a text view scrolls to its last page, not past its end.
	last := max(m.textLines()-m.bodyHeight(), 0)
	m.scroll[m.active] = max(min(m.scroll[m.active]+n, last), 0)
}

// textLines is the number of lines of the text view of the active view (This device, Policy, Features, the details
// of a row), before the scroll.
func (m *model) textLines() int {
	switch {
	case m.active == tabDevice:
		return len(m.deviceView())
	case m.active == tabPolicy:
		return len(m.policyView())
	case m.active == tabFeatures:
		return len(m.featuresView())
	case m.details:
		if rows, c := m.rows(), m.cursor[m.active]; c >= 0 && c < len(rows) {
			return len(rows[c].details())
		}
	}
	return 0
}

func (m *model) isList() bool {
	return m.active != tabDevice && m.active != tabPolicy && m.active != tabFeatures
}

// bodyHeight is the number of lines between the header (3 lines) and the footer (the status area, 1 to
// maxStatusLines lines, and the key chips).
func (m *model) bodyHeight() int { return max(m.h-4-len(m.statusLines()), 3) }

// View is the screen in the alternate screen buffer.
func (m *model) View() tea.View {
	v := tea.NewView(screenText(m.view()))
	v.AltScreen, v.ReportFocus = true, true // R6: the focus events
	return v
}

// view is the text of the screen.
func (m *model) view() string {
	if m.add != nil {
		return m.addedView()
	}
	var b strings.Builder
	b.WriteString(m.header())
	b.WriteString("\n")
	var body []string
	switch {
	case m.login != nil:
		body = m.login.view()
	case m.rev != nil:
		body = m.reviewView()
	case m.prm != nil:
		body = m.promptView()
	case m.ask != nil:
		body = m.askView()
	case m.choice != nil:
		body = m.choiceView()
	case m.form != nil:
		body = m.formView()
	case m.pal != nil:
		body = m.paletteView()
	case m.out != nil:
		body = m.outputView()
	case m.pol != nil && m.pol.err != "":
		body = m.policyErrorView()
	case m.help:
		body = scrolled(m.helpLines(), m.helpTop)
	default:
		body = m.body()
	}
	h := m.bodyHeight()
	for i := 0; i < h; i++ {
		if i < len(body) {
			b.WriteString(truncate(body[i], m.w))
		}
		b.WriteString("\n")
	}
	b.WriteString(m.footer())
	return b.String()
}

// header is the header bar (the network, the user and the roles, the session and the step-up, and the badge of the
// waiting work; question 80), the tab bar with the counters, and a line.
func (m *model) header() string {
	w := m.data.who
	network := ""
	if st := m.data.status; st != nil {
		network = st.GetNetworkName()
	}
	var who string
	if w != nil {
		roles := strings.Join(w.GetRoles(), ",")
		if roles == "" {
			roles = "no role"
		}
		who = fmt.Sprintf("%s (%s)", w.GetLogin(), roles)
		now := m.o.Now()
		switch s := w.GetSession(); {
		case s != nil && !m.noAuth:
			step := "none"
			if until := time.UnixMilli(s.GetStepUpUntilMs()); until.After(now) {
				step = short(until.Sub(now))
			}
			who += "  │  session " + short(time.UnixMilli(s.GetExpiresMs()).Sub(now)) + " · step-up " + step
			if w.GetReadOnlyReason() != "" { // release 0.27: a device of another user
				who += " · read only"
			}
		case !canLogin(w):
			who += "  │  no credentials (magrathea credential setup)"
		case w.GetIdpAccount() != "" && (idpOnly(w) || !w.GetHasCredentials()):
			who += "  │  not logged in (L: log in with " + w.GetIdpAccount() + ")"
		default:
			who += "  │  not logged in (L)"
		}
	}
	right, warn := m.badge()
	rightSt := stDim.Inherit(stBar)
	if warn {
		rightSt = stBadge.Inherit(stBar)
	}
	left := " ◆ MAGRATHEA"
	if network != "" {
		left += "  network " + network
	}
	if who != "" {
		left += "  │  " + who
	}
	if lipgloss.Width(left)+lipgloss.Width(right)+3 > m.w { // a narrow terminal: the short form
		left = " ◆ " + network
		if who != "" {
			left += " │ " + strings.ReplaceAll(who, "  │  ", " │ ")
		}
	}
	// The session and the step-up come first; the badge gets the rest of the line (the tab bar has the counters).
	left = cut(left, m.w-1)
	right = cut(right, max(m.w-lipgloss.Width(left)-3, 0))
	pad := max(m.w-lipgloss.Width(left)-lipgloss.Width(right)-1, 0)
	bar := stHeader.Inherit(stBar).Render(left) + stBar.Render(strings.Repeat(" ", pad)) +
		rightSt.Render(right) + stBar.Render(" ")
	return truncate(bar, m.w) + "\n" + m.tabBar() + "\n" + stDim.Render(strings.Repeat("─", m.w))
}

// tabBar is the line of the tabs: the number and the name of each tab, and a counter (●1) on Devices (the pending
// devices) and Changes (the proposals that wait for you). When the line is too long, the inactive tabs get shorter:
// first the key screens (3 letters), then the numbered tabs (4 letters), then only their number.
func (m *model) tabBar() string {
	pending, waiting := m.counts()
	// compact 0: all names; 1: the key screens short; 2: also the numbered tabs short; 3: the numbered tabs only with
	// the key.
	render := func(compact int) string {
		var b strings.Builder
		b.WriteString(" ")
		for _, t := range m.tabs() {
			key := (int(t) + 1) % 10 // the key of the tab: 1 … 9, then 0
			name := fmt.Sprintf("%d %s", key, tabNames[t])
			switch {
			case compact > 2 && t != m.active:
				name = fmt.Sprint(key)
			case compact > 1 && t != m.active:
				name = fmt.Sprintf("%d %s", key, prefix(tabNames[t], 4))
			}
			if isScreen(t) { // the key screens have no number key (plan 55 §4)
				name = tabNames[t]
				if compact > 0 && t != m.active {
					name = prefix(tabNames[t], 3)
				}
			}
			st := stTab
			if t == m.active { // brackets instead of the padding: the active tab is clear also without colors (NO_COLOR)
				st, name = stTabOn.Padding(0), "["+name+"]"
			}
			if n := map[tab]int{tabDevices: pending, tabChanges: waiting}[t]; n > 0 {
				b.WriteString(st.PaddingRight(0).Render(name) + stBadge.PaddingRight(1).Render(fmt.Sprintf(" ●%d", n)))
			} else {
				b.WriteString(st.Render(name))
			}
		}
		return b.String()
	}
	line := render(0)
	for c := 1; c <= 3 && lipgloss.Width(line) > m.w; c++ {
		line = render(c)
	}
	return truncate(line, m.w)
}

// prefix is the start of a name: at most n bytes (the names of the tabs are ASCII).
func prefix(s string, n int) string {
	return s[:min(n, len(s))]
}

// counts are the number of waiting devices (pending and quarantined, question 580) and of the proposals that wait for this user (question 80).
func (m *model) counts() (pending, waiting int) {
	if !m.loggedIn() || !canRead(m.data.who.GetRoles()) {
		return 0, 0
	}
	for _, d := range m.data.devices {
		if d.GetState() == apiv1.DeviceState_DEVICE_STATE_PENDING {
			pending++
		}
	}
	for _, c := range m.data.changes {
		if c.WaitsFor(m.data.who.GetUserId()) {
			waiting++
		}
	}
	return pending, waiting
}

// badge is the text of the waiting work (question 80), and whether something waits.
func (m *model) badge() (string, bool) {
	if !m.loggedIn() || !canRead(m.data.who.GetRoles()) {
		return "", false
	}
	pending, waiting := m.counts()
	rec := m.data.nodes.GetRecommendation()
	var refusing []string // S-08: a signer that refuses certificates
	for _, n := range m.data.nodes.GetNodes() {
		if n.GetSignerState() != "" {
			refusing = append(refusing, n.GetName())
		}
	}
	idle := 0 // release 0.28 (plan 35): the service devices that wait for the confirmation of an admin
	for _, d := range m.data.devices {
		if d.GetIdleReason() != "" && strings.HasPrefix(d.GetOwner(), "profile:") {
			idle++
		}
	}
	if pending == 0 && waiting == 0 && idle == 0 && rec == nil && len(refusing) == 0 {
		return "nothing waits", false
	}
	var parts []string
	if len(refusing) > 0 {
		parts = append(parts, "the signer of "+strings.Join(refusing, ", ")+" refuses (admin node list)")
	}
	if rec != nil { // question 98: magrathea admin node recommendation apply
		parts = append(parts, "promote node "+rec.GetPromote())
	}
	if pending > 0 {
		parts = append(parts, plural(pending, "waiting device", labels.WaitingDevices))
	}
	if waiting > 0 {
		parts = append(parts, plural(waiting, "proposal", "proposals"))
	}
	if idle > 0 {
		parts = append(parts, plural(idle, "idle service device", "idle service devices"))
	}
	return "● " + strings.Join(parts, " · "), true
}

func plural(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

// footer is the status area and the key chips of the current screen.
func (m *model) footer() string {
	return strings.Join(m.statusLines(), "\n") + "\n" + " " + chips(m.keyChips(), m.w-1, m.keepChips()...)
}

// maxStatusLines is the maximum height of the status area (plan 67 B12, TUI-03); in a low terminal the body keeps
// 3 lines.
const maxStatusLines = 6

// statusLines is the status area: the result of the last action or an error on the left, the time of the data on the
// right. A long text wraps, so that the next step at its end stays visible (plan 67 B12, TUI-03).
func (m *model) statusLines() []string {
	var msg, tail string
	style := lipgloss.NewStyle()
	switch {
	case m.busy != nil:
		msg, style = m.busy.statusText(), stWarn
	case m.errLine != "":
		msg, style = "✗ error: "+m.errLine, stErr
	case m.loadErr != "":
		msg, style = "✗ error: "+m.loadErr, stErr
		if !m.data.at.IsZero() {
			tail = fmt.Sprintf(" (data of %s ago)", short(m.o.Now().Sub(m.data.at)))
		}
	case m.notice != "":
		msg = m.notice
		if m.notice == m.warnNotice {
			style = stWarn
		}
	case m.rev != nil && m.rev.stepUp != nil:
		msg, style = "● step-up needed for this change · nothing is sent before the step-up", stWarn
	case m.loading:
		msg, style = "loading …", stDim
	}
	pre := ""
	if m.filterOn || m.filter.Value() != "" {
		pre = m.filter.View() + "  "
	}
	if n := m.hiddenDevices(); n > 0 && (m.active == tabDevices || m.active == tabCerts) && !m.details {
		what := fmt.Sprintf("%d hidden by state %s (s: next state)", n, stateCycle[m.state])
		if stateCycle[m.state] == "current" {
			what = fmt.Sprintf("%d revoked hidden (s: next state)", n)
		}
		pre = stDim.Render(what) + "  " + pre
	}
	right := ""
	if !m.data.at.IsZero() {
		right = "updated " + m.data.at.Format("15:04:05")
		if m.o.Interval > 0 {
			right += " · every " + short(m.o.Interval)
		}
	}
	lines := []string{" " + pre + style.Render(msg) + stDim.Render(tail)}
	if lipgloss.Width(lines[0]) > m.w {
		indent := lipgloss.Width(pre) + 1
		if indent > m.w/2 { // a long filter: the text starts on the next line
			lines, indent = []string{truncate(" "+pre, m.w)}, 1
		} else {
			lines = nil
		}
		parts := wrap(msg+tail, max(m.w-indent, 20))
		if n := max(min(maxStatusLines, m.h-7)-len(lines), 1); len(parts) > n {
			parts = parts[:n]
			parts[n-1] = truncate(parts[n-1], max(m.w-indent-1, 1)) + "…"
		}
		for i, p := range parts {
			first := strings.Repeat(" ", indent)
			if i == 0 && lines == nil {
				first = " " + pre
			}
			lines = append(lines, first+style.Render(p))
		}
	}
	last := len(lines) - 1
	if gap := m.w - lipgloss.Width(lines[last]) - lipgloss.Width(right) - 1; right != "" && gap >= 2 {
		lines[last] += strings.Repeat(" ", gap) + stDim.Render(right)
	}
	for i := range lines {
		lines[i] = truncate(lines[i], m.w)
	}
	return lines
}

// common are the keys of each view: the footer always shows them, at the end. The tab bar shows the keys of the
// views.
var common = []chip{{":", "commands"}, {"?", "help"}, {"q", "quit"}}

// keepChips are the chips at the end of the footer that do not drop: the common keys of a view; none on a screen
// that has its own keys (a form, the review, the help).
func (m *model) keepChips() []chip {
	if m.login != nil || m.rev != nil || m.prm != nil || m.ask != nil || (m.pol != nil && m.pol.err != "") || m.help || m.details ||
		m.pal != nil || m.form != nil || m.out != nil {
		return nil
	}
	return common
}

// keyChips are the keys of the current screen, the most important first.
func (m *model) keyChips() []chip {
	switch {
	case m.login != nil && m.login.idpOnly:
		return []chip{{"enter", "log in with " + m.login.idps[m.login.idp]}, {"esc", "cancel"}}
	case m.login != nil && len(m.login.idps) > 0:
		return []chip{{"enter", "log in"}, {"ctrl+o", "log in with " + m.login.idps[m.login.idp]}, {"tab", "next field"},
			{"ctrl+r", "recovery code"}, {"esc", "cancel"}}
	case m.login != nil:
		return []chip{{"enter", "log in"}, {"tab", "next field"}, {"ctrl+r", "recovery code"}, {"esc", "cancel"}}
	case m.rev != nil && m.rev.stepUp != nil:
		return []chip{{"enter", "step-up and apply"}, {"tab", "next field"}, {"esc", "back to the review, no change"}}
	case m.rev != nil && m.pol != nil:
		return []chip{{"y", "apply"}, {"e", "edit again"}, {"n", "cancel, no change"}, {"j/k", "scroll the review"}}
	case m.rev != nil:
		return []chip{{"y", "apply"}, {"n", "cancel, no change"}, {"j/k", "scroll the review"}}
	case m.prm != nil:
		return []chip{{"enter", "review"}, {"esc", "cancel"}}
	case m.ask != nil:
		return []chip{{"y", "yes"}, {"n", "no"}}
	case m.pol != nil && m.pol.err != "":
		return []chip{{"e", "edit again"}, {"esc", "cancel"}}
	case m.help:
		return []chip{{"j/k", "scroll"}, {"esc", "close the help"}}
	case m.form != nil:
		return []chip{{"enter", "run"}, {"tab", "next field"}, {"space", "on/off"}, {"esc", "back to the commands"}}
	case m.pal != nil:
		return []chip{{"enter", "open the form"}, {"↑/↓", "move"}, {"esc", "close"}}
	case m.out != nil:
		return []chip{{"esc", "close"}, {"j/k", "scroll"}, {":", "commands"}}
	case m.details:
		return []chip{{"esc", "back"}, {"j/k", "scroll"}}
	}
	var cs []chip
	switch {
	case m.active == tabDevice:
		// The connection first (the state of this device), then the frequent keys; the help has all keys.
		if st := m.data.status; st.GetDisconnectedMs() > 0 {
			cs = append(cs, chip{"C", "connect"})
		} else if st.GetDisconnectPermitted() {
			cs = append(cs, chip{"C", "disconnect"})
		}
		if e := m.data.status.GetExit(); e != nil && len(e.GetExitNodes()) > 0 {
			cs = append(cs, chip{"e", "select the exit node"})
		}
		cs = append(cs, chip{"a", "add device"}, chip{"D", "debug mode"}, chip{"t", "reconnect a tunnel"},
			chip{"T", "reconnect all"}, chip{"F", "forget network"}, chip{"j/k", "scroll"})
	case m.active == tabPolicy && m.loggedIn():
		cs = append(cs, chip{"e", "edit in $EDITOR"}, chip{"j/k", "scroll"})
	case m.isList():
		switch {
		case !m.loggedIn():
		case m.active == tabDevices && m.selectedDevice().GetServerNode():
			cs = append(cs, nodeKeys...)
		case m.active == tabDevices:
			cs = append(cs, m.deviceKeys(m.selectedDevice())...)
		default:
			cs = append(cs, actionKeys[m.active]...)
		}
		enter := "details"
		if m.active == tabChanges {
			enter = "the full review"
		}
		cs = append(cs, chip{"enter", enter}, chip{"/", "filter"})
		if m.active == tabDevices || m.active == tabCerts {
			cs = append(cs, chip{"s", "state: " + stateCycle[m.state]})
		}
		cs = append(cs, chip{"j/k", "move"})
	default:
		cs = append(cs, chip{"j/k", "scroll"})
	}
	return append(cs, chip{"r", "refresh"})
}

// updateHelp scrolls the help; esc, q, ? and enter close it.
func (m *model) updateHelp(key string) (tea.Model, tea.Cmd) {
	last := max(len(m.helpLines())-m.bodyHeight(), 0)
	switch key {
	case "esc", "q", "?", "enter":
		m.help = false
	case "down", "j":
		m.helpTop = min(m.helpTop+1, last)
	case "up", "k":
		m.helpTop = max(m.helpTop-1, 0)
	case "pgdown", "ctrl+d", "space":
		m.helpTop = min(m.helpTop+m.bodyHeight()/2, last)
	case "pgup", "ctrl+u":
		m.helpTop = max(m.helpTop-m.bodyHeight()/2, 0)
	case "home", "g":
		m.helpTop = 0
	case "end", "G":
		m.helpTop = last
	}
	return m, nil
}

// helpKey is one line of the help: the keys and what they do.
type helpKey struct{ keys, text string }

// helpSection is the help of one view.
type helpSection struct {
	title string
	tabs  []tab // the views of the section; none: all views
	keys  []helpKey
}

// helpSections are the keys of the TUI, by view.
func (m *model) helpSections() []helpSection {
	refresh := "refresh now (no automatic refresh)"
	if m.o.Interval > 0 {
		refresh = "refresh now (else each " + short(m.o.Interval) + ")"
	}
	return []helpSection{
		{"All views", nil, []helpKey{
			{"1 … 9, 0", "select a view (0: Paths)"},
			{"tab, shift+tab", "the next or the previous view (also Monitor, Debug, Documents, Configuration and Settings," +
				" which have no number key)"},
			{"h/l, left/right", "the previous or the next view (as shift+tab and tab)"},
			{"j/k, up/down", "move the cursor or scroll"},
			{"g/G, home/end", "the first or the last row (the top or the end of a text)"},
			{"pgup/pgdown, ctrl+u/ctrl+d", "one half page up or down"},
			{"enter / esc", "the details / back (q also goes back; the keys of the row work in the details)"},
			{"/", "filter the rows (esc clears the filter)"},
			{"r", refresh},
			{"L", "log in"},
			{"i", "the invitation without a token (the link of the edge or of the IdP, as a QR code)"},
			{":", "the commands of the CLI as forms: a read shows its output here; a change runs in the terminal" +
				" with the review and the step-up of the CLI (the selected device, user or group is the argument)"},
			{"?", "this help (esc closes it)"},
			{"q, ctrl+c", "quit"},
		}},
		{"This device", []tab{tabDevice}, []helpKey{
			{"C", "connect, or disconnect this device after a question (when the setting permits it)"},
			{"e", "select the exit node from a list: the default, each offered exit node, off (enter applies it)"},
			{"a", "add a device: a token for one new device of yours, as a QR code (w writes the join file)"},
			{"D", "debug mode on (4 hours, all scopes; it asks first and names the data) or off: a debugger can read" +
				" the state, the network with the local networks of this device, the logs and the metrics"},
			{"t", "reconnect a tunnel: close the tunnel to a peer; the next packet builds it again"},
			{"T", "reconnect all tunnels (not the tunnels to the server nodes)"},
			{"F", "forget the network: type its name to continue"},
		}},
		{"Devices", []tab{tabDevices, tabCerts}, []helpKey{
			{"a / x", "approve / reject a pending or quarantined device (compare the verification code)"},
			{"R / n", "revoke / rename a device"},
			{"c", "confirm an idle service device"},
			{"m / o", "the groups of a server node / its strict outbound rules"},
			{"s", "Devices and Certificates: the state filter (" + strings.Join(stateCycle, ", ") +
				"; current: without the revoked devices)"},
		}},
		{"Users", []tab{tabUsers}, []helpKey{
			{"d / e", "disable / enable a user"},
			{"R", "remove a user (the login is free again)"},
		}},
		{"Groups", []tab{tabGroups}, []helpKey{{"u", "set the users of a group"}, {"c", "set the limits of a group"}}},
		{"Policy", []tab{tabPolicy}, []helpKey{{"e", "edit in $VISUAL or $EDITOR (default vi), then the review"}}},
		{"Changes", []tab{tabChanges}, []helpKey{{"a / x", "approve / reject a proposal of another user"}}},
		{"Paths", []tab{tabPaths}, []helpKey{{"0", "the live paths (the web GUI shows them on the page Topology)"}}},
		{"Monitor", []tab{tabMonitor}, []helpKey{
			{"o / t", "the recent logs (warn and higher) / the recent traces of all server nodes"},
		}},
		{"Debug", []tab{tabDebug}, []helpKey{
			{"Q", "query the device of a debug session (role debugger): a scope and a level; the device sends the" +
				" answer, so do not trust it"},
		}},
		{"Documents", []tab{tabDocs}, []helpKey{
			{"enter", "the text of the document"},
			{"w", "who accepted the document and who waits"},
			{"A", "accept the document (consent accept, in the terminal)"},
			{"a", "the attachments of the document (a CA certificate), checked by the agent of this device"},
			{"s", "save an attachment into a new file (it asks for the file; an existing file stays)"},
		}},
		{"Configuration", []tab{tabConfig}, []helpKey{
			{"p", "the plan of a configuration file: the changes against the network (: config propose proposes it)"},
		}},
		{"Settings", []tab{tabSettings}, []helpKey{
			{"e / u", "set / reset (unset) the selected setting of this device (the form of settings set or reset)"},
			{"v", "the advanced mode of the settings (the form of settings advanced)"},
		}},
		{"Reviews and the login", nil, []helpKey{
			{"y / n", "each change shows the review first (j/k scroll it); y applies it, n cancels"},
			{"ctrl+o", "log in with the IdP (a code to type in a browser); ctrl+n: the next IdP"},
			{"ctrl+r", "a recovery code instead of the TOTP code"},
		}},
	}
}

// helpLines are the lines of the help, wrapped to the width: the section of the current view first.
func (m *model) helpLines() []string {
	secs := m.helpSections()
	slices.SortStableFunc(secs, func(a, b helpSection) int {
		ai, bi := slices.Contains(a.tabs, m.active), slices.Contains(b.tabs, m.active)
		switch {
		case ai && !bi:
			return -1
		case bi && !ai:
			return 1
		}
		return 0
	})
	const col = 20 // the width of the key column
	textW := max(m.w-col-4, 20)
	var out []string
	for i, sec := range secs {
		if i > 0 {
			out = append(out, "")
		}
		out = append(out, stSection.Render(sec.title))
		for _, k := range sec.keys {
			for j, l := range wrap(k.text, textW) {
				key := ""
				if j == 0 {
					key = k.keys
				}
				key += strings.Repeat(" ", max(col-lipgloss.Width(key), 1))
				out = append(out, "  "+stKey.UnsetBackground().Render(key)+l)
			}
		}
	}
	out = append(out, "", "The rare setup tasks (new users, roles, tokens for other users, rollback, break-glass) are in "+
		"the CLI: magrathea admin -h, magrathea change -h.")
	var wrapped []string
	for _, l := range out {
		if lipgloss.Width(l) > m.w-1 && !strings.Contains(l, "\x1b") {
			wrapped = append(wrapped, wrap(l, max(m.w-1, 20))...)
			continue
		}
		wrapped = append(wrapped, l)
	}
	return wrapped
}

// truncate cuts a line to the width (with styles).
func truncate(s string, w int) string {
	if lipgloss.Width(s) <= w {
		return s
	}
	return lipgloss.NewStyle().MaxWidth(w).Render(s)
}

// decoded returns the change sets of the list (a helper for the views).
func (m *model) decoded() []*admin.Decoded { return m.data.changes }
