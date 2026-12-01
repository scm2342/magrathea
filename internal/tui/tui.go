// Package tui is `magrathea tui` (plans/20): a terminal frontend for the daily tasks, on the client library.
// The TUI adds no control; the server node and the FSM check each request (ADR-0014).
package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// Options configure the TUI.
type Options struct {
	Interval time.Duration    // time between two refreshes; 0: only at the start, after actions and with "r"
	OnLogin  func() error     // stores the new session (the session file of the CLI)
	Now      func() time.Time // default time.Now
	Timeout  time.Duration    // of each refresh and action; default 20 s
	// RunEditor starts the editor for the file (default: $VISUAL, $EDITOR or vi in the terminal; tests replace it).
	RunEditor func(path string) tea.Cmd
}

// Run runs the TUI in the terminal until the user stops it.
func Run(ctx context.Context, b Backend, o Options) error {
	_, err := tea.NewProgram(newModel(ctx, b, o), tea.WithAltScreen(), tea.WithContext(ctx)).Run()
	return err
}

type model struct {
	ctx  context.Context
	b    Backend
	o    Options
	w, h int

	data     snapshot // the merged data of all refreshes
	errLine  string
	noAuth   bool // the server refused the session: the admin views need a login
	loading  bool
	active   tab
	cursor   [numTabs]int
	scroll   [numTabs]int
	details  bool // the details of the selected row
	help     bool
	filter   textinput.Model
	filterOn bool
	login    *loginForm
	skipped  bool    // the user closed the login form: no automatic login form again
	rev      *review // the review screen of a change
	prm      *prompt // a question for one line (rename)
	notice   string  // the result of the last action
	pol      *policyEdit
	add      *added // the join text of a new token
}

type refreshMsg struct{ s *snapshot }
type tickMsg struct{}

func newModel(ctx context.Context, b Backend, o Options) *model {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Timeout == 0 {
		o.Timeout = 20 * time.Second
	}
	f := textinput.New()
	f.Prompt = "/"
	return &model{ctx: ctx, b: b, o: o, w: 100, h: 30, filter: f, data: snapshot{fetched: map[string]bool{}}}
}

func (m *model) Init() tea.Cmd { return tea.Batch(m.refresh(), m.tick()) }

func (m *model) tick() tea.Cmd {
	if m.o.Interval <= 0 {
		return nil
	}
	return tea.Tick(m.o.Interval, func(time.Time) tea.Msg { return tickMsg{} })
}

// loggedIn tells if the user has a session (the server can still refuse it: noAuth).
func (m *model) loggedIn() bool { return m.data.who.GetSession() != nil && !m.noAuth }

func (m *model) refresh() tea.Cmd {
	m.loading = true
	b, t, now := m.b, m.active, m.o.Now()
	ctx, timeout := m.ctx, m.o.Timeout
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return refreshMsg{fetch(ctx, b, t, now)}
	}
}

// tabs are the tabs that the roles of the user can read (plans/20). A user without a role sees only the client
// view.
func (m *model) tabs() []tab {
	if !canRead(m.data.who.GetRoles()) {
		return []tab{tabDevice}
	}
	out := make([]tab, 0, numTabs)
	for t := tabDevice; t < numTabs; t++ {
		out = append(out, t)
	}
	return out
}

func (m *model) merge(s *snapshot) {
	d := &m.data
	d.at = s.at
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
			d.devices = s.devices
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
			d.feats = s.feats
		case "audit":
			d.audit = s.audit
		}
	}
	m.errLine = ""
	if s.err != nil {
		m.errLine = s.err.Error()
	}
	m.noAuth = s.noAuth
}

// needLogin tells if the TUI should show the login form: the user has credentials and a read role, and no valid
// session.
func (m *model) needLogin() bool {
	w := m.data.who
	return w != nil && w.GetHasCredentials() && canRead(w.GetRoles()) && !m.loggedIn()
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		return m, nil
	case tickMsg:
		if m.loading || m.login != nil {
			return m, m.tick()
		}
		return m, tea.Batch(m.refresh(), m.tick())
	case refreshMsg:
		m.loading = false
		m.merge(msg.s)
		if m.needLogin() && m.login == nil && !m.skipped {
			m.login = newLoginForm(m.data.who.GetLogin(), m.data.who.GetIdps())
			return m, textinput.Blink
		}
		if !slices.Contains(m.tabs(), m.active) {
			m.active = tabDevice
		}
		return m, nil
	case loginDoneMsg:
		return m.loginDone(msg)
	case oidcBegunMsg:
		return m.oidcBegun(msg)
	case preparedMsg:
		return m.prepared(msg)
	case debugSetMsg:
		if msg.err != nil {
			m.errLine = msg.err.Error()
			return m, nil
		}
		m.errLine, m.notice = "", "Debug mode: "+msg.what
		return m, m.refresh()
	case exitSetMsg:
		if msg.err != nil {
			m.errLine = msg.err.Error()
			return m, nil
		}
		m.errLine, m.notice = "", "Exit node selection: "+msg.selection
		return m, m.refresh()
	case submittedMsg:
		return m.submitted(msg)
	case stepUpDoneMsg:
		return m.stepUpDone(msg)
	case editorDoneMsg:
		return m.editorDone(msg)
	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			return m, tea.Quit
		}
		if m.add != nil {
			return m.updateAdded(msg)
		}
		if m.login == nil && m.rev == nil && m.pol != nil && m.pol.err != "" {
			return m.updatePolicyError(msg)
		}
		if m.login == nil && m.rev == nil && m.prm == nil && m.filterOn {
			return m.updateFilter(msg)
		}
		if m.login == nil && m.rev == nil && m.prm == nil {
			return m.updateKey(msg)
		}
	}
	switch {
	case m.login != nil:
		return m.updateLogin(msg)
	case m.rev != nil:
		return m.updateReview(msg)
	case m.prm != nil:
		return m.updatePrompt(msg)
	}
	return m, nil
}

func (m *model) updateKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	tabs := m.tabs()
	key := k.String()
	if m.help {
		m.help = false
		return m, nil
	}
	switch key {
	case "q":
		return m, tea.Quit
	case "?":
		m.help = true
	case "r":
		m.notice = ""
		return m, m.refresh()
	case "L":
		if m.data.who.GetHasCredentials() {
			m.login, m.skipped = newLoginForm(m.data.who.GetLogin(), m.data.who.GetIdps()), false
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
	case "1", "2", "3", "4", "5", "6", "7", "8", "9":
		if t := tab(key[0] - '1'); slices.Contains(tabs, t) {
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
		if m.active == tabDevice {
			return m, m.nextExit()
		}
		if m.isList() && !m.details && m.loggedIn() {
			return m, m.action(key)
		}
	case "D":
		if m.active == tabDevice {
			return m, m.toggleDebug()
		}
	case "a":
		if m.active == tabDevice {
			return m, m.addDevice()
		}
		if m.isList() && !m.details && m.loggedIn() {
			return m, m.action(key)
		}
	case "e":
		if m.active == tabPolicy && m.loggedIn() && m.pol == nil {
			return m, m.startPolicyEdit()
		}
		if m.isList() && !m.details && m.loggedIn() {
			return m, m.action(key)
		}
	default:
		if m.isList() && !m.details && m.loggedIn() {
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

func (m *model) updateFilter(k tea.KeyMsg) (tea.Model, tea.Cmd) {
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
	m.scroll[m.active] = max(m.scroll[m.active]+n, 0)
}

func (m *model) isList() bool {
	return m.active != tabDevice && m.active != tabPolicy && m.active != tabFeatures
}

// bodyHeight is the number of lines between the header (3 lines) and the footer (2 lines).
func (m *model) bodyHeight() int { return max(m.h-5, 3) }

// Styles. The risk classes use the colors of the slides and also the name, so that they are clear without colors.
var (
	colTeal  = lipgloss.AdaptiveColor{Light: "#0F766E", Dark: "#5EEAD4"}
	colSand  = lipgloss.AdaptiveColor{Light: "#A16207", Dark: "#FDE68A"}
	colCoral = lipgloss.AdaptiveColor{Light: "#B91C1C", Dark: "#FCA5A5"}
	colDim   = lipgloss.AdaptiveColor{Light: "#6B7280", Dark: "#9CA3AF"}

	stTitle   = lipgloss.NewStyle().Bold(true)
	stTab     = lipgloss.NewStyle().Padding(0, 1)
	stTabOn   = stTab.Bold(true).Underline(true).Foreground(colTeal)
	stDim     = lipgloss.NewStyle().Foreground(colDim)
	stErr     = lipgloss.NewStyle().Foreground(colCoral)
	stBadge   = lipgloss.NewStyle().Bold(true).Foreground(colSand)
	stHeader  = lipgloss.NewStyle().Bold(true)
	stCursor  = lipgloss.NewStyle().Reverse(true)
	stWarn    = lipgloss.NewStyle().Foreground(colSand)
	riskStyle = map[string]lipgloss.Style{
		"low":      lipgloss.NewStyle().Foreground(colTeal),
		"medium":   lipgloss.NewStyle().Foreground(colTeal),
		"high":     lipgloss.NewStyle().Foreground(colSand).Bold(true),
		"critical": lipgloss.NewStyle().Foreground(colCoral).Bold(true),
	}
)

func (m *model) View() string {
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
	case m.pol != nil && m.pol.err != "":
		body = m.policyErrorView()
	case m.help:
		body = helpLines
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

// header: network, user and roles, the session, and the badge (question 80); then the tabs.
func (m *model) header() string {
	w := m.data.who
	left := stTitle.Render("Magrathea")
	if st := m.data.status; st != nil {
		left += " · network " + st.GetNetworkName()
	}
	if w != nil {
		roles := strings.Join(w.GetRoles(), ",")
		if roles == "" {
			roles = "no role"
		}
		left += fmt.Sprintf(" · %s (%s)", w.GetLogin(), roles)
		now := m.o.Now()
		switch s := w.GetSession(); {
		case s != nil && !m.noAuth:
			left += " · session " + short(time.UnixMilli(s.GetExpiresMs()).Sub(now))
			if until := time.UnixMilli(s.GetStepUpUntilMs()); until.After(now) {
				left += ", step-up " + short(until.Sub(now))
			}
		case !w.GetHasCredentials():
			left += " · no credentials (magrathea credential setup)"
		default:
			left += " · not logged in (L)"
		}
	}
	right := m.badge()
	pad := m.w - lipgloss.Width(left) - lipgloss.Width(right)
	line := left
	if right != "" {
		line += strings.Repeat(" ", max(pad, 1)) + right
	}
	var tabs []string
	for _, t := range m.tabs() {
		name := fmt.Sprintf("%d %s", int(t)+1, tabNames[t])
		if t == m.active {
			tabs = append(tabs, stTabOn.Render(name))
		} else {
			tabs = append(tabs, stTab.Render(name))
		}
	}
	return truncate(line, m.w) + "\n" + truncate(strings.Join(tabs, ""), m.w) + "\n" +
		stDim.Render(strings.Repeat("─", m.w))
}

// badge is the number of pending devices and of the proposals that wait for this user (question 80).
func (m *model) badge() string {
	if !m.loggedIn() || !canRead(m.data.who.GetRoles()) {
		return ""
	}
	pending := 0
	for _, d := range m.data.devices {
		if d.GetState() == apiv1.DeviceState_DEVICE_STATE_PENDING {
			pending++
		}
	}
	waiting := 0
	for _, c := range m.data.changes {
		if c.WaitsFor(m.data.who.GetUserId()) {
			waiting++
		}
	}
	rec := m.data.nodes.GetRecommendation()
	var refusing []string // S-08: a signer that refuses certificates
	for _, n := range m.data.nodes.GetNodes() {
		if n.GetSignerState() != "" {
			refusing = append(refusing, n.GetName())
		}
	}
	if pending == 0 && waiting == 0 && rec == nil && len(refusing) == 0 {
		return stDim.Render("nothing waits")
	}
	var parts []string
	if len(refusing) > 0 {
		parts = append(parts, "the signer of "+strings.Join(refusing, ", ")+" refuses (admin node list)")
	}
	if rec != nil { // question 98: magrathea admin node recommendation apply
		parts = append(parts, "promote node "+rec.GetPromote())
	}
	if pending > 0 {
		parts = append(parts, plural(pending, "pending device", "pending devices"))
	}
	if waiting > 0 {
		parts = append(parts, plural(waiting, "proposal", "proposals"))
	}
	return stBadge.Render("● " + strings.Join(parts, " · "))
}

func plural(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

func (m *model) footer() string {
	var status string
	switch {
	case m.errLine != "":
		status = stErr.Render("error: " + m.errLine)
		if !m.data.at.IsZero() {
			status += stDim.Render(fmt.Sprintf(" (data of %s ago)", short(m.o.Now().Sub(m.data.at))))
		}
	case m.notice != "":
		status = m.notice
	case m.loading:
		status = stDim.Render("loading …")
	case !m.data.at.IsZero():
		status = stDim.Render("updated " + m.data.at.Format("15:04:05"))
	}
	if m.filterOn || m.filter.Value() != "" {
		status = m.filter.View() + "  " + status
	}
	keys := "q quit · ? help · r refresh · tab next view"
	switch {
	case m.login != nil:
		keys = "enter log in · tab next field · ctrl+r recovery code · esc cancel"
	case m.rev != nil && m.rev.stepUp != nil:
		keys = "enter step-up · tab next field · esc back"
	case m.rev != nil:
		keys = "y apply · n cancel"
	case m.prm != nil:
		keys = "enter review · esc cancel"
	case m.pol != nil && m.pol.err != "":
		keys = "e edit again · esc cancel"
	case m.details:
		keys = "esc back · j/k scroll"
	case m.active == tabDevice:
		keys = "a add device (QR code) · D debug mode on/off · " + keys
		if e := m.data.status.GetExit(); e != nil && len(e.GetExitNodes()) > 0 {
			keys = "x next exit node · " + keys
		}
	case m.active == tabPolicy && m.loggedIn():
		keys = "e edit in $EDITOR · j/k scroll · " + keys
	case m.isList():
		keys = "j/k move · enter details · / filter · " + keys
		if a := actionKeys[m.active]; a != "" && m.loggedIn() {
			keys = a + " · " + keys
		}
	}
	return truncate(status, m.w) + "\n" + truncate(stDim.Render(keys), m.w)
}

var helpLines = []string{
	"Keys",
	"",
	"  1 … 9, tab, shift+tab   select a view",
	"  j/k, up/down            move the cursor or scroll",
	"  g/G, pgup/pgdown        first/last row, page",
	"  enter / esc             details / back",
	"  /                       filter the rows (esc clears)",
	"  r                       refresh now (else every 5 seconds)",
	"  L                       log in",
	"  Devices: a approve, x reject (pending), R revoke, n rename",
	"  Users: d disable, e enable, R remove (the login is free again)",
	"  Changes: a approve, x reject a proposal",
	"  This device: a add device (a token for one new device of yours, as a QR code)",
	"  This device: D debug mode on (4 hours, all scopes) or off: a debugger reads the state and the logs",
	"  Policy: e edit in $VISUAL or $EDITOR (default vi), then the review",
	"  Each change shows the review first; y applies it, n cancels.",
	"  q, ctrl+c               stop",
	"",
	"The rare setup tasks (new users, roles, tokens for other users, rollback, break-glass) are in the CLI:",
	"magrathea admin -h, magrathea change -h.",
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
