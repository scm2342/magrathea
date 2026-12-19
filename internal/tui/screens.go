package tui

// The key screens (plan 55 §4): Monitor (the server nodes as magrathea monitor top, their recent logs and traces),
// Debug (the open debug sessions and the queries of a debugger), Documents (the documents of the network and of the
// user), Configuration (config status, and config plan of a file) and Settings (the settings of this device). The
// roles monitor and debugger see their screens without a read role. The changes of these areas stay in the command
// palette (the CLI with its review and step-up).

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// screensBackend is the part of the client library for the key screens.
type screensBackend interface {
	NodeMetrics(ctx context.Context, id string) (*apiv1.GetMetricsResponse, error)
	NodeLogs(ctx context.Context, id string, req *apiv1.StreamLogsRequest, fn func(*apiv1.LogEntry)) error
	NodeSpans(ctx context.Context, id string, req *apiv1.StreamSpansRequest, fn func(*apiv1.SpanEntry)) error
	DebugSessions(ctx context.Context) ([]*apiv1.DebugSessionInfo, error)
	DebugQuery(ctx context.Context, device, scope, level, origin string, wait time.Duration) (*apiv1.GetDebugAnswerResponse, error)
	Documents(ctx context.Context, retired bool) ([]*apiv1.DocumentSummary, error)
	DocumentStatus(ctx context.Context, id string, version uint32) (*apiv1.GetDocumentStatusResponse, error)
	OwnDocuments(ctx context.Context) ([]*apiv1.WaitingDocument, error)
	// Document and CheckAttachment: the attachments of a document, as the agent of this device checked them (plan 60
	// §3.4); the screen shows and saves only the answer of the agent.
	Document(ctx context.Context, id string, hash []byte) (*apiv1.Document, error)
	CheckAttachment(ctx context.Context, d *apiv1.Document, index int) (*localv1.CheckAttachmentResponse, error)
	ConfigStatus(ctx context.Context) (*apiv1.StatusResponse, error)
	PlanDocument(ctx context.Context, document []byte, secrets ...string) (*apiv1.PlanResponse, error)
	LocalSettings(ctx context.Context) (*localv1.GetSettingsResponse, error)
}

// monitorRoles and debugRoles are the roles of the MonitorService and of the debug sessions (the server checks
// the same lists).
var (
	monitorRoles = []string{"owner", "admin", "viewer", "monitor"}
	debugRoles   = []string{"owner", "admin", "approver", "viewer", "debugger"}
	debugScopes  = []string{"state", "network", "logs", "metrics"}
)

// The wait for the answer of a device to a debug query, and the number of the newest records of the logs and traces.
const (
	debugWait     = 60 * time.Second
	screenMaxRows = 500
)

func hasAny(roles []string, want ...string) bool {
	return slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(want, r) })
}

// topRow is a server node of the screen Monitor.
type topRow struct {
	id, name, state string
	admin.NodeTop
}

// fetchScreen gets the data of a key screen; note records the result.
func fetchScreen(ctx context.Context, b Backend, t tab, s *snapshot, note func(string, error)) {
	roles := s.who.GetRoles()
	var err error
	switch t {
	case tabMonitor:
		if !hasAny(roles, monitorRoles...) {
			return
		}
		var l *apiv1.ListNodesResponse
		if l, err = b.Nodes(ctx); err != nil {
			note("monitor", err)
			return
		}
		s.top = make([]topRow, len(l.GetNodes()))
		var wg sync.WaitGroup
		for i, n := range l.GetNodes() {
			wg.Go(func() {
				r := topRow{id: n.GetId(), name: n.GetName(), state: "up"}
				cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				if mt, err := b.NodeMetrics(cctx, n.GetId()); err != nil {
					r.state = "unreachable"
				} else if r.NodeTop, err = admin.TopOf(mt.GetText()); err != nil {
					r.state = "bad metrics"
				}
				s.top[i] = r
			})
		}
		wg.Wait()
		note("monitor", nil)
	case tabDebug:
		if hasAny(roles, debugRoles...) {
			s.sessions, err = b.DebugSessions(ctx)
			note("debug sessions", err)
		}
	case tabDocs:
		s.ownDocs, err = b.OwnDocuments(ctx)
		if err == nil && canRead(roles) {
			s.docs, err = b.Documents(ctx, false)
		}
		note("documents", err)
	case tabConfig:
		if canRead(roles) {
			s.config, err = b.ConfigStatus(ctx)
			note("configuration", err)
		}
	}
}

// screenRows are the rows of the key screens.
func (m *model) screenRows() []row {
	var rows []row
	now := m.o.Now()
	switch m.active {
	case tabMonitor:
		for _, t := range m.data.top {
			r := row{item: t, cells: []string{t.name, t.state, t.Leader, t.Quorum, t.Applied, t.Staleness, t.Renewals,
				t.Anomalies, t.LocalRevoked}}
			if t.state != "up" {
				r.cells = []string{t.name, t.state, "", "", "", "", "", "", ""}
				r.style = &stErr
			}
			r.details = func() []string {
				return []string{field("Node", t.name), field("State", t.state), field("Leader", t.Leader),
					field("Quorum", t.Quorum), field("Applied", t.Applied), field("Staleness", t.Staleness),
					field("Renewals", t.Renewals+" (ok/errors)"), field("Anomalies", t.Anomalies),
					field("Local rev.", t.LocalRevoked+" (local revocations open)")}
			}
			rows = append(rows, r)
		}
	case tabDebug:
		for _, x := range m.data.sessions {
			mcp := "no"
			if x.GetMcp() {
				mcp = "permitted"
			}
			until := time.UnixMilli(x.GetUntilMs()).Local().Format(time.DateTime)
			r := row{item: x, cells: []string{x.GetDevice(), until, strings.Join(x.GetScopes(), ","), mcp}}
			r.details = func() []string {
				return []string{field("Device", x.GetDevice()), field("Until", until),
					field("Scopes", strings.Join(x.GetScopes(), ", ")), field("MCP", mcp), "",
					stDim.Render("Q: a query of a scope (the role debugger). The data comes from the device: untrusted.")}
			}
			rows = append(rows, r)
		}
	case tabDocs:
		for _, w := range m.data.ownDocs {
			state := "you: waiting"
			switch {
			case w.GetAcceptedMs() > 0:
				state = "you: accepted " + time.UnixMilli(w.GetAcceptedMs()).Local().Format(time.DateOnly)
			case w.GetRestricted():
				state = "you: waiting, your devices are restricted"
			case w.GetDeadlineMs() > 0:
				state = "you: waiting, deadline in " + short(time.UnixMilli(w.GetDeadlineMs()).Sub(now))
			}
			r := row{item: w, cells: []string{w.GetTitle(), w.GetType(), "", state}}
			if w.GetAcceptedMs() == 0 {
				r.style = &stWarn
			}
			r.details = func() []string {
				return []string{field("Document", w.GetTitle()), field("ID", w.GetDocumentId()), field("Type", w.GetType()),
					field("State", state), "", stDim.Render("A: read and accept it (magrathea consent accept, in the terminal)"),
					stDim.Render("a: the attachments (checked by the agent of this device); s: save an attachment")}
			}
			rows = append(rows, r)
		}
		for _, sm := range m.data.docs {
			d := sm.GetDocument()
			req := ""
			if d.GetRequired() {
				req = ", required"
			}
			state := fmt.Sprintf("accepted %d, waiting %d", sm.GetAccepted(), sm.GetWaiting())
			if n := sm.GetRestrictedDevices(); n > 0 {
				state += fmt.Sprintf(", %d devices restricted", n)
			}
			r := row{item: sm, cells: []string{d.GetTitle(), d.GetType() + req, fmt.Sprint(d.GetVersion()), state}}
			r.details = func() []string {
				out := []string{field("Document", d.GetTitle()), field("ID", d.GetId()), field("Type", d.GetType()+req),
					field("Version", fmt.Sprintf("%d (%x)", d.GetVersion(), d.GetHash()[:min(8, len(d.GetHash()))])),
					field("State", state), "", stSection.Render("TEXT")}
				out = append(out, strings.Split(textsafe.CleanLines(d.GetText()), "\n")...)
				if n := len(d.GetAttachments()); n > 0 {
					out = append(out, "", field("Attachments", fmt.Sprintf("%d (a: show them, checked by the agent of this device;"+
						" s: save one)", n)))
				}
				return append(out, "", stDim.Render("w: who accepted and who waits"))
			}
			rows = append(rows, r)
		}
	case tabConfig:
		st := m.data.config
		for _, typ := range configTypes(st) {
			managed := ""
			for _, sc := range st.GetManaged() {
				if sc.GetType() == typ {
					managed = "managed"
					if len(sc.GetProposerIds()) > 0 {
						managed += " (only " + strings.Join(sc.GetProposerIds(), ", ") + ")"
					}
				}
			}
			var ts *apiv1.TypeStatus
			for _, x := range st.GetTypes() {
				if x.GetType() == typ {
					ts = x
				}
			}
			rev, drift := "-", "-"
			if ts != nil {
				rev, drift = fmt.Sprintf("%d %s", ts.GetRevision(), ts.GetOrigin()), "none"
				if ts.GetDrifted() {
					drift = "drift"
				}
			}
			r := row{item: typ, cells: []string{typ, dash(managed), rev, drift}}
			if drift == "drift" {
				r.style = &stWarn
			}
			r.details = func() []string {
				out := []string{field("Type", typ), field("Managed", dash(managed)), field("Document", rev),
					field("Drift", drift)}
				for _, l := range ts.GetLines() {
					out = append(out, "  "+textsafe.Clean(l))
				}
				for _, x := range ts.GetRevisions() {
					out = append(out, fmt.Sprintf("  revision %d by %s at %s %s", x.GetNumber(), textsafe.Clean(x.GetAuthor()),
						time.UnixMilli(x.GetTimeMs()).Local().Format(time.DateTime), textsafe.Clean(x.GetOrigin())))
				}
				return out
			}
			rows = append(rows, r)
		}
	case tabSettings:
		adv := "off"
		if m.data.settings.GetAdvanced() {
			adv = "on"
		}
		for _, x := range m.data.settings.GetSettings() {
			rule := x.GetRule()
			if x.GetOverride() != "" {
				rule += ", your value " + x.GetOverride()
			}
			r := row{item: x, cells: []string{x.GetKey(), x.GetValue(), x.GetSource(), rule}}
			r.details = func() []string {
				return []string{field("Setting", x.GetKey()), field("Value", x.GetValue()), field("Source", x.GetSource()),
					field("Rule", rule), field("Applies", fmt.Sprint(x.GetApplies())), field("Advanced", adv), "",
					textsafe.Clean(x.GetDoc()), "", stDim.Render("e: set your value · x: reset it · v: the advanced mode")}
			}
			rows = append(rows, r)
		}
	}
	return rows
}

// configTypes are the object types of the configuration status: the types with a document, then the managed ones.
func configTypes(st *apiv1.StatusResponse) []string {
	var out []string
	for _, t := range st.GetTypes() {
		out = append(out, t.GetType())
	}
	for _, sc := range st.GetManaged() {
		if !slices.Contains(out, sc.GetType()) {
			out = append(out, sc.GetType())
		}
	}
	sort.Strings(out)
	return out
}

var screenColumns = map[tab][]string{
	tabMonitor:  {"NODE", "STATE", "LEADER", "QUORUM", "APPLIED", "STALENESS", "RENEWALS OK/ERR", "ANOMALIES", "LOCAL REV."},
	tabDebug:    {"DEVICE", "UNTIL", "SCOPES", "MCP"},
	tabDocs:     {"DOCUMENT", "TYPE", "VERSION", "STATE"},
	tabConfig:   {"TYPE", "MANAGED", "LAST DOCUMENT", "DRIFT"},
	tabSettings: {"SETTING", "VALUE", "SOURCE", "RULE"},
}

// isScreen: a key screen.
func isScreen(t tab) bool { return t >= tabMonitor && t < numTabs }

// screenOutMsg is the text of a key screen in the output pane (logs, traces, a debug answer, a plan, a status).
type screenOutMsg struct {
	title string
	lines []string
	err   error
}

func (m *model) screenOut(msg screenOutMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		m.errLine = msg.err.Error()
		return m, nil
	}
	m.errLine = ""
	m.out = &cmdOutput{title: msg.title, lines: msg.lines}
	return m, nil
}

// screenKey runs a key of a key screen (ok: the key is used).
func (m *model) screenKey(key string) (tea.Cmd, bool) {
	if !isScreen(m.active) || m.details {
		return nil, false
	}
	switch {
	case m.active == tabMonitor && (key == "l" || key == "t"):
		return m.monitorRecords(key == "l"), true
	case m.active == tabDebug && key == "Q":
		return m.promptDebugQuery(), true
	case m.active == tabDocs && key == "w":
		return m.documentStatus(), true
	case m.active == tabDocs && key == "A":
		return m.acceptDocument(), true
	case m.active == tabDocs && (key == "a" || key == "s"):
		return m.attachments(key == "s"), true
	case m.active == tabConfig && key == "p":
		return m.promptPlan(), true
	case m.active == tabSettings && (key == "e" || key == "x" || key == "v"):
		return m.settingsForm(key), true
	}
	return nil, false
}

// monitorRecords loads the recent logs (level warn and higher) or traces of all server nodes, the newest first.
func (m *model) monitorRecords(logs bool) tea.Cmd {
	nodes := slices.Clone(m.data.top)
	b, ctx, timeout := m.b, m.ctx, m.o.Timeout
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		type rec struct {
			ms   int64
			line string
		}
		var mu sync.Mutex
		var recs []rec
		var errs []string
		var wg sync.WaitGroup
		for _, n := range nodes {
			wg.Go(func() {
				var err error
				if logs {
					err = b.NodeLogs(ctx, n.id, &apiv1.StreamLogsRequest{MinLevel: "warn"}, func(e *apiv1.LogEntry) {
						kv := make([]string, 0, len(e.GetAttrs()))
						for _, k := range slices.Sorted(maps.Keys(e.GetAttrs())) {
							kv = append(kv, k+"="+e.GetAttrs()[k])
						}
						l := fmt.Sprintf("%s %-8s %-5s %s %s", time.UnixMilli(e.GetTimeMs()).Local().Format("01-02 15:04:05"),
							e.GetNodeName(), e.GetLevel(), e.GetMessage(), strings.Join(kv, " "))
						mu.Lock()
						recs = append(recs, rec{e.GetTimeMs(), l})
						mu.Unlock()
					})
				} else {
					err = b.NodeSpans(ctx, n.id, &apiv1.StreamSpansRequest{}, func(e *apiv1.SpanEntry) {
						l := fmt.Sprintf("%s %-8s %8.1f ms %s trace=%s", time.UnixMilli(e.GetStartMs()).Local().Format("01-02 15:04:05"),
							e.GetNodeName(), float64(e.GetDurationUs())/1000, e.GetName(), e.GetTraceId())
						if e.GetError() != "" {
							l += " ERROR " + e.GetError()
						}
						mu.Lock()
						recs = append(recs, rec{e.GetStartMs(), l})
						mu.Unlock()
					})
				}
				if err != nil {
					mu.Lock()
					errs = append(errs, "node "+n.name+": "+err.Error())
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		sort.SliceStable(recs, func(i, j int) bool { return recs[i].ms > recs[j].ms })
		title := "The recent logs of the server nodes (warn and higher; the newest first)"
		if !logs {
			title = "The recent traces of the server nodes (the newest first)"
		}
		sort.Strings(errs)
		lines := slices.Clone(errs)
		if len(recs) > screenMaxRows {
			lines = append(lines, fmt.Sprintf("Only the newest %d of %d records.", screenMaxRows, len(recs)))
			recs = recs[:screenMaxRows]
		}
		for _, r := range recs {
			lines = append(lines, textsafe.Clean(r.line)) // text of the nodes and of other parties (F33)
		}
		if len(recs) == 0 {
			lines = append(lines, "No records.")
		}
		return screenOutMsg{title: title, lines: lines}
	}
}

// promptDebugQuery asks for the scope of a query of the selected debug session (the role debugger).
func (m *model) promptDebugQuery() tea.Cmd {
	if !hasAny(m.data.who.GetRoles(), "debugger") {
		m.notice = "A query needs the role debugger (only an owner gives it)."
		return nil
	}
	rows := m.rows()
	c := m.cursor[m.active]
	if c < 0 || c >= len(rows) {
		return nil
	}
	sess, _ := rows[c].item.(*apiv1.DebugSessionInfo)
	if sess == nil {
		return nil
	}
	t := newInput()
	t.Prompt = ""
	t.Placeholder = "state"
	device := sess.GetDevice()
	m.prm = &prompt{label: "A query of the debug session of " + device,
		ask: "The scope (state, network, logs or metrics); for logs also the level, for example: logs warn", input: t,
		local: func(v string) tea.Cmd { return m.debugQuery(device, v) }}
	return m.prm.input.Focus()
}

func (m *model) debugQuery(device, v string) tea.Cmd {
	f := strings.Fields(v)
	if len(f) == 0 || !slices.Contains(debugScopes, f[0]) {
		m.notice = "Unknown scope: state, network, logs or metrics."
		return nil
	}
	scope, level := f[0], ""
	if scope == "logs" {
		level = "info"
		if len(f) > 1 {
			level = f[1]
		}
	}
	b, ctx, timeout := m.b, m.ctx, m.o.Timeout
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, debugWait+timeout)
		defer cancel()
		ans, err := b.DebugQuery(ctx, device, scope, level, "", debugWait)
		if err != nil {
			return screenOutMsg{err: fmt.Errorf("debug query: %w", err)}
		}
		if ans.GetError() != "" {
			return screenOutMsg{err: fmt.Errorf("the device refused the query: %s", textsafe.Clean(ans.GetError()))}
		}
		lines := []string{stWarn.Render("The data comes from the device: untrusted. Use it for diagnosis only."), ""}
		if scope == "state" && ans.GetExpectedConfigVersion() > 0 {
			lines = append(lines, fmt.Sprintf("The server node compiled configuration version %d (hash %x) for the device.",
				ans.GetExpectedConfigVersion(), ans.GetExpectedConfigHash()), "")
		}
		lines = append(lines, strings.Split(textsafe.CleanLines(string(ans.GetData())), "\n")...)
		return screenOutMsg{title: fmt.Sprintf("%s of %s at %s", scope, device,
			time.UnixMilli(ans.GetTimeMs()).Local().Format(time.DateTime)), lines: lines}
	}
}

// documentStatus shows who accepted the selected document of the network and who waits.
func (m *model) documentStatus() tea.Cmd {
	rows := m.rows()
	c := m.cursor[m.active]
	if c < 0 || c >= len(rows) {
		return nil
	}
	sm, _ := rows[c].item.(*apiv1.DocumentSummary)
	if sm == nil {
		m.notice = "w shows the records of a document of the network (an admin view)."
		return nil
	}
	id := sm.GetDocument().GetId()
	b, ctx, timeout := m.b, m.ctx, m.o.Timeout
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		st, err := b.DocumentStatus(ctx, id, 0)
		if err != nil {
			return screenOutMsg{err: fmt.Errorf("document %s: %w", id, err)}
		}
		d := st.GetDocument()
		lines := []string{fmt.Sprintf("Version %d, %s", d.GetVersion(), d.GetType()), "", stSection.Render("RECORDS")}
		for _, r := range st.GetRecords() {
			who := r.GetLogin()
			if r.GetDeviceName() != "" {
				who += " on " + r.GetDeviceName()
			}
			lines = append(lines, fmt.Sprintf("  %s  %s version %d  %s", time.UnixMilli(r.GetTimeMs()).Local().Format(time.DateTime),
				r.GetAction(), r.GetVersion(), who))
		}
		if len(st.GetRecords()) == 0 {
			lines = append(lines, "  none")
		}
		lines = append(lines, "", stSection.Render("WAITING"))
		for _, w := range st.GetWaiting() {
			l := "  " + w.GetLogin()
			if w.GetDeadlineMs() > 0 {
				l += ", deadline " + time.UnixMilli(w.GetDeadlineMs()).Local().Format(time.DateTime)
			}
			if w.GetRestricted() {
				l += ", restricted"
			}
			lines = append(lines, l)
		}
		if len(st.GetWaiting()) == 0 {
			lines = append(lines, "  none")
		}
		for i := range lines {
			lines[i] = textsafe.Clean(lines[i])
		}
		return screenOutMsg{title: "Document " + textsafe.Clean(d.GetTitle()), lines: lines}
	}
}

// acceptDocument runs magrathea consent accept for the selected document in the terminal: the CLI shows the text,
// then the question.
func (m *model) acceptDocument() tea.Cmd {
	rows := m.rows()
	c := m.cursor[m.active]
	if c < 0 || c >= len(rows) {
		return nil
	}
	var id string
	switch it := rows[c].item.(type) {
	case *apiv1.WaitingDocument:
		id = it.GetDocumentId()
	case *apiv1.DocumentSummary:
		id = it.GetDocument().GetId()
	}
	if id == "" {
		return nil
	}
	words := []string{"consent"}
	for _, cmd := range m.o.Commands {
		if cmd.Path == "consent" {
			words = slices.Clone(cmd.Words)
		}
	}
	return m.runCommand(Command{Path: "consent"}, append(words, "accept", id))
}

// attachMsg is the check of the attachments of a document by the agent (plan 60 §3.4): an answer or an error for each.
type attachMsg struct {
	save   bool // the key s: save one
	title  string
	checks []*localv1.CheckAttachmentResponse // nil: errs has the reason
	errs   []error
	err    error
}

// selectedDocumentID is the ID of the document of the selected row ("": none).
func (m *model) selectedDocumentID() string {
	rows := m.rows()
	c := m.cursor[m.active]
	if c < 0 || c >= len(rows) {
		return ""
	}
	switch it := rows[c].item.(type) {
	case *apiv1.WaitingDocument:
		return it.GetDocumentId()
	case *apiv1.DocumentSummary:
		return it.GetDocument().GetId()
	}
	return ""
}

// attachments asks the agent of this device to check each attachment of the selected document (plan 60 §5): a shows
// them, s saves one.
func (m *model) attachments(save bool) tea.Cmd {
	id := m.selectedDocumentID()
	if id == "" {
		return nil
	}
	b, ctx, timeout := m.b, m.ctx, m.o.Timeout
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		d, err := b.Document(ctx, id, nil)
		if err != nil {
			return attachMsg{err: fmt.Errorf("document %s: %w", id, err)}
		}
		out := attachMsg{save: save, title: d.GetTitle()}
		for i := range d.GetAttachments() {
			a, err := b.CheckAttachment(ctx, d, i)
			out.checks, out.errs = append(out.checks, a), append(out.errs, err)
		}
		return out
	}
}

// attachDone shows the checked attachments, or starts the save: the number of the attachment (when the document has
// more than one that the platform permits to save), then the file.
func (m *model) attachDone(msg attachMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		m.errLine = msg.err.Error()
		return m, nil
	}
	m.errLine = ""
	if len(msg.checks) == 0 {
		m.notice = "The document has no attachments."
		return m, nil
	}
	if !msg.save {
		var lines []string
		for i, a := range msg.checks {
			if i > 0 {
				lines = append(lines, "")
			}
			if msg.errs[i] != nil {
				lines = append(lines, fmt.Sprintf("Attachment %d: not shown: %v", i+1, msg.errs[i]))
				continue
			}
			lines = append(lines, admin.AttachmentLines(i+1, a)...)
		}
		lines = append(lines, "", "s: save an attachment (in the list of the documents)")
		for i := range lines {
			lines[i] = textsafe.Clean(lines[i]) // the label is a text of an admin
		}
		return m.screenOut(screenOutMsg{title: "The attachments of " + textsafe.Clean(msg.title), lines: lines})
	}
	var ok []int
	refusal := ""
	for i, a := range msg.checks {
		switch {
		case msg.errs[i] != nil:
			refusal = fmt.Sprintf("attachment %d: %v", i+1, msg.errs[i])
		case !a.GetSavePermitted():
			refusal = fmt.Sprintf("attachment %d: %s", i+1, a.GetSaveRefusal())
		default:
			ok = append(ok, i)
		}
	}
	switch len(ok) {
	case 0:
		m.errLine = textsafe.Clean("Not saved: " + refusal)
		return m, nil
	case 1:
		return m, m.promptSavePath(ok[0]+1, msg.checks[ok[0]])
	}
	t := newInput()
	t.Prompt = ""
	t.SetValue("1")
	m.prm = &prompt{label: "Save an attachment of " + textsafe.Clean(msg.title),
		ask: fmt.Sprintf("The number of the attachment (1 to %d):", len(msg.checks)), input: t,
		local: func(v string) tea.Cmd {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || n < 1 || n > len(msg.checks) || !slices.Contains(ok, n-1) {
				m.errLine = textsafe.Clean(fmt.Sprintf("Not saved: attachment %s: not a number of an attachment that this "+
					"device can save", v))
				return nil
			}
			return m.promptSavePath(n, msg.checks[n-1])
		}}
	return m, m.prm.input.Focus()
}

// promptSavePath asks for the file of the attachment n (default: the file name that the agent gives).
func (m *model) promptSavePath(n int, a *localv1.CheckAttachmentResponse) tea.Cmd {
	t := newInput()
	t.Prompt = ""
	t.SetValue(a.GetFileName())
	m.prm = &prompt{label: textsafe.Clean(fmt.Sprintf("Save attachment %d: %s (SHA-256 %s)", n, a.GetLabel(), a.GetFingerprint())),
		ask: "The file (an existing file stays; the certificate goes only into a new file):", input: t,
		local: func(v string) tea.Cmd {
			path := strings.TrimSpace(v)
			if err := saveAttachment(path, a); err != nil {
				m.errLine = "Not saved: " + err.Error()
				return nil
			}
			m.errLine, m.notice = "", textsafe.Clean(fmt.Sprintf("Saved %s (SHA-256 %s). %s", path, a.GetFingerprint(),
				a.GetNotice()))
			return nil
		}}
	return m.prm.input.Focus()
}

// saveAttachment writes the PEM of the checked attachment into a new file: never into an existing file (O_EXCL), and
// only when the platform permits it (plan 60 §5.1).
func saveAttachment(path string, a *localv1.CheckAttachmentResponse) error {
	if !a.GetSavePermitted() {
		return errors.New(a.GetSaveRefusal())
	}
	if len(a.GetPem()) == 0 {
		return errors.New("the agent gave no certificate")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G304,G302: a file of the user
	if err != nil {
		return err
	}
	if _, err := f.Write(a.GetPem()); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// promptPlan asks for the file of a network document and shows its plan (magrathea config plan).
func (m *model) promptPlan() tea.Cmd {
	t := newInput()
	t.Prompt = ""
	t.Placeholder = "network.yaml"
	m.prm = &prompt{label: "The plan of a network document", ask: "The file of the document:", input: t,
		local: func(v string) tea.Cmd { return m.planFile(strings.TrimSpace(v)) }}
	return m.prm.input.Focus()
}

func (m *model) planFile(path string) tea.Cmd {
	b, ctx, timeout := m.b, m.ctx, m.o.Timeout
	return func() tea.Msg {
		doc, err := os.ReadFile(path) // #nosec G304: a file of the user
		if err != nil {
			return screenOutMsg{err: err}
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		r, err := b.PlanDocument(ctx, doc)
		if err != nil {
			return screenOutMsg{err: fmt.Errorf("plan: %w", err)}
		}
		return screenOutMsg{title: "The plan of " + path, lines: planLines(r)}
	}
}

// planLines are the lines of a plan, as magrathea config plan writes them.
func planLines(r *apiv1.PlanResponse) []string {
	out := []string{fmt.Sprintf("Base revision %d, document hash %x (%s)", r.GetBaseRevision(), r.GetDocumentHash(),
		strings.Join(r.GetTypes(), ", "))}
	if len(r.GetOperations()) == 0 {
		out = append(out, "No change: the network is the document.")
	} else {
		out = append(out, fmt.Sprintf("%d changes:", len(r.GetLines())))
		for _, l := range r.GetLines() {
			out = append(out, "  "+l)
		}
		if r.GetEffects().GetRiskClass() != 0 {
			out = append(out, admin.ReviewLines(r.GetEffects())...)
		}
		if n := r.GetDeletions(); n > 0 {
			out = append(out, fmt.Sprintf("Deletions: %d", n))
		}
	}
	for _, w := range r.GetWarnings() {
		out = append(out, "Warning: "+w)
	}
	for _, t := range r.GetDrift() {
		state := "no drift"
		if t.GetDrifted() {
			state = "drift"
		}
		out = append(out, fmt.Sprintf("%s: the document of revision %d: %s", t.GetType(), t.GetRevision(), state))
		for _, l := range t.GetLines() {
			out = append(out, "    "+l)
		}
	}
	for i := range out {
		out[i] = textsafe.Clean(out[i]) // the lines come from a node (S-209)
	}
	out = append(out, "", "Propose it with the command palette (: config propose) or magrathea config propose.")
	return out
}

// settingsForm opens the form of magrathea settings set, reset or advanced, with the selected setting.
func (m *model) settingsForm(key string) tea.Cmd {
	path := map[string]string{"e": "settings set", "x": "settings reset", "v": "settings advanced"}[key]
	arg := ""
	if key != "v" {
		rows := m.rows()
		c := m.cursor[m.active]
		if c >= 0 && c < len(rows) {
			if s, ok := rows[c].item.(*localv1.LocalSetting); ok {
				arg = s.GetKey()
				if key == "e" {
					arg += " "
				}
			}
		}
	}
	for _, c := range m.o.Commands {
		if c.Path == path {
			m.form = newForm(c, arg)
			m.form.fields[0].CursorEnd()
			return textinput.Blink
		}
	}
	m.notice = "magrathea " + path + " is not available here."
	return nil
}
