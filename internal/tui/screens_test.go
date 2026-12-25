package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// screenMu guards the calls of the fake that run at the same time (the queries of the key screens).
var screenMu sync.Mutex

func (f *fake) NodeMetrics(_ context.Context, id string) (*apiv1.GetMetricsResponse, error) {
	if id == "nod_2" {
		return nil, errors.New("unreachable")
	}
	return &apiv1.GetMetricsResponse{Text: []byte("# TYPE magrathea_raft_leader gauge\nmagrathea_raft_leader 1\n" +
		"# TYPE magrathea_raft_applied_index gauge\nmagrathea_raft_applied_index 4711\n")}, nil
}

func (f *fake) NodeLogs(_ context.Context, id string, req *apiv1.StreamLogsRequest, fn func(*apiv1.LogEntry)) error {
	if req.GetMinLevel() != "warn" || req.GetFollow() {
		return errors.New("logs: not warn, or follow")
	}
	fn(&apiv1.LogEntry{TimeMs: now.UnixMilli(), Level: "warn", Message: "quorum \x1b[31msmall", NodeName: id,
		Attrs: map[string]string{"voters": "2"}})
	return nil
}

func (f *fake) NodeSpans(_ context.Context, id string, _ *apiv1.StreamSpansRequest, fn func(*apiv1.SpanEntry)) error {
	fn(&apiv1.SpanEntry{StartMs: now.UnixMilli(), DurationUs: 2500, Name: "EnrollService/Renew", TraceId: "t1",
		NodeName: id, Error: "denied"})
	return nil
}

func (f *fake) DebugSessions(context.Context) ([]*apiv1.DebugSessionInfo, error) {
	return []*apiv1.DebugSessionInfo{{Device: "laptop", UntilMs: now.Add(time.Hour).UnixMilli(),
		Scopes: []string{"state", "logs"}}}, f.auth("debug sessions")
}

func (f *fake) DebugQuery(_ context.Context, device, scope, level, _ string, _ time.Duration) (*apiv1.GetDebugAnswerResponse, error) {
	screenMu.Lock()
	f.calls = append(f.calls, "query "+device+" "+scope+" "+level)
	screenMu.Unlock()
	if device == "evil" {
		return &apiv1.GetDebugAnswerResponse{Error: "no\x1b]0;owned\x07\nscope", TimeMs: now.UnixMilli()}, nil
	}
	return &apiv1.GetDebugAnswerResponse{Data: []byte("line one\nline two"), TimeMs: now.UnixMilli()}, nil
}

func (f *fake) Documents(context.Context, bool) ([]*apiv1.DocumentSummary, error) {
	return []*apiv1.DocumentSummary{{Document: &apiv1.Document{Id: "doc_net", Type: "terms", Title: "Terms of use",
		Text: "Be nice.", Required: true, Version: 2, Hash: []byte{1, 2}}, Accepted: 3, Waiting: 1}}, f.auth("documents")
}

func (f *fake) DocumentStatus(_ context.Context, id string, _ uint32) (*apiv1.GetDocumentStatusResponse, error) {
	return &apiv1.GetDocumentStatusResponse{Document: &apiv1.Document{Id: id, Title: "Terms of use", Version: 2},
		Records: []*apiv1.ConsentRecord{{Login: "carol", DeviceName: "phone", Action: "accept", Version: 2,
			TimeMs: now.UnixMilli()}},
		Waiting: []*apiv1.DocumentAccepter{{Login: "dave", Restricted: true}}}, f.auth("document status")
}

func (f *fake) OwnDocuments(context.Context) ([]*apiv1.WaitingDocument, error) {
	return []*apiv1.WaitingDocument{{DocumentId: "doc_own", Type: "announcement", Title: "Maintenance",
		DeadlineMs: now.Add(48 * time.Hour).UnixMilli()}}, f.auth("own documents")
}

func (f *fake) ConfigStatus(context.Context) (*apiv1.StatusResponse, error) {
	return &apiv1.StatusResponse{Types: []*apiv1.TypeStatus{{Type: "dns", Revision: 12, Origin: "ci: 6", Drifted: true,
		Lines: []string{"DNS: the record wiki changed"}}}}, f.auth("config status")
}

func (f *fake) PlanDocument(_ context.Context, doc []byte, _ ...string) (*apiv1.PlanResponse, error) {
	return &apiv1.PlanResponse{BaseRevision: 21, Types: []string{"dns"},
		Operations: []*raftv1.Operation{{}}, Lines: []string{"+ dns record " + strings.TrimSpace(string(doc))},
		Warnings: []string{"a warning"}}, f.auth("plan")
}

func (f *fake) LocalSettings(context.Context) (*localv1.GetSettingsResponse, error) {
	return &localv1.GetSettingsResponse{Settings: []*localv1.LocalSetting{{Key: "dns.mode", Value: "split",
		Source: "network", Rule: "simple", Doc: "the mode of the DNS"}}}, nil
}

func goTab(t *testing.T, m *model, tb tab) {
	t.Helper()
	_, c := m.switchTab(tb)
	for _, msg := range runCmd(c) {
		run(t, m, msg)
	}
}

func fmtTabs(ts []tab) string {
	var s []string
	for _, t := range ts {
		s = append(s, tabNames[t])
	}
	return strings.Join(s, ",")
}

// TestScreenRoles (plan 55 §4): a user with the role monitor or debugger (no read role) gets the screen of the role,
// the documents and the settings, not the admin views; the key screens have no number key.
func TestScreenRoles(t *testing.T) {
	for role, want := range map[string]tab{"monitor": tabMonitor, "debugger": tabDebug} {
		f := adminFake(t)
		f.who.Roles = []string{role}
		m := loggedIn(t, f)
		got := fmtTabs(m.tabs())
		if !strings.Contains(got, tabNames[want]) || strings.Contains(got, "Devices") ||
			!strings.Contains(got, "Documents") || !strings.Contains(got, "Settings") {
			t.Errorf("%s: tabs %s", role, got)
		}
		goTab(t, m, want)
		dontWantScreen(t, m, "Not logged in")
	}
	m := loggedIn(t, adminFake(t))
	m.w = 300
	wantScreen(t, m, " Monitor ", " Debug ", " Configuration ")
	dontWantScreen(t, m, "1 Monitor")
}

// TestMonitorScreen: the server nodes as monitor top (an unreachable node), the recent logs (warn) and traces of all
// nodes in a pane, without the control characters of a node.
func TestMonitorScreen(t *testing.T) {
	f := adminFake(t)
	f.nodes = &apiv1.ListNodesResponse{Nodes: []*apiv1.ServerNode{{Id: "nod_1", Name: "n1"}, {Id: "nod_2", Name: "n2"}}}
	m := loggedIn(t, f)
	goTab(t, m, tabMonitor)
	wantScreen(t, m, "NODE", "4711", "unreachable", "o logs", "t traces")
	keys(t, m, "o")
	wantScreen(t, m, "recent logs", "voters=2")
	if strings.Contains(m.view(), "\x1b[31msmall") {
		t.Fatal("a control sequence of a node on the screen")
	}
	keys(t, m, "esc", "t")
	wantScreen(t, m, "recent traces", "EnrollService/Renew", "2.5 ms", "ERROR denied")
}

// TestDebugScreen: the open debug sessions; a query of a debugger with the scope and the level, its answer marked as
// untrusted; a user without the role debugger gets a note.
func TestDebugScreen(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	goTab(t, m, tabDebug)
	wantScreen(t, m, "laptop", "state,logs")
	keys(t, m, "Q")
	wantScreen(t, m, "role debugger")
	f.who.Roles = []string{"admin", "debugger"}
	keys(t, m, "r")
	keys(t, m, "Q", "logs warn", "enter")
	wantScreen(t, m, "logs of laptop", "untrusted", "line two")
	if !strings.Contains(strings.Join(f.calls, ";"), "query laptop logs warn") {
		t.Fatalf("calls: %v", f.calls)
	}
}

// TestDocumentsScreen: the own documents and the documents of the network; w shows the records and the waiting
// users; A runs consent accept of the document in the terminal; enter shows the text.
func TestDocumentsScreen(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	var execs []string
	m.o.Exec = func(argv []string, done func(error) tea.Msg) tea.Cmd {
		execs = append(execs, strings.Join(argv, " "))
		return func() tea.Msg { return done(nil) }
	}
	goTab(t, m, tabDocs)
	wantScreen(t, m, "Maintenance", "you: waiting, deadline in 2d0h", "Terms of use", "accepted 3, waiting 1")
	keys(t, m, "A")
	if len(execs) != 1 || execs[0] != "consent accept doc_own" {
		t.Fatalf("accept: %v", execs)
	}
	keys(t, m, "j", "w")
	wantScreen(t, m, "RECORDS", "accept version 2  carol on phone", "WAITING", "dave, restricted")
	keys(t, m, "esc", "enter")
	wantScreen(t, m, "TEXT", "Be nice.")
}

// TestConfigScreen: config status (the drift) and the plan of a file.
func TestConfigScreen(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	goTab(t, m, tabConfig)
	wantScreen(t, m, "dns", "12 ci: 6", "drift")
	p := filepath.Join(t.TempDir(), "net.yaml")
	if err := os.WriteFile(p, []byte("wiki"), 0o600); err != nil {
		t.Fatal(err)
	}
	keys(t, m, "p", p, "enter")
	wantScreen(t, m, "The plan of", "Base revision 21", "+ dns record wiki", "Warning: a warning", "config propose")
}

// TestSettingsScreen: the settings of this device without a login; e opens the form of settings set with the
// setting.
func TestSettingsScreen(t *testing.T) {
	f := adminFake(t)
	m := start(t, f)
	keys(t, m, "esc") // the login form
	m.o.Commands = []Command{{Path: "settings set", Area: "settings", Words: []string{"settings", "set"}}}
	goTab(t, m, tabSettings)
	wantScreen(t, m, "dns.mode", "split", "network")
	keys(t, m, "e")
	wantScreen(t, m, "magrathea settings set", "Arguments: dns.mode")
}

// TestS318Refusal (S-318, SR-2026-12-14): the refusal text of a device reaches the status line without control
// characters.
func TestS318Refusal(t *testing.T) {
	m := loggedIn(t, adminFake(t))
	done, _ := m.debugQuery("evil", "state")().(busyDoneMsg) // plan 67 B9: the result of a long action
	msg, ok := done.msg.(screenOutMsg)
	if !ok || msg.err == nil {
		t.Fatalf("no error: %#v", msg)
	}
	if strings.ContainsAny(msg.err.Error(), "\x1b\x07\n") {
		t.Errorf("the refusal has a control character: %q", msg.err.Error())
	}
}

// TestS325Lines (S-325, SR-2026-12-14): text of many lines (the debug data) shows as lines, each cleaned; before, the
// new lines became the escape \x0a.
func TestS325Lines(t *testing.T) {
	f := adminFake(t)
	f.who.Roles = []string{"admin", "debugger"}
	m := loggedIn(t, f)
	goTab(t, m, tabDebug)
	keys(t, m, "Q", "state", "enter")
	wantScreen(t, m, "state of laptop", "line one", "line two")
	dontWantScreen(t, m, `\x0a`)
}

func (f *fake) Document(_ context.Context, id string, _ []byte) (*apiv1.Document, error) {
	d := &apiv1.Document{Id: id, Title: "Maintenance", Version: 1, Hash: []byte{7}}
	for range f.attach {
		d.Attachments = append(d.Attachments, &signv1.Attachment{Type: "ca-certificate", Label: "raw label of the node"})
	}
	return d, f.auth("document")
}

func (f *fake) CheckAttachment(_ context.Context, _ *apiv1.Document, i int) (*localv1.CheckAttachmentResponse, error) {
	f.calls = append(f.calls, fmt.Sprintf("check attachment %d", i))
	if f.attach[i] == nil {
		return nil, errors.New("no statement of the voters")
	}
	return f.attach[i], nil
}

// tuiChecked is an answer of the agent for an attachment.
func tuiChecked(label string, save bool) *localv1.CheckAttachmentResponse {
	a := &localv1.CheckAttachmentResponse{Type: "ca-certificate", Label: label, Subject: "CN=Home root",
		Fingerprint: "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89", PermittedNames: []string{"home.internal"},
		SelfSigned: true, Notice: "A device that trusts this certificate accepts the web sites of home.internal.",
		Pem: []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), FileName: "home-ca-abcdef01.crt",
		SavePermitted: save}
	if !save {
		a.SaveRefusal = "On this platform, a certificate of this kind is not limited to the web sites of the network."
	}
	return a
}

// TestDocumentAttachments (plan 60 §5): a shows the attachments as the agent checked them (the fields, the
// fingerprint in full, the fixed text; a refusal of the agent as a message); s saves the PEM of the agent into a new
// file only: never into an existing file, and not on a platform that does not enforce the limits.
func TestDocumentAttachments(t *testing.T) {
	f := adminFake(t)
	f.attach = []*localv1.CheckAttachmentResponse{tuiChecked("Home \x1b]0;CA\x07", true), nil}
	m := loggedIn(t, f)
	goTab(t, m, tabDocs)
	keys(t, m, "a")
	wantScreen(t, m, "The attachments of Maintenance", "Attachment 1: Home", "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89",
		"home.internal", "A device that trusts this certificate", "Attachment 2: not shown: no statement of the voters")
	dontWantScreen(t, m, "raw label of the node", "\x1b]0;")

	dir := t.TempDir()
	// An existing file stays: the save refuses it.
	existing := filepath.Join(dir, "existing.crt")
	if err := os.WriteFile(existing, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	keys(t, m, "esc", "s")
	wantScreen(t, m, "Save attachment 1", "home-ca-abcdef01.crt")
	keys(t, m, "ctrl+u", existing, "enter")
	if b, _ := os.ReadFile(existing); string(b) != "mine" || !strings.Contains(m.errLine, "Not saved") {
		t.Fatalf("the save replaced a file: %q, %q", b, m.errLine)
	}
	// A new file gets the PEM of the agent.
	out := filepath.Join(dir, "ca.crt")
	keys(t, m, "s", "ctrl+u", out, "enter")
	if b, err := os.ReadFile(out); err != nil || string(b) != string(f.attach[0].GetPem()) {
		t.Fatalf("the saved file: %q %v (%s)", b, err, m.errLine)
	}
	if !strings.Contains(m.notice, "Saved "+out) {
		t.Errorf("the notice: %q", m.notice)
	}

	// The platform does not permit "save": the refusal, no file.
	f.attach = []*localv1.CheckAttachmentResponse{tuiChecked("Home CA", false)}
	keys(t, m, "s")
	if m.prm != nil || !strings.Contains(m.errLine, "On this platform") {
		t.Fatalf("a save where the platform does not permit it: %v %q", m.prm != nil, m.errLine)
	}
	if err := admin.SaveAttachment(filepath.Join(dir, "x.crt"), f.attach[0]); err == nil {
		t.Fatal("SaveAttachment without save_permitted")
	}
	if _, err := os.Stat(filepath.Join(dir, "x.crt")); err == nil {
		t.Fatal("a file without save_permitted")
	}
	// The agent refused the only attachment: no save.
	f.attach = []*localv1.CheckAttachmentResponse{nil}
	keys(t, m, "s")
	if m.prm != nil || !strings.Contains(m.errLine, "no statement of the voters") {
		t.Fatalf("a save without a passed check: %q", m.errLine)
	}
}
