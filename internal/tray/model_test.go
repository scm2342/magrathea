package tray

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/hint"
)

func connected() *localv1.GetStatusResponse {
	return &localv1.GetStatusResponse{NebulaRunning: true,
		Certificates: []*localv1.LocalCertificate{{Kind: "operational", InUse: true}, {Kind: "bootstrap"}},
		Tunnels:      []*localv1.LocalTunnel{{Name: "n1", ServerNode: true, Path: "direct"}}}
}

// TestView (release 0.29, plan 37): the icon and the state in words for a table of statuses.
func TestView(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		snap  Snapshot
		icon  string
		title string
	}{
		"connected":      {Snapshot{Status: connected(), Network: "home"}, "connected", "Connected to home"},
		"no agent":       {Snapshot{StatusErr: "no socket"}, "disconnected-warn", "Not connected – 1 item needs attention"},
		"nebula stopped": {Snapshot{Status: &localv1.GetStatusResponse{}}, "disconnected-warn", "Not connected – 1 item needs attention"},
		// U03 (question 427): the state stays in the title, with the number of the items that need attention.
		"renewal refused": {Snapshot{Network: "acme", Status: func() *localv1.GetStatusResponse {
			s := connected()
			s.RenewalRefused, s.UserDevice = "idle: …", true
			s.Exit = &localv1.LocalExit{Mode: "optional", ExitNodes: []string{"eu-1"}, Active: "eu-1", Selection: "eu-1"}
			s.Updates = []*localv1.LocalUpdate{{}}
			return s
		}()}, "connected-warn", "Connected to acme, exit node eu-1 – 2 items need attention"},
		"proposals (no attention)": {Snapshot{Status: connected(), Admin: true, Waiting: 2}, "connected", "Connected"},
		// TRAY-10 (plan 67 B17): the name from the status of the agent, also when no server node answers.
		"network from the status": {Snapshot{Status: func() *localv1.GetStatusResponse {
			s := connected()
			s.NetworkName = "home"
			return s
		}()}, "connected", "Connected to home"},
	} {
		var tr Tracker
		tr.Step(c.snap, Prefs{}, now.Add(2*lostGrace))
		v, _ := tr.Step(c.snap, Prefs{}, now.Add(4*lostGrace)) // after the grace of the connection
		if v.IconName() != c.icon || v.Title != c.title {
			t.Errorf("%s: %s %q", name, v.IconName(), v.Title)
		}
	}
}

// TestRefusedUser (plan 42 step e): the package starts the tray for each user of the desktop (XDG autostart). For a
// user that the agent refuses (polkit, ADR-0069), the tray is grey: no warning sign and no notification, a line that
// says why.
func TestRefusedUser(t *testing.T) {
	var tr Tracker
	now := time.Now()
	s := Snapshot{StatusErr: "agent: polkit refused org.magrathea.agent.use", Refused: true}
	for _, d := range []time.Duration{0, 2 * lostGrace, 24 * time.Hour} {
		v, n := tr.Step(s, Prefs{}, now.Add(d))
		if v.IconName() != "disconnected" || len(v.Attention) != 0 || len(n) != 0 {
			t.Fatalf("after %v: icon %s, attention %v, notifications %v", d, v.IconName(), v.Attention, n)
		}
		if !v.Refused || !strings.Contains(v.Title, hint.RefusedNext) {
			t.Fatalf("after %v: title %q, info %v", d, v.Title, v.Info)
		}
	}
}

// TestNotifications: a notification once for each condition; "connection lost" only after the grace; "connected
// again" after a lost connection; the switches of the preferences; the proposals as a number.
func TestNotifications(t *testing.T) {
	var tr Tracker
	now := time.Now()
	step := func(s Snapshot, p Prefs, d time.Duration) []Notification {
		_, n := tr.Step(s, p, now.Add(d))
		return shown(n)
	}
	if n := step(Snapshot{Status: connected()}, Prefs{}, 0); len(n) != 0 {
		t.Fatalf("connected at the start: %v", n)
	}
	down := Snapshot{Status: &localv1.GetStatusResponse{}}
	if n := step(down, Prefs{}, time.Second); len(n) != 0 {
		t.Errorf("lost within the grace: %v", n)
	}
	if n := step(down, Prefs{}, 2*lostGrace); len(n) != 1 || !strings.Contains(n[0].Body, "Not connected") {
		t.Errorf("lost after the grace: %v", n)
	}
	if n := step(down, Prefs{}, 3*lostGrace); len(n) != 0 {
		t.Errorf("the same condition again: %v", n)
	}
	if n := step(Snapshot{Status: connected()}, Prefs{}, 4*lostGrace); len(n) != 1 || !strings.Contains(n[0].Title, "connected again") {
		t.Errorf("back: %v", n)
	}
	refused := connected()
	refused.RenewalRefused, refused.UserDevice = "idle", true
	if n := step(Snapshot{Status: refused}, Prefs{Notify: map[string]bool{"renewal": false}}, 5*lostGrace); len(n) != 0 {
		t.Errorf("a switched-off notification: %v", n)
	}
	admin := Snapshot{Status: connected(), Admin: true, Waiting: 1, Pending: 2}
	n := step(admin, Prefs{}, 6*lostGrace)
	if len(n) != 1 || n[0].Key != "proposals" || n[0].Body != "1 proposal waits for you; 2 devices wait for an approval" {
		t.Errorf("the admin work: %v", n)
	}
	// The default of the relay is off.
	relayed := connected()
	relayed.Tunnels = append(relayed.Tunnels, &localv1.LocalTunnel{Name: "nas", Path: "relay"})
	if n := step(Snapshot{Status: relayed}, Prefs{}, 7*lostGrace); len(n) != 0 {
		t.Errorf("the relay is off by default: %v", n)
	}
}

// TestPrefs: the defaults, a saved switch, mode 0600, and unknown keys are dropped.
func TestPrefs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "magrathea", "tray.json")
	p, err := LoadPrefs(path)
	if err != nil || !p.On("connection") || p.On("relay") {
		t.Fatalf("the defaults: %v %v", p, err)
	}
	if err := SavePrefs(path, Prefs{Notify: map[string]bool{"connection": false, "nosuch": true}}); err != nil {
		t.Fatal(err)
	}
	p, err = LoadPrefs(path)
	if err != nil || p.On("connection") || p.Notify["nosuch"] {
		t.Errorf("saved: %v %v", p, err)
	}
}

// TestDocumentsEvent (release 0.35, plan 47 §4.3): a document that waits is an item with the warning sign (a
// deadline) and a notification once a day; the click opens the page "Documents"; no title of the document (the lock
// screen shows the notification).
func TestDocumentsEvent(t *testing.T) {
	var tr Tracker
	now := time.Now()
	st := connected()
	st.DocumentsWaiting, st.DocumentsDeadlineMs = 1, now.Add(48*time.Hour).UnixMilli()
	v, n := tr.Step(Snapshot{Status: st}, Prefs{}, now)
	if len(v.Attention) != 1 || v.Attention[0].Page != "documents" || !strings.Contains(v.Attention[0].Text, "1 document to accept") {
		t.Fatalf("the view: %+v", v)
	}
	if len(n) != 1 || n[0].Key != "documents" {
		t.Fatalf("the notification: %v", n)
	}
	if _, n := tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(time.Hour)); len(n) != 0 {
		t.Errorf("again within a day: %v", n)
	}
	if _, n := tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(25*time.Hour)); len(n) != 1 {
		t.Errorf("not again after a day: %v", n)
	}
	st.DocumentsWaiting, st.DocumentsDeadlineMs = 0, 0
	if v, _ := tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(26*time.Hour)); len(v.Attention) != 0 {
		t.Errorf("after the acceptance: %+v", v.Attention)
	}
}

// TestDebugEvent (release 0.40, plan 47 §6.1): a session of an admin under the debug grant is a warning with a
// notification without the name of the admin, and the menu has "End the debug session now".
func TestDebugEvent(t *testing.T) {
	var tr Tracker
	now := time.Now()
	st := connected()
	st.DebugAdminUntilMs = now.Add(time.Hour).UnixMilli()
	v, n := tr.Step(Snapshot{Status: st}, Prefs{}, now)
	if len(v.Attention) != 1 || v.Attention[0].Key != "debug" || !strings.Contains(v.Attention[0].Text, "An admin started a debug session") {
		t.Fatalf("the view: %+v", v)
	}
	if len(n) != 1 || n[0].Key != "debug" {
		t.Fatalf("the notification: %v", n)
	}
	if !v.DebugAdmin {
		t.Fatal("no debug session in the view")
	}
	if item, ok := Menu(v, false).Find(43); !ok || item.Action != (Action{"end-debug", ""}) {
		t.Errorf("the menu: %+v", item)
	}
	st.DebugAdminUntilMs = 0
	v, _ = tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(time.Minute))
	if d, ok := Menu(v, false).Find(43); !ok || d.Enabled || d.Label != "No debug session" || len(v.Attention) != 0 {
		t.Errorf("after the end: %+v", v)
	}
}

// TestDebugEventNoUserEnd (plan 65 §5, question 562): a session of an admin without an end under a grant without the
// end by the user: the text says so, the menu has no "End now", a new notification comes each day, and the end of the
// grant gives a notice 14 days before it.
func TestDebugEventNoUserEnd(t *testing.T) {
	var tr Tracker
	now := time.Now()
	st := connected()
	st.DebugAdminUntilMs, st.DebugAdminNoUserEnd, st.DebugAdminStartMs = math.MaxInt64, true, now.UnixMilli()
	v, n := tr.Step(Snapshot{Status: st}, Prefs{}, now)
	if len(v.Attention) != 1 || !strings.Contains(v.Attention[0].Text, "without an end") ||
		!strings.Contains(v.Attention[0].Text, "Only the withdrawal of the debug grant ends it") {
		t.Fatalf("the view: %+v", v)
	}
	if len(n) != 1 || n[0].Key != "debug" {
		t.Fatalf("the notification: %v", n)
	}
	if item, ok := Menu(v, false).Find(43); !ok || item.Enabled || item.Action == (Action{"end-debug", ""}) {
		t.Errorf("the menu: %+v", item)
	}
	if _, n = tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(time.Hour)); len(n) != 0 {
		t.Fatalf("a notification after an hour: %v", n)
	}
	if _, n = tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(25*time.Hour)); len(n) != 1 || n[0].Key != "debug" {
		t.Fatalf("no notification on the next day: %v", n)
	}
	st = connected()
	st.DebugGrantEndMs = now.Add(10 * 24 * time.Hour).UnixMilli()
	v, _ = tr.Step(Snapshot{Status: st}, Prefs{}, now)
	if len(v.Info) != 1 || v.Info[0].Key != "debug-grant" || !strings.Contains(v.Info[0].Text, "The debug grant of this device ends") {
		t.Fatalf("the end of the grant: %+v", v)
	}
}

// TestEventLabels: the labels of the page "Desktop" have no release numbers (no history in a user text), and the menu
// item that opens the page has the name "Desktop settings…" (the page has the notifications and the network menu).
func TestEventLabels(t *testing.T) {
	for _, e := range Events {
		if strings.Contains(e.Label, "release") {
			t.Errorf("the label of %s: %q", e.Key, e.Label)
		}
	}
	// TRAY-09 (plan 67 B17): one term for one event (the label and the title of the notification), and the label says
	// only what the tray reports.
	for _, e := range Events {
		switch e.Key {
		case "reports":
			if !strings.Contains(e.Label, "identified values") || !strings.Contains(notifyTitle(e.Key), "identified values") {
				t.Errorf("reports: the label %q and the title %q", e.Label, notifyTitle(e.Key))
			}
		case "exit":
			if strings.Contains(e.Label, "changed") || !strings.Contains(e.Label, "not reachable") {
				t.Errorf("exit: the label %q (the tray reports only an exit node that is not reachable)", e.Label)
			}
		}
	}
	if d, ok := Menu(View{Title: "Connected"}, false).Find(22); !ok || d.Label != "Desktop settings…" ||
		d.Action != (Action{"open", "desktop"}) {
		t.Errorf("the item of the page Desktop: %+v", d)
	}
}

// shown are the notifications to show (not the ones to close).
func shown(ns []Notification) (out []Notification) {
	for _, n := range ns {
		if !n.Close {
			out = append(out, n)
		}
	}
	return out
}

// TestNotificationTexts (U05): each event has a title of its own; the agent that does not answer gives a fixed text
// with the next step, not the error of the socket (it goes to the log).
func TestNotificationTexts(t *testing.T) {
	var tr Tracker
	now := time.Now()
	s := Snapshot{StatusErr: "dial unix /run/magrathea-agent/agent.sock: connect: connection refused"}
	tr.Step(s, Prefs{}, now)
	v, ns := tr.Step(s, Prefs{}, now.Add(2*lostGrace))
	if len(ns) != 1 || ns[0].Title != "Magrathea: connection lost" || strings.Contains(ns[0].Body, "dial unix") ||
		!strings.Contains(ns[0].Body, hint.StartAgent) || strings.Contains(v.Attention[0].Text, "dial") {
		t.Errorf("the agent does not answer: %+v", ns)
	}
	st := connected()
	st.RenewalRefused, st.UserDevice = "idle", true
	st.Updates = []*localv1.LocalUpdate{{}}
	_, ns = tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(3*lostGrace))
	titles := map[string]string{}
	for _, n := range shown(ns) {
		titles[n.Key] = n.Title
	}
	if titles["renewal"] != "Magrathea: log in on this device" || titles["update"] != "Magrathea: update necessary" {
		t.Errorf("the titles: %v", titles)
	}
	for _, e := range Events {
		if title := notifyTitle(e.Key); title == "Magrathea" || !strings.HasPrefix(title, "Magrathea: ") {
			t.Errorf("the title of %s: %q", e.Key, title)
		}
	}
}

// TestNotificationReplace (U10): a condition that ends closes its notification; "connected again" replaces "connection
// lost" (the same key, no close); a lost connection and refused certificates have the urgency critical, the others
// normal.
func TestNotificationReplace(t *testing.T) {
	var tr Tracker
	now := time.Now()
	down := Snapshot{Status: &localv1.GetStatusResponse{}}
	tr.Step(down, Prefs{}, now)
	_, ns := tr.Step(down, Prefs{}, now.Add(2*lostGrace))
	if len(ns) != 1 || ns[0].Urgency != 2 {
		t.Fatalf("lost: %+v", ns)
	}
	_, ns = tr.Step(Snapshot{Status: connected()}, Prefs{}, now.Add(3*lostGrace))
	if len(ns) != 1 || ns[0].Key != "connection" || ns[0].Close || ns[0].Urgency != 1 {
		t.Errorf("back: %+v", ns)
	}
	st := connected()
	st.RenewalRefused, st.UserDevice = "idle", true
	st.ConfigFailed = true
	_, ns = tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(4*lostGrace))
	urgency := map[string]byte{}
	for _, n := range ns {
		urgency[n.Key] = n.Urgency
	}
	if urgency["renewal"] != 2 || urgency["config"] != 1 {
		t.Errorf("the urgency: %v", urgency)
	}
	st.ConfigFailed = false
	_, ns = tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(5*lostGrace))
	if len(ns) != 1 || ns[0].Key != "config" || !ns[0].Close {
		t.Errorf("the end of the condition config: %+v", ns)
	}
	_, ns = tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(6*lostGrace))
	if len(ns) != 0 {
		t.Errorf("no change: %+v", ns)
	}
}

// TestReportReadsEvent (plan 65 §4): a read of the identified values of this device gives a notification without the
// name of the reader; the same reads give no new one; a new reader gives one; the end of the 24 hours closes it.
func TestReportReadsEvent(t *testing.T) {
	var tr Tracker
	now := time.Now()
	st := connected()
	st.ReportReads = []*localv1.LocalReportRead{{TimeMs: now.Add(-time.Minute).UnixMilli(), Classes: []string{"health"}}}
	v, n := tr.Step(Snapshot{Status: st}, Prefs{}, now)
	if len(v.Info) != 1 || v.Info[0].Key != "reports" || v.Info[0].Page != "reports" ||
		!strings.HasPrefix(v.Info[0].Text, "A person read the identified values of this device") ||
		!strings.HasSuffix(v.Info[0].Text, ": health") {
		t.Fatalf("the view: %+v", v)
	}
	if len(n) != 1 || n[0].Key != "reports" || n[0].Title != "Magrathea: a person read the identified values" {
		t.Fatalf("the notification: %v", n)
	}
	if _, n = tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(time.Minute)); len(n) != 0 {
		t.Fatalf("the same reads again: %v", n)
	}
	// S-499 (SR-2026-12-23): a later read of the same reader (a new time) gives no new notification.
	st.ReportReads[0].TimeMs = now.Add(30 * time.Second).UnixMilli()
	if _, n = tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(time.Minute+30*time.Second)); len(n) != 0 {
		t.Fatalf("a later read of the same reader: %v", n)
	}
	st.ReportReads = append(st.ReportReads, &localv1.LocalReportRead{TimeMs: now.UnixMilli(),
		Classes: []string{"peer-kinds"}})
	if _, n = tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(2*time.Minute)); len(n) != 1 ||
		!strings.HasPrefix(n[0].Body, "2 persons read") || !strings.HasSuffix(n[0].Body, "health, peer-kinds") {
		t.Fatalf("a new reader: %v", n)
	}
	if _, n = tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(25*time.Hour)); len(n) != 1 || !n[0].Close {
		t.Fatalf("after 24 hours: %v", n)
	}
	st.ReportReads = st.ReportReads[:1]
	if _, n = tr.Step(Snapshot{Status: st}, Prefs{Notify: map[string]bool{"reports": false}}, now); len(n) != 0 {
		t.Errorf("the event is off: %v", n)
	}
}

// TestKeepSessionEnd (TRAY-08): the server node ignores an expired session, so the next admin poll gives no end. The
// tray keeps the last known end until a new login (a new end) or a logout (no end before the old end).
func TestKeepSessionEnd(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Minute).UnixMilli(), now.Add(10*time.Minute).UnixMilli()
	for _, c := range []struct {
		name       string
		prev, next int64
		want       int64
	}{
		{"no session", 0, 0, 0},
		{"a new session", 0, future, future},
		{"the session ended: the server node has none", past, 0, past},
		{"a new login after the end", past, future, future},
		{"a logout before the end", future, 0, 0},
	} {
		if got := keepSessionEnd(c.prev, c.next, now); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	// The condition stays after the end.
	s := Snapshot{Status: connected(), SessionMs: keepSessionEnd(past, 0, now)}
	found := false
	for _, c := range conditions(s, now) {
		found = found || c.Key == "session" && strings.Contains(c.Text, "ended")
	}
	if !found {
		t.Error("no condition \"The session ended\"")
	}
}

// TestNetworkAccess (plan 68 §5, USE-07): a short limit shows the end of the network access in the first line; one
// notification at the start of the warning and one at the end; at the end one condition (not connection, bootstrap
// and renewal); the menu marks "Log in".
func TestNetworkAccess(t *testing.T) {
	var tr Tracker
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.Local)
	due := now.Add(8 * time.Hour)
	st := func(at time.Time, ended bool) Snapshot {
		s := connected()
		s.NetworkName, s.UserDevice, s.OwnerLogin, s.ConfirmLimitMs = "home", true, "alice", 8*3600_000
		s.ConfirmDueMs = due.UnixMilli()
		if ended { // the operational certificate ended with the network access: only the bootstrap certificate
			s.Certificates = []*localv1.LocalCertificate{{Kind: "bootstrap", InUse: true}}
			s.Tunnels[0].Path = "none"
			s.RenewalRefused, s.RefusedReason, s.RefusedMs = "confirmation due: log in", "confirmation-due", at.UnixMilli()
		}
		return Snapshot{Status: s, User: "alice"}
	}
	v, n := tr.Step(st(now, false), Prefs{}, now)
	if v.Title != "Connected to home · network access until 17:00" || len(shown(n)) != 0 || v.LoginNeeded {
		t.Fatalf("information: %q %v %v", v.Title, shown(n), v.LoginNeeded)
	}
	warn := due.Add(-time.Hour)
	v, n = tr.Step(st(warn, false), Prefs{}, warn)
	if n = shown(n); len(n) != 1 || n[0].Key != "network-access" || n[0].Body != "Network access until 17:00. Log in to "+
		"continue." || n[0].Page != "login" || !v.LoginNeeded {
		t.Fatalf("warning: %v %v", n, v.LoginNeeded)
	}
	if _, n = tr.Step(st(warn.Add(time.Minute), false), Prefs{}, warn.Add(time.Minute)); len(shown(n)) != 0 {
		t.Fatalf("the warning again: %v", shown(n))
	}
	end := due.Add(time.Minute)
	_, n = tr.Step(st(end, true), Prefs{}, end)
	if n = shown(n); len(n) != 1 || n[0].Key != "network-access" || n[0].Urgency != 2 ||
		!strings.HasPrefix(n[0].Body, "Network access ended") {
		t.Fatalf("the end: %v", n)
	}
	v, n = tr.Step(st(end, true), Prefs{}, end.Add(2*lostGrace)) // after the grace of the connection: no other one
	if len(shown(n)) != 0 {
		t.Fatalf("after the end: %v", shown(n))
	}
	if len(v.Attention) != 1 || v.Title != "Network access ended – 1 item needs attention" || !v.LoginNeeded {
		t.Fatalf("the end: %q %v", v.Title, v.Attention)
	}
	if l, _ := Menu(v, false).Find(41); l.Label != attentionMark+"Log in" {
		t.Errorf("the menu: %q", l.Label)
	}
}

// TestPrefsOldConfirm: the event confirm became network-access (plan 68); a saved switch of confirm still applies.
func TestPrefsOldConfirm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tray.json")
	if err := os.WriteFile(path, []byte(`{"notify":{"confirm":false}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadPrefs(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.On("network-access") {
		t.Error("the old switch confirm=false is lost")
	}
	if err := os.WriteFile(path, []byte(`{"notify":{"confirm":false,"network-access":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, _ = LoadPrefs(path); !p.On("network-access") {
		t.Error("the new switch must win over the old one")
	}
}

// TestRestrictedEvent (plan 79 §4.10): a cause of a gatekeeper is an item with the warning sign and a notification with
// only the name of the gatekeeper (not its text: the lock screen); a new cause gives a new notification; a notice of
// the mode required is an item too; an exempt cause and the consent cause (the documents) are not.
func TestRestrictedEvent(t *testing.T) {
	var tr Tracker
	now := time.Now()
	st := connected()
	st.Restrictions = []*apiv1.Restriction{{Cause: "consent", SinceMs: 1},
		{Cause: "gatekeeper", Gatekeeper: "wonko", SinceMs: 1, Text: "SECRET-LOOKING TEXT", Help: "call 1234"}}
	v, n := tr.Step(Snapshot{Status: st}, Prefs{}, now)
	if len(v.Attention) != 1 || v.Attention[0].Key != "restricted" || v.Attention[0].Page != "device" ||
		!strings.Contains(v.Attention[0].Text, "restricted by wonko") {
		t.Fatalf("the view: %+v", v.Attention)
	}
	if len(n) != 1 || n[0].Key != "restricted" || strings.Contains(n[0].Body, "SECRET") || strings.Contains(n[0].Body, "1234") {
		t.Fatalf("the notification: %+v", n)
	}
	st.Restrictions = append(st.Restrictions, &apiv1.Restriction{Cause: "missing", Gatekeeper: "zaphod"})
	if _, n := tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(time.Minute)); len(n) != 1 ||
		!strings.Contains(n[0].Body, "wonko, zaphod") {
		t.Errorf("a new cause: %+v", n)
	}
	st.Restrictions = []*apiv1.Restriction{{Cause: "gatekeeper", Gatekeeper: "wonko", Exempt: true},
		{Cause: "notice", Gatekeeper: "zaphod", DeadlineMs: now.Add(48 * time.Hour).UnixMilli()}}
	if v, _ := tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(2*time.Minute)); len(v.Attention) != 1 ||
		!strings.HasPrefix(v.Attention[0].Text, "zaphod needs a new report") {
		t.Errorf("a notice and an exempt cause: %+v", v.Attention)
	}
	st.Restrictions = []*apiv1.Restriction{{Cause: "consent", SinceMs: 1}}
	if v, _ := tr.Step(Snapshot{Status: st}, Prefs{}, now.Add(3*time.Minute)); len(v.Attention) != 0 {
		t.Errorf("only the consent cause: %+v", v.Attention)
	}
}
