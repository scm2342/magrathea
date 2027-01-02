// Package tray is the desktop app for Linux (release 0.29, plan 37, ADR-0061): a tray icon, its menu and the
// notifications through D-Bus, and the local web GUI as its window. This file is the part without D-Bus: the state
// of the icon in words, and the events with their rules against repeated notifications.
package tray

import (
	"fmt"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/hint"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// Event is a kind of event of plan 37 §3.3 (question 254): its key in the preferences, its text for the page
// "Desktop", and whether a notification is on by default.
type Event struct {
	Key, Label string
	Default    bool
}

// Events are the events in the order of the page "Desktop".
var Events = []Event{
	{"connection", "The connection is lost, or it is back", true},
	{"bootstrap", "Only the bootstrap certificate is in use", true},
	{"renewal", "The server nodes refuse new certificates (log in on this device)", true},
	{"network-access", "The network access ends soon, or it ended (log in on this device)", true},
	{"documents", "A document waits for your acceptance", true},
	{"restricted", "A gatekeeper restricted this device, or needs a new report of it", true},
	{"debug", "An admin started a debug session on this device", true},
	{"debug-grant", "The debug grant of this device ends in 14 days or less", true},
	{"reports", "A person read the identified values of this device", true},
	{"update", "An update of Magrathea is necessary", true},
	{"config", "A new configuration was rolled back", true},
	{"manifest", "The list of the server nodes is old (more than 7 days)", true},
	{"exit", "The selected exit node is not reachable", true},
	{"relay", "A tunnel goes through a relay", false},
	{"proposals", "Proposals or new devices wait for you (admins)", true},
	{"session", "The session ends soon, or it ended", false},
}

// lostGrace: the connection is lost only after this time, so that a short change of the network gives no
// notification.
const lostGrace = 60 * time.Second

// manifestOld is the age of the confirmation of the manifest that needs attention (ADR-0043).
const manifestOld = 7 * 24 * time.Hour

// sessionSoon: the session ends soon in this time.
const sessionSoon = 30 * time.Minute

// Snapshot is the input of one step: the status of the device, and the admin data (with a session).
type Snapshot struct {
	Status    *localv1.GetStatusResponse // nil: the agent socket does not answer
	StatusErr string                     // why the agent socket does not answer
	Refused   bool                       // the agent refused this user (polkit, ADR-0069; plan 42 step e)
	Admin     bool                       // the session can read the admin data
	Waiting   int                        // the proposals that wait for this user
	Pending   int                        // the devices that wait for an approval
	SessionMs int64                      // the end of the session; 0: no session
	Network   string                     // the name of the network from the server nodes (the status has it first)
	User      string                     // the user of the tray as the agent sees it ("": not known)
}

// Condition is an active item of an event: its text, whether it needs attention (the warning sign), and the page
// of the web GUI for it.
type Condition struct {
	Key, Text, Page string
	Attention       bool
}

// Connected reports whether the device is connected: Nebula runs, the operational certificate is in use, and a
// tunnel to at least one server node exists.
func Connected(st *localv1.GetStatusResponse) bool {
	if st == nil || !st.GetNebulaRunning() {
		return false
	}
	op := false
	for _, c := range st.GetCertificates() {
		if c.GetKind() == "operational" && c.GetInUse() {
			op = true
		}
	}
	if !op {
		return false
	}
	for _, t := range st.GetTunnels() {
		if t.GetServerNode() && t.GetPath() != "none" {
			return true
		}
	}
	return false
}

// accessOf is the network access of the device of the snapshot in the local time (plan 68 §4.5).
func accessOf(s Snapshot, now time.Time) devclient.Access {
	return devclient.AccessOf(s.Status, now.Local(), s.User)
}

// conditions are the active items of a snapshot (without the time rules of the connection).
func conditions(s Snapshot, now time.Time) []Condition {
	var out []Condition
	st := s.Status
	if st == nil {
		// U05: a fixed text with the next step; the error of the socket goes to the log (Run).
		return []Condition{{"connection", "Not connected: the Magrathea agent does not answer. Start it (" +
			hint.StartAgent + ")", "device", true}}
	}
	if st.GetDisconnectedMs() > 0 {
		// ADR-0066: the user disconnected the device: no "connection lost" (the title and the menu say it).
	} else if !Connected(st) {
		why := "no tunnel to a server node"
		if !st.GetNebulaRunning() {
			why = "Nebula does not run"
		}
		out = append(out, Condition{"connection", "Not connected: " + why, "device", true})
	}
	for _, c := range st.GetCertificates() {
		if c.GetKind() == "bootstrap" && c.GetInUse() {
			out = append(out, Condition{"bootstrap", "Only the bootstrap certificate is in use: the device reaches only the " +
				"server nodes", "device", true})
		}
	}
	// Plan 68 §4.5, §5 (USE-07): the network access in the warning or ended is one condition network-access; at the
	// end it replaces the conditions connection, bootstrap and renewal. The idle limit stays the condition renewal.
	idle := st.GetRefusedReason() == "idle" || st.GetRefusedReason() == "" && st.GetRenewalRefused() != ""
	if a := accessOf(s, now); !idle && (a.State == devclient.AccessWarning || a.State == devclient.AccessEnded) {
		page := "login"
		if !a.Login {
			page = "device"
		}
		c := Condition{"network-access", a.Text, page, true}
		if a.State == devclient.AccessEnded {
			kept := out[:0]
			for _, o := range out {
				if o.Key != "connection" && o.Key != "bootstrap" {
					kept = append(kept, o)
				}
			}
			out = kept
		}
		out = append(out, c)
	} else if r := st.GetRenewalRefused(); r != "" {
		text := "Log in on this device: the server nodes refuse new certificates"
		if !st.GetUserDevice() {
			text = "An admin must confirm this device: the server nodes refuse new certificates"
		}
		out = append(out, Condition{"renewal", text, "account", true})
	}
	if len(st.GetUpdates()) > 0 || st.GetUpdateRefused() != "" {
		out = append(out, Condition{"update", "Install the new release of Magrathea", "device", true})
	}
	if st.GetConfigFailed() {
		out = append(out, Condition{"config", "A new configuration was rolled back; the device uses the last good one",
			"device", true})
	}
	// Release 0.35 (plan 47 §4.3): the documents that wait; only the number and the deadline (the lock screen).
	if lines := devclient.DocumentNotices(st, now); len(lines) > 0 {
		out = append(out, Condition{"documents", strings.TrimSuffix(lines[0], " (magrathea consent list)"), "documents",
			st.GetDocumentsDeadlineMs() > 0})
	}
	// Plan 79 §4.10: a cause of a gatekeeper, or a notice of the mode required. Only the names of the gatekeepers, not
	// their texts (the lock screen); the page of the device has the texts and the help. A new cause changes the text:
	// a new notification.
	if by := devclient.RestrictedBy(st.GetRestrictions()); len(by) > 0 {
		out = append(out, Condition{"restricted", "This device is restricted by " + strings.Join(by, ", ") +
			": open the page of the device for the reason", "device", true})
	} else if n := notices(st.GetRestrictions()); len(n) > 0 {
		out = append(out, Condition{"restricted", strings.Join(n, ", ") + " needs a new report of this device: open the " +
			"page of the device for the deadline", "device", true})
	}
	// Release 0.40 (plan 47 §6.1): a session of an admin under the debug grant; no name of the admin (the lock screen).
	// Plan 65 §5, §6: a session without an end, the end only by the withdrawal, and the end of the grant.
	for _, l := range devclient.DebugNotices(st, now) {
		key := "debug"
		if strings.HasPrefix(l, "the debug grant of this device ends") {
			key = "debug-grant"
			l = strings.TrimSuffix(l, " (magrathea debug grant)")
		}
		if t, ok := strings.CutSuffix(l, devclient.EndByWithdrawal); ok {
			l = t + ". Only the withdrawal of the debug grant ends it"
		}
		l = strings.TrimSuffix(l, devclient.EndByDebugOff)
		out = append(out, Condition{key, strings.ToUpper(l[:1]) + l[1:], "device", key == "debug"})
	}
	// Plan 65 §4: the reads of the last 24 hours, without the names of the readers (the lock screen). A new reader
	// changes the text: a new notification (one for each reader and day).
	for _, l := range devclient.ReportReadNotices(st, now) {
		l = strings.TrimSuffix(l, devclient.ReportReadsHint)
		out = append(out, Condition{"reports", strings.ToUpper(l[:1]) + l[1:], "reports", false})
	}
	// Plan 61 §8: "this device offers N services" (a line, not a warning).
	if lines := devclient.ServiceNotices(st); len(lines) > 0 {
		t := strings.TrimSuffix(lines[0], " (magrathea services list)")
		out = append(out, Condition{"services", strings.ToUpper(t[:1]) + t[1:], "device", false})
	}
	if ms := st.GetManifestConfirmedMs(); ms > 0 && now.Sub(time.UnixMilli(ms)) > manifestOld {
		out = append(out, Condition{"manifest", "The list of the server nodes is old: tell your admin", "device", true})
	}
	if e := st.GetExit(); e.GetActive() == "" && e.GetSelection() != "" && e.GetSelection() != "off" {
		out = append(out, Condition{"exit", "The exit node " + e.GetSelection() + " is not reachable", "device", true})
	} else if e.GetFallBack() { // plan 72
		out = append(out, Condition{"exit", "The exit node " + e.GetActive() + " is " + gateway.FallBackText, "device", true})
	}
	relayed := 0 // the number, not the names: a notification has no names of other users (the lock screen)
	for _, t := range st.GetTunnels() {
		if t.GetPath() == "relay" {
			relayed++
		}
	}
	if relayed > 0 {
		out = append(out, Condition{"relay", plural(relayed, "tunnel goes", "tunnels go") + " through a relay", "device", false})
	}
	if s.Admin && (s.Waiting > 0 || s.Pending > 0) {
		var parts []string
		if s.Waiting > 0 {
			parts = append(parts, plural(s.Waiting, "proposal waits", "proposals wait")+" for you")
		}
		if s.Pending > 0 {
			parts = append(parts, plural(s.Pending, "device waits", "devices wait")+" for an approval")
		}
		out = append(out, Condition{"proposals", strings.Join(parts, "; "), "changes", false})
	}
	if s.SessionMs > 0 && time.UnixMilli(s.SessionMs).Sub(now) < sessionSoon {
		text := "The session ends at " + time.UnixMilli(s.SessionMs).Local().Format("15:04")
		if now.UnixMilli() >= s.SessionMs {
			text = "The session ended: log in again for the admin functions"
		}
		out = append(out, Condition{"session", text, "login", false})
	}
	return out
}

// keepSessionEnd gives the end of the session for the next snapshot (TRAY-08). The server node ignores an expired
// session, so after the end the admin poll gives 0. The tray keeps the last end that is in the past, so that "The
// session ended" stays until a new login (a new end). A 0 before the old end is a logout: no end.
func keepSessionEnd(prev, next int64, now time.Time) int64 {
	if next == 0 && prev > 0 && now.UnixMilli() >= prev {
		return prev
	}
	return next
}

// notices are the names of the gatekeepers with a notice of the mode required (plan 79 §4.6).
func notices(list []*apiv1.Restriction) []string {
	var out []string
	for _, r := range list {
		if r.GetCause() == "notice" {
			out = append(out, textsafe.Clean(r.GetGatekeeper()))
		}
	}
	return out
}

func plural(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

// Notification is a notification of the desktop: no secrets and no names of other users (the lock screen can show
// it); a click opens the page. The next notification of the same key replaces it (U10).
type Notification struct {
	Key, Title, Body, Page string
	Urgency                byte // 0 low, 1 normal, 2 critical (the hint of org.freedesktop.Notifications)
	Close                  bool // the condition of the key ended: close its notification (no text)
}

// titles are the titles of the notifications of the conditions (U05): the title says the event.
var titles = map[string]string{
	"connection":     "Magrathea: connection lost",
	"bootstrap":      "Magrathea: only the bootstrap certificate",
	"renewal":        "Magrathea: log in on this device",
	"network-access": "Magrathea: network access",
	"documents":      "Magrathea: a document waits",
	"restricted":     "Magrathea: this device is restricted",
	"debug":          "Magrathea: debug session of an admin",
	"debug-grant":    "Magrathea: the debug grant ends soon",
	"reports":        "Magrathea: a person read the identified values",
	"update":         "Magrathea: update necessary",
	"config":         "Magrathea: configuration rolled back",
	"manifest":       "Magrathea: old list of server nodes",
	"exit":           "Magrathea: exit node not reachable",
	"relay":          "Magrathea: a tunnel through a relay",
	"proposals":      "Magrathea: approvals wait for you",
	"session":        "Magrathea: the session ends",
}

func notifyTitle(key string) string {
	if t, ok := titles[key]; ok {
		return t
	}
	return "Magrathea"
}

// urgency of a condition (U10): critical for a lost connection and for refused certificates.
func urgency(key string) byte {
	if key == "connection" || key == "renewal" {
		return 2
	}
	return 1
}

// conditionUrgency is the urgency of a condition: critical also for the end of the network access (plan 68 §5).
func conditionUrgency(c Condition) byte {
	if c.Key == "network-access" && strings.HasPrefix(c.Text, "Network access ended") {
		return 2
	}
	return urgency(c.Key)
}

// View is the state for the icon, the tooltip and the menu.
type View struct {
	NotJoined bool // plan 40 step e: the device did not join a network: the menu offers the join
	Refused   bool // plan 42 step e: the agent refused this user (polkit): the menu has only the reason
	NoAgent   bool // TRAY-02: the agent does not answer: the items that need it are disabled
	Connected bool
	// Release 0.33 (ADR-0066): the user disconnected the device; SwitchPermitted: the menu offers the switch.
	UserDisconnected bool
	SwitchPermitted  bool
	Attention        []Condition // the items with the warning sign
	Info             []Condition // the other items (a line in the menu)
	Title            string      // the state in words: the tooltip and the first line of the menu
	ExitActive       string
	ExitNodes        []string
	ExitChoice       string // the selection of the user ("" default, off, a name)
	ExitMode         string // the exit mode of the network: with "required" the menu has no "No exit node"
	DebugAdmin       bool   // release 0.40: a session of an admin under the debug grant: the menu has "End now"
	DebugNoUserEnd   bool   // plan 65 §5: only the withdrawal of the grant ends it: no "End now"
	ServicesActive   bool   // plan 61 §8: this device published an active service: "Stop all services" is enabled
	LoginNeeded      bool   // plan 68 §4.8: the network access is in the warning or ended: "Log in" has the mark
	// Busy are the actions that run (TRAY-01): the busy key (switch, exit, reconnect, end-debug, stop-services, open)
	// and the kind of the action. Their items show a busy text and are disabled.
	Busy map[string]string
}

// IconName is the name of the icon files: connected or disconnected, with -warn when something needs attention.
func (v View) IconName() string {
	n := "disconnected"
	if v.Connected {
		n = "connected"
	}
	if len(v.Attention) > 0 {
		n += "-warn"
	}
	return n
}

// Tracker remembers the conditions between the steps: it gives each notification once, until the condition ends,
// and the confirmation again each day.
type Tracker struct {
	active    map[string]Condition
	notified  map[string]time.Time
	lostSince time.Time
}

// Step computes the view and the new notifications. prefs selects the notifications (the view has all items).
func (t *Tracker) Step(s Snapshot, prefs Prefs, now time.Time) (View, []Notification) {
	if t.active == nil {
		t.active, t.notified = map[string]Condition{}, map[string]time.Time{}
	}
	if s.Status.GetNotJoined() {
		return View{NotJoined: true, Title: "Not joined to a network"}, nil
	}
	if s.Status == nil && s.Refused {
		// Plan 42 step e: the package starts the tray for each desktop user; a user without the right is not an
		// error of the device: no warning sign and no notification.
		var out []Notification
		for key := range t.active {
			out = append(out, Notification{Key: key, Close: true})
		}
		t.active, t.notified, t.lostSince = map[string]Condition{}, map[string]time.Time{}, time.Time{}
		return View{Refused: true, Title: "This user can not use Magrathea on this computer: " + hint.RefusedNext}, out
	}
	conds := conditions(s, now)
	v := View{Connected: Connected(s.Status), UserDisconnected: s.Status.GetDisconnectedMs() > 0, NoAgent: s.Status == nil}
	// Connect is always offered after a disconnect; disconnect only when the network permits it.
	v.SwitchPermitted = v.UserDisconnected || s.Status.GetDisconnectPermitted()
	if e := s.Status.GetExit(); e != nil {
		v.ExitActive, v.ExitNodes, v.ExitChoice, v.ExitMode = e.GetActive(), e.GetExitNodes(), e.GetSelection(), e.GetMode()
	}
	v.DebugAdmin = s.Status.GetDebugAdminUntilMs() > now.UnixMilli()
	v.DebugNoUserEnd = v.DebugAdmin && s.Status.GetDebugAdminNoUserEnd()
	v.ServicesActive = s.Status.GetServicesPublished() > 0
	cur := map[string]Condition{}
	for _, c := range conds {
		cur[c.Key] = c
		if c.Attention {
			v.Attention = append(v.Attention, c)
		} else {
			v.Info = append(v.Info, c)
		}
	}
	network := s.Status.GetNetworkName() // TRAY-10: the agent knows it; the server nodes can be away
	if network == "" {
		network = s.Network
	}
	switch {
	case v.UserDisconnected:
		v.Title = "Disconnected (by you)"
		if by := s.Status.GetDisconnectedBy(); by != "" && by != s.User && s.User != "" { // TRAY-04 (plan 67 B10)
			v.Title = "Disconnected (by " + by + ")"
		}
	case v.Connected && network != "":
		v.Title = "Connected to " + network
	case v.Connected:
		v.Title = "Connected"
	default:
		v.Title = "Not connected"
	}
	a := accessOf(s, now)
	v.LoginNeeded = a.Login && s.Status != nil
	switch { // plan 68 §5: the state of the network access in the first line of the menu
	case a.State == devclient.AccessEnded && a.Short && !v.UserDisconnected:
		v.Title = "Network access ended"
	case a.Short && (a.State == devclient.AccessInfo || a.State == devclient.AccessWarning):
		v.Title += " · network access until " + devclient.AccessTime(a.DueMs, now.Local())
	}
	if v.ExitActive != "" {
		v.Title += ", exit node " + v.ExitActive
	}
	// U03 (question 427): the state stays; the menu lines under the title and the tooltip say what needs attention.
	if n := len(v.Attention); n > 0 {
		v.Title += " – " + plural(n, "item needs", "items need") + " attention"
	}
	// The connection: lost only after lostGrace; "connected again" only after a lost one was notified.
	var out []Notification
	if _, lost := cur["connection"]; lost {
		if t.lostSince.IsZero() {
			t.lostSince = now
		}
		if now.Sub(t.lostSince) < lostGrace {
			delete(cur, "connection") // not yet
		}
	} else {
		if _, was := t.active["connection"]; was && prefs.On("connection") {
			// It replaces the notification of the lost connection (the same key).
			out = append(out, Notification{Key: "connection", Title: "Magrathea: connected again",
				Body: "The connection to the network is back.", Page: "device", Urgency: 1})
			delete(t.active, "connection") // no close
		}
		t.lostSince = time.Time{}
	}
	for key, c := range cur {
		old, was := t.active[key]
		// Plan 65 §5 (question 562): a session of an admin longer than a day gives a notification each day.
		again := (key == "network-access" || key == "documents" || key == "debug" || key == "restricted") && now.Sub(t.notified[key]) >= 24*time.Hour
		if (!was || old.Text != c.Text || again) && prefs.On(key) {
			out = append(out, Notification{Key: key, Title: notifyTitle(key), Body: c.Text, Page: c.Page,
				Urgency: conditionUrgency(c)})
			t.notified[key] = now
		}
	}
	// U10: the notification of a condition that ended closes (a resolved state does not stay in the list).
	for key := range t.active {
		if _, ok := cur[key]; !ok {
			out = append(out, Notification{Key: key, Close: true})
			delete(t.notified, key)
		}
	}
	t.active = cur
	return v, out
}
