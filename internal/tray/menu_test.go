package tray

import (
	"slices"
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestMenu (release 0.29, plan 37 §3.6): the state in words first, the items that need attention with their page,
// the exit node as radio items, and only actions without a step-up (ADR-0061).
func TestMenu(t *testing.T) {
	v := View{Title: "Connected – 1 item needs attention",
		Attention:  []Condition{{"renewal", "Log in on this device", "account", true}},
		ExitNodes:  []string{"gw1"},
		ExitChoice: "gw1"}
	m := Menu(v, true)
	if m.Children[0].Label != v.Title || m.Children[0].Enabled {
		t.Errorf("the first line: %+v", m.Children[0])
	}
	if a, ok := m.Find(2); !ok || a.Action != (Action{"open", "account"}) || a.Label != "⚠ Log in on this device" {
		t.Errorf("the attention item: %+v", a)
	}
	// TRAY-13 (plan 67 B17): a line that needs attention has the mark, an info line has none.
	v.Info = []Condition{{"relay", "1 tunnel goes through a relay", "device", false}}
	if i, ok := Menu(v, true).Find(3); !ok || i.Label != "1 tunnel goes through a relay" {
		t.Errorf("the info item: %+v", i)
	}
	exit, ok := m.Find(30)
	if !ok || len(exit.Children) != 3 || *exit.Children[2].Radio != true || *exit.Children[0].Radio {
		t.Fatalf("the exit node: %+v", exit)
	}
	if exit.Children[1].Action != (Action{"exit", "off"}) {
		t.Errorf("no exit node: %+v", exit.Children[1])
	}
	kinds := map[string]bool{}
	var walk func(MenuItem)
	walk = func(i MenuItem) {
		kinds[i.Action.Kind] = true
		for _, c := range i.Children {
			walk(c)
		}
	}
	walk(m)
	for k := range kinds {
		switch k {
		case "", "open", "exit", "reconnect", "connect", "disconnect", "stop-services", "quit":
		default:
			t.Errorf("an action %q in the menu: only actions without a step-up", k)
		}
	}
	// Plan 68 §4.7 (question 604): the renewal needs a step-up: the item opens the page WireGuard with the button.
	if w, ok := m.Find(28); !ok || w.Action != (Action{"open", "wireguard"}) {
		t.Errorf("Renew all my WireGuard peers: %+v", w)
	}
	if f, ok := m.Find(25); !ok || f.Action != (Action{"open", "device/forget"}) { // release 0.33
		t.Errorf("Forget network: %+v", f)
	}
	if c, ok := Menu(View{}, false).Find(42); !ok || c.Enabled || c.Label != "Changes (log in as an admin)" {
		t.Errorf("Changes without admin rights: %+v", c)
	}
	l := toLayout(m, -1)
	if l.ID != 0 || len(l.Children) != len(m.Children) {
		t.Errorf("the layout: %d children", len(l.Children))
	}
	if p := props(MenuItem{ID: 20, Sep: true}); p["type"].Value() != "separator" {
		t.Errorf("a separator: %v", p)
	}
}

// TestPixmaps: the four icons in four sizes, ARGB32, not transparent in the middle.
func TestPixmaps(t *testing.T) {
	for _, name := range []string{"connected", "disconnected", "connected-warn", "disconnected-warn"} {
		ps, err := Pixmaps(name)
		if err != nil || len(ps) != 4 {
			t.Fatalf("%s: %v", name, err)
		}
		p := ps[3]
		if p.W != 64 || p.H != 64 || len(p.Data) != 64*64*4 {
			t.Fatalf("%s: %dx%d, %d bytes", name, p.W, p.H, len(p.Data))
		}
		mid := (32*64 + 32) * 4
		if p.Data[mid] < 150 { // the grey icons have the opacity 0.75
			t.Errorf("%s: the alpha in the middle is %d", name, p.Data[mid])
		}
	}
}

// TestMenuNotJoined (plan 40 step e): a device that did not join: the menu has only "Join a network…" and "Quit";
// a joined device has "Add a device…".
func TestMenuNotJoined(t *testing.T) {
	var tr Tracker
	v, notes := tr.Step(Snapshot{Status: &localv1.GetStatusResponse{NotJoined: true}}, Prefs{}, time.Now())
	if !v.NotJoined || len(notes) != 0 || v.Title != "Not joined to a network" {
		t.Fatalf("the view: %+v %v", v, notes)
	}
	m := Menu(v, false)
	if len(m.Children) != 3 || m.Children[1].Action != (Action{"open", "join"}) || m.Children[2].Action.Kind != "quit" {
		t.Errorf("the menu: %+v", m.Children)
	}
	if add, ok := Menu(View{Title: "Connected"}, false).Find(23); !ok || add.Action != (Action{"open", "device/add"}) { // TRAY-11: the section
		t.Errorf("Add a device: %+v", add)
	}
}

// TestMenuRefused (plan 42 step e): a user that the agent refuses: the menu has only the reason and "Quit"; the other
// items need the agent.
func TestMenuRefused(t *testing.T) {
	var tr Tracker
	v, _ := tr.Step(Snapshot{StatusErr: "agent: polkit refused", Refused: true}, Prefs{}, time.Now())
	m := Menu(v, false)
	if len(m.Children) != 2 || m.Children[0].Enabled || m.Children[1].Action.Kind != "quit" {
		t.Errorf("the menu: %+v", m.Children)
	}
}

// TestMenuSwitch (release 0.33, ADR-0066): "Disconnect" when the network permits it, "Connect" after a disconnect, and
// a disabled "Disconnect" when the device is always on (question 428); a disconnect of the user is not a lost connection.
func TestMenuSwitch(t *testing.T) {
	var tr Tracker
	now := time.Now()
	on := &localv1.GetStatusResponse{NebulaRunning: true, DisconnectPermitted: true}
	v, _ := tr.Step(Snapshot{Status: on}, Prefs{}, now)
	if d, ok := Menu(v, false).Find(24); !ok || d.Action.Kind != "disconnect" {
		t.Errorf("connected: %+v", d)
	}
	always := &localv1.GetStatusResponse{NebulaRunning: true}
	v, _ = tr.Step(Snapshot{Status: always}, Prefs{}, now)
	if d, ok := Menu(v, false).Find(24); !ok || d.Enabled || d.Label != "Disconnect (the network does not permit it)" {
		t.Errorf("always on: %+v", d)
	}
	off := &localv1.GetStatusResponse{DisconnectedMs: now.UnixMilli(), DisconnectedBy: "alice"}
	var tr2 Tracker
	_, notes := tr2.Step(Snapshot{Status: off}, Prefs{}, now)
	v, notes2 := tr2.Step(Snapshot{Status: off}, Prefs{}, now.Add(time.Hour))
	if c, ok := Menu(v, false).Find(24); !ok || c.Action.Kind != "connect" || v.Title != "Disconnected (by you)" {
		t.Errorf("disconnected: %+v %q", c, v.Title)
	}
	// TRAY-04 (plan 67 B10): "by you" only for the user of the tray; another user has the name.
	if v, _ := tr2.Step(Snapshot{Status: off, User: "alice"}, Prefs{}, now); v.Title != "Disconnected (by you)" {
		t.Errorf("the own disconnect: %q", v.Title)
	}
	if v, _ := tr2.Step(Snapshot{Status: off, User: "bob"}, Prefs{}, now); v.Title != "Disconnected (by alice)" {
		t.Errorf("the disconnect of another user: %q", v.Title)
	}
	for _, n := range append(notes, notes2...) {
		if n.Key == "connection" {
			t.Errorf("a notification of a lost connection after a disconnect of the user: %+v", n)
		}
	}
}

// TestSubmenuLayout (the owner, 2026-12-08): the submenu "Exit node" was empty in a tray host of XFCE. A host can read
// one level (GetLayout with the depth 1), then open the submenu after AboutToShow: the layout of each depth above 0
// has the whole subtree, and AboutToShow of an item with a submenu says that the host must read it again.
func TestSubmenuLayout(t *testing.T) {
	m := Menu(View{Title: "Connected", ExitNodes: []string{"exit1"}, ExitChoice: "off"}, false)
	d := &dbusMenu{menu: m}
	_, l, err := d.GetLayout(0, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range l.Children {
		c := v.Value().(layout)
		if c.ID == 30 {
			found = true
			if len(c.Children) != 3 {
				t.Errorf("the submenu Exit node at the depth 1: %d entries", len(c.Children))
			}
		}
	}
	if !found {
		t.Fatal("no item Exit node")
	}
	if _, l, _ := d.GetLayout(0, 0, nil); len(l.Children) != 0 {
		t.Errorf("the depth 0: %d children", len(l.Children))
	}
	if update, _ := d.AboutToShow(30); !update {
		t.Error("AboutToShow of the submenu: no update")
	}
	if update, _ := d.AboutToShow(40); update {
		t.Error("AboutToShow of an item without a submenu: an update")
	}
	if upd, _, _ := d.AboutToShowGroup([]int32{0, 30, 40}); len(upd) != 2 {
		t.Errorf("AboutToShowGroup: %v", upd)
	}
}

// TestFirstMenuBeforeRegister (the owner, 2026-12-08): the tray of the autostart showed no exit nodes, the same tray
// started later did. The tray registered its icon with an empty menu, before the first status; the host read that
// menu and did not take the submenu of a later update. Now the first Show sets the menu, and only then the icon
// registers: the first menu that a host reads is complete.
func TestFirstMenuBeforeRegister(t *testing.T) {
	b := &Bus{}
	if b.menu.Children != nil {
		t.Fatal("a menu before the first Show")
	}
	rev, _, first := b.setMenu(View{Title: "Connected", ExitNodes: []string{"exit1"}}, false)
	if !first || rev == 0 {
		t.Errorf("the first menu: first %v, revision %d", first, rev)
	}
	if e, ok := b.menu.Find(30); !ok || len(e.Children) != 3 {
		t.Errorf("the exit node in the first menu: %+v", e)
	}
	if rev2, _, first := b.setMenu(View{Title: "Connected"}, false); first || rev2 <= rev {
		t.Errorf("the second menu: first %v, revision %d", first, rev2)
	}
}

// TestExitItemStable (the owner, 2026-12-09: no exit nodes in the tray after a restart of the agent): on Linux the item
// "Exit node" is always in the menu, so the structure of the menu does not change when the offer arrives later; a host
// that read the menu once reads the entries again when the submenu opens (AboutToShow).
func TestExitItemStable(t *testing.T) {
	if noExitNode {
		t.Skip("macOS and Windows have no exit node")
	}
	empty := Menu(View{Title: "Connected"}, false)
	exit, ok := empty.Find(30)
	if !ok || !exit.Enabled || len(exit.Children) != 1 || exit.Children[0].Enabled ||
		exit.Children[0].Label != "No exit node is offered" {
		t.Fatalf("the exit node without an offer: %+v", exit)
	}
	full := Menu(View{Title: "Connected", ExitNodes: []string{"exit1"}}, false)
	ids := func(m MenuItem) (out []int32) {
		for _, c := range m.Children {
			out = append(out, c.ID)
		}
		return out
	}
	if !slices.Equal(ids(empty), ids(full)) {
		t.Errorf("the top level changes with the offer: %v and %v", ids(empty), ids(full))
	}
	// U02 (question 428): no item of the top level comes or goes with the state of a joined device (the lines of the
	// conditions above the first separator are the only exception).
	fixed := func(m MenuItem) (out []int32) {
		for _, id := range ids(m) {
			if id < 2 || id > 9 {
				out = append(out, id)
			}
		}
		return out
	}
	for _, c := range []struct {
		v     View
		admin bool
	}{
		{View{Title: "Connected", SwitchPermitted: true}, true},
		{View{Title: "Disconnected (by you)", UserDisconnected: true, SwitchPermitted: true}, false},
		{View{Title: "Connected", DebugAdmin: true, ExitNodes: []string{"gw1"}}, true},
		{View{Title: "Not connected", Attention: []Condition{{"renewal", "Log in on this device", "account", true}}}, false},
	} {
		if got := fixed(Menu(c.v, c.admin)); !slices.Equal(got, fixed(empty)) {
			t.Errorf("the top level of %+v (admin %v): %v, not %v", c.v, c.admin, got, fixed(empty))
		}
	}
	b := &Bus{}
	b.setMenu(View{Title: "Connected"}, false)
	if update, _ := (*dbusMenu)(b).AboutToShow(30); !update {
		t.Error("AboutToShow of the exit node: no update")
	}
}

// TestExitRequired: with the exit mode "required", the agent does not accept "off"; the submenu does not offer "No
// exit node" (as the web GUI and the TUI).
func TestExitRequired(t *testing.T) {
	var tr Tracker
	st := connected()
	st.Exit = &localv1.LocalExit{Mode: "required", ExitNodes: []string{"gw1", "gw2"}, Selection: "gw1", Active: "gw1"}
	v, _ := tr.Step(Snapshot{Status: st}, Prefs{}, time.Now())
	if v.ExitMode != "required" {
		t.Fatalf("the exit mode: %q", v.ExitMode)
	}
	exit, ok := Menu(v, false).Find(30)
	if !ok || len(exit.Children) != 3 {
		t.Fatalf("the exit node: %+v", exit)
	}
	for _, c := range exit.Children {
		if c.Action.Arg == "off" {
			t.Errorf("an item %q with the mode required", c.Label)
		}
	}
	st.Exit.Mode = "optional"
	v, _ = tr.Step(Snapshot{Status: st}, Prefs{}, time.Now())
	if exit, _ := Menu(v, false).Find(30); len(exit.Children) != 4 || exit.Children[1].Action.Arg != "off" {
		t.Errorf("the mode optional: %+v", exit)
	}
}

// TestMenuOrder (U11, question 428): the items in groups with a separator between them: the state and the items that
// need attention; the connection; Magrathea; "Forget network…" apart; "Quit the tray".
func TestMenuOrder(t *testing.T) {
	if noExitNode {
		t.Skip("macOS and Windows have no exit node")
	}
	m := Menu(View{Title: "Connected", SwitchPermitted: true,
		Attention: []Condition{{"renewal", "Log in on this device", "account", true}}}, true)
	var got []string
	for _, c := range m.Children {
		if c.Sep {
			got = append(got, "|")
			continue
		}
		got = append(got, c.Label)
	}
	want := []string{"Connected", "⚠ Log in on this device", "|", "Disconnect", "Exit node", "Reconnect all tunnels",
		"No debug session", "Stop all services", "|", "Open Magrathea", "Log in", "Changes", "Add a device…",
		"Renew all my WireGuard peers…", "Desktop settings…", "|",
		"Forget network…", "|", "Quit the tray"}
	if !slices.Equal(got, want) {
		t.Errorf("the menu:\n%q\nwant\n%q", got, want)
	}
	seen := map[int32]bool{}
	var walk func(MenuItem)
	walk = func(i MenuItem) {
		if seen[i.ID] {
			t.Errorf("the ID %d twice", i.ID)
		}
		seen[i.ID] = true
		for _, c := range i.Children {
			walk(c)
		}
	}
	walk(m)
}

// TestShowWithoutChange (U07): the loop shows the view at each step (each minute, and after each answer of the admin
// data). Without a change of the menu, the revision stays and no LayoutUpdated goes out (some hosts close an open
// submenu on it); without a change of the icon, the tooltip and the status, no signal of the icon goes out.
func TestShowWithoutChange(t *testing.T) {
	b := &Bus{}
	v := View{Title: "Connected", ExitNodes: []string{"gw1"}, ExitChoice: "gw1"}
	rev, changed, first := b.setMenu(v, false)
	if !changed || !first {
		t.Fatalf("the first menu: changed %v, first %v", changed, first)
	}
	if rev2, changed, _ := b.setMenu(v, false); changed || rev2 != rev {
		t.Errorf("the same view: changed %v, revision %d after %d", changed, rev2, rev)
	}
	v.ExitChoice = ""
	if rev3, changed, _ := b.setMenu(v, false); !changed || rev3 <= rev {
		t.Errorf("another radio item: changed %v, revision %d after %d", changed, rev3, rev)
	}
	tip := toolTip{Title: "Magrathea: Connected"}
	if !b.iconChanged("connected", tip, "Active") {
		t.Error("the first icon: no change")
	}
	if b.iconChanged("connected", tip, "Active") {
		t.Error("the same icon: a change")
	}
	if !b.iconChanged("connected", toolTip{Title: "Magrathea: Connected", Text: "A line"}, "Active") {
		t.Error("another tooltip: no change")
	}
	if !b.iconChanged("connected-warn", toolTip{Title: "Magrathea: Connected", Text: "A line"}, "NeedsAttention") {
		t.Error("another icon: no change")
	}
}

// TestNotificationIDs (U10): the bus keeps the ID of the last notification of each key: the next one of the key
// replaces it, a close removes it, and the map of the clicks does not grow with replaced or closed IDs.
func TestNotificationIDs(t *testing.T) {
	b := &Bus{notified: map[uint32]string{}, keyIDs: map[string]uint32{}}
	b.record(Notification{Key: "connection", Page: "device"}, 0, 7)
	if b.replaces("connection") != 7 || b.notified[7] != "device" {
		t.Fatalf("the first: %v %v", b.keyIDs, b.notified)
	}
	b.record(Notification{Key: "exit-action", Page: "device"}, 0, 8)
	b.record(Notification{Key: "connection", Page: "account"}, 7, 9) // a server that gave a new ID
	if _, ok := b.notified[7]; ok || b.notified[9] != "account" || b.replaces("connection") != 9 {
		t.Errorf("replaced: %v %v", b.keyIDs, b.notified)
	}
	if id, ok := b.forget("connection"); !ok || id != 9 || b.replaces("connection") != 0 {
		t.Errorf("forget: %d %v %v", id, ok, b.keyIDs)
	}
	if _, ok := b.notified[9]; ok {
		t.Errorf("the click of a closed notification: %v", b.notified)
	}
	if _, ok := b.forget("connection"); ok {
		t.Error("forget twice")
	}
	b.closed(8)
	if len(b.notified) != 0 || len(b.keyIDs) != 0 {
		t.Errorf("after NotificationClosed: %v %v", b.keyIDs, b.notified)
	}
	if h := notifyHints(Notification{Urgency: 2}); h["urgency"].Value() != byte(2) {
		t.Errorf("the hints: %v", h)
	}
}

// TestStopAllServicesItem (plan 61 §8): the item "Stop all services" is always in the menu (a stable structure), and
// it is enabled only while this device published an active service; the status line says the number.
func TestStopAllServicesItem(t *testing.T) {
	for _, active := range []bool{false, true} {
		m := Menu(View{Title: "Connected", ServicesActive: active}, false)
		if f, ok := m.Find(44); !ok || f.Enabled != active || f.Action != (Action{"stop-services", ""}) {
			t.Errorf("active %v: %+v", active, f)
		}
	}
	var tr Tracker
	st := &localv1.GetStatusResponse{DeviceState: "active", ServicesOffered: 2, ServicesPublished: 1}
	v, _ := tr.Step(Snapshot{Status: st}, Prefs{}, time.Now())
	if !v.ServicesActive || !slices.ContainsFunc(v.Info, func(c Condition) bool {
		return c.Key == "services" && c.Text == "This device offers 2 services in the network"
	}) {
		t.Errorf("the view: %+v", v)
	}
}

// TestMenuNoAgent (TRAY-02, plan 67 B17): the agent does not answer: the switch says that reason (not "the network
// does not permit it"), the items that need the agent are disabled, and the first condition line says the next step.
func TestMenuNoAgent(t *testing.T) {
	var tr Tracker
	v, _ := tr.Step(Snapshot{StatusErr: "dial unix agent.sock: connection refused"}, Prefs{}, time.Now())
	if !v.NoAgent {
		t.Fatalf("the view: %+v", v)
	}
	m := Menu(v, true)
	if d, ok := m.Find(24); !ok || d.Enabled || d.Label != "Disconnect (the agent does not answer)" {
		t.Errorf("the switch: %+v", d)
	}
	for _, id := range []int32{40, 21, 41, 42, 23, 22, 25} {
		if it, ok := m.Find(id); !ok || it.Enabled {
			t.Errorf("the item %d without the agent: %+v", id, it)
		}
	}
	if q, ok := m.Find(99); !ok || !q.Enabled {
		t.Errorf("Quit: %+v", q)
	}
	if c, ok := m.Find(2); !ok || !strings.Contains(c.Label, "the Magrathea agent does not answer") || c.Enabled {
		t.Errorf("the condition line: %+v", c)
	}
	// The structure stays (question 428).
	ids := func(m MenuItem) (out []int32) {
		for _, c := range m.Children {
			if c.ID < 2 || c.ID > 9 {
				out = append(out, c.ID)
			}
		}
		return out
	}
	if !slices.Equal(ids(m), ids(Menu(View{Title: "Connected"}, true))) {
		t.Errorf("the top level without the agent: %v", ids(m))
	}
}
