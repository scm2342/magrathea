package tray

// The D-Bus part of the tray (plan 37 §3.2, §3.6, ADR-0061): the icon (org.kde.StatusNotifierItem), its menu
// (com.canonical.dbusmenu) and the notifications (org.freedesktop.Notifications), on the session bus of the user.

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"sync"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/godbus/dbus/v5/prop"
)

const (
	sniPath    = dbus.ObjectPath("/StatusNotifierItem")
	sniIface   = "org.kde.StatusNotifierItem"
	menuPath   = dbus.ObjectPath("/MenuBar")
	menuIface  = "com.canonical.dbusmenu"
	notifyName = "org.freedesktop.Notifications"
	notifyPath = dbus.ObjectPath("/org/freedesktop/Notifications")
)

// toolTip is the tooltip of StatusNotifierItem: (sa(iiay)ss).
type toolTip struct {
	Icon    string
	Pixmaps []Pixmap
	Title   string
	Text    string
}

// layout is a node of the menu of dbusmenu: (ia{sv}av).
type layout struct {
	ID       int32
	Props    map[string]dbus.Variant
	Children []dbus.Variant
}

// Bus is the tray on the session bus.
type Bus struct {
	conn  *dbus.Conn
	props *prop.Properties
	name  string

	mu       sync.Mutex
	menu     MenuItem
	revision uint32
	shown    bool // the first menu is set: the icon registers only then
	// The icon, the tooltip and the status that the host has (U07: the signals only on a change).
	iconSet    bool
	lastIcon   string
	lastTip    toolTip
	lastStatus string
	onAction   func(Action)
	notified   map[uint32]string // the notification ID -> the page of its click
	keyIDs     map[string]uint32 // the key -> the ID of its last notification (U10: replaces_id, the close)
}

// NewBus connects to the session bus and exports the icon and the menu. The icon registers with the
// StatusNotifierWatcher (a tray of the desktop) at the first Show: a host reads the menu at the registration, and an
// empty menu then can stay (the owner, 2026-12-08: no exit nodes in the tray of the autostart). NewBus reports an
// error when there is no watcher. onAction gets the menu actions, the activation of the icon and the clicks of the
// notifications.
func NewBus(onAction func(Action)) (*Bus, error) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, fmt.Errorf("tray: the session bus: %w", err)
	}
	b := &Bus{conn: conn, onAction: onAction, notified: map[uint32]string{}, keyIDs: map[string]uint32{}, revision: 1,
		name: fmt.Sprintf("org.kde.StatusNotifierItem-%d-1", os.Getpid())}
	icon, err := Pixmaps("disconnected")
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.Export((*sni)(b), sniPath, sniIface); err != nil {
		conn.Close()
		return nil, err
	}
	b.props, err = prop.Export(conn, sniPath, prop.Map{sniIface: {
		"Category":            {Value: "ApplicationStatus", Emit: prop.EmitTrue},
		"Id":                  {Value: "magrathea", Emit: prop.EmitTrue},
		"Title":               {Value: "Magrathea", Emit: prop.EmitTrue},
		"Status":              {Value: "Active", Emit: prop.EmitTrue},
		"IconName":            {Value: "", Emit: prop.EmitTrue},
		"IconPixmap":          {Value: icon, Emit: prop.EmitTrue},
		"AttentionIconName":   {Value: "", Emit: prop.EmitTrue},
		"AttentionIconPixmap": {Value: []Pixmap{}, Emit: prop.EmitTrue},
		"ToolTip":             {Value: toolTip{Title: "Magrathea"}, Emit: prop.EmitTrue},
		"ItemIsMenu":          {Value: false, Emit: prop.EmitTrue},
		"Menu":                {Value: menuPath, Emit: prop.EmitTrue},
	}})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.Export((*dbusMenu)(b), menuPath, menuIface); err != nil {
		conn.Close()
		return nil, err
	}
	menuProps, err := prop.Export(conn, menuPath, prop.Map{menuIface: {
		"Version":       {Value: uint32(3)},
		"TextDirection": {Value: "ltr"},
		"Status":        {Value: "normal"},
		"IconThemePath": {Value: []string{}},
	}})
	if err != nil {
		conn.Close()
		return nil, err
	}
	// The introspection data: the hosts of the trays read the interfaces (for example KDE Plasma).
	sniSignals := []introspect.Signal{{Name: "NewIcon"}, {Name: "NewAttentionIcon"}, {Name: "NewToolTip"},
		{Name: "NewTitle"}, {Name: "NewStatus", Args: []introspect.Arg{{Name: "status", Type: "s"}}}}
	if err := conn.Export(introspect.NewIntrospectable(&introspect.Node{Name: string(sniPath),
		Interfaces: []introspect.Interface{prop.IntrospectData, {Name: sniIface, Methods: introspect.Methods((*sni)(b)),
			Properties: b.props.Introspection(sniIface), Signals: sniSignals}}}), sniPath,
		"org.freedesktop.DBus.Introspectable"); err != nil {
		conn.Close()
		return nil, err
	}
	menuSignals := []introspect.Signal{{Name: "LayoutUpdated", Args: []introspect.Arg{{Name: "revision", Type: "u"},
		{Name: "parent", Type: "i"}}}, {Name: "ItemsPropertiesUpdated", Args: []introspect.Arg{{Name: "updatedProps",
		Type: "a(ia{sv})"}, {Name: "removedProps", Type: "a(ias)"}}}}
	if err := conn.Export(introspect.NewIntrospectable(&introspect.Node{Name: string(menuPath),
		Interfaces: []introspect.Interface{prop.IntrospectData, {Name: menuIface, Methods: introspect.Methods((*dbusMenu)(b)),
			Properties: menuProps.Introspection(menuIface), Signals: menuSignals}}}), menuPath,
		"org.freedesktop.DBus.Introspectable"); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.RequestName(b.name, dbus.NameFlagDoNotQueue); err != nil {
		conn.Close()
		return nil, err
	}
	// The clicks of the notifications, and a StatusNotifierWatcher that starts later (register again).
	_ = conn.AddMatchSignal(dbus.WithMatchInterface(notifyName), dbus.WithMatchMember("ActionInvoked"))
	_ = conn.AddMatchSignal(dbus.WithMatchInterface(notifyName), dbus.WithMatchMember("NotificationClosed"))
	_ = conn.AddMatchSignal(dbus.WithMatchInterface("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"),
		dbus.WithMatchArg(0, "org.kde.StatusNotifierWatcher"))
	ch := make(chan *dbus.Signal, 8)
	conn.Signal(ch)
	go b.signals(ch)
	var watcher bool
	if err := conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, "org.kde.StatusNotifierWatcher").
		Store(&watcher); err != nil {
		return b, err
	}
	if !watcher {
		return b, errors.New("tray: no StatusNotifierWatcher on the session bus")
	}
	return b, nil
}

// Register registers the icon with the StatusNotifierWatcher; without a watcher (for example GNOME without the
// AppIndicator extension), only the notifications operate.
func (b *Bus) Register() error {
	return b.conn.Object("org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher").
		Call("org.kde.StatusNotifierWatcher.RegisterStatusNotifierItem", 0, b.name).Err
}

// Close closes the connection to the bus.
func (b *Bus) Close() error { return b.conn.Close() }

func (b *Bus) signals(ch chan *dbus.Signal) {
	for s := range ch {
		if s.Name == "org.freedesktop.DBus.NameOwnerChanged" && len(s.Body) == 3 {
			b.mu.Lock()
			shown := b.shown
			b.mu.Unlock()
			if owner, _ := s.Body[2].(string); owner != "" && shown {
				_ = b.Register()
			}
			continue
		}
		if s.Name == notifyName+".NotificationClosed" && len(s.Body) == 2 {
			// Only a close by the user (2) or by the tray (3): an expired one (1) can stay in the list of the
			// desktop, and a click on it still opens its page.
			id, _ := s.Body[0].(uint32)
			if reason, _ := s.Body[1].(uint32); reason == 2 || reason == 3 {
				b.closed(id)
			}
			continue
		}
		if s.Name != notifyName+".ActionInvoked" || len(s.Body) != 2 {
			continue
		}
		id, _ := s.Body[0].(uint32)
		b.mu.Lock()
		page, ok := b.notified[id]
		b.mu.Unlock()
		if ok {
			b.onAction(Action{"open", page})
		}
	}
}

// Show sets the icon, the tooltip and the menu of the view. The loop calls it at each step, also without a change: the
// signals go out only for a change (U07: some hosts close an open menu or submenu on LayoutUpdated).
func (b *Bus) Show(v View, admin bool) error {
	text := ""
	for i, c := range append(v.Attention, v.Info...) {
		if i > 0 {
			text += "\n"
		}
		text += c.Text
	}
	status := "Active"
	if len(v.Attention) > 0 {
		status = "NeedsAttention"
	}
	tip := toolTip{Title: "Magrathea: " + v.Title, Text: text}
	if b.iconChanged(v.IconName(), tip, status) {
		icon, err := Pixmaps(v.IconName())
		if err != nil {
			return err
		}
		b.props.SetMust(sniIface, "IconPixmap", icon)
		b.props.SetMust(sniIface, "AttentionIconPixmap", icon)
		b.props.SetMust(sniIface, "ToolTip", tip)
		b.props.SetMust(sniIface, "Status", status)
		// The signals of StatusNotifierItem (the hosts read the properties again).
		_ = b.conn.Emit(sniPath, sniIface+".NewIcon")
		_ = b.conn.Emit(sniPath, sniIface+".NewAttentionIcon")
		_ = b.conn.Emit(sniPath, sniIface+".NewToolTip")
		_ = b.conn.Emit(sniPath, sniIface+".NewStatus", status)
	}
	rev, changed, first := b.setMenu(v, admin)
	if changed {
		if err := b.conn.Emit(menuPath, menuIface+".LayoutUpdated", rev, int32(0)); err != nil {
			return err
		}
	}
	if first {
		_ = b.Register() // without a watcher: only the notifications (NewBus reported it)
	}
	return nil
}

// iconChanged records the icon, the tooltip and the status, and reports whether they changed (the first time: yes).
func (b *Bus) iconChanged(icon string, tip toolTip, status string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.iconSet && b.lastIcon == icon && b.lastStatus == status && b.lastTip.Title == tip.Title &&
		b.lastTip.Text == tip.Text {
		return false
	}
	b.iconSet, b.lastIcon, b.lastTip, b.lastStatus = true, icon, tip, status
	return true
}

// setMenu sets the menu of v and returns its revision, whether the menu changed (the first menu: yes), and whether it
// is the first menu (then the icon registers).
func (b *Bus) setMenu(v View, admin bool) (uint32, bool, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := Menu(v, admin)
	first := !b.shown
	if !first && reflect.DeepEqual(m, b.menu) {
		return b.revision, false, false
	}
	b.menu = m
	b.revision++
	b.shown = true
	return b.revision, true, first
}

// Notify shows a notification; a click opens its page. It replaces the last notification of the same key, and
// n.Close closes it (U10).
func (b *Bus) Notify(n Notification) error {
	obj := b.conn.Object(notifyName, notifyPath)
	if n.Close {
		if id, ok := b.forget(n.Key); ok {
			return obj.Call(notifyName+".CloseNotification", 0, id).Err
		}
		return nil
	}
	actions := []string{}
	if n.Page != "" {
		actions = []string{"default", "Open"}
	}
	replaced := b.replaces(n.Key)
	var id uint32
	err := obj.Call(notifyName+".Notify", 0, "Magrathea", replaced, "", n.Title, n.Body, actions, notifyHints(n),
		int32(-1)).Store(&id)
	if err != nil {
		return err
	}
	b.record(n, replaced, id)
	return nil
}

// notifyHints are the hints of a notification: the urgency.
func notifyHints(n Notification) map[string]dbus.Variant {
	return map[string]dbus.Variant{"urgency": dbus.MakeVariant(n.Urgency)}
}

// replaces is the ID of the last notification of the key (0: none).
func (b *Bus) replaces(key string) uint32 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.keyIDs[key]
}

// record keeps the ID of a new notification of the key; the ID that it replaced has no click any more.
func (b *Bus) record(n Notification, replaced, id uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if replaced != 0 {
		delete(b.notified, replaced)
	}
	if n.Page != "" {
		b.notified[id] = n.Page
	}
	b.keyIDs[n.Key] = id
}

// forget removes the notification of the key, and returns its ID.
func (b *Bus) forget(key string) (uint32, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	id, ok := b.keyIDs[key]
	if ok {
		delete(b.keyIDs, key)
		delete(b.notified, id)
	}
	return id, ok
}

// closed removes a notification that the desktop closed.
func (b *Bus) closed(id uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.notified, id)
	for k, v := range b.keyIDs {
		if v == id {
			delete(b.keyIDs, k)
		}
	}
}

// sni is the object of org.kde.StatusNotifierItem.
type sni Bus

// Activate (a click on the icon) opens the web GUI.
func (s *sni) Activate(x, y int32) *dbus.Error {
	s.onAction(Action{"open", "start"})
	return nil
}

func (s *sni) SecondaryActivate(x, y int32) *dbus.Error { return nil }
func (s *sni) ContextMenu(x, y int32) *dbus.Error       { return nil }
func (s *sni) Scroll(delta int32, orientation string) *dbus.Error {
	return nil
}

// dbusMenu is the object of com.canonical.dbusmenu.
type dbusMenu Bus

func props(m MenuItem) map[string]dbus.Variant {
	p := map[string]dbus.Variant{}
	if m.Sep {
		p["type"] = dbus.MakeVariant("separator")
		return p
	}
	if m.ID != 0 {
		p["label"] = dbus.MakeVariant(m.Label)
		p["enabled"] = dbus.MakeVariant(m.Enabled)
	}
	if m.Radio != nil {
		p["toggle-type"] = dbus.MakeVariant("radio")
		state := int32(0)
		if *m.Radio {
			state = 1
		}
		p["toggle-state"] = dbus.MakeVariant(state)
	}
	if len(m.Children) > 0 {
		p["children-display"] = dbus.MakeVariant("submenu")
	}
	return p
}

// toLayout is the layout of m. Depth 0: without children; each other depth: the whole subtree (the menu is small).
// A tray host of XFCE asked for one level and showed the submenu "Exit node" empty (the owner, 2026-12-08); Qt and
// libappindicator also send the whole tree.
func toLayout(m MenuItem, depth int32) layout {
	l := layout{ID: m.ID, Props: props(m), Children: []dbus.Variant{}}
	if depth == 0 {
		return l
	}
	for _, c := range m.Children {
		l.Children = append(l.Children, dbus.MakeVariant(toLayout(c, -1)))
	}
	return l
}

func (d *dbusMenu) GetLayout(parentID int32, recursionDepth int32, propertyNames []string) (uint32, layout, *dbus.Error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	m, ok := d.menu.Find(parentID)
	if !ok {
		return 0, layout{}, dbus.MakeFailedError(fmt.Errorf("no menu item %d", parentID))
	}
	return d.revision, toLayout(m, recursionDepth), nil
}

type groupProps struct {
	ID    int32
	Props map[string]dbus.Variant
}

func (d *dbusMenu) GetGroupProperties(ids []int32, propertyNames []string) ([]groupProps, *dbus.Error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []groupProps
	for _, id := range ids {
		if m, ok := d.menu.Find(id); ok {
			out = append(out, groupProps{id, props(m)})
		}
	}
	return out, nil
}

func (d *dbusMenu) GetProperty(id int32, name string) (dbus.Variant, *dbus.Error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	m, ok := d.menu.Find(id)
	if !ok {
		return dbus.Variant{}, dbus.MakeFailedError(fmt.Errorf("no menu item %d", id))
	}
	v, ok := props(m)[name]
	if !ok {
		return dbus.Variant{}, dbus.MakeFailedError(fmt.Errorf("no property %s", name))
	}
	return v, nil
}

func (d *dbusMenu) Event(id int32, eventID string, data dbus.Variant, timestamp uint32) *dbus.Error {
	if eventID != "clicked" {
		return nil
	}
	d.mu.Lock()
	m, ok := d.menu.Find(id)
	d.mu.Unlock()
	if ok && m.Enabled && m.Action.Kind != "" {
		go d.onAction(m.Action)
	}
	return nil
}

type menuEvent struct {
	ID        int32
	EventID   string
	Data      dbus.Variant
	Timestamp uint32
}

func (d *dbusMenu) EventGroup(events []menuEvent) ([]int32, *dbus.Error) {
	for _, e := range events {
		_ = d.Event(e.ID, e.EventID, e.Data, e.Timestamp)
	}
	return []int32{}, nil
}

// AboutToShow says that the host must read an item with a submenu again (GetLayout): a host that read only one level
// gets its entries.
func (d *dbusMenu) AboutToShow(id int32) (bool, *dbus.Error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	m, ok := d.menu.Find(id)
	if !ok {
		return false, dbus.MakeFailedError(fmt.Errorf("no menu item %d", id))
	}
	return len(m.Children) > 0, nil
}

func (d *dbusMenu) AboutToShowGroup(ids []int32) ([]int32, []int32, *dbus.Error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	update, missing := []int32{}, []int32{}
	for _, id := range ids {
		m, ok := d.menu.Find(id)
		switch {
		case !ok:
			missing = append(missing, id)
		case len(m.Children) > 0:
			update = append(update, id)
		}
	}
	return update, missing, nil
}
