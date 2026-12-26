package tray

// The menu of the icon (plan 37 §3.6) and the icons as pixmaps, without D-Bus: the D-Bus part (dbus.go) exports
// them. The menu has only actions that the user can do with the CLI without a step-up (ADR-0061: the D-Bus menu has
// no authentication).

import (
	"bytes"
	"embed"
	"image"
	"image/png"
	"runtime"
	"slices"
	"strconv"
)

// Action is what a menu item does.
type Action struct {
	// open (a page of the web GUI), exit (select the exit node), reconnect, connect, disconnect, end-debug,
	// stop-services, quit
	Kind string
	Arg  string // the page, or the exit node selection ("" default, off, a name)
}

// MenuItem is an item of the menu; ID 0 is the root.
type MenuItem struct {
	ID       int32
	Label    string
	Enabled  bool
	Sep      bool  // a separator
	Radio    *bool // a radio item, and whether it is selected
	Children []MenuItem
	Action   Action
}

// attentionMark is the start of a menu line that needs attention (the warning sign of the icon).
const attentionMark = "⚠ "

// Menu builds the menu from the view.
func Menu(v View, admin bool) MenuItem {
	root := MenuItem{ID: 0}
	add := func(m MenuItem) { root.Children = append(root.Children, m) }
	add(MenuItem{ID: 1, Label: v.Title, Enabled: false})
	if v.Refused { // plan 42 step e: the other items need the agent
		add(MenuItem{ID: 99, Label: "Quit the tray", Enabled: true, Action: Action{"quit", ""}})
		return root
	}
	// TRAY-01 (the target R2): the item of a running action shows a busy text and is disabled; while a window opens,
	// all items that open a window are disabled.
	opening := v.Busy["open"] != ""
	if v.NotJoined { // plan 40 step e: only the join
		add(MenuItem{ID: 20, Label: busyLabel(opening, "Join a network…", "Opening the window…"), Enabled: !opening,
			Action: Action{"open", "join"}})
		add(MenuItem{ID: 99, Label: "Quit the tray", Enabled: true, Action: Action{"quit", ""}})
		return root
	}
	for i, c := range append(slices.Clone(v.Attention), v.Info...) {
		if i >= 8 {
			break
		}
		label := c.Text
		if c.Attention { // TRAY-13: the mark of the icon, so that the lines that need attention stand out
			label = attentionMark + label
		}
		add(MenuItem{ID: int32(2 + i), Label: label, Enabled: !v.NoAgent && !opening, Action: Action{"open", c.Page}})
	}
	// A stable structure (question 428): on a joined device the items of the top level do not come and go with the
	// state; an item that is not possible now is disabled. Some tray hosts keep the structure of the first menu, and
	// read only the entries of a submenu again when it opens (AboutToShow). The lines of the conditions above are the
	// exception; the first line says the number of the items that need attention.
	// The connection.
	add(MenuItem{ID: 20, Sep: true})
	// TRAY-02: without the agent the items that need it are disabled (question 428); the first line has the next step.
	on := !v.NoAgent
	switch { // release 0.33 (ADR-0066)
	case v.Busy["switch"] == "connect":
		add(MenuItem{ID: 24, Label: "Connecting…", Enabled: false})
	case v.Busy["switch"] == "disconnect":
		add(MenuItem{ID: 24, Label: "Disconnecting…", Enabled: false})
	case v.NoAgent:
		add(MenuItem{ID: 24, Label: "Disconnect (the agent does not answer)", Enabled: false})
	case v.UserDisconnected:
		add(MenuItem{ID: 24, Label: "Connect", Enabled: true, Action: Action{"connect", ""}})
	case v.SwitchPermitted:
		add(MenuItem{ID: 24, Label: "Disconnect", Enabled: true, Action: Action{"disconnect", ""}})
	default:
		add(MenuItem{ID: 24, Label: "Disconnect (the network does not permit it)", Enabled: false})
	}
	// On Linux the item is always there (the owner, 2026-12-09). macOS and Windows have no exit node.
	if len(v.ExitNodes) == 0 && !noExitNode {
		add(MenuItem{ID: 30, Label: "Exit node", Enabled: true, Children: []MenuItem{
			{ID: 300, Label: "No exit node is offered", Enabled: false}}})
	}
	if len(v.ExitNodes) > 0 {
		changing := v.Busy["exit"] != ""
		exit := MenuItem{ID: 30, Label: busyLabel(changing, "Exit node", "Exit node (changing…)"), Enabled: true}
		choices := []string{"", "off"}
		if v.ExitMode == "required" { // the agent does not accept off (as the web GUI and the TUI)
			choices = []string{""}
		}
		choices = append(choices, v.ExitNodes...)
		for i, ch := range choices {
			label := ch
			switch ch {
			case "":
				label = "The default of the network"
			case "off":
				label = "No exit node"
			}
			sel := v.ExitChoice == ch
			exit.Children = append(exit.Children, MenuItem{ID: int32(300 + i), Label: label, Enabled: !changing, Radio: &sel,
				Action: Action{"exit", ch}})
		}
		add(exit)
	}
	reconnecting := v.Busy["reconnect"] != ""
	add(MenuItem{ID: 40, Label: busyLabel(reconnecting, "Reconnect all tunnels", "Reconnecting all tunnels…"),
		Enabled: on && !reconnecting, Action: Action{"reconnect", ""}})
	if v.DebugNoUserEnd { // plan 65 §5: only the withdrawal of the grant ends it
		add(MenuItem{ID: 43, Label: "Debug session of an admin (only the withdrawal of the grant ends it)", Enabled: false})
	} else if ending := v.Busy["end-debug"] != ""; ending || v.DebugAdmin { // release 0.40 (plan 47 §6.1)
		add(MenuItem{ID: 43, Label: busyLabel(ending, "End the debug session now", "Ending the debug session…"),
			Enabled: !ending, Action: Action{"end-debug", ""}})
	} else {
		add(MenuItem{ID: 43, Label: "No debug session", Enabled: false})
	}
	// Plan 61 §8: the services that this device published (the safe direction: no password).
	stopping := v.Busy["stop-services"] != ""
	add(MenuItem{ID: 44, Label: busyLabel(stopping, "Stop all services", "Stopping all services…"),
		Enabled: v.ServicesActive && !stopping, Action: Action{"stop-services", ""}})
	// Magrathea.
	add(MenuItem{ID: 26, Sep: true})
	win := on && !opening // the items that open a window
	add(MenuItem{ID: 21, Label: busyLabel(opening, "Open Magrathea", "Opening Magrathea…"), Enabled: win,
		Action: Action{"open", "start"}})
	login := "Log in"
	if v.LoginNeeded { // plan 68 §4.8: the login continues the network access
		login = attentionMark + login
	}
	add(MenuItem{ID: 41, Label: login, Enabled: win, Action: Action{"open", "login"}})
	if admin && on {
		add(MenuItem{ID: 42, Label: "Changes", Enabled: win, Action: Action{"open", "changes"}})
	} else {
		add(MenuItem{ID: 42, Label: "Changes (log in as an admin)", Enabled: false})
	}
	add(MenuItem{ID: 23, Label: "Add a device…", Enabled: win, Action: Action{"open", "device/add"}}) // plan 40 step e
	// Plan 68 §4.7 (question 604): a peer ends with the network access; the renewal needs a step-up (ADR-0061: not in
	// the menu), so the item opens the page WireGuard with the button "Renew all my peers".
	add(MenuItem{ID: 28, Label: "Renew all my WireGuard peers…", Enabled: win, Action: Action{"open", "wireguard"}})
	add(MenuItem{ID: 22, Label: "Desktop settings…", Enabled: win, Action: Action{"open", "desktop"}})
	// A severe action apart. Release 0.33 (plan 41 §2.2): the card of the web GUI, where the user types the name of
	// the network.
	add(MenuItem{ID: 27, Sep: true})
	add(MenuItem{ID: 25, Label: "Forget network…", Enabled: win, Action: Action{"open", "device/forget"}})
	add(MenuItem{ID: 98, Sep: true})
	add(MenuItem{ID: 99, Label: "Quit the tray", Enabled: true, Action: Action{"quit", ""}})
	return root
}

// busyLabel is the label of an item: the busy text while its action runs.
func busyLabel(busy bool, label, busyText string) string {
	if busy {
		return busyText
	}
	return label
}

// Find returns the item with the ID.
func (m MenuItem) Find(id int32) (MenuItem, bool) {
	if m.ID == id {
		return m, true
	}
	for _, c := range m.Children {
		if f, ok := c.Find(id); ok {
			return f, true
		}
	}
	return MenuItem{}, false
}

//go:embed icons/*.png
var iconFiles embed.FS

// Pixmap is an icon of StatusNotifierItem: ARGB32 in the network byte order.
type Pixmap struct {
	W, H int32
	Data []byte
}

// Pixmaps returns the icon of the name in all sizes.
func Pixmaps(name string) ([]Pixmap, error) {
	var out []Pixmap
	for _, px := range []int{22, 32, 48, 64} {
		b, err := iconFiles.ReadFile("icons/" + name + "-" + strconv.Itoa(px) + ".png")
		if err != nil {
			return nil, err
		}
		img, err := png.Decode(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		out = append(out, argb(img))
	}
	return out, nil
}

func argb(img image.Image) Pixmap {
	r := img.Bounds()
	p := Pixmap{W: int32(r.Dx()), H: int32(r.Dy()), Data: make([]byte, 0, r.Dx()*r.Dy()*4)}
	for y := r.Min.Y; y < r.Max.Y; y++ {
		for x := r.Min.X; x < r.Max.X; x++ {
			cr, cg, cb, ca := img.At(x, y).RGBA() // premultiplied, 16 bit
			if ca > 0 {
				cr, cg, cb = cr*0xffff/ca, cg*0xffff/ca, cb*0xffff/ca // straight alpha for the tray
			}
			p.Data = append(p.Data, byte(ca>>8), byte(cr>>8), byte(cg>>8), byte(cb>>8))
		}
	}
	return p
}

// noExitNode: the systems without an exit node in this release (plan 51 and plan 52, questions 405 and 419).
var noExitNode = runtime.GOOS == "darwin" || runtime.GOOS == "windows"
