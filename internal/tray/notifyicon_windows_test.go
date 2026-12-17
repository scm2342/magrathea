package tray

import (
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	pGetMenuItemCount = user32.NewProc("GetMenuItemCount")
	pGetMenuStringW   = user32.NewProc("GetMenuStringW")
	pGetMenuState     = user32.NewProc("GetMenuState")
	pGetSubMenu       = user32.NewProc("GetSubMenu")
)

const mfByPosition = 0x400

func menuText(h uintptr, pos int) string {
	var buf [256]uint16
	_, _, _ = pGetMenuStringW.Call(h, uintptr(pos), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), mfByPosition)
	return windows.UTF16ToString(buf[:])
}

// TestBuildMenu (plan 52 step i): the popup menu of Win32 has the items of Menu: the labels, a disabled item, the
// separators, the submenu of the exit node with the radio item of the selection.
func TestBuildMenu(t *testing.T) {
	v := View{Title: "Connected", Connected: true, ExitNodes: []string{"eu-1"}, ExitChoice: "eu-1",
		ExitActive: "eu-1", ExitMode: "optional"}
	m := Menu(v, false)
	h := buildMenu(winMenu(m.Children))
	if h == 0 {
		t.Fatal("CreatePopupMenu failed")
	}
	defer func() { _, _, _ = pDestroyMenu.Call(h) }()
	n, _, _ := pGetMenuItemCount.Call(h)
	if int(n) != len(m.Children) {
		t.Fatalf("%d items, want %d", n, len(m.Children))
	}
	var exitPos = -1
	for i, c := range m.Children {
		st, _, _ := pGetMenuState.Call(h, uintptr(i), mfByPosition)
		switch {
		case c.Sep:
			if st&mfSeparator == 0 {
				t.Errorf("item %d: not a separator (%#x)", i, st)
			}
		default:
			if got := menuText(h, i); got != strings.ReplaceAll(c.Label, "&", "&&") {
				t.Errorf("item %d: %q, want %q", i, got, c.Label)
			}
			if !c.Enabled && st&mfGrayed == 0 {
				t.Errorf("item %d (%s): not grayed", i, c.Label)
			}
			if c.ID == 30 {
				exitPos = i
			}
		}
	}
	if exitPos < 0 {
		t.Fatal("no item Exit node")
	}
	sub, _, _ := pGetSubMenu.Call(h, uintptr(exitPos))
	if sub == 0 {
		t.Fatal("the item Exit node has no submenu")
	}
	found := false
	cnt, _, _ := pGetMenuItemCount.Call(sub)
	for i := 0; i < int(cnt); i++ {
		if strings.Contains(menuText(sub, i), "eu-1") {
			st, _, _ := pGetMenuState.Call(sub, uintptr(i), mfByPosition)
			if st&mfChecked == 0 {
				t.Errorf("eu-1 is not checked (%#x)", st)
			}
			found = true
		}
	}
	if !found {
		t.Error("no item eu-1 in the submenu")
	}
}

// TestNotifyIcon: the icon in a session with a desktop (level C tests it with Explorer): Show, Notify and Close do not
// block. Without the notification area (a service session, the SSH session of level A), NewNotifyIcon fails cleanly.
func TestNotifyIcon(t *testing.T) {
	n, err := NewNotifyIcon(func(Action) {})
	if err != nil {
		t.Skipf("no notification area in this session: %v", err)
	}
	if err := n.Show(View{Title: "Connected", Connected: true}, false); err != nil {
		t.Fatal(err)
	}
	if err := n.Notify(Notification{Title: "Magrathea: test", Body: "level A"}); err != nil {
		t.Fatal(err)
	}
	n.Close()
}
