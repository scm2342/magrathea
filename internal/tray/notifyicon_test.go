package tray

import (
	"strings"
	"testing"
	"unicode/utf16"
)

// TestWinMenu (plan 52 step i): the menu of the tray as Win32 entries: separators, disabled items, the radio items of
// the exit node, submenus, the commands (ID + 1), and "&" shown as itself.
func TestWinMenu(t *testing.T) {
	on, off := true, false
	items := []MenuItem{
		{ID: 1, Label: "Status & more", Enabled: true},
		{Sep: true},
		{ID: 2, Label: "Off", Enabled: false},
		{ID: 30, Label: "Exit node", Enabled: true, Children: []MenuItem{
			{ID: 301, Label: "a", Enabled: true, Radio: &on}, {ID: 302, Label: "b", Enabled: true, Radio: &off}}},
	}
	got := winMenu(items)
	if len(got) != 4 || got[0].Label != "Status && more" || got[0].Cmd != 2 || got[0].Flags != 0 {
		t.Fatalf("item 1: %+v", got)
	}
	if got[1].Flags != mfSeparator || got[2].Flags != mfGrayed || got[2].Cmd != 3 {
		t.Fatalf("separator and disabled: %+v %+v", got[1], got[2])
	}
	sub := got[3]
	if sub.Flags != mfPopup || sub.Cmd != 0 || len(sub.Sub) != 2 {
		t.Fatalf("submenu: %+v", sub)
	}
	if sub.Sub[0].Flags != mftRadio|mfChecked || sub.Sub[1].Flags != mftRadio || sub.Sub[1].Cmd != 303 {
		t.Fatalf("radio: %+v", sub.Sub)
	}
	if id, ok := menuCmdID(303); !ok || id != 302 {
		t.Fatalf("menuCmdID(303) = %d %v", id, ok)
	}
	if _, ok := menuCmdID(0); ok {
		t.Fatal("menuCmdID(0): no selection")
	}
	// The command of each item gives back the item of Menu.
	m := Menu(View{Title: "Connected", ExitNodes: []string{"x"}}, true)
	var walk func([]winEntry)
	walk = func(es []winEntry) {
		for _, e := range es {
			if e.Cmd != 0 {
				id, _ := menuCmdID(e.Cmd)
				if it, ok := m.Find(id); !ok || strings.ReplaceAll(it.Label, "&", "&&") != e.Label {
					t.Errorf("command %d: %+v", e.Cmd, it)
				}
			}
			walk(e.Sub)
		}
	}
	walk(winMenu(m.Children))
}

// TestBalloon: the fields of NOTIFYICONDATAW have fixed lengths; a long text ends with "…" and fits.
func TestBalloon(t *testing.T) {
	title, text, flags := balloon(Notification{Title: "Magrathea: connection lost", Body: strings.Repeat("x", 300),
		Urgency: 2})
	if string(utf16.Decode(title)) != "Magrathea: connection lost" || flags != niifWarning {
		t.Fatalf("title %q flags %x", string(utf16.Decode(title)), flags)
	}
	if len(text) != infoChars || text[len(text)-1] != '…' {
		t.Fatalf("text: %d units", len(text))
	}
	if _, _, f := balloon(Notification{Title: "t", Body: "b"}); f != niifInfo|niifNoSound {
		t.Fatalf("low: %x", f)
	}
	if _, b, _ := balloon(Notification{Title: "t"}); len(b) == 0 {
		t.Fatal("an empty text removes the balloon")
	}
	// A pair of UTF-16 surrogates is not cut in half.
	s := strings.Repeat("a", tipChars-2) + "😀😀"
	u := fixedUTF16(s, tipChars)
	if len(u) > tipChars || utf16.IsSurrogate(rune(u[len(u)-2])) {
		t.Fatalf("cut: %d units, %x", len(u), u[len(u)-3:])
	}
	// A complete pair before the cut stays.
	u = fixedUTF16(strings.Repeat("a", tipChars-3)+"😀"+"bb", tipChars)
	if string(utf16.Decode(u)) != strings.Repeat("a", tipChars-3)+"😀…" {
		t.Fatalf("pair: %q", string(utf16.Decode(u)))
	}
	if tip := winTip(View{Title: strings.Repeat("y", 200)}); len(tip) != tipChars {
		t.Fatalf("tip: %d", len(tip))
	}
}

// TestBalloons (plan 67 B16, TRAY-03): Windows has one balloon. A close removes only the balloon of its own key, and
// the most urgent open notification shows; a step with several notifications loses none.
func TestBalloons(t *testing.T) {
	var b balloons
	shown := func(want string) {
		t.Helper()
		if got := b.shown(); got != want {
			t.Fatalf("shown %q, want %q", got, want)
		}
	}
	// One step: "connected again", then the close of another condition. The first stays.
	b.add(Notification{Key: "connection", Title: "connected again"})
	b.add(Notification{Key: "exit", Close: true})
	shown("connection")
	// Three at the start: the critical one shows; its close shows the next one.
	b = balloons{}
	b.add(Notification{Key: "bootstrap", Urgency: 1})
	b.add(Notification{Key: "connection", Urgency: 2})
	b.add(Notification{Key: "documents", Urgency: 1})
	shown("connection")
	b.add(Notification{Key: "connection", Close: true})
	shown("documents") // the newest of the same urgency
	b.add(Notification{Key: "documents", Close: true})
	shown("bootstrap")
	// A new text of an open key replaces it.
	b.add(Notification{Key: "bootstrap", Urgency: 1, Body: "new"})
	if n := b.current(); n == nil || n.Body != "new" {
		t.Fatalf("current %+v", n)
	}
	b.add(Notification{Key: "bootstrap", Close: true})
	shown("")
	if b.current() != nil {
		t.Fatal("a balloon after all closes")
	}
}
