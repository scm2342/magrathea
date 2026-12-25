package tray

// The parts of the tray of Windows (plan 52 step i) that do not need Windows: they have the tests of Linux.

import (
	"strings"
	"unicode/utf16"
)

// The flags of AppendMenuW and of the balloons (winuser.h, shellapi.h).
const (
	mfGrayed     = 0x1
	mfChecked    = 0x8
	mfPopup      = 0x10
	mfSeparator  = 0x800
	mftRadio     = 0x200
	niifInfo     = 0x1
	niifWarning  = 0x2
	niifNoSound  = 0x10
	cmdOffset    = 1 // TrackPopupMenu returns 0 for no selection: the command of an item is its ID + 1
	tipChars     = 127
	infoChars    = 255
	infoTitleLen = 63
)

// winEntry is an item of a Win32 popup menu.
type winEntry struct {
	Flags uint32
	Cmd   uintptr // the command (cmdOffset + MenuItem.ID); 0 for a separator and a submenu
	Label string
	Sub   []winEntry
}

// winMenu converts the items of Menu into the entries of AppendMenuW. "&" marks an access key in Win32: a label shows
// "&&" as one "&".
func winMenu(items []MenuItem) []winEntry {
	out := make([]winEntry, 0, len(items))
	for _, it := range items {
		if it.Sep {
			out = append(out, winEntry{Flags: mfSeparator})
			continue
		}
		e := winEntry{Label: strings.ReplaceAll(it.Label, "&", "&&")}
		if !it.Enabled {
			e.Flags |= mfGrayed
		}
		if it.Radio != nil {
			e.Flags |= mftRadio
			if *it.Radio {
				e.Flags |= mfChecked
			}
		}
		if len(it.Children) > 0 {
			e.Flags |= mfPopup
			e.Sub = winMenu(it.Children)
		} else {
			e.Cmd = uintptr(it.ID) + cmdOffset //nolint:gosec // the IDs of Menu are small and not negative
		}
		out = append(out, e)
	}
	return out
}

// menuCmdID returns the ID of the item of a command of TrackPopupMenu (false: no selection).
func menuCmdID(cmd uintptr) (int32, bool) {
	if cmd < cmdOffset {
		return 0, false
	}
	return int32(cmd - cmdOffset), true //nolint:gosec // a command of winMenu
}

// fixedUTF16 returns s as UTF-16 of at most n units (a field of NOTIFYICONDATAW has n+1 units with the end 0); a
// longer text ends with "…".
func fixedUTF16(s string, n int) []uint16 {
	u := utf16.Encode([]rune(s))
	if len(u) <= n {
		return u
	}
	u = u[:n-1]
	if last := u[len(u)-1]; last >= 0xd800 && last < 0xdc00 { // the first half of a pair: not without the second
		u = u[:len(u)-1]
	}
	return append(u, '…')
}

// balloon returns the title, the text and the flags of the balloon of a notification (Windows 10 and 11 show it as
// a toast). A critical notification has the warning icon; the others are quiet only when they are low.
func balloon(n Notification) (title, text []uint16, flags uint32) {
	flags = niifInfo
	switch n.Urgency {
	case 0:
		flags |= niifNoSound
	case 2:
		flags = niifWarning
	}
	body := n.Body
	if body == "" {
		body = " " // an empty text removes the balloon
	}
	return fixedUTF16(n.Title, infoTitleLen), fixedUTF16(body, infoChars), flags
}

// winTip returns the tooltip of the icon (tipText, at most 127 units).
func winTip(v View) []uint16 { return fixedUTF16(tipText(v), tipChars) }

// balloons are the open notifications of the tray of Windows. Windows shows one balloon of an icon at a time: the
// most urgent open notification shows (the newest of the same urgency). A close removes only its own key, and then the
// next open notification shows (plan 67 B16, TRAY-03).
type balloons struct {
	open []Notification // in the order of arrival
}

// add takes a notification or a close of a key.
func (b *balloons) add(n Notification) {
	for i := range b.open {
		if b.open[i].Key == n.Key {
			b.open = append(b.open[:i], b.open[i+1:]...)
			break
		}
	}
	if !n.Close {
		b.open = append(b.open, n)
	}
}

// current is the notification to show, or nil when no notification is open.
func (b *balloons) current() *Notification {
	var c *Notification
	for i := range b.open {
		if c == nil || b.open[i].Urgency >= c.Urgency {
			c = &b.open[i]
		}
	}
	return c
}

// shown is the key of current, or "".
func (b *balloons) shown() string {
	if c := b.current(); c != nil {
		return c.Key
	}
	return ""
}
