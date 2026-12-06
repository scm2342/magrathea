package tray

// The parts of the menu bar of macOS (plan 51, ADR-0080) that do not need macOS: they have the tests of Linux.

// tipText is the tooltip of the icon: the state and each condition, one line each.
func tipText(v View) string {
	text := "Magrathea: " + v.Title
	for _, c := range append(v.Attention, v.Info...) {
		text += "\n" + c.Text
	}
	return text
}

// notifyArgs are the arguments of osascript for a notification (an unsigned binary without a bundle has no
// UNUserNotificationCenter). The title and the text are arguments of the script (argv), never a part of it.
func notifyArgs(n Notification) []string {
	return []string{"-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run", "Magrathea: " + n.Title, n.Body}
}
