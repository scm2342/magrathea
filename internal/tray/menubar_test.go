package tray

import (
	"slices"
	"strings"
	"testing"
)

// TestNotifyArgs (plan 51, ADR-0080): the notification of macOS goes through osascript; the title and the text are
// arguments of the script, not a part of it (a text from the network can not change the script). The title is that of
// Linux: it starts with "Magrathea" already.
func TestNotifyArgs(t *testing.T) {
	n := Notification{Title: `a "title"`, Body: `x" & do shell script "touch /tmp/p`}
	args := notifyArgs(n)
	script := strings.Join(args[:len(args)-2], " ")
	if strings.Contains(script, n.Title) || strings.Contains(script, "touch") {
		t.Fatalf("the text is in the script: %q", args)
	}
	if !slices.Equal(args[len(args)-2:], []string{n.Title, n.Body}) {
		t.Errorf("the arguments: %q", args)
	}
}

// TestToolTip: the tooltip of the menu bar has the state and each condition.
func TestToolTip(t *testing.T) {
	v := View{Title: "connected", Attention: []Condition{{Text: "update necessary"}}, Info: []Condition{{Text: "exit eu-1"}}}
	if got := tipText(v); got != "Magrathea: connected\nupdate necessary\nexit eu-1" {
		t.Errorf("tooltip %q", got)
	}
}
