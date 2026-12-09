package gui

import (
	"strings"
	"testing"
)

// TestDesktopPageText: the switches of the notifications are a group with the legend "Notifications", and the page
// has no release numbers (no history in a user text).
func TestDesktopPageText(t *testing.T) {
	e := newEnvWith(t, func(o *Options) {
		o.Desktop = &Desktop{Get: func() []DesktopEvent { return []DesktopEvent{{Key: "connection", Label: "The connection"}} },
			Set: func(map[string]bool) error { return nil }}
	})
	e.login()
	body := e.req("GET", "/desktop", nil, nil).Body.String()
	if !strings.Contains(body, "<legend>Notifications</legend>") || strings.Contains(body, "(release") {
		t.Errorf("the page Desktop: %s", body)
	}
}
