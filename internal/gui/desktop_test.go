package gui

import (
	"net/url"
	"strings"
	"testing"
)

// TestDesktopPage (release 0.29, plan 37 §3.4): only inside the tray; the switches are saved through the tray.
func TestDesktopPage(t *testing.T) {
	plain := newEnv(t)
	plain.login()
	if w := plain.req("GET", "/desktop", nil, nil); w.Code != 404 {
		t.Errorf("the page Desktop without the tray: %d", w.Code)
	}
	saved := map[string]bool{}
	events := []DesktopEvent{{Key: "connection", Label: "The connection", On: true}, {Key: "relay", Label: "A relay"}}
	e := newEnvWith(t, func(o *Options) {
		o.Desktop = &Desktop{Get: func() []DesktopEvent { return events }, Set: func(on map[string]bool) error {
			saved = on
			return nil
		}}
	})
	e.login()
	body := e.req("GET", "/desktop", nil, nil).Body.String()
	if !strings.Contains(body, `name="connection" value="on" checked`) || !strings.Contains(body, `name="relay" value="on">`) ||
		!strings.Contains(body, `href="/desktop"`) {
		t.Fatalf("the page Desktop: %s", body)
	}
	e.req("POST", "/desktop", url.Values{"relay": {"on"}}, nil)
	if saved["connection"] || !saved["relay"] {
		t.Errorf("saved: %v", saved)
	}
}

// TestNewLink: a new single-use secret for each link, with the page after "|" (a plain name only).
func TestNewLink(t *testing.T) {
	e := newEnv(t)
	a, b := e.s.NewLink("account"), e.s.NewLink("../x")
	ua, _ := url.Parse(a)
	ub, _ := url.Parse(b)
	if !strings.HasSuffix(ua.Fragment, "|account") || strings.Contains(ub.Fragment, "|") {
		t.Errorf("the links: %s %s", a, b)
	}
	if strings.SplitN(ua.Fragment, "|", 2)[0] == ub.Fragment {
		t.Error("the same secret twice")
	}
}
