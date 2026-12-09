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

// TestDesktopMenu (ADR-0084): the choice of a disconnect in the network menu (switch or ignore), only with Menu (Linux).
func TestDesktopMenu(t *testing.T) {
	mode := ""
	e := newEnvWith(t, func(o *Options) {
		o.Desktop = &Desktop{Get: func() []DesktopEvent { return nil }, Set: func(map[string]bool) error { return nil },
			Menu: func() string { return mode }, SetMenu: func(m string) error { mode = m; return nil }}
	})
	e.login()
	body := e.req("GET", "/desktop", nil, nil).Body.String()
	if !strings.Contains(body, `name="menu" value="switch" checked`) || !strings.Contains(body, `value="ignore">`) {
		t.Fatalf("the choice of the network menu: %s", body)
	}
	e.req("POST", "/desktop/menu", url.Values{"menu": {"ignore"}}, nil)
	if mode != "ignore" {
		t.Fatalf("mode %q", mode)
	}
	if w := e.req("POST", "/desktop/menu", url.Values{"menu": {"maybe"}}, nil); !strings.Contains(w.Header().Get("Location"),
		"nothing+changed") || mode != "ignore" {
		t.Errorf("a bad value: %s %q", w.Header().Get("Location"), mode)
	}
	plain := newEnvWith(t, func(o *Options) {
		o.Desktop = &Desktop{Get: func() []DesktopEvent { return nil }, Set: func(map[string]bool) error { return nil }}
	})
	plain.login()
	if strings.Contains(plain.req("GET", "/desktop", nil, nil).Body.String(), `name="menu"`) {
		t.Error("the choice without NetworkManager (macOS)")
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
