package gui

import (
	"net/url"
	"strings"
	"testing"
)

// TestReconnectTunnel (release 0.28, plan 36): "Reconnect" for each tunnel and "Reconnect all" on This device (as
// magrathea tunnel close); local forms (they stay on a read-only device).
func TestReconnectTunnel(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := e.req("GET", "/device", nil, nil).Body.String()
	if !strings.Contains(body, `<input type="hidden" name="peer" value="10.87.0.1">`) || !strings.Contains(body, "Reconnect all") ||
		!strings.Contains(body, `action="/device/tunnel" class="inline local"`) {
		t.Fatalf("This device has no Reconnect: %s", body)
	}
	w := e.req("POST", "/device/tunnel", url.Values{"peer": {"10.87.0.1"}}, nil)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "Closed") || len(e.f.closedTunnels) != 1 ||
		e.f.closedTunnels[0] != "10.87.0.1 false" {
		t.Errorf("Reconnect: %q %v", loc, e.f.closedTunnels)
	}
	e.req("POST", "/device/tunnel", url.Values{"all": {"on"}}, nil)
	if len(e.f.closedTunnels) != 2 || e.f.closedTunnels[1] != " true" {
		t.Errorf("Reconnect all: %v", e.f.closedTunnels)
	}
}
