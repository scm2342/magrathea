package gui

import (
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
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

// TestConnectionSwitch (release 0.33, ADR-0066): the card "Connection" shows only when the setting permits the
// switch or the device is disconnected; the buttons call SetConnected.
func TestConnectionSwitch(t *testing.T) {
	e := newEnv(t)
	e.login()
	if body := e.req("GET", "/device", nil, nil).Body.String(); strings.Contains(body, "h-connection") {
		t.Fatalf("the card shows without the permission: %s", body)
	}
	e.f.status = func(st *localv1.GetStatusResponse) { st.DisconnectPermitted = true }
	body := e.req("GET", "/device", nil, nil).Body.String()
	if !strings.Contains(body, `name="connected" value="off"`) || !strings.Contains(body, "Disconnect</button>") {
		t.Fatalf("no Disconnect: %s", body)
	}
	w := e.req("POST", "/device/connection", url.Values{"connected": {"off"}}, nil)
	if loc := w.Header().Get("Location"); w.Code != 303 || !strings.Contains(loc, "Disconnected") ||
		len(e.f.connected) != 1 || e.f.connected[0] {
		t.Errorf("Disconnect: %d %q %v", w.Code, loc, e.f.connected)
	}
	e.f.status = func(st *localv1.GetStatusResponse) {
		st.DisconnectedMs, st.DisconnectedBy, st.NebulaRunning = 1_700_000_000_000, "alice", false
	}
	body = e.req("GET", "/device", nil, nil).Body.String()
	if !strings.Contains(body, "Disconnected by alice") || !strings.Contains(body, `name="connected" value="on"`) {
		t.Fatalf("no Connect: %s", body)
	}
	e.req("POST", "/device/connection", url.Values{"connected": {"on"}}, nil)
	if len(e.f.connected) != 2 || !e.f.connected[1] {
		t.Errorf("Connect: %v", e.f.connected)
	}
}
