package gui

import (
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"net/http"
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

// TestForgetNetwork (release 0.33, plan 41 §2.2): the card with the typed name; a wrong name gives the error of the
// agent; without a node the page offers the deletion on this device only and shows the text for an admin; the second
// confirmation deletes; with a node: revoked. Devices: the self-revocation text of another device (P-12).
func TestForgetNetwork(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := e.req("GET", "/device", nil, nil).Body.String()
	if !strings.Contains(body, `action="/device/forget"`) || !strings.Contains(body, "Forget the network home") ||
		strings.Contains(body, "Delete on this device only") {
		t.Fatalf("the card: %s", body)
	}
	if w := e.req("GET", "/device/forget", nil, nil); w.Header().Get("Location") != "/device?forget=ask#h-forget" {
		t.Errorf("the link of the tray: %q", w.Header().Get("Location"))
	}
	if body := e.req("GET", "/device?forget=ask", nil, nil).Body.String(); !strings.Contains(body, "<details open><summary>Forget the network") {
		t.Errorf("the form is not open: %s", body)
	}
	w := e.req("POST", "/device/forget", url.Values{"network": {"other"}}, nil)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "does+not+match") && !strings.Contains(loc, "does%20not%20match") {
		t.Errorf("a wrong name: %q", loc)
	}
	// S-84 (SR-2026-12-03): the offer is the answer of the POST, not a URL (the signed text must not go into the
	// history of the browser); the page does not refresh itself, and it warns that the text stays valid.
	w = e.req("POST", "/device/forget", url.Values{"network": {"home"}}, nil)
	body = w.Body.String()
	if w.Code != http.StatusOK || w.Header().Get("Location") != "" || !strings.Contains(body, "no node answers") ||
		!strings.Contains(body, "MGL1:abc") || !strings.Contains(body, `<input type="hidden" name="local" value="on">`) ||
		!strings.Contains(body, "stays valid") || strings.Contains(body, `data-refresh=`) {
		t.Fatalf("the offer: %d %q %s", w.Code, w.Header().Get("Location"), body)
	}
	w = e.req("POST", "/device/forget", url.Values{"network": {"home"}, "local": {"on"}}, nil)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "Deleted") || strings.Contains(loc, "Revoked") ||
		!strings.Contains(loc, "join.mgjoin") {
		t.Errorf("the second confirmation: %q", loc)
	}
	e.f.forgetOK = true
	w = e.req("POST", "/device/forget", url.Values{"network": {"home"}}, nil)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "Revoked") {
		t.Errorf("with a node: %q", loc)
	}
	if !e.f.called("forget home false") || !e.f.called("forget home true") {
		t.Errorf("calls: %v", e.f.calls)
	}
	e.f.session = true
	if body := e.req("GET", "/devices", nil, nil).Body.String(); !strings.Contains(body, `action="/devices/left"`) {
		t.Fatalf("Devices without the self-revocation form: %s", body)
	}
	w = e.req("POST", "/devices/left", url.Values{"text": {"MGL1:new"}}, nil)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "Revoked") || !e.f.called("left MGL1:new") {
		t.Errorf("device left: %q", loc)
	}
	w = e.req("POST", "/devices/left", url.Values{"text": {"MGL1:old"}}, nil)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "revoked+before") && !strings.Contains(loc, "revoked%20before") {
		t.Errorf("device left again: %q", loc)
	}
}

// TestNewTunnels (plan 65 step a): This device shows the new tunnels of the device (the same texts as status -peers);
// no card without them.
func TestNewTunnels(t *testing.T) {
	e := newEnv(t)
	e.login()
	if body := e.req("GET", "/device", nil, nil).Body.String(); strings.Contains(body, "h-connects") {
		t.Fatalf("a card without new tunnels: %s", body)
	}
	e.f.status = func(st *localv1.GetStatusResponse) {
		st.Connects = []*localv1.LocalConnect{
			{TimeMs: 1_700_000_000_000, Peer: "10.87.0.9", Name: "nas", DurationMs: 2300, Path: "relay", Tries: 4,
				OldAddress: true},
			{TimeMs: 1_700_000_000_000, Peer: "10.87.0.7", DurationMs: 80, Path: "direct", Tries: 1, Cause: "network"},
		}
	}
	body := e.req("GET", "/device", nil, nil).Body.String()
	for _, want := range []string{`id="h-connects">New tunnels</h2>`, "<td>nas</td><td>2.3 s</td><td>through a relay</td>",
		"<td>4 tries, an old address</td>", "<td>10.87.0.7</td><td>0.08 s</td><td>direct</td>",
		"<td>1 try, after a network change</td>"} {
		if !strings.Contains(body, want) {
			t.Fatalf("no %q: %s", want, body)
		}
	}
}
