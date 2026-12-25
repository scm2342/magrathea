package gui

import (
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"net/url"
	"strings"
	"testing"
)

// TestFailuresAreErrors (the gallery review, finding 1): a refused form ("…; nothing changed.") and an error of the
// node go to the page as an error (red, role alert), not as a notice (green); the command of the offline root is a
// warning with the command apart (finding 13).
func TestFailuresAreErrors(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	w := e.req("POST", "/dns", url.Values{"name": {""}, "type": {"A"}, "value": {""}}, nil)
	loc := w.Header().Get("Location")
	u, _ := url.Parse(loc)
	if u.Query().Get("notice") != "" || !strings.Contains(u.Query().Get("error"), "nothing changed") {
		t.Fatalf("a refused form: %s", loc)
	}
	b := e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(b, `<p class="error" role="alert">A record needs`) || strings.Contains(b, `class="notice"`) {
		t.Fatalf("the error on the page: %s", b)
	}
	e.f.offlineRoot = true
	loc = e.req("POST", "/advanced/nodes/nod_n2/promote", url.Values{}, nil).Header().Get("Location")
	u, _ = url.Parse(loc)
	if u.Query().Get("notice") != "" || !strings.Contains(u.Query().Get("cmd"), "-root-key") {
		t.Fatalf("the offline root: %s", loc)
	}
	b = e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(b, `<p class="warn" role="status">This network has an offline root`) ||
		!strings.Contains(b, `<pre class="cmd">magrathea admin node promote`) {
		t.Fatalf("the command on the page: %s", b)
	}
}

// TestReviewDecision (the gallery review, findings 7 to 9): the button says the action and is red for a
// revocation; the approval shows the author and the operations; the warnings are apart from the effects.
func TestReviewDecision(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	loc := e.req("POST", "/devices/dev_laptop/revoke", url.Values{}, nil).Header().Get("Location")
	if b := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(b, `value="apply" class="danger">Revoke</button>`) {
		t.Errorf("the revocation: %s", b)
	}
	loc = e.req("POST", "/changes/chg_1/approve", url.Values{}, nil).Header().Get("Location")
	b := e.req("GET", loc, nil, nil).Body.String()
	for _, want := range []string{"Approve change set chg_1 by bob", `id="h-ops">Operations`, "Set device state",
		`value="apply" class="danger">Approve</button>`, "not verified"} { // the risk high: red (GUI review 0.54)
		if !strings.Contains(b, want) {
			t.Errorf("the approval has no %q: %s", want, b)
		}
	}
	lines, warns := reviewLines(&apiv1.Effects{ChangedHosts: []string{"a"}, Warnings: []string{"one\ntwo"}})
	if len(lines) != 1 || len(warns) != 1 || warns[0] != "one\ntwo" {
		t.Errorf("lines %q, warnings %q", lines, warns)
	}
}

// TestKillSwitchNote (release 0.35, plan 28): the devices page names a kill switch of Android that is not complete.
func TestKillSwitchNote(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	if b := e.req("GET", "/devices", nil, nil).Body.String(); strings.Contains(b, "kill switch") {
		t.Fatalf("no report: %s", b)
	}
	e.f.phoneVpn = &apiv1.AndroidVpn{AlwaysOn: true}
	if b := e.req("GET", "/devices", nil, nil).Body.String(); !strings.Contains(b, "kill switch: always-on, not blocking") {
		t.Fatalf("the state cell: %s", b)
	}
}

// TestHostFirewallNote (release 0.41, plan 54): the devices page names the firewall of a gateway or an exit node when
// it is not managed, or has a warning.
func TestHostFirewallNote(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	if b := e.req("GET", "/devices", nil, nil).Body.String(); strings.Contains(b, "firewall:") {
		t.Fatalf("no report: %s", b)
	}
	e.f.phoneFirewall = &apiv1.HostFirewall{Mode: "off"}
	if b := e.req("GET", "/devices", nil, nil).Body.String(); !strings.Contains(b, "firewall: off (no rules of Magrathea") {
		t.Fatalf("the state cell: %s", b)
	}
}

// TestRouteOverlapNote (questions 534, 535): the devices page and the page "This device" name a route of Magrathea that
// overlaps a local network of the device.
func TestRouteOverlapNote(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	if b := e.req("GET", "/devices", nil, nil).Body.String(); strings.Contains(b, "overlaps") {
		t.Fatalf("no report: %s", b)
	}
	e.f.phoneOverlaps = []*apiv1.RouteOverlap{{Route: "192.168.0.0/16", Path: "underlay"}}
	if b := e.req("GET", "/devices", nil, nil).Body.String(); !strings.Contains(b,
		"the route 192.168.0.0/16 overlaps a local network: a part stays on the local network") {
		t.Fatalf("the state cell: %s", b)
	}
	e.f.status = func(st *localv1.GetStatusResponse) {
		st.RouteOverlaps = []*apiv1.RouteOverlap{{Route: "192.168.0.0/16", Path: "underlay", Network: "192.168.1.0/24"}}
	}
	if b := e.req("GET", "/device", nil, nil).Body.String(); !strings.Contains(b,
		"the route 192.168.0.0/16 overlaps the local network 192.168.1.0/24") {
		t.Fatalf("this device: %s", b)
	}
}

// TestStateBadge (the gallery review, finding 5): the badge of a state is the state word; the rest of the cell
// (a restriction, the reason of an idle device) is text next to it, not in the badge.
func TestStateBadge(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.restricted = true
	b := e.req("GET", "/devices", nil, nil).Body.String()
	if !strings.Contains(b, `<span class="badge b-ok">active</span> <span class="state-note">restricted until`) {
		t.Fatalf("the state cell: %s", b)
	}
}
