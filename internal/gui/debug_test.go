package gui

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

func (f *fake) LocalDebug(context.Context) (*localv1.GetDebugResponse, error) {
	if f.debug != nil {
		return f.debug, nil
	}
	return &localv1.GetDebugResponse{UntilMs: f.now().Add(time.Hour).UnixMilli(), Scopes: []string{"logs", "state"},
		Queries: []*localv1.LocalDebugQuery{{Scope: "logs", Debugger: "carol", Origin: "mcp: tool", TimeMs: f.now().UnixMilli(),
			AnsweredMs: f.now().UnixMilli()}}}, nil
}

func (f *fake) SetLocalDebug(_ context.Context, req *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error) {
	f.record("debug " + map[bool]string{true: "on", false: "off"}[req.GetOn()] + " " + strings.Join(req.GetScopes(), ",") + " " +
		time.Duration(req.GetForMs()*int64(time.Millisecond)).String() + " " + req.GetMcpAlways() + " service=" + req.GetService())
	return &localv1.GetDebugResponse{}, nil
}

func (f *fake) DebugSessions(context.Context) ([]*apiv1.DebugSessionInfo, error) {
	return []*apiv1.DebugSessionInfo{{Device: "laptop", DeviceId: "dev_1", UntilMs: f.now().Add(time.Hour).UnixMilli(),
		Scopes: []string{"logs", "state"}}}, nil
}

func (f *fake) DebugQuery(_ context.Context, device, scope, level, origin string, wait time.Duration) (*apiv1.GetDebugAnswerResponse, error) {
	f.record("query " + device + " " + scope + " " + level + " " + origin)
	f.record("wait " + wait.String())
	return &apiv1.GetDebugAnswerResponse{Done: true, TimeMs: f.now().UnixMilli(), Data: []byte("<script>x</script> level=INFO"),
		ExpectedConfigVersion: 7, ExpectedConfigHash: []byte{0xab}}, nil
}

// TestDebugMode (release 0.17): "This device" turns the session on and off; the page Debug lists the sessions,
// runs a query (the data is escaped), and makes the changes of the admin with a review; the tab for a debugger
// without another role.
func TestDebugMode(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := e.req("GET", "/device", nil, nil).Body.String()
	for _, want := range []string{"Debug mode", "scopes logs, state", "carol through mcp: tool", "answered"} {
		if !strings.Contains(body, want) {
			t.Errorf("This device has no %q", want)
		}
	}
	e.req("POST", "/device/debug", url.Values{"action": {"on"}, "for": {"1h"}, "scope-state": {"on"}, "scope-logs": {"on"}}, nil)
	e.req("POST", "/device/debug", url.Values{"action": {"off"}}, nil)
	e.req("POST", "/device/debug", url.Values{"action": {"mcp-always"}, "on": {"on"}}, nil)
	for _, c := range []string{"debug on state,logs 1h0m0s ", "debug off  0s ", "debug off  0s on"} {
		if !e.f.called(c) {
			t.Errorf("no call %q in %q", c, e.f.calls)
		}
	}
	e.f.session, e.f.roles = true, []string{"debugger"}
	body = e.req("GET", "/device", nil, nil).Body.String()
	if !strings.Contains(body, `href="/debug"`) || strings.Contains(body, `href="/devices"`) {
		t.Error("the tabs of a debugger")
	}
	body = e.req("GET", "/debug", nil, nil).Body.String()
	if !strings.Contains(body, "laptop") || !strings.Contains(body, ">Query</button>") || strings.Contains(body, "Settings</h2>") {
		t.Errorf("the page Debug: %s", body)
	}
	w := e.req("POST", "/debug", url.Values{"device": {"laptop"}, "scope": {"state"}, "level": {"debug"}}, nil)
	body = w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "&lt;script&gt;") || strings.Contains(body, "<script>x") ||
		!strings.Contains(body, "configuration version 7 (hash ab)") || !e.f.called("query laptop state  ") {
		t.Errorf("the answer: %d %s", w.Code, body)
	}
	e.f.roles = []string{"owner"}
	if b := e.req("GET", "/debug", nil, nil).Body.String(); strings.Contains(b, ">Query</button>") || !strings.Contains(b, "Settings</h2>") {
		t.Error("an owner without the role debugger: no queries, the settings")
	}
	e.apply(e.req("POST", "/debug/settings/allowed", url.Values{"on": {"off"}}, nil))
	if o := e.f.lastOp(); o.GetSetDebugAllowed() == nil || o.GetSetDebugAllowed().GetAllowed() {
		t.Errorf("allowed: %v", o)
	}
	e.apply(e.req("POST", "/debug/settings/session", url.Values{"device": {"laptop"}, "on": {"on"}, "for": {"2h"},
		"scope-metrics": {"on"}}, nil))
	o := e.f.lastOp().GetSetDebugSession()
	if o.GetDeviceId() != "dev_laptop" || o.GetUntilMs() != e.now.Add(2*time.Hour).UnixMilli() || strings.Join(o.GetScopes(), ",") != "metrics" {
		t.Errorf("session: %v", o)
	}
	// Plan 65 §5: a session without an end (under a debug grant that permits it).
	e.apply(e.req("POST", "/debug/settings/session", url.Values{"device": {"laptop"}, "on": {"on"}, "for": {"no-end"},
		"scope-state": {"on"}}, nil))
	if o := e.f.lastOp().GetSetDebugSession(); o.GetUntilMs() != math.MaxInt64 {
		t.Errorf("a session without an end: %v", o)
	}
}

func (f *fake) LocalGrants(context.Context) ([]*localv1.LocalGrant, error) {
	if f.grantsDown {
		return nil, errors.New("no server node answered")
	}
	gs := []*localv1.LocalGrant{{DocumentId: "doc_1", Version: 2, Hash: []byte{0xab, 0xcd}, Title: "Help desk",
		Text: "<b>not bold</b>\nWith this grant, …"}}
	if f.carrier {
		gs = append(gs, &localv1.LocalGrant{DocumentId: "doc_c", Version: 1, Hash: []byte{0xcc, 0xdd}, Type: "carrier",
			Title: "Carry traffic", Text: "With this grant, this device can carry the traffic of others:\n- as the exit node lap"})
	}
	return gs, nil
}

// TestCarrierGrantPage (plan 47 §6.2): the carrier grant of this device on the page of the grants, with its kind,
// accept with the hash of the version of this device, and the withdrawal of an earlier acceptance.
func TestCarrierGrantPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.carrier = true
	body := e.req("GET", "/device/grant", nil, nil).Body.String()
	for _, want := range []string{"Grants of this device", "Carrier grant: this device carries the traffic", "the exit node lap",
		`name="hash" value="ccdd"`, "Withdraw an earlier acceptance"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	e.req("POST", "/device/grant", url.Values{"id": {"doc_c"}, "hash": {"ccdd"}, "action": {"accept"}}, nil)
	if !e.f.called("grant doc_c ccdd true") {
		t.Errorf("calls: %v", e.f.calls)
	}
}

func (f *fake) SetLocalGrant(_ context.Context, id string, hash []byte, accept bool) (*localv1.GetDebugResponse, error) {
	f.record(fmt.Sprintf("grant %s %x %v", id, hash, accept))
	return &localv1.GetDebugResponse{}, nil
}

// TestDebugGrantPage (release 0.40, plan 47 §6.1): the page shows the text of the grant as text (no HTML), accepts the
// version with the hash of the page, and "This device" shows the session of an admin with "End now".
func TestDebugGrantPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := e.req("GET", "/device/grant", nil, nil).Body.String()
	for _, want := range []string{"Help desk", "&lt;b&gt;not bold&lt;/b&gt;", "abcd", "Accept version 2"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "<b>not bold") {
		t.Error("the text as HTML")
	}
	e.req("POST", "/device/grant", url.Values{"id": {"doc_1"}, "hash": {"abcd"}, "action": {"accept"}}, nil)
	if !e.f.called("grant doc_1 abcd true") {
		t.Errorf("no acceptance in %q", e.f.calls)
	}
	if w := e.req("POST", "/device/grant", url.Values{"id": {"doc_1"}, "hash": {"zz"}, "action": {"accept"}}, nil); w.Code != http.StatusBadRequest {
		t.Errorf("a bad hash: %d", w.Code)
	}
	e.f.debug = &localv1.GetDebugResponse{AdminUntilMs: e.now.Add(time.Hour).UnixMilli(), Admin: "alice",
		Grant: &localv1.LocalGrant{Title: "Help desk", Version: 2, Limits: &signv1.DebugGrant{MaxSessionMs: 3600_000,
			Scopes: []string{"state"}, PauseMs: 86400_000}}}
	body = e.req("GET", "/device", nil, nil).Body.String()
	for _, want := range []string{"An admin (alice) started a debug session", "End now",
		"at most 1 hour, a pause of 1 day after your end, scopes state"} {
		if !strings.Contains(body, want) {
			t.Errorf("This device has no %q", want)
		}
	}
	// Plan 65 §5: a session without an end under a grant without the end by the user: no "End now", the withdrawal.
	e.f.debug = &localv1.GetDebugResponse{AdminUntilMs: math.MaxInt64, Admin: "alice",
		Grant: &localv1.LocalGrant{Title: "Kiosk", Version: 1, DocumentId: "doc_1", Limits: &signv1.DebugGrant{
			NoSessionEnd: true, NoUserEnd: true, Scopes: []string{"state"}}}}
	body = e.req("GET", "/device", nil, nil).Body.String()
	for _, want := range []string{"without an end", "only the withdrawal of the grant ends", "Withdraw the grant"} {
		if !strings.Contains(body, want) {
			t.Errorf("This device has no %q", want)
		}
	}
	if strings.Contains(body, "End now") || strings.Contains(body, "292277026") {
		t.Error("End now, or the end as a time, under a grant without the end by the user")
	}
}

// TestGrantPageWithoutNode (S-225): without a node, the page offers the withdrawal of the local copies by their type.
func TestGrantPageWithoutNode(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.grantsDown = true
	body := e.req("GET", "/device/grant", nil, nil).Body.String()
	if !strings.Contains(body, `name="id" value="carrier"`) || !strings.Contains(body, "Withdraw the locked settings") {
		t.Fatalf("the page without a node: %s", body)
	}
	e.req("POST", "/device/grant", url.Values{"id": {"carrier"}, "hash": {""}, "action": {"withdraw"}}, nil)
	if !e.f.called("grant carrier  false") {
		t.Errorf("calls: %v", e.f.calls)
	}
}

// TestDebugQueryWait (plan 55 §6): the time to wait for the answer of the device (admin debug -wait): by default
// 60 s, at most 2 minutes.
func TestDebugQueryWait(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session, e.f.roles = true, []string{"debugger"}
	if body := e.req("GET", "/debug", nil, nil).Body.String(); !strings.Contains(body, `name="wait" value="60s"`) {
		t.Fatalf("no field wait: %s", body)
	}
	e.req("POST", "/debug", url.Values{"device": {"laptop"}, "scope": {"state"}}, nil)
	if !e.f.called("wait 1m0s") {
		t.Errorf("default wait: %q", e.f.calls)
	}
	e.req("POST", "/debug", url.Values{"device": {"laptop"}, "scope": {"state"}, "wait": {"90s"}}, nil)
	if !e.f.called("wait 1m30s") {
		t.Errorf("wait 90s: %q", e.f.calls)
	}
	if body := e.req("POST", "/debug", url.Values{"device": {"laptop"}, "scope": {"state"}, "wait": {"10m"}}, nil).Body.String(); !strings.Contains(body, "at most 2m") {
		t.Errorf("wait 10m: %s", body)
	}
}

// TestDebugServiceConsent (plan 55 §6): the local consent for the debug sessions that an admin turns on (debug
// service on [-scope] [-for] | off).
func TestDebugServiceConsent(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.debug = &localv1.GetDebugResponse{Service: true, ServiceScopes: []string{"state"}}
	if body := e.req("GET", "/device", nil, nil).Body.String(); !strings.Contains(body, `value="service-off"`) ||
		!strings.Contains(body, "admin sessions: on (state") {
		t.Fatalf("no service consent on the page:\n%s", body)
	}
	e.f.debug = &localv1.GetDebugResponse{}
	if body := e.req("GET", "/device", nil, nil).Body.String(); !strings.Contains(body, `value="service-on"`) {
		t.Fatal("no form service on")
	}
	e.req("POST", "/device/debug", url.Values{"action": {"service-on"}, "service-scope-state": {"on"},
		"service-scope-logs": {"on"}, "service-for": {"3d"}}, nil)
	if !e.f.called("debug off state,logs 72h0m0s  service=on") {
		t.Errorf("service on: %q", e.f.calls)
	}
	e.req("POST", "/device/debug", url.Values{"action": {"service-on"}}, nil)
	if !e.f.called("debug off state 0s  service=on") {
		t.Errorf("service on with the defaults: %q", e.f.calls)
	}
	e.req("POST", "/device/debug", url.Values{"action": {"service-off"}}, nil)
	if !e.f.called("debug off  0s  service=off") {
		t.Errorf("service off: %q", e.f.calls)
	}
}
