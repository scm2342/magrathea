package gui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

func (f *fake) LocalDebug(context.Context) (*localv1.GetDebugResponse, error) {
	return &localv1.GetDebugResponse{UntilMs: f.now().Add(time.Hour).UnixMilli(), Scopes: []string{"logs", "state"},
		Queries: []*localv1.LocalDebugQuery{{Scope: "logs", Debugger: "carol", Origin: "mcp: tool", TimeMs: f.now().UnixMilli(),
			AnsweredMs: f.now().UnixMilli()}}}, nil
}

func (f *fake) SetLocalDebug(_ context.Context, req *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error) {
	f.record("debug " + map[bool]string{true: "on", false: "off"}[req.GetOn()] + " " + strings.Join(req.GetScopes(), ",") + " " +
		time.Duration(req.GetForMs()*int64(time.Millisecond)).String() + " " + req.GetMcpAlways())
	return &localv1.GetDebugResponse{}, nil
}

func (f *fake) DebugSessions(context.Context) ([]*apiv1.DebugSessionInfo, error) {
	return []*apiv1.DebugSessionInfo{{Device: "laptop", DeviceId: "dev_1", UntilMs: f.now().Add(time.Hour).UnixMilli(),
		Scopes: []string{"logs", "state"}}}, nil
}

func (f *fake) DebugQuery(_ context.Context, device, scope, level, origin string, _ time.Duration) (*apiv1.GetDebugAnswerResponse, error) {
	f.record("query " + device + " " + scope + " " + level + " " + origin)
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
}
