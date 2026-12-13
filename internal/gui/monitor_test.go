package gui

import (
	"context"
	"errors"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

func (f *fake) NodeMetrics(_ context.Context, id string) (*apiv1.GetMetricsResponse, error) {
	if id == "nod_n2" {
		return nil, errors.New("unreachable")
	}
	return &apiv1.GetMetricsResponse{Text: []byte("# TYPE magrathea_raft_leader gauge\nmagrathea_raft_leader 1\n" +
		"# TYPE magrathea_raft_applied_index gauge\nmagrathea_raft_applied_index 4711\n" +
		"# TYPE magrathea_renewals_total counter\nmagrathea_renewals_total{result=\"ok\"} 9\n" +
		"magrathea_renewals_total{result=\"error\"} 2\n")}, nil
}

func (f *fake) NodeLogs(_ context.Context, id string, req *apiv1.StreamLogsRequest, fn func(*apiv1.LogEntry)) error {
	f.record("logs " + id + " " + req.GetMinLevel() + " " + req.GetComponent())
	if req.GetFollow() {
		return errors.New("follow in the GUI")
	}
	fn(&apiv1.LogEntry{TimeMs: f.now().UnixMilli(), Level: "warn", Message: "the <b>quorum</b> is small",
		Component: "raft", Attrs: map[string]string{"voters": "2"}, NodeId: id, NodeName: strings.TrimPrefix(id, "nod_")})
	return nil
}

func (f *fake) NodeSpans(_ context.Context, id string, req *apiv1.StreamSpansRequest, fn func(*apiv1.SpanEntry)) error {
	f.record("spans " + id + " " + req.GetOperation())
	fn(&apiv1.SpanEntry{StartMs: f.now().UnixMilli(), DurationUs: 2500, Name: "magrathea.api.v1.EnrollService/Renew",
		TraceId: "t1", SpanId: "s1", Error: "denied", NodeId: id, NodeName: strings.TrimPrefix(id, "nod_")})
	return nil
}

// TestMonitorPage (plan 55 §6): monitor top as the table of the server nodes (a node without an answer is
// unreachable), the live view, monitor logs with -node, -level and -component, monitor traces with -operation; the role
// monitor sees the page; a user without a role of the monitor does not.
func TestMonitorPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.roles = []string{"monitor"}
	b := e.req("GET", "/monitor", nil, nil).Body.String()
	for _, want := range []string{`href="/monitor"`, "4711", "9/2", "unreachable", `<option value="n2">`} {
		if !strings.Contains(b, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	if strings.Contains(b, "data-refresh") {
		t.Error("the page refreshes without the live view")
	}
	if b := e.req("GET", "/monitor?live=on", nil, nil).Body.String(); !strings.Contains(b, `data-refresh="5"`) {
		t.Error("the live view does not refresh")
	}
	b = e.req("GET", "/monitor?show=logs&node=n1&level=warn&component=raft", nil, nil).Body.String()
	if !e.f.called("logs nod_n1 warn raft") || e.f.called("logs nod_n2") {
		t.Errorf("logs: %v", e.f.calls)
	}
	if !strings.Contains(b, "the &lt;b&gt;quorum&lt;/b&gt; is small") || !strings.Contains(b, "voters=2") {
		t.Errorf("the logs are not on the page:\n%s", b)
	}
	b = e.req("GET", "/monitor?show=traces&node=all&operation=magrathea.api.v1.EnrollService", nil, nil).Body.String()
	if !e.f.called("spans nod_n1 magrathea.api.v1.EnrollService") || !e.f.called("spans nod_n2") ||
		!strings.Contains(b, "EnrollService/Renew") || !strings.Contains(b, "2.5 ms") || !strings.Contains(b, "denied") {
		t.Errorf("traces: %v\n%s", e.f.calls, b)
	}
	if w := e.req("GET", "/monitor?show=logs&level=loud", nil, nil); !strings.Contains(w.Header().Get("Location"), "error=") {
		t.Errorf("a bad level: %v", w.Header())
	}
	e.f.roles = []string{"debugger"}
	if w := e.req("GET", "/monitor", nil, nil); !strings.Contains(w.Header().Get("Location"), "error=") {
		t.Errorf("a debugger sees the monitor: %d %v", w.Code, w.Header())
	}
	if b := e.req("GET", "/debug", nil, nil).Body.String(); strings.Contains(b, `href="/monitor"`) {
		t.Error("a debugger has the tab Monitor")
	}
}
