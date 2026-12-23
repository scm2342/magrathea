package gui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

func (f *fake) ReportWindows(_ context.Context, from int64, origin string) (*apiv1.ListReportWindowsResponse, error) {
	f.record("windows " + origin)
	return &apiv1.ListReportWindowsResponse{DocumentId: "doc_R", Windows: []*apiv1.ReportWindowView{{DayMs: 0, Version: 2,
		Class: &raftv1.ReportWindowClass{Name: "services", Hidden: 3, Cells: []*raftv1.ReportWindowCell{{Target: "gitlab",
			Users: 6, Times: &signv1.ReportHistogram{Direct: []uint32{2}, Tries: 2}}}}}}}, nil
}

func (f *fake) DeviceReports(_ context.Context, req *apiv1.StartReportReadRequest) (*admin.ReportsResult, error) {
	f.record("read " + strings.Join(req.GetDevices(), ",") + " " + strings.Join(req.GetClasses(), ",") + " " +
		req.GetOrigin())
	return &admin.ReportsResult{Classes: []string{"health"}, Reports: []*apiv1.StoredReport{{Device: "laptop",
		Class: "health", Version: 2, Report: &signv1.DeviceReport{Health: &signv1.ReportHealth{Version: "<b>0.53</b>"}}}}}, nil
}

func (f *fake) OwnReports(context.Context) (*apiv1.ListOwnReportsResponse, *admin.ReportsResult, error) {
	return &apiv1.ListOwnReportsResponse{Reads: []*apiv1.ReportReadView{{Reader: "alice", Origin: "mcp: tool",
			Devices: []string{"laptop"}, Classes: []string{"health"}}}},
		&admin.ReportsResult{Reports: []*apiv1.StoredReport{{Device: "laptop", Class: "health",
			Report: &signv1.DeviceReport{Health: &signv1.ReportHealth{Tunnels: 7}}}}, Missing: []string{"nod_2"}}, nil
}

func (f *fake) LocalSentReports(context.Context) ([]*localv1.SentReport, error) {
	return []*localv1.SentReport{{TimeMs: 1000, Report: &signv1.DeviceReport{Level: "identified", Seq: 4,
		Health: &signv1.ReportHealth{Version: "0.53.0"}}}}, nil
}

// TestReportsPage (plan 65 §4, §7): each user sees the reads, the values and the sent reports of the own devices,
// and the export; the readers see the statistics and read identified values (the values are escaped); a user
// without a reader role gets neither.
func TestReportsPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/reports", nil, nil).Body.String()
	for _, want := range []string{"alice through mcp: tool read health of laptop", "7 new tunnels", "nod_2",
		"health (identified, number 4)", "Statistics", "gitlab, 6 users", "3 hidden values", "Read the identified"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	w := e.req("POST", "/reports", url.Values{"devices": {"laptop, phone"}, "classes": {"health"}, "since": {"2h"}}, nil)
	body = w.Body.String()
	if w.Code != http.StatusOK || !e.f.called("read laptop,phone health ") || !strings.Contains(body, "&lt;b&gt;0.53") ||
		strings.Contains(body, "<b>0.53") {
		t.Errorf("the read: %d %q %s", w.Code, e.f.calls, body)
	}
	w = e.req("GET", "/reports/export", nil, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"reader":"alice"`) ||
		!strings.Contains(w.Header().Get("Content-Disposition"), "magrathea-reports.json") {
		t.Errorf("the export: %d %s", w.Code, w.Body)
	}
	e.f.roles = []string{"monitor"}
	body = e.req("GET", "/reports", nil, nil).Body.String()
	if strings.Contains(body, "Statistics") || strings.Contains(body, "Read the identified") ||
		!strings.Contains(body, "Who read the values of your devices") {
		t.Errorf("the page of a monitor: %s", body)
	}
	n := len(e.f.calls)
	e.req("POST", "/reports", url.Values{"all": {"on"}}, nil)
	for _, c := range e.f.calls[n:] {
		if strings.HasPrefix(c, "read ") {
			t.Errorf("a monitor read: %q", c)
		}
	}
}
