package mcp

import (
	"context"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

func (f *fake) ReportWindows(_ context.Context, _ int64, origin string) (*apiv1.ListReportWindowsResponse, error) {
	f.origin = origin
	return &apiv1.ListReportWindowsResponse{DocumentId: "doc_R", Windows: []*apiv1.ReportWindowView{{DayMs: 86_400_000,
		Version: 2, Class: &raftv1.ReportWindowClass{Name: "services", Hidden: 1, Cells: []*raftv1.ReportWindowCell{{
			Target: "gitlab\x1b[31m", Users: 5, Times: &signv1.ReportHistogram{Direct: []uint32{3}, Tries: 4}}}}}}}, f.auth()
}

func (f *fake) DeviceReports(_ context.Context, req *apiv1.StartReportReadRequest) (*admin.ReportsResult, error) {
	f.origin = req.GetOrigin()
	return &admin.ReportsResult{Classes: []string{"health"}, Missing: []string{"nod_2"},
		Reports: []*apiv1.StoredReport{{Device: "laptop", Class: "health", ReceivedMs: 1000, Version: 2,
			Report: &signv1.DeviceReport{Health: &signv1.ReportHealth{Version: "0.53.0", Tunnels: 4}}}}}, f.auth()
}

func (f *fake) OwnReportReads(context.Context) (*apiv1.ListOwnReportsResponse, error) {
	return &apiv1.ListOwnReportsResponse{Reads: []*apiv1.ReportReadView{{Reader: "alice", Origin: "mcp: test client",
		Devices: []string{"laptop"}, Classes: []string{"health"}, TimeMs: 1000}}}, f.auth()
}

// TestReportsTools (plan 65 §4, R-13): the tools give the origin of the AI tool to the server nodes (the readers and
// the audit), clean the values of the devices and mark them as not verified.
func TestReportsTools(t *testing.T) {
	f := &fake{}
	cs := connect2(t, f, Options{})
	out, isErr := call(t, cs, "reports_aggregates", map[string]any{})
	if isErr || !strings.Contains(out, `"users":5`) || strings.Contains(out, "\x1b") || strings.Contains(out, `\u001b`) ||
		!strings.Contains(out, "not verified") || f.origin != "mcp: test client" {
		t.Errorf("reports_aggregates: %s (origin %q)", out, f.origin)
	}
	f.origin = ""
	out, isErr = call(t, cs, "reports_device", map[string]any{"devices": []string{"laptop"}})
	if isErr || !strings.Contains(out, "0.53.0") || !strings.Contains(out, "nod_2") || f.origin != "mcp: test client" {
		t.Errorf("reports_device: %s (origin %q)", out, f.origin)
	}
	out, isErr = call(t, cs, "list_own_report_reads", map[string]any{})
	if isErr || !strings.Contains(out, `"reader":"alice"`) {
		t.Errorf("list_own_report_reads: %s", out)
	}
}
