package gui

// The page "Reports" (release 0.53, plan 65 §4, §7): for each user the reads of the identified values of the own
// devices, the stored values and an export, and the reports that this device sent; for the readers the statistics
// and the read of identified values (an audit event that the users of the devices see). The values come from the
// devices: not verified (ADR-0014).

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// reportsView is the page.
type reportsView struct {
	Reads      []string // the reads of the own devices
	Readers    []string // the persons who can read identified values now
	Values     []reportBlock
	Sent       []reportBlock
	SentErr    string
	Missing    string // the server nodes that did not answer
	Truncated  string // the notice of the nodes with more values than one answer (S-512)
	Statistics bool   // the roles can read the statistics (the server nodes check the version too)
	Owner      bool   // the request of the reports of a service device
	Reader     bool   // the roles can read identified values of some class
	Document   string
	Windows    []reportBlock
	WindowsErr string
	Days       int
	// The answer of a read of identified values.
	Read                     *reportRead
	ReadErr                  string
	FormDevices, FormClasses string
	FormSince                string
	FormAll                  bool
}

type reportBlock struct {
	Head  string
	Lines []string
}

type reportRead struct {
	Classes   string
	Values    []reportBlock
	Missing   string
	Truncated string
}

func blocks(lines []string) reportBlock {
	if len(lines) == 0 {
		return reportBlock{}
	}
	return reportBlock{Head: lines[0], Lines: lines[1:]}
}

func (s *Server) reportsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /reports", s.reportsPage)
	mux.HandleFunc("POST /reports", s.reportsPage)
	mux.HandleFunc("GET /reports/export", s.reportsExport)
	mux.HandleFunc("POST /reports/service", s.reportsService)
}

// reportsService is the request of the reports of a service device (plan 65 §3.5; high, only owners): a change with
// the review.
func (s *Server) reportsService(w http.ResponseWriter, r *http.Request) {
	const back = "/reports"
	name, on := strings.TrimSpace(r.PostFormValue("device")), r.PostFormValue("on") == "on"
	var hosts []*apiv1.Device
	if err := s.do(r, func(ctx context.Context) (err error) { hosts, err = s.b.Hosts(ctx); return err }); err != nil {
		fail(w, r, back, "The reports of a service device: "+errText(err))
		return
	}
	i := slices.IndexFunc(hosts, func(h *apiv1.Device) bool { return h.GetName() == name && !h.GetServerNode() })
	if i < 0 {
		fail(w, r, back, "The reports of a service device: no device has the name \""+name+"\"; nothing changed.")
		return
	}
	s.change(w, r, back, "The reports of the service device "+name+": "+onOff(on),
		"The device sends the reports only after the local consent of its root (magrathea reports service on). "+
			"Off: it sends none, and the server nodes delete its identified values.",
		admin.Op(&raftv1.SetServiceReporting{DeviceId: hosts[i].GetId(), On: on}))
}

// reportsPage shows the page; a POST reads identified values.
func (s *Server) reportsPage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "reports", "Reports")
	if !d.LoggedIn {
		http.Redirect(w, r, "/login?next=/reports", http.StatusSeeOther)
		return
	}
	roles := d.Who.GetRoles()
	v := &reportsView{Statistics: hasAny(roles, "owner", "admin", "viewer"), Owner: hasAny(roles, "owner"),
		Reader: hasAny(roles, "owner", "admin", "viewer", "debugger"), Days: 7, FormSince: "24h"}
	if r.Method == http.MethodPost && v.Reader {
		v.Read, v.ReadErr = s.reportsRead(r, v)
	}
	var own *apiv1.ListOwnReportsResponse
	var vals *admin.ReportsResult
	if err := s.do(r, func(ctx context.Context) (err error) { own, vals, err = s.b.OwnReports(ctx); return err }); err != nil {
		d.Error = addErr(d.Error, "reports", err)
	} else {
		for _, rd := range own.GetReads() {
			v.Reads = append(v.Reads, admin.ReadLine(rd))
		}
		for _, rd := range own.GetReaders() {
			v.Readers = append(v.Readers, admin.ReaderLine(rd))
		}
		for _, x := range vals.Reports {
			v.Values = append(v.Values, blocks(admin.StoredReportLines(x)))
		}
		v.Missing, v.Truncated = strings.Join(vals.Missing, ", "), vals.TruncatedText()
	}
	if !s.o.InApp { // the agent socket of this device
		var sent []*localv1.SentReport
		if err := s.local(r, func(ctx context.Context) (err error) { sent, err = s.b.LocalSentReports(ctx); return err }); err != nil {
			v.SentErr = err.Error()
		}
		for _, x := range sent {
			v.Sent = append(v.Sent, blocks(admin.SentReportLines(x.GetTimeMs(), x.GetReport())))
		}
	}
	if v.Statistics {
		from := s.o.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -v.Days).UnixMilli()
		var ws *apiv1.ListReportWindowsResponse
		if err := s.do(r, func(ctx context.Context) (err error) { ws, err = s.b.ReportWindows(ctx, from, ""); return err }); err != nil {
			v.WindowsErr = errText(err)
		} else {
			v.Document = ws.GetDocumentId()
			for _, x := range ws.GetWindows() {
				v.Windows = append(v.Windows, blocks(admin.WindowLines(x)))
			}
		}
	}
	d.Page = v
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "reports", d, http.StatusOK)
}

// reportsRead reads the identified values of the form (the ticket is an audit event).
func (s *Server) reportsRead(r *http.Request, v *reportsView) (*reportRead, string) {
	v.FormDevices, v.FormClasses = strings.TrimSpace(r.PostFormValue("devices")), strings.TrimSpace(r.PostFormValue("classes"))
	v.FormSince, v.FormAll = r.PostFormValue("since"), r.PostFormValue("all") == "on"
	since, err := parseDuration(v.FormSince, 24*time.Hour)
	if err != nil || since <= 0 {
		return nil, "the time back: a duration such as 24h"
	}
	req := &apiv1.StartReportReadRequest{All: v.FormAll, FromMs: s.o.Now().Add(-since).UnixMilli()}
	if !v.FormAll {
		req.Devices = strings.Fields(strings.ReplaceAll(v.FormDevices, ",", " "))
		if len(req.Devices) == 0 {
			return nil, "name the devices, or select all devices"
		}
	}
	if v.FormClasses != "" {
		req.Classes = strings.Fields(strings.ReplaceAll(v.FormClasses, ",", " "))
	}
	var res *admin.ReportsResult
	if err := s.do(r, func(ctx context.Context) (err error) { res, err = s.b.DeviceReports(ctx, req); return err }); err != nil {
		return nil, errText(err)
	}
	out := &reportRead{Classes: strings.Join(res.Classes, ", "), Missing: strings.Join(res.Missing, ", "),
		Truncated: res.TruncatedText()}
	for _, x := range res.Reports {
		out.Values = append(out.Values, blocks(admin.StoredReportLines(x)))
	}
	return out, ""
}

// reportsExport is the export of the own data (plan 65 §4.1): the reads and the stored values as JSON.
func (s *Server) reportsExport(w http.ResponseWriter, r *http.Request) {
	var own *apiv1.ListOwnReportsResponse
	var vals *admin.ReportsResult
	if err := s.do(r, func(ctx context.Context) (err error) { own, vals, err = s.b.OwnReports(ctx); return err }); err != nil {
		fail(w, r, "/reports", "Export: "+errText(err))
		return
	}
	reads, err := protojson.Marshal(&apiv1.ListOwnReportsResponse{Reads: own.GetReads()})
	values := []json.RawMessage{}
	for _, x := range vals.Reports {
		b, e := protojson.Marshal(x)
		if e != nil {
			err = e
		}
		values = append(values, b)
	}
	if err != nil {
		fail(w, r, "/reports", "Export: "+errText(err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="magrathea-reports.json"`)
	_ = json.NewEncoder(w).Encode(map[string]any{"reads": json.RawMessage(reads), "values": values,
		"missing_nodes": vals.Missing})
}
