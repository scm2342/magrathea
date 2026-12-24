package admin

// The reports of the devices (release 0.53, plan 65 §4, §7): the statistics, a read of identified values (a ticket,
// then each server node), and the values and the reads of the own devices. The frontends use the same texts. The
// values are data of a client: not verified (ADR-0014).

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/reports"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// ReportWindows returns the statistics of the reports from the day on (0: all).
func (c *Client) ReportWindows(ctx context.Context, fromDayMs int64, origin string) (*apiv1.ListReportWindowsResponse, error) {
	var out *apiv1.ListReportWindowsResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListReportWindows(ctx, connect.NewRequest(&apiv1.ListReportWindowsRequest{FromDayMs: fromDayMs,
			Origin: origin}))
		if err == nil {
			out = resp.Msg
			cleanWindows(out)
		}
		return err
	})
	return out, err
}

// S-502 (SR-2026-12-23; plan 65 §3.1): the client keeps only the known classes and the valid node IDs of an answer of
// a server node, and cleans the document ID; a compromised node can not put an escape sequence or a text for an AI
// tool into the CLI, the web GUI or MCP.

// knownClasses returns the classes of the list that Magrathea knows.
func knownClasses(classes []string) []string {
	return slices.DeleteFunc(slices.Clone(classes), func(c string) bool {
		return !slices.Contains(consent.ReportingClasses, c)
	})
}

// validNodes returns the valid IDs of server nodes of the list.
func validNodes(nodes []string) []string {
	return slices.DeleteFunc(slices.Clone(nodes), func(n string) bool { return !ids.Valid(ids.Node, n) })
}

// cleanWindows drops the classes of the statistics that Magrathea does not know, and cleans the document ID.
func cleanWindows(w *apiv1.ListReportWindowsResponse) {
	w.DocumentId = textsafe.Clean(w.GetDocumentId())
	w.Windows = slices.DeleteFunc(w.Windows, func(v *apiv1.ReportWindowView) bool {
		return !slices.Contains(consent.ReportingClasses, v.GetClass().GetName())
	})
}

// cleanStored drops the values of a class that Magrathea does not know.
func cleanStored(rs []*apiv1.StoredReport) []*apiv1.StoredReport {
	return slices.DeleteFunc(rs, func(r *apiv1.StoredReport) bool {
		return !slices.Contains(consent.ReportingClasses, r.GetClass())
	})
}

// ReportsResult is the answer of the server nodes to a read.
type ReportsResult struct {
	Ticket  string
	Classes []string
	Reports []*apiv1.StoredReport // the newest first
	// Missing are the server nodes that did not answer: the answer is incomplete.
	Missing []string
	// Truncated are the server nodes that have more values than one answer (S-512): the answer is incomplete.
	Truncated []string
}

// TruncatedText is the notice of an answer with more values than one answer of a node (S-512), "" when none.
func (r *ReportsResult) TruncatedText() string {
	if len(r.Truncated) == 0 {
		return ""
	}
	return "Incomplete: the server nodes " + strings.Join(r.Truncated, ", ") + " have more values than one answer " +
		"(only the newest " + strconv.Itoa(MaxStoredReports) + " of each node): read fewer devices or classes, or a " +
		"shorter time."
}

// MaxStoredReports is the most values of one server node in an answer (the newest).
const MaxStoredReports = 5000

// DeviceReports reads identified values: first the ticket (the audit), then each server node.
func (c *Client) DeviceReports(ctx context.Context, req *apiv1.StartReportReadRequest) (*ReportsResult, error) {
	var start *apiv1.StartReportReadResponse
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.StartReportRead(ctx, connect.NewRequest(req))
		if err == nil {
			start = resp.Msg
		}
		return err
	}); err != nil {
		return nil, err
	}
	out := &ReportsResult{Ticket: textsafe.Clean(start.GetTicket()), Classes: knownClasses(start.GetClasses())}
	out.Reports, out.Missing, out.Truncated = c.reportsOfNodes(ctx, validNodes(start.GetNodes()), start.GetTicket())
	return out, nil
}

// OwnReportReads returns the reads of the identified values of the own devices (no values).
func (c *Client) OwnReportReads(ctx context.Context) (*apiv1.ListOwnReportsResponse, error) {
	var own *apiv1.ListOwnReportsResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListOwnReports(ctx, connect.NewRequest(&apiv1.ListOwnReportsRequest{}))
		if err == nil {
			own = resp.Msg
		}
		return err
	})
	return own, err
}

// OwnReports returns the reads of the identified values of the own devices, and the values (each server node).
func (c *Client) OwnReports(ctx context.Context) (*apiv1.ListOwnReportsResponse, *ReportsResult, error) {
	own, err := c.OwnReportReads(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := &ReportsResult{}
	out.Reports, out.Missing, out.Truncated = c.reportsOfNodes(ctx, validNodes(own.GetNodes()), "")
	return own, out, nil
}

// reportsOfNodes asks each node (the fan-out of plan 65 §3.6), the newest values first.
func (c *Client) reportsOfNodes(ctx context.Context, nodes []string, ticket string) (all []*apiv1.StoredReport,
	missing, truncated []string) {
	for _, id := range nodes {
		err := c.call(agent.WithNode(ctx, id), func(h *http.Client, base string) error {
			s := apiv1connect.NewAdminServiceClient(h, base, serverOpts)
			resp, err := s.GetDeviceReports(ctx, connect.NewRequest(&apiv1.GetDeviceReportsRequest{Ticket: ticket}))
			if err == nil {
				all = append(all, cleanStored(resp.Msg.GetReports())...)
				if resp.Msg.GetTruncated() {
					truncated = append(truncated, id)
				}
			}
			return err
		})
		if err != nil {
			missing = append(missing, id)
		}
	}
	slices.SortStableFunc(all, func(a, b *apiv1.StoredReport) int {
		switch {
		case a.GetReceivedMs() > b.GetReceivedMs():
			return -1
		case a.GetReceivedMs() < b.GetReceivedMs():
			return 1
		}
		return strings.Compare(a.GetDevice(), b.GetDevice())
	})
	return all, missing, truncated
}

// HistogramText is a histogram for the frontends: "direct 3 (≤100ms 2, ≤1s 1); relay 1 (≤5s 1); no answer 2; tries 9".
func HistogramText(h *signv1.ReportHistogram) string {
	if h == nil {
		return "-"
	}
	part := func(name string, v []uint32) string {
		var sum uint32
		var b []string
		for i, n := range v {
			if n == 0 {
				continue
			}
			sum += n
			if i < len(reports.Bounds) {
				b = append(b, fmt.Sprintf("≤%s %d", time.Duration(reports.Bounds[i])*time.Millisecond, n))
			} else {
				b = append(b, fmt.Sprintf(">%s %d", time.Duration(reports.Bounds[len(reports.Bounds)-1])*time.Millisecond, n))
			}
		}
		if sum == 0 {
			return ""
		}
		return fmt.Sprintf("%s %d (%s)", name, sum, strings.Join(b, ", "))
	}
	var out []string
	for _, p := range []string{part("direct", h.GetDirect()), part("relay", h.GetRelay())} {
		if p != "" {
			out = append(out, p)
		}
	}
	if h.GetTimeouts() > 0 {
		out = append(out, fmt.Sprintf("no answer %d", h.GetTimeouts()))
	}
	if h.GetOldAddress() > 0 {
		out = append(out, fmt.Sprintf("old address %d", h.GetOldAddress()))
	}
	if len(out) == 0 {
		return "no new tunnels"
	}
	return strings.Join(out, "; ") + fmt.Sprintf("; tries %d", h.GetTries())
}

// StoredReportLines are the lines of a stored value: the time, the device, the class, then the data.
func StoredReportLines(r *apiv1.StoredReport) []string {
	head := fmt.Sprintf("%s %s %s (version %d, not verified):", time.UnixMilli(r.GetReceivedMs()).Format(time.DateTime),
		r.GetDevice(), r.GetClass(), r.GetVersion())
	return append([]string{head}, reportBody(r.GetReport())...)
}

// reportBody are the lines of the data of a report.
func reportBody(rep *signv1.DeviceReport) []string {
	var lines []string
	if h := rep.GetHealth(); h != nil {
		lines = append(lines, fmt.Sprintf("  version %s, %s, %d new tunnels, access %s, certificate %s",
			orDash(h.GetVersion()), orDash(h.GetPlatform()), h.GetTunnels(), h.GetAccess(), h.GetCertificate()))
		if h.GetTimes() != nil {
			lines = append(lines, "  the hour before: "+HistogramText(h.GetTimes()))
		}
	}
	for _, c := range rep.GetServices() {
		lines = append(lines, "  "+c.GetTarget()+": "+HistogramText(c.GetTimes()))
	}
	if h := rep.GetPeerKinds(); h != nil {
		lines = append(lines, "  user devices: "+HistogramText(h))
	}
	for _, c := range rep.GetPeers() {
		lines = append(lines, "  "+c.GetTarget()+": "+HistogramText(c.GetTimes()))
	}
	return lines
}

// SentReportLines are the lines of a report that this device sent: each class with its data.
func SentReportLines(timeMs int64, rep *signv1.DeviceReport) []string {
	head := fmt.Sprintf("%s %s (%s, number %d):", time.UnixMilli(timeMs).Format(time.DateTime),
		strings.Join(reports.Classes(rep), ", "), rep.GetLevel(), rep.GetSeq())
	return append([]string{head}, reportBody(rep)...)
}

// WindowLines are the lines of a closed window: the day, the class, then each cell.
func WindowLines(w *apiv1.ReportWindowView) []string {
	c := w.GetClass()
	lines := []string{fmt.Sprintf("%s %s (version %d, not verified):", time.UnixMilli(w.GetDayMs()).UTC().Format(time.DateOnly),
		c.GetName(), w.GetVersion())}
	for _, cell := range c.GetCells() {
		lines = append(lines, fmt.Sprintf("  %s, %d users: %s", cell.GetTarget(), cell.GetUsers(),
			HistogramText(cell.GetTimes())))
	}
	if c.GetHidden() > 0 {
		lines = append(lines, fmt.Sprintf("  %d hidden values (fewer users than the minimum group size)", c.GetHidden()))
	}
	return lines
}

// ReadLine is a read of the values of the own devices.
func ReadLine(r *apiv1.ReportReadView) string {
	by := r.GetReader()
	if r.GetOrigin() != "" {
		by += " through " + r.GetOrigin()
	}
	return fmt.Sprintf("%s %s read %s of %s (%s to %s)", time.UnixMilli(r.GetTimeMs()).Format(time.DateTime), by,
		strings.Join(r.GetClasses(), ", "), strings.Join(r.GetDevices(), ", "),
		time.UnixMilli(r.GetFromMs()).Format(time.DateTime), time.UnixMilli(r.GetToMs()).Format(time.DateTime))
}

// ReaderLine is a person who can read identified values now (the login and the classes).
func ReaderLine(r *apiv1.ReportReaderView) string {
	return r.GetLogin() + ": " + strings.Join(r.GetClasses(), ", ")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
