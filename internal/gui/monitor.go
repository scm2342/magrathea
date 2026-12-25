package gui

// The page "Monitor" (plan 55 §6): magrathea monitor top (the server nodes, also as a live view), monitor logs and
// monitor traces of the recent records of the nodes. The records come from the nodes; the template escapes them.

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// monitorRoles are the roles of the MonitorService of the server nodes.
var monitorRoles = []string{"owner", "admin", "viewer", "monitor"}

// monitorMaxRows is the number of the newest records that the page shows (the nodes keep a limited buffer).
const monitorMaxRows = 1000

var logLevels = []string{"debug", "info", "warn", "error"}

type monitorView struct {
	Nodes                            []string
	Top                              []topRow
	Live                             bool
	Show, Node, Level, Component, Op string
	Levels                           []string
	Logs                             []logRow
	Spans                            []spanRow
	Errors                           []string // a node without an answer
	Dropped                          int      // the older records that the page does not show
	Max                              int
}

type topRow struct {
	Name, State string
	admin.NodeTop
}

type logRow struct{ Time, Node, Level, Component, Message, Attrs string }

type spanRow struct{ Time, Node, Duration, Name, Trace, Span, Parent, Error string }

func (s *Server) monitorRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /monitor", s.monitorPage)
}

// attrText is the attributes of a record, sorted by the key.
func attrText(m map[string]string) string {
	var kv []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		kv = append(kv, k+"="+m[k])
	}
	return strings.Join(kv, " ")
}

func (s *Server) monitorPage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "monitor", "Monitor")
	if !d.LoggedIn {
		http.Redirect(w, r, "/login?next=/monitor", http.StatusSeeOther)
		return
	}
	if !hasAny(d.Who.GetRoles(), monitorRoles...) {
		fail(w, r, "/device", "The monitor needs the role owner, admin, viewer or monitor.")
		return
	}
	q := r.URL.Query()
	v := &monitorView{Live: q.Get("live") == "on", Show: q.Get("show"), Node: q.Get("node"), Level: q.Get("level"),
		Component: strings.TrimSpace(q.Get("component")), Op: strings.TrimSpace(q.Get("operation")), Levels: logLevels, Max: monitorMaxRows}
	if v.Node == "" {
		v.Node = "all"
	}
	if v.Level == "" {
		v.Level = "info"
	}
	if !slices.Contains(logLevels, v.Level) || v.Show != "" && v.Show != "logs" && v.Show != "traces" {
		fail(w, r, "/monitor", "Monitor: an unknown level or view.")
		return
	}
	var nodes []*apiv1.ServerNode
	if err := s.do(r, func(ctx context.Context) error {
		l, err := s.b.Nodes(ctx)
		nodes = l.GetNodes()
		return err
	}); err != nil {
		d.Error = joinErr(d.Error, "Server nodes: "+errText(err))
	}
	var chosen []*apiv1.ServerNode
	for _, n := range nodes {
		v.Nodes = append(v.Nodes, n.GetName())
		if v.Node == "all" || v.Node == n.GetName() {
			chosen = append(chosen, n)
		}
	}
	if len(nodes) > 0 && len(chosen) == 0 {
		fail(w, r, "/monitor", "Monitor: no server node "+v.Node)
		return
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	v.Top = make([]topRow, len(nodes))
	for i, n := range nodes {
		wg.Go(func() {
			row := topRow{Name: n.GetName(), State: "up"}
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			if m, err := s.b.NodeMetrics(ctx, n.GetId()); err != nil {
				row.State = "unreachable"
			} else if row.NodeTop, err = admin.TopOf(m.GetText()); err != nil {
				row.State = "bad metrics"
			}
			v.Top[i] = row
		})
	}
	var logs []*apiv1.LogEntry
	var spans []*apiv1.SpanEntry
	if v.Show != "" {
		for _, n := range chosen {
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(r.Context(), s.o.Timeout)
				defer cancel()
				var err error
				if v.Show == "logs" {
					err = s.b.NodeLogs(ctx, n.GetId(), &apiv1.StreamLogsRequest{MinLevel: v.Level, Component: v.Component},
						func(e *apiv1.LogEntry) { mu.Lock(); logs = append(logs, e); mu.Unlock() })
				} else {
					err = s.b.NodeSpans(ctx, n.GetId(), &apiv1.StreamSpansRequest{Operation: v.Op},
						func(e *apiv1.SpanEntry) { mu.Lock(); spans = append(spans, e); mu.Unlock() })
				}
				if err != nil {
					mu.Lock()
					v.Errors = append(v.Errors, "node "+n.GetName()+": "+errText(err))
					mu.Unlock()
				}
			})
		}
	}
	wg.Wait()
	sort.Strings(v.Errors)
	sort.SliceStable(logs, func(i, j int) bool { return logs[i].GetTimeMs() > logs[j].GetTimeMs() }) // the newest first
	sort.SliceStable(spans, func(i, j int) bool { return spans[i].GetStartMs() > spans[j].GetStartMs() })
	if n := len(logs) + len(spans); n > monitorMaxRows {
		v.Dropped = n - monitorMaxRows
		logs, spans = logs[:min(len(logs), monitorMaxRows)], spans[:min(len(spans), monitorMaxRows)]
	}
	clock := func(ms int64) string { return time.UnixMilli(ms).Local().Format("2006-01-02 15:04:05.000") }
	for _, e := range logs {
		v.Logs = append(v.Logs, logRow{Time: clock(e.GetTimeMs()), Node: e.GetNodeName(), Level: e.GetLevel(),
			Component: e.GetComponent(), Message: e.GetMessage(), Attrs: attrText(e.GetAttrs())})
	}
	for _, e := range spans {
		v.Spans = append(v.Spans, spanRow{Time: clock(e.GetStartMs()), Node: e.GetNodeName(),
			Duration: fmt.Sprintf("%.1f ms", float64(e.GetDurationUs())/1000), Name: e.GetName(), Trace: e.GetTraceId(),
			Span: e.GetSpanId(), Parent: e.GetParentId(), Error: e.GetError()})
	}
	d.Refresh = refreshIf(v.Live, refreshLive)
	d.Page = v
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "monitor", d, http.StatusOK)
}
