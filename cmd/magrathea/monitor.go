package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/scm2342/magrathea/internal/textsafe"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/generation"
	"google.golang.org/protobuf/proto"
)

const monitorUsage = `usage: magrathea monitor [-dir <dir>] [-socket <socket>] <command>

The telemetry of all server nodes (plans/12). It needs a session with the role owner, admin, viewer or monitor.

  logs [-node <name>] [-level warn] [-component raft] [-follow] [-json]
                                     the recent logs of the nodes (their ring buffers)
  traces [-node <name>] [-operation <prefix>] [-follow]
                                     the recent spans of the nodes (sampled; their ring buffers)
  top [-once] [-interval 2s]         a live summary: nodes, leader, quorum, staleness, renewals, anomalies
  serve [-listen 127.0.0.1:9466] [-token-file <file>]
                                     /metrics of all nodes (label node), /metrics/<node>, /sd (Prometheus HTTP
                                     service discovery); each request needs "Authorization: Bearer <token>"
`

func monitorMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("magrathea monitor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", clientDefaultDir(), "state directory of the agent of this device")
	socket := fs.String("socket", "", "agent socket (default "+defaultSocket+")")
	fs.Usage = func() { fmt.Fprint(stderr, monitorUsage) }
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fs.Usage()
		return 2
	}
	c, err := openClient(*dir, *socket)
	if err != nil {
		fmt.Fprintf(stderr, "magrathea monitor: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sub, rest := fs.Arg(0), fs.Args()[1:]
	switch sub {
	case "logs":
		err = monitorLogs(ctx, c, rest, stdout, stderr)
	case "top":
		err = monitorTop(ctx, c, rest, stdout, stderr)
	case "traces":
		err = monitorTraces(ctx, c, rest, stdout, stderr)
	case "serve":
		err = monitorServe(ctx, c, rest, stdout, stderr)
	default:
		fs.Usage()
		return 2
	}
	if errors.Is(err, errUsage) {
		fs.Usage()
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "magrathea monitor %s: %v\n", sub, err)
		return 1
	}
	return 0
}

// serverNode is a node of the cluster: its ID and name.
type serverNode struct{ id, name string }

func monitorNodes(ctx context.Context, c *admin.Client, only string) ([]serverNode, error) {
	r, err := c.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	var out []serverNode
	for _, n := range r.GetNodes() {
		if only == "" || only == "all" || only == n.GetName() {
			out = append(out, serverNode{n.GetId(), n.GetName()})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no server node %q", only)
	}
	return out, nil
}

func monitorLogs(ctx context.Context, c *admin.Client, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	node := fs.String("node", "all", "the name of a server node, or all")
	level := fs.String("level", "info", "the lowest level: debug, info, warn, error")
	component := fs.String("component", "", "only this component (for example raft)")
	follow := fs.Bool("follow", false, "also the new logs, until Ctrl-C")
	asJSON := fs.Bool("json", false, "one JSON object for each line")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	nodes, err := monitorNodes(ctx, c, *node)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var all []*apiv1.LogEntry
	print := func(e *apiv1.LogEntry) {
		if *asJSON {
			b, _ := json.Marshal(map[string]any{"node": e.GetNodeName(), "time": time.UnixMilli(e.GetTimeMs()).UTC().Format(time.RFC3339Nano),
				"level": e.GetLevel(), "component": e.GetComponent(), "msg": e.GetMessage(), "attrs": e.GetAttrs()})
			fmt.Fprintln(stdout, string(b))
			return
		}
		keys := make([]string, 0, len(e.GetAttrs()))
		for k := range e.GetAttrs() {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var kv []string
		for _, k := range keys {
			kv = append(kv, k+"="+e.GetAttrs()[k])
		}
		// The records of a node have text of other parties (F33): no control characters for the terminal.
		fmt.Fprintf(stdout, "%s %-8s %-5s %s %s\n", time.UnixMilli(e.GetTimeMs()).Format("15:04:05.000"),
			textsafe.Clean(e.GetNodeName()), textsafe.Clean(e.GetLevel()), textsafe.Clean(e.GetMessage()),
			textsafe.Clean(strings.Join(kv, " ")))
	}
	var wg sync.WaitGroup
	for _, n := range nodes {
		wg.Go(func() {
			req := &apiv1.StreamLogsRequest{MinLevel: *level, Component: *component, Follow: *follow}
			err := c.NodeLogs(ctx, n.id, req, func(e *apiv1.LogEntry) {
				mu.Lock()
				defer mu.Unlock()
				if *follow {
					print(e)
				} else {
					all = append(all, e)
				}
			})
			if err != nil {
				mu.Lock()
				fmt.Fprintf(stderr, "node %s: %v\n", n.name, err)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	sort.SliceStable(all, func(i, j int) bool { return all[i].GetTimeMs() < all[j].GetTimeMs() })
	for _, e := range all {
		print(e)
	}
	return nil
}

// metricValue returns the value of the metric family name (the sum of its series; the label filter if set).
func metricValue(fams map[string]*dto.MetricFamily, name string, label, value string) (float64, bool) {
	f, ok := fams[name]
	if !ok {
		return 0, false
	}
	sum := 0.0
	for _, m := range f.GetMetric() {
		if label != "" {
			match := false
			for _, l := range m.GetLabel() {
				match = match || (l.GetName() == label && l.GetValue() == value)
			}
			if !match {
				continue
			}
		}
		switch {
		case m.GetGauge() != nil:
			sum += m.GetGauge().GetValue()
		case m.GetCounter() != nil:
			sum += m.GetCounter().GetValue()
		case m.GetUntyped() != nil:
			sum += m.GetUntyped().GetValue()
		}
	}
	return sum, true
}

func parseMetrics(text []byte) (map[string]*dto.MetricFamily, error) {
	p := expfmt.NewTextParser(model.UTF8Validation)
	return p.TextToMetricFamilies(bytes.NewReader(text))
}

func monitorTop(ctx context.Context, c *admin.Client, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("top", flag.ContinueOnError)
	fs.SetOutput(stderr)
	once := fs.Bool("once", false, "one summary, then end")
	interval := fs.Duration("interval", 2*time.Second, "the time between two summaries")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	for {
		nodes, err := monitorNodes(ctx, c, "all")
		if err != nil {
			return err
		}
		var b bytes.Buffer
		tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "NODE\tSTATE\tLEADER\tQUORUM\tAPPLIED\tSTALENESS\tRENEWALS OK/ERR\tANOMALIES\tLOCAL REVOKED")
		for _, n := range nodes {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			r, err := c.NodeMetrics(cctx, n.id)
			cancel()
			if err != nil {
				fmt.Fprintf(tw, "%s\tunreachable\t\t\t\t\t\t\t\n", n.name)
				continue
			}
			fams, err := parseMetrics(r.GetText())
			if err != nil {
				fmt.Fprintf(tw, "%s\tbad metrics\t\t\t\t\t\t\t\n", n.name)
				continue
			}
			val := func(name string) string {
				v, ok := metricValue(fams, name, "", "")
				if !ok {
					return "-"
				}
				return fmt.Sprintf("%.0f", v)
			}
			yes := func(name string) string {
				v, ok := metricValue(fams, name, "", "")
				if !ok {
					return "-"
				}
				return map[bool]string{true: "yes", false: "no"}[v == 1]
			}
			okRenew, _ := metricValue(fams, "magrathea_renewals_total", "result", "ok")
			allRenew, _ := metricValue(fams, "magrathea_renewals_total", "", "")
			stale, _ := metricValue(fams, "magrathea_replica_staleness_seconds", "", "")
			fmt.Fprintf(tw, "%s\tup\t%s\t%s\t%s\t%s\t%.0f/%.0f\t%s\t%s\n", n.name, yes("magrathea_raft_leader"),
				yes("magrathea_raft_quorum"), val("magrathea_raft_applied_index"), (time.Duration(stale) * time.Second).String(),
				okRenew, allRenew-okRenew, val("magrathea_issue_anomalies"), val("magrathea_local_revocations_open"))
		}
		tw.Flush()
		if *once {
			_, err := stdout.Write(b.Bytes())
			return err
		}
		fmt.Fprintf(stdout, "\033[H\033[2J%s  (every %s, Ctrl-C to end)\n\n%s", time.Now().Format("15:04:05"), *interval, b.String())
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*interval):
		}
	}
}

// monitorToken reads the token file, or makes it (mode 0600).
func monitorToken(file string) (string, error) {
	if b, err := os.ReadFile(file); err == nil {
		if t := strings.TrimSpace(string(b)); t != "" {
			return t, nil
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	t := hex.EncodeToString(raw)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return "", err
	}
	return t, generation.WriteFileAtomic(file, []byte(t+"\n"), 0o600)
}

func monitorServe(ctx context.Context, c *admin.Client, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:9466", "the local address (not a public interface; 9464 and 9465 are the node and the agent)")
	home, _ := os.UserConfigDir()
	tokenFile := fs.String("token-file", filepath.Join(home, "magrathea", "monitor.token"), "the bearer token (made if it does not exist; mode 0600)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("-listen %s: only a loopback address (ADR-0027: the local endpoint supplies telemetry only)", *listen)
	}
	token, err := monitorToken(*tokenFile)
	if err != nil {
		return err
	}
	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				http.Error(w, "a bearer token is necessary", http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}
	// write writes the metrics of the nodes, each series with the label node.
	write := func(w http.ResponseWriter, r *http.Request, nodes []serverNode) {
		texts := map[string][]byte{}
		for _, n := range nodes {
			cctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			resp, err := c.NodeMetrics(cctx, n.id)
			cancel()
			if err == nil {
				texts[n.name] = resp.GetText()
			} else {
				texts[n.name] = nil
			}
		}
		w.Header().Set("Content-Type", string(expfmt.NewFormat(expfmt.TypeTextPlain)))
		_, _ = w.Write(mergeMetrics(texts))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", auth(func(w http.ResponseWriter, r *http.Request) {
		nodes, err := monitorNodes(r.Context(), c, "all")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		write(w, r, nodes)
	}))
	mux.HandleFunc("GET /metrics/{node}", auth(func(w http.ResponseWriter, r *http.Request) {
		nodes, err := monitorNodes(r.Context(), c, r.PathValue("node"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		write(w, r, nodes)
	}))
	mux.HandleFunc("GET /sd", auth(func(w http.ResponseWriter, r *http.Request) {
		nodes, err := monitorNodes(r.Context(), c, "all")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		var out []map[string]any
		for _, n := range nodes {
			out = append(out, map[string]any{"targets": []string{*listen},
				"labels": map[string]string{"__metrics_path__": "/metrics/" + n.name, "node": n.name}})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}))
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	fmt.Fprintf(stdout, "Serving the telemetry of the server nodes on http://%s (/metrics, /metrics/<node>, /sd). The bearer "+
		"token is in %s. Ctrl-C to end.\n", *listen, *tokenFile)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// mergeMetrics merges the metrics of the nodes (name -> Prometheus text; nil: not reachable): each series gets the
// label node, and magrathea_monitor_node_up says which nodes answered.
func mergeMetrics(texts map[string][]byte) []byte {
	merged := map[string]*dto.MetricFamily{}
	for node, text := range texts {
		up := 1.0
		fams := map[string]*dto.MetricFamily{}
		if text == nil {
			up = 0
		} else if f, err := parseMetrics(text); err == nil {
			fams = f
		} else {
			up = 0
		}
		fams["magrathea_monitor_node_up"] = &dto.MetricFamily{Name: proto.String("magrathea_monitor_node_up"),
			Help: proto.String("1 if magrathea monitor serve got the metrics of the node."), Type: dto.MetricType_GAUGE.Enum(),
			Metric: []*dto.Metric{{Gauge: &dto.Gauge{Value: proto.Float64(up)}}}}
		for name, f := range fams {
			for _, m := range f.GetMetric() {
				m.Label = append(m.Label, &dto.LabelPair{Name: proto.String("node"), Value: proto.String(node)})
			}
			if old, ok := merged[name]; ok {
				old.Metric = append(old.Metric, f.GetMetric()...)
			} else {
				merged[name] = f
			}
		}
	}
	names := make([]string, 0, len(merged))
	for n := range merged {
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	enc := expfmt.NewEncoder(&b, expfmt.NewFormat(expfmt.TypeTextPlain))
	for _, n := range names {
		_ = enc.Encode(merged[n])
	}
	return b.Bytes()
}

func monitorTraces(ctx context.Context, c *admin.Client, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("traces", flag.ContinueOnError)
	fs.SetOutput(stderr)
	node := fs.String("node", "all", "the name of a server node, or all")
	operation := fs.String("operation", "", "only spans whose name starts with it (for example magrathea.api.v1.EnrollService)")
	follow := fs.Bool("follow", false, "also the new spans, until Ctrl-C")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	nodes, err := monitorNodes(ctx, c, *node)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var all []*apiv1.SpanEntry
	print := func(e *apiv1.SpanEntry) {
		status := ""
		if e.GetError() != "" {
			status = " ERROR " + e.GetError()
		}
		fmt.Fprintf(stdout, "%s %-8s %8.1fms %s trace=%s span=%s parent=%s%s\n", time.UnixMilli(e.GetStartMs()).Format("15:04:05.000"),
			e.GetNodeName(), float64(e.GetDurationUs())/1000, e.GetName(), e.GetTraceId(), e.GetSpanId(), e.GetParentId(), status)
	}
	var wg sync.WaitGroup
	for _, n := range nodes {
		wg.Go(func() {
			err := c.NodeSpans(ctx, n.id, &apiv1.StreamSpansRequest{Operation: *operation, Follow: *follow}, func(e *apiv1.SpanEntry) {
				mu.Lock()
				defer mu.Unlock()
				if *follow {
					print(e)
				} else {
					all = append(all, e)
				}
			})
			if err != nil {
				mu.Lock()
				fmt.Fprintf(stderr, "node %s: %v\n", n.name, err)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	sort.SliceStable(all, func(i, j int) bool { return all[i].GetStartMs() < all[j].GetStartMs() })
	for _, e := range all {
		print(e)
	}
	return nil
}
