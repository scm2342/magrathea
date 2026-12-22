package server

// The state of the WireGuard bridges and of the service proxies that the hosts report in their postures (S-430,
// SR-2026-12-18): the lists of the frontends and the metrics show a bridge or a proxy that does not run.

import (
	"context"
	"database/sql"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/runstate"
	"github.com/scm2342/magrathea/internal/textsafe"
	"google.golang.org/protobuf/proto"
)

// The kinds of apiv1.RunState (the agent sets them).
const (
	runKindBridge  = "wireguard-bridge"
	runKindService = "service"
)

// runReportOld: a report of a host older than this is not current (the agent reports each hour and at each change).
const runReportOld = 2 * time.Hour

// StateUnknown is the state of a bridge or a proxy whose host did not report for runReportOld.
const StateUnknown = "unknown"

// hostRuns are the states in the last posture of a device, by kind and ID, and the time of the report.
type hostRuns struct {
	runs       map[string]*apiv1.RunState
	reportedMs int64
}

// loadHostRuns reads the states of the last posture of the device (none: an empty map).
func loadHostRuns(ctx context.Context, q *sql.DB, device string) (hostRuns, error) {
	h := hostRuns{runs: map[string]*apiv1.RunState{}}
	var raw []byte
	err := q.QueryRowContext(ctx, `SELECT reported_ms, posture FROM device_postures WHERE device_id = ?`, device).Scan(
		&h.reportedMs, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return h, nil
	} else if err != nil {
		return h, err
	}
	p := &apiv1.Posture{}
	if proto.Unmarshal(raw, p) != nil {
		return h, nil // the content of the device is not trusted; a bad posture has no states
	}
	for _, r := range p.GetRuns() {
		h.runs[r.GetKind()+"/"+r.GetId()] = r
	}
	return h, nil
}

// state returns the state of kind/id with the reason; empty: the host did not report it (an agent before 0.52). Only
// a known state and a cleaned reason leave the server (S-469).
func (h hostRuns) state(kind, id string, now time.Time) (*apiv1.RunState, string, string) {
	r := h.runs[kind+"/"+id]
	switch {
	case r == nil:
		return nil, "", ""
	case now.Sub(time.UnixMilli(h.reportedMs)) > runReportOld:
		return r, StateUnknown, "no report of the host since " + time.UnixMilli(h.reportedMs).UTC().Format(time.RFC3339)
	}
	switch st := r.GetState(); st {
	case runstate.Runs, runstate.Stopped, runstate.Fails, runstate.Starts:
		return r, st, cleanRunReason(r.GetReason())
	}
	return r, StateUnknown, "the host reports a state that is not known" // S-469: the state is text of the host
}

// maxRunReason is the limit of the reason of a run state in the answers of the server (S-469), in characters.
const maxRunReason = 200

// cleanRunReason returns the reason of a run state of a host for the frontends (S-469): the reason is text of the
// host, so the server escapes the control characters and keeps at most maxRunReason characters ("…" at the end of a
// longer reason). Each frontend can clean it again.
func cleanRunReason(s string) string {
	s = textsafe.Clean(s)
	if utf8.RuneCountInString(s) <= maxRunReason {
		return s
	}
	r := []rune(s)
	return string(r[:maxRunReason-1]) + "…"
}

var (
	bridgeUpDesc = prometheus.NewDesc("magrathea_wireguard_bridge_up",
		"1: the WireGuard bridge runs; 0: its host reports that it does not run, or no current report (S-430). A bridge "+
			"on a device: each node, from the posture of the device; a bridge on a server node: only that node.",
		[]string{"bridge"}, nil)
	proxyUpDesc = prometheus.NewDesc("magrathea_service_proxy_up",
		"1: the proxy of the service runs on its host; 0: the host reports that it does not run, or no current report "+
			"(S-430). Only the identities of active services on active hosts with a key.", []string{"service", "host"}, nil)
)

// collectRuns are the metrics magrathea_wireguard_bridge_up and magrathea_service_proxy_up: the bridges and the
// identities that should run (an active host, the keys recorded). A host without a report of the state (an agent
// before 0.52) has no value.
func (s *Server) collectRuns(ctx context.Context, ch chan<- prometheus.Metric) {
	now := s.cfg.Now()
	up := func(st string) float64 {
		if st == runstate.Runs {
			return 1
		}
		return 0
	}
	cache := map[string]hostRuns{}
	runsOf := func(device string) (hostRuns, bool) {
		h, ok := cache[device]
		if !ok {
			var err error
			if h, err = loadHostRuns(ctx, s.cfg.State, device); err != nil {
				return h, false
			}
			cache[device] = h
		}
		return h, true
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT b.id, b.name, coalesce(b.device_id, ''), coalesce(b.node_id, '')
		FROM wireguard_bridges b LEFT JOIN devices d ON d.id = b.device_id LEFT JOIN nodes n ON n.id = b.node_id
		WHERE b.deleted_ms IS NULL AND b.public_key <> '' AND (d.state = 'active' OR n.state = 'active')`)
	if err != nil {
		return
	}
	type bridge struct{ id, name, device, node string }
	var bridges []bridge
	for rows.Next() {
		var b bridge
		if rows.Scan(&b.id, &b.name, &b.device, &b.node) == nil {
			bridges = append(bridges, b)
		}
	}
	rows.Close()
	for _, b := range bridges {
		switch {
		case b.node == s.cfg.NodeID && s.cfg.BridgeStatusDir != "":
			st, _ := runstate.State(s.cfg.BridgeStatusDir, "magrathea-server-wgbridge", b.id, now)
			ch <- prometheus.MustNewConstMetric(bridgeUpDesc, prometheus.GaugeValue, up(st), b.name)
		case b.device != "":
			h, ok := runsOf(b.device)
			if !ok {
				continue
			}
			if r, st, _ := h.state(runKindBridge, b.id, now); r != nil {
				ch <- prometheus.MustNewConstMetric(bridgeUpDesc, prometheus.GaugeValue, up(st), b.name)
			}
		}
	}
	rows, err = s.cfg.State.QueryContext(ctx, `SELECT i.id, s.name, d.id, d.name FROM service_identities i
		JOIN services s ON s.id = i.service_id JOIN devices d ON d.id = i.device_id
		WHERE i.removed_ms IS NULL AND i.nebula_pubkey IS NOT NULL AND s.state = 'active' AND d.state = 'active'`)
	if err != nil {
		return
	}
	type identity struct{ id, service, device, host string }
	var ids []identity
	for rows.Next() {
		var i identity
		if rows.Scan(&i.id, &i.service, &i.device, &i.host) == nil {
			ids = append(ids, i)
		}
	}
	rows.Close()
	for _, i := range ids {
		h, ok := runsOf(i.device)
		if !ok {
			continue
		}
		if r, st, _ := h.state(runKindService, i.id, now); r != nil {
			ch <- prometheus.MustNewConstMetric(proxyUpDesc, prometheus.GaugeValue, up(st), i.service, i.host)
		}
	}
}
