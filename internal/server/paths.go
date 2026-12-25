package server

// The live paths between the hosts (release 0.25, plan 34, ADR-0056): the node reports the paths of its own tunnels
// and the pairs that it relays (from its hostmap), and the paths that its devices report with their long-poll (only
// when the network setting is on). The state keeps them; ListPaths gives them to the frontends.

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/nebulactl"
)

// featurePaths is the gate of ReportPaths.
const featurePaths = "cmd/48/1"

// pathResend is the time after which a node reports an unchanged path again (less than fsm.PathStale).
const pathResend = 4 * time.Minute

// maxDevicePaths is the most paths of one device report (S-35, SR-2026-12-02).
const maxDevicePaths = 100

// pathBuffer keeps the newest report of each device until the next report of the node, and the paths that the node
// reported last.
type pathBuffer struct {
	mu      sync.Mutex
	devices map[string]deviceReport // device ID -> its newest report
	sent    map[string]sentPath     // from|to|source -> the last report
}

// deviceReport is the report of a device with its time (release 0.25.1: the time of the report, not of the submit).
type deviceReport struct {
	paths []*apiv1.LocalPath
	at    time.Time
}

type sentPath struct {
	kind, relay string
	at          time.Time
}

// keepDevicePaths keeps the paths that a device reported with its long-poll (at most maxDevicePaths).
func (s *Server) keepDevicePaths(device string, paths []*apiv1.LocalPath) {
	if len(paths) == 0 {
		return
	}
	if len(paths) > maxDevicePaths {
		paths = paths[:maxDevicePaths]
	}
	s.paths.mu.Lock()
	defer s.paths.mu.Unlock()
	if s.paths.devices == nil {
		s.paths.devices = map[string]deviceReport{}
	}
	s.paths.devices[device] = deviceReport{paths: paths, at: s.cfg.Now()}
}

// pathReportsOn reports whether the devices report their paths.
func (s *Server) pathReportsOn(ctx context.Context) bool {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, featurePaths); err != nil || !on {
		return false
	}
	n, err := s.network(ctx)
	if err != nil {
		return false
	}
	on, _, err := fsm.PathSettings(ctx, s.cfg.State, n.id)
	return err == nil && on
}

// hostID returns the device or the server node with the overlay address (empty: none).
func (s *Server) hostID(ctx context.Context, addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}
	var id string
	err = s.cfg.State.QueryRowContext(ctx, `SELECT id FROM devices WHERE (ip4 = ?1 OR ip6 = ?2) AND state <> 'revoked'
		UNION ALL SELECT id FROM nodes WHERE (ip4 = ?1 OR ip6 = ?2) AND state = 'active' LIMIT 1`,
		a.Unmap().String(), a.String()).Scan(&id)
	if err != nil {
		return ""
	}
	return id
}

// relayNodeID returns the active server node of the first address of the list that has one (S-35: the state machine
// accepts only a server node as the relay).
func (s *Server) relayNodeID(ctx context.Context, addrs []string) string {
	for _, addr := range addrs {
		a, err := netip.ParseAddr(addr)
		if err != nil {
			continue
		}
		var id string
		if s.cfg.State.QueryRowContext(ctx, `SELECT id FROM nodes WHERE (ip4 = ? OR ip6 = ?) AND state = 'active'`,
			a.Unmap().String(), a.String()).Scan(&id) == nil {
			return id
		}
	}
	return ""
}

// firstID returns the host of the first address of the list that has one.
func (s *Server) firstID(ctx context.Context, addrs []string) string {
	for _, a := range addrs {
		if id := s.hostID(ctx, a); id != "" {
			return id
		}
	}
	return ""
}

// ReportPaths submits the live paths: of the hostmap of this node, and of the reports of its devices. Only new or
// changed paths, and the others after pathResend.
func (s *Server) ReportPaths(ctx context.Context, tunnels []nebulactl.Tunnel) (int, error) {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, featurePaths); err != nil || !on {
		return 0, err
	}
	now := s.cfg.Now()
	self := s.cfg.NodeID
	var all []*raftv1.HostPath
	add := func(from, to, kind, relay, source string, at time.Time) {
		if from == "" || to == "" || from == to || (kind == "relay" && relay == "") {
			return
		}
		if kind != "relay" {
			relay = "" // a tunnel that became direct keeps its relay in Nebula (bug report of 2026-12-02)
		}
		all = append(all, &raftv1.HostPath{FromId: from, ToId: to, Kind: kind, RelayId: relay, SeenMs: at.UnixMilli(),
			Source: source})
	}
	// Release 0.28 (plan 36): the underlay address of each host with a direct tunnel to this node, for the hint
	// "should be direct" of the pairs that this node relays; only after the gate (the field is new in the state).
	lanHint, _ := fsm.FeatureOn(ctx, s.cfg.State, "op/74")
	underlay := map[string]netip.Addr{}
	for _, t := range tunnels {
		if ap, err := netip.ParseAddrPort(t.CurrentRemote); err == nil && t.Direct() {
			underlay[s.firstID(ctx, t.VpnAddrs)] = ap.Addr().Unmap()
		}
	}
	for _, t := range tunnels {
		peer := s.firstID(ctx, t.VpnAddrs)
		switch t.Path() {
		case nebulactl.PathDirect:
			add(self, peer, "direct", "", "node", now)
		case nebulactl.PathRelay:
			add(self, peer, "relay", s.firstID(ctx, t.RelaysToMe), "node", now)
		}
		for _, other := range t.RelaysThroughMe { // the peer reaches the other host through this node
			before := len(all)
			oid := s.hostID(ctx, other)
			add(peer, oid, "relay", self, "node", now)
			if lanHint && len(all) > before {
				all[len(all)-1].SameLan = SameLAN(underlay[peer], underlay[oid])
			}
		}
	}
	// The reports of the devices: taken in each run, also when the setting is off (release 0.25.1: an old report does
	// not come back after off and on); a report older than fsm.PathStale is dropped.
	s.paths.mu.Lock()
	devices := s.paths.devices
	s.paths.devices = nil
	s.paths.mu.Unlock()
	if s.pathReportsOn(ctx) {
		for dev, r := range devices {
			if now.Sub(r.at) > fsm.PathStale {
				continue
			}
			// S-35 (SR-2026-12-02): the rules of the state machine before the batch: a known peer, a server node as
			// the relay, one path for each peer. A path that breaks them is dropped here, so that it does not make
			// the node submit each path of the batch alone.
			peers := map[string]bool{}
			dropped := 0
			for _, p := range r.paths {
				kind := p.GetKind()
				peer := s.hostID(ctx, p.GetPeer())
				relay := ""
				if kind == "relay" {
					relay = s.relayNodeID(ctx, p.GetRelays())
				}
				if (kind != "direct" && kind != "relay") || peer == "" || peers[peer] || (kind == "relay" && relay == "") {
					dropped++
					continue
				}
				peers[peer] = true
				add(dev, peer, kind, relay, "device", r.at)
			}
			if dropped > 0 {
				s.log.Warn("device path dropped", "device", dev, "paths", dropped)
			}
		}
	}
	// Only new or changed paths, and the unchanged ones after pathResend.
	s.paths.mu.Lock()
	if s.paths.sent == nil {
		s.paths.sent = map[string]sentPath{}
	}
	for k, v := range s.paths.sent { // release 0.25.1: the memory of the node does not grow with churn
		if now.Sub(v.at) > fsm.PathStale {
			delete(s.paths.sent, k)
		}
	}
	var batch []*raftv1.HostPath
	for _, p := range all {
		k := p.GetFromId() + "|" + p.GetToId() + "|" + p.GetSource()
		last, ok := s.paths.sent[k]
		if ok && last.kind == p.GetKind() && last.relay == p.GetRelayId() && now.Sub(last.at) < pathResend {
			continue
		}
		batch = append(batch, p)
	}
	s.paths.mu.Unlock()
	sent := 0
	for len(batch) > 0 {
		part := batch[:min(len(batch), fsm.MaxPathsBatch)]
		batch = batch[len(part):]
		if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_REPORT_PATHS, &raftv1.ReportPaths{Paths: part}); err != nil {
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				return sent, err
			}
			// One refused path must not stop the paths of all hosts (bug report of 2026-12-02): each path of the node
			// alone; a refused one is dropped (and sent again only after pathResend). The paths of the devices of the
			// part are dropped, not sent alone (S-35: a device must not make the node write many entries).
			s.log.Warn("paths report refused: each path of the node alone", "error", err)
			var kept []*raftv1.HostPath
			for _, p := range part {
				if p.GetSource() != "node" {
					s.log.Warn("path dropped", "from", p.GetFromId(), "to", p.GetToId(), "source", p.GetSource())
					continue
				}
				if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_REPORT_PATHS,
					&raftv1.ReportPaths{Paths: []*raftv1.HostPath{p}}); err != nil {
					if connect.CodeOf(err) != connect.CodeFailedPrecondition {
						return sent, err
					}
					s.log.Warn("path dropped", "from", p.GetFromId(), "to", p.GetToId(), "error", err)
				} else {
					kept = append(kept, p)
				}
			}
			sent -= len(part) - len(kept)
		}
		s.paths.mu.Lock()
		for _, p := range part {
			s.paths.sent[p.GetFromId()+"|"+p.GetToId()+"|"+p.GetSource()] = sentPath{p.GetKind(), p.GetRelayId(), now}
		}
		s.paths.mu.Unlock()
		sent += len(part)
	}
	return sent, nil
}

// ListPaths gives the live paths (plan 34, level 3): to the roles owner, admin, approver and viewer all; to a user
// without them, the paths of the own devices (question 223: as presence).
func (a *adminService) ListPaths(ctx context.Context, _ *connect.Request[apiv1.ListPathsRequest]) (*connect.Response[apiv1.ListPathsResponse], error) {
	s := a.s
	sess, err := requireSession(ctx, false, s.cfg.Now())
	if err != nil {
		return nil, err
	}
	roles, err := column(ctx, s.cfg.State, `SELECT role FROM acting_roles WHERE user_id = ?`, sess.GetUserId())
	if err != nil {
		return nil, err
	}
	full := slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(readRoles, r) })
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListPathsResponse{}
	var history time.Duration
	if resp.Reports, history, err = fsm.PathSettings(ctx, s.cfg.State, n.id); err != nil {
		return nil, err
	}
	resp.HistoryMs = history.Milliseconds()
	// The names of all hosts at once (release 0.25.1: no lookup for each row).
	names := map[string]string{}
	nrows, err := s.cfg.State.QueryContext(ctx, `SELECT id, name FROM devices WHERE network_id = ?1
		UNION ALL SELECT id, name FROM nodes WHERE network_id = ?1`, n.id)
	if err != nil {
		return nil, err
	}
	for nrows.Next() {
		var id, nm string
		if err := nrows.Scan(&id, &nm); err != nil {
			nrows.Close()
			return nil, err
		}
		names[id] = nm
	}
	nrows.Close()
	if err := nrows.Err(); err != nil {
		return nil, err
	}
	name := func(id string) string {
		if nm := names[id]; nm != "" {
			return nm
		}
		return id
	}
	query, args := `SELECT from_id, to_id, source, seen_ms, kind, relay_id, reporter, same_lan FROM host_paths
		ORDER BY seen_ms DESC LIMIT 5000`, []any{}
	if !full { // the own devices, before the limit
		query = `SELECT p.from_id, p.to_id, p.source, p.seen_ms, p.kind, p.relay_id, p.reporter, p.same_lan FROM host_paths p
			WHERE EXISTS (SELECT 1 FROM devices d WHERE d.owner_user_id = ? AND d.id IN (p.from_id, p.to_id))
			ORDER BY p.seen_ms DESC LIMIT 5000`
		args = []any{sess.GetUserId()}
	}
	rows, err := s.cfg.State.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var list []pathRow
	for rows.Next() {
		var r pathRow
		if err := rows.Scan(&r.from, &r.to, &r.source, &r.seen, &r.kind, &r.relay, &r.reporter, &r.sameLAN); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := s.cfg.Now().UnixMilli()
	for _, r := range hideStaleRelays(list) {
		p := &apiv1.LivePath{From: name(r.from), To: name(r.to), Kind: r.kind, SeenMs: r.seen, Source: r.source,
			Reporter: name(r.reporter), Stale: now-r.seen > fsm.PathStale.Milliseconds(), ShouldBeDirect: r.sameLAN}
		if r.relay != "" {
			p.Relay = name(r.relay)
		}
		resp.Paths = append(resp.Paths, p)
	}
	slices.SortStableFunc(resp.Paths, func(a, b *apiv1.LivePath) int {
		return strings.Compare(a.GetFrom()+"\x00"+a.GetTo(), b.GetFrom()+"\x00"+b.GetTo())
	})
	return connect.NewResponse(resp), nil
}

// pathRow is a row of host_paths.
type pathRow struct {
	from, to, source, kind, relay, reporter string
	seen                                    int64
	sameLAN                                 bool
}

// hideStaleRelays removes the relay rows that a server node made from the relay entries of Nebula (RelaysThroughMe:
// from is not the reporter) when a device of the pair reported a direct tunnel at that time: the newest device row
// of the pair (one of the two directions) at or before the relay row is direct and not older than fsm.PathStale.
// Nebula keeps a relay entry after the two peers made a direct tunnel, and the node can not see if it carries traffic
// (the bug report of 2026-12-25). A device reports a change at once, so a real relay after a direct tunnel has a newer
// device row. The pairs without device reports keep their relay rows. The order of the rows stays.
func hideStaleRelays(rows []pathRow) []pathRow {
	type pair struct{ a, b string }
	key := func(r pathRow) pair {
		if r.from < r.to {
			return pair{r.from, r.to}
		}
		return pair{r.to, r.from}
	}
	devices := map[pair][]pathRow{}
	for _, r := range rows {
		if r.source == "device" {
			devices[key(r)] = append(devices[key(r)], r)
		}
	}
	stale := fsm.PathStale.Milliseconds()
	out := rows[:0:0]
	for _, r := range rows {
		if r.source == "node" && r.kind == "relay" && r.from != r.reporter && r.to != r.reporter {
			var last *pathRow
			for i, d := range devices[key(r)] {
				if d.seen <= r.seen && (last == nil || d.seen > last.seen) {
					last = &devices[key(r)][i]
				}
			}
			if last != nil && last.kind == "direct" && r.seen-last.seen <= stale {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

// SameLAN reports whether two underlay addresses are in the same network (release 0.28, plan 36): the same address
// (one public address of a NAT), or both private in one /24 (IPv4) or one /64 (IPv6). Then a direct tunnel should be
// possible.
func SameLAN(a, b netip.Addr) bool {
	if !a.IsValid() || !b.IsValid() || a.Is4() != b.Is4() {
		return false
	}
	if a == b {
		return true
	}
	if !(a.IsPrivate() || a.IsLinkLocalUnicast()) || !(b.IsPrivate() || b.IsLinkLocalUnicast()) {
		return false
	}
	bits := 64
	if a.Is4() {
		bits = 24
	}
	pa, _ := a.Prefix(bits)
	return pa.Contains(b)
}
