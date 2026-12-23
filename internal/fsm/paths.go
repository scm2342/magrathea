package fsm

// The live paths between the hosts (release 0.25, plan 34, ADR-0056; questions 222 to 224): each server node reports
// the paths of its own tunnels and the pairs that it relays (always); the devices report the paths of their tunnels
// through their node only when the network setting is on (default off; risk high). Without a history, the state keeps
// the current path of each pair (a path without a report for PathStale is gone); with a history, the older ones too.

import (
	"context"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// The limits of the live paths.
const (
	MaxPathsBatch  = 2000
	MaxHostPaths   = 200000 // the rows of host_paths (release 0.25.1): the oldest go
	MaxPathHistory = 7 * 24 * time.Hour
	PathStale      = 10 * time.Minute // a path without a report for this time is stale (and gone without a history)
)

// PathSettings returns the setting of the reports of the devices and the history.
func PathSettings(ctx context.Context, q querier, networkID string) (reports bool, history time.Duration, err error) {
	var ms int64
	err = q.QueryRowContext(ctx, `SELECT path_reports, path_history_ms FROM networks WHERE id = ?`, networkID).Scan(&reports, &ms)
	return reports, time.Duration(ms) * time.Millisecond, err
}

func applyReportPaths(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.ReportPaths{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ReportPaths")
	}
	if n := len(p.GetPaths()); n == 0 || n > MaxPathsBatch {
		return reject("%d paths in the batch (1 to %d)", n, MaxPathsBatch)
	}
	reports, history, err := PathSettings(ctx, a.tx, net.id)
	if err != nil {
		return err
	}
	node := a.env.GetSigner()
	newest := int64(0)
	fixed, err := fixes0251(ctx, a)
	if err != nil {
		return err
	}
	known := func(id string, nodeOnly bool) (bool, error) {
		if !nodeOnly {
			if ok, err := existsTx(ctx, a, `SELECT 1 FROM devices WHERE id = ? AND network_id = ? AND state <> 'revoked'`, id,
				net.id); err != nil || ok {
				return ok, err
			}
		}
		return existsTx(ctx, a, `SELECT 1 FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`, id, net.id)
	}
	for i, h := range p.GetPaths() {
		switch {
		case h.GetKind() != "direct" && h.GetKind() != "relay":
			return reject("path %d: the kind %q", i, h.GetKind())
		case h.GetSeenMs() <= 0 || (a.env.GetSubmittedMs() > 0 && h.GetSeenMs() > a.env.GetSubmittedMs()+timeToleranceMs):
			return reject("path %d: the time %d", i, h.GetSeenMs())
		case h.GetFromId() == "" || h.GetToId() == "" || h.GetFromId() == h.GetToId() || len(h.GetFromId()) > 64 ||
			len(h.GetToId()) > 64 || len(h.GetRelayId()) > 64:
			return reject("path %d: the hosts", i)
		case (h.GetKind() == "relay") != (h.GetRelayId() != ""):
			return reject("path %d: a relay path names its relay, a direct path not", i)
		}
		switch h.GetSource() {
		case "node": // the hostmap of the node: its own tunnels, or the pairs that it relays
			if h.GetFromId() != node && h.GetToId() != node && h.GetRelayId() != node {
				return reject("path %d: not a path of the hostmap of this node", i)
			}
		case "device":
			if !reports {
				return reject("path %d: the reports of the devices are off in this network", i)
			}
		default:
			return reject("path %d: the source %q", i, h.GetSource())
		}
		if fixed { // release 0.25.1: known hosts; not far before the entry
			if sub := a.env.GetSubmittedMs(); sub > 0 && h.GetSeenMs() < sub-PathStale.Milliseconds() {
				return reject("path %d: the time %d is long before the entry", i, h.GetSeenMs())
			}
			for _, x := range []struct {
				id       string
				nodeOnly bool
			}{{h.GetFromId(), false}, {h.GetToId(), false}, {h.GetRelayId(), true}} {
				if x.id == "" {
					continue
				}
				if ok, err := known(x.id, x.nodeOnly); err != nil {
					return err
				} else if !ok {
					return reject("path %d: unknown host %q", i, x.id)
				}
			}
		}
		if fixed && history > 0 { // release 0.25.1: an unchanged path moves the time of its newest row
			res, err := a.tx.ExecContext(ctx, `UPDATE host_paths SET seen_ms = ?1, reporter = ?2 WHERE from_id = ?3 AND
				to_id = ?4 AND source = ?5 AND kind = ?6 AND relay_id = ?7 AND seen_ms = (SELECT max(seen_ms) FROM host_paths
				WHERE from_id = ?3 AND to_id = ?4 AND source = ?5) AND seen_ms < ?1`, h.GetSeenMs(), node, h.GetFromId(),
				h.GetToId(), h.GetSource(), h.GetKind(), h.GetRelayId())
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n > 0 {
				newest = max(newest, h.GetSeenMs())
				continue
			}
		}
		if history == 0 { // only the current path of the pair
			if _, err := a.tx.ExecContext(ctx, `DELETE FROM host_paths WHERE from_id = ? AND to_id = ? AND source = ?`,
				h.GetFromId(), h.GetToId(), h.GetSource()); err != nil {
				return err
			}
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT OR REPLACE INTO host_paths (from_id, to_id, source, seen_ms, kind, relay_id,
			reporter, same_lan) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, h.GetFromId(), h.GetToId(), h.GetSource(), h.GetSeenMs(),
			h.GetKind(), h.GetRelayId(), node, h.GetSameLan() && h.GetKind() == "relay"); err != nil {
			return err
		}
		newest = max(newest, h.GetSeenMs())
	}
	keep := max(history, PathStale)
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM host_paths WHERE seen_ms < ?`, newest-keep.Milliseconds()); err != nil {
		return err
	}
	if !fixed {
		return nil
	}
	// The limit of the rows (release 0.25.1): the oldest go.
	_, err = a.tx.ExecContext(ctx, `DELETE FROM host_paths WHERE seen_ms < (SELECT seen_ms FROM host_paths
		ORDER BY seen_ms DESC LIMIT 1 OFFSET ?)`, MaxHostPaths)
	return err
}

// setPathReports sets the reports of the devices and the history (operation 72; high when on or with a history).
// Off deletes the reports of the devices; a shorter history deletes the older paths at the next report.
func (c *changeSet) setPathReports(ctx context.Context, o *raftv1.SetPathReports) error {
	if err := c.require(rolesAdmin, "SetPathReports"); err != nil {
		return err
	}
	if o.GetHistoryMs() < 0 || o.GetHistoryMs() > MaxPathHistory.Milliseconds() {
		return reject("SetPathReports: the history %d ms (0 to %s)", o.GetHistoryMs(), MaxPathHistory)
	}
	if err := c.pathReportsGuard(ctx, o.GetOn(), o.GetHistoryMs()); err != nil { // question 567
		return err
	}
	if err := c.exec(ctx, `UPDATE networks SET path_reports = ?, path_history_ms = ? WHERE id = ?`, o.GetOn(),
		o.GetHistoryMs(), c.net.id); err != nil {
		return err
	}
	if !o.GetOn() {
		return c.exec(ctx, `DELETE FROM host_paths WHERE source = 'device'`)
	}
	return nil
}
