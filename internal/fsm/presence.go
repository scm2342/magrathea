package fsm

// Which devices are connected (release 0.19, plan 33, question 206): each server node reports the devices that it
// sees; the state keeps the newest time of each device and node.

import (
	"context"
	"database/sql"
	"errors"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// MaxPresenceBatch is the largest number of observations of one ReportPresence.
const MaxPresenceBatch = 1000

// PresenceOnline is the time after the newest observation in which a device counts as online (plan 33).
const PresenceOnline = 10 * time.Minute

// applyReportPresence records the observations of the node that sends them: only devices of the network that are not
// revoked, only times that are not after the time of the entry (with the tolerance of the clocks); a newer time
// replaces the older one. When the view is off, the command is rejected.
func applyReportPresence(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.ReportPresence{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ReportPresence")
	}
	if n := len(p.GetSeen()); n == 0 || n > MaxPresenceBatch {
		return reject("%d observations in the batch (1 to %d)", n, MaxPresenceBatch)
	}
	on, err := PresenceOn(ctx, a.tx, net.id)
	if err != nil {
		return err
	}
	if !on {
		return reject("the view of the connected devices is off in this network")
	}
	for i, s := range p.GetSeen() {
		if s.GetVia() != "tunnel" && s.GetVia() != "api" {
			return reject("observation %d: the way %q", i, s.GetVia())
		}
		if s.GetSeenMs() <= 0 {
			return reject("observation %d: the time %d", i, s.GetSeenMs())
		}
		if r := s.GetReportMs(); r != 0 { // plan 65 §3.4: only when all nodes store it
			if on, err := gateOpen(ctx, a, FeatureReportRead); err != nil {
				return err
			} else if !on {
				return reject("observation %d: the time of a report needs %s on all server nodes", i, FeatureReportRead)
			}
			if r < 0 || r > s.GetSeenMs() {
				return reject("observation %d: the time of the report %d", i, r)
			}
		}
		if sub := a.env.GetSubmittedMs(); sub > 0 && s.GetSeenMs() > sub+timeToleranceMs {
			return reject("observation %d: the time %d is after the time of the entry", i, s.GetSeenMs())
		}
		var state string
		err := a.tx.QueryRowContext(ctx, `SELECT state FROM devices WHERE id = ? AND network_id = ?`, s.GetDeviceId(), net.id).
			Scan(&state)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && state == "revoked") {
			continue // a device that is gone: nothing to show
		}
		if err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO device_presence (device_id, node_id, seen_ms, via, report_ms)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (device_id, node_id) DO UPDATE SET seen_ms = excluded.seen_ms, via = excluded.via,
			report_ms = max(report_ms, excluded.report_ms)
			WHERE excluded.seen_ms > seen_ms`, s.GetDeviceId(), a.env.GetSigner(), s.GetSeenMs(), s.GetVia(),
			s.GetReportMs()); err != nil {
			return err
		}
	}
	return nil
}

// PresenceOn reports whether the view of the connected devices is on in the network (default on).
func PresenceOn(ctx context.Context, q querier, networkID string) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT presence FROM networks WHERE id = ?`, networkID).Scan(&on)
	return on, err
}

// setPresence turns the view of the connected devices on or off (operation 58); off deletes the observations and
// keeps only the day of the last contact of a WireGuard peer.
func (c *changeSet) setPresence(ctx context.Context, o *raftv1.SetPresence) error {
	if err := c.require(rolesAdmin, "SetPresence"); err != nil {
		return err
	}
	if err := c.exec(ctx, `UPDATE networks SET presence = ? WHERE id = ?`, o.GetOn(), c.net.id); err != nil {
		return err
	}
	if o.GetOn() {
		return nil
	}
	if err := c.exec(ctx, `DELETE FROM device_presence WHERE device_id IN (SELECT id FROM devices WHERE network_id = ?)`,
		c.net.id); err != nil {
		return err
	}
	// The last contacts of the WireGuard peers (plan 58 §6): only the day stays, for the idle limit.
	return c.exec(ctx, `UPDATE wireguard_peers SET seen_ms = seen_ms / ?1 * ?1 WHERE network_id = ?2`,
		int64(24*time.Hour/time.Millisecond), c.net.id)
}
