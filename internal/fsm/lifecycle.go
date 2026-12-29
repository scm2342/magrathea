package fsm

// The lifecycle of new devices (release 0.17, plans/29, questions 136, 145): auto-restricted, its end, and the
// expiry of pending and quarantined devices (plans/03).

import (
	"context"
	"database/sql"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/pki"
	"google.golang.org/protobuf/proto"
)

// featureAutoRestricted: the mode auto-restricted in tokens and joins, the group mg:new-device in the compiler and
// the promotion with ApproveDevice (release 0.17).
const featureAutoRestricted = "check/auto-restricted"

// The limits of SetDeviceLifecycle.
const (
	MinRestricted    = time.Hour
	MaxRestricted    = 90 * 24 * time.Hour
	MinPendingExpiry = 24 * time.Hour
)

// lifecycle are the settings of the network.
type lifecycle struct {
	restrictedMs, pendingExpiryMs int64
	forUsers                      bool
}

func loadLifecycle(ctx context.Context, q querier, networkID string) (lifecycle, error) {
	var l lifecycle
	err := q.QueryRowContext(ctx, `SELECT restricted_ms, pending_expiry_ms, restricted_for_users FROM networks WHERE id = ?`,
		networkID).Scan(&l.restrictedMs, &l.pendingExpiryMs, &l.forUsers)
	return l, err
}

// RestrictedForUsers reports the setting devices.restricted_for_users (the "add device" of a user without a role).
func RestrictedForUsers(ctx context.Context, q querier) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT restricted_for_users FROM networks`).Scan(&on)
	return on, err
}

// setDeviceLifecycle sets the settings (operation 53, high).
func (c *changeSet) setDeviceLifecycle(ctx context.Context, o *raftv1.SetDeviceLifecycle) error {
	if err := c.require(rolesAdmin, "SetDeviceLifecycle"); err != nil {
		return err
	}
	switch r, p := time.Duration(o.GetRestrictedMs())*time.Millisecond, time.Duration(o.GetPendingExpiryMs())*time.Millisecond; {
	case r < MinRestricted || r > MaxRestricted:
		return reject("SetDeviceLifecycle: the restricted period %s (%s to %s)", r, MinRestricted, MaxRestricted)
	case p < MinPendingExpiry:
		return reject("SetDeviceLifecycle: the pending expiry %s (at least %s)", p, MinPendingExpiry)
	}
	return c.exec(ctx, `UPDATE networks SET restricted_ms = ?, pending_expiry_ms = ?, restricted_for_users = ? WHERE id = ?`,
		o.GetRestrictedMs(), o.GetPendingExpiryMs(), o.GetRestrictedForUsers(), c.net.id)
}

// restrictedUntil returns the end of the restriction of a device (0: not restricted).
func restrictedUntil(ctx context.Context, q querier, deviceID string) (int64, error) {
	var until sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT restricted_until_ms FROM devices WHERE id = ?`, deviceID).Scan(&until)
	return until.Int64, err
}

// applyDeviceExpiryStep ends the restriction of the devices after their period (they become pending) and revokes
// the pending and quarantined devices after the pending expiry, with the time of the freshness statement of the
// voters.
func applyDeviceExpiryStep(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.DeviceExpiryStep{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed DeviceExpiryStep")
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	at, err := freshness.Verify(p.GetFreshness(), a.cfg.NetworkFingerprint, chain.Current())
	if err != nil {
		return reject("the freshness statement: %v", err)
	}
	now := at.UnixMilli()
	var last int64
	if err := a.tx.QueryRowContext(ctx, `SELECT device_expiry_step_ms FROM networks WHERE id = ?`, net.id).Scan(&last); err != nil {
		return err
	}
	if now <= last {
		return reject("the freshness statement (%d) is not newer than the last step (%d)", now, last)
	}
	l, err := loadLifecycle(ctx, a.tx, net.id)
	if err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `UPDATE networks SET device_expiry_step_ms = ? WHERE id = ?`, now, net.id); err != nil {
		return err
	}
	// The restricted devices after their period: pending (only the bootstrap certificate; the approvers see them).
	if _, err := a.tx.ExecContext(ctx, `UPDATE devices SET state = 'pending', restricted_until_ms = NULL, state_since_ms = ?
		WHERE network_id = ? AND state = 'active' AND restricted_until_ms IS NOT NULL AND restricted_until_ms <= ?`,
		now, net.id, now); err != nil {
		return err
	}
	// The pending and quarantined devices after the expiry: revoked (plans/03).
	expired, err := column(ctx, a.tx, `SELECT id FROM devices WHERE network_id = ? AND state IN ('pending', 'quarantined')
		AND (CASE state_since_ms WHEN 0 THEN created_ms ELSE state_since_ms END) + ? <= ? ORDER BY id`,
		net.id, l.pendingExpiryMs, now)
	if err != nil {
		return err
	}
	c := &changeSet{apply: a, net: net, now: now}
	for _, id := range expired {
		if err := revokeDeviceRows(ctx, a.tx, id, now); err != nil {
			return err
		}
		if err := c.endHostServices(ctx, id); err != nil { // S-443
			return err
		}
	}
	if err := workloadExpiry(ctx, a, net, now); err != nil {
		return err
	}
	return serviceExpiry(ctx, a, net, now)
}

// serviceStoppedKeep is the time that a stopped service of a device keeps its object, its name and its address
// (plan 61 §9).
const serviceStoppedKeep = 30 * 24 * time.Hour

// serviceExpiry stops the services of devices after their end, and removes the services that are stopped for
// serviceStoppedKeep (plan 61 §9). The proxy stops itself at the end, also without a server node; this step only
// records it. A stopped service has its stop time in end_ms.
func serviceExpiry(ctx context.Context, a *apply, net *network, now int64) error {
	if _, err := a.tx.ExecContext(ctx, `UPDATE services SET state = 'stopped' WHERE network_id = ? AND source = 'device'
		AND state = 'active' AND end_ms > 0 AND end_ms <= ?`, net.id, now); err != nil {
		return err
	}
	old, err := column(ctx, a.tx, `SELECT id FROM services WHERE network_id = ? AND source = 'device' AND state = 'stopped'
		AND end_ms + ? <= ? ORDER BY id`, net.id, serviceStoppedKeep.Milliseconds(), now)
	if err != nil {
		return err
	}
	c := &changeSet{apply: a, net: net, now: now}
	for _, id := range old {
		if err := c.endService(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// revokeDeviceRows revokes a device: its state, and its address is free after its last certificate (with the clock
// tolerance). The blocklist has the certificates of the revoked devices.
func revokeDeviceRows(ctx context.Context, tx *sql.Tx, id string, now int64) error {
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET state = 'revoked', suspended_with_owner = 0, restricted_until_ms = NULL,
		state_since_ms = ? WHERE id = ?`, now, id); err != nil {
		return err
	}
	var lastNotAfter int64
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(not_after_ms), 0) FROM issued_certs WHERE device_id = ?`,
		id).Scan(&lastNotAfter); err != nil {
		return err
	}
	reuse := max(lastNotAfter, now) + pki.ClockTolerance.Milliseconds()
	if _, err := tx.ExecContext(ctx, `UPDATE ip_allocations SET device_id = NULL, reuse_after_ms = ? WHERE device_id = ?`,
		reuse, id); err != nil {
		return err
	}
	// Plan 73 DR-1: a revoked instance leaves its class (its name and its place in the maximum are free again).
	_, err := tx.ExecContext(ctx, `DELETE FROM workload_instances WHERE device_id = ?`, id)
	return err
}
