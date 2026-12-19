package statemodel

// The idle limit and the confirmation limit of devices (release 0.28, plan 35, ADR-0059; questions 238 to 243). The
// node checks them at each renewal; the frontends show them. The node measures the times from the state, not from the
// device (ADR-0014).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// FeatureFixes030 is the gate of the checks of release 0.30 (SR-2026-12-02: S-25, S-33); the state machine has it.
const FeatureFixes030 = "check/fixes-0.30"

// IdleMaximum is the longest value of a limit (S-33): a longer value overflows time.Duration.
const IdleMaximum = 10 * 365 * 24 * time.Hour

// IdleMinimum is the smallest limit (question 240); a limit is also at least two operational lifetimes of the device.
const IdleMinimum = 7 * 24 * time.Hour

// IdleWarning is the time before the confirmation limit when the device and the admins see a warning (question 242).
const IdleWarning = 14 * 24 * time.Hour

// Idle are the limits of one device and their times.
type Idle struct {
	UserDevice   bool          // a device with an owner user (else a service device: only a profile)
	Idle         time.Duration // the effective idle limit (0: off), at least the minimum
	IdleLayer    string        // network, user, profile or device
	Confirm      time.Duration // the effective confirmation limit (0: off)
	ConfirmLayer string
	Started      bool  // the gate switched on (networks.idle_start_ms): before it, no limit applies
	IdleAtMs     int64 // the device is idle from this time (0: off or not started)
	ConfirmDueMs int64 // the confirmation is due at this time (0: off or not started)
}

// DeviceIdle returns the limits of a device; nil for a host without limits (a server node, an unmanaged device, an
// unknown device).
func DeviceIdle(ctx context.Context, q Querier, deviceID string) (*Idle, error) {
	if !strings.HasPrefix(deviceID, "dev_") {
		return nil, nil
	}
	var user, profile sql.NullString
	var devIdle, devConfirm, userIdle, userConfirm, profIdle, profConfirm sql.NullInt64
	var netIdleUser, netIdleService, netConfirmUser, netConfirmService, start int64
	var created, since, confirmed, unmanaged, lastRenewal int64
	err := q.QueryRowContext(ctx, `SELECT d.owner_user_id, d.owner_profile_id, d.idle_ms, d.confirm_ms, u.idle_ms,
			u.confirm_ms, p.idle_ms, p.confirm_ms, n.idle_user_ms, n.idle_service_ms, n.confirm_user_ms,
			n.confirm_service_ms, n.idle_start_ms, d.created_ms, d.state_since_ms, d.confirmed_ms,
			EXISTS (SELECT 1 FROM unmanaged_devices m WHERE m.device_id = d.id),
			coalesce((SELECT max(c.not_before_ms) FROM issued_certs c WHERE c.device_id = d.id
				AND NOT EXISTS (SELECT 1 FROM issued_cert_groups g WHERE g.fingerprint = c.fingerprint
					AND g.group_name IN ('mg:wireguard-bridge', 'mg:device-service'))), 0)
		FROM devices d JOIN networks n ON n.id = d.network_id
		LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN profiles p ON p.id = d.owner_profile_id
		WHERE d.id = ?`, deviceID).Scan(&user, &profile, &devIdle, &devConfirm, &userIdle, &userConfirm, &profIdle,
		&profConfirm, &netIdleUser, &netIdleService, &netConfirmUser, &netConfirmService, &start, &created, &since,
		&confirmed, &unmanaged, &lastRenewal)
	if errors.Is(err, sql.ErrNoRows) || err == nil && unmanaged != 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d := &Idle{UserDevice: user.Valid, Started: start > 0}
	// The layers: the device, then the user (a user device) or the profile (a service device), then the network.
	group, groupIdle, groupConfirm, netIdle, netConfirm := "profile", profIdle, profConfirm, netIdleService, netConfirmService
	if d.UserDevice {
		group, groupIdle, groupConfirm, netIdle, netConfirm = "user", userIdle, userConfirm, netIdleUser, netConfirmUser
	}
	pick := func(dev, grp sql.NullInt64, net int64) (time.Duration, string) {
		switch {
		case dev.Valid:
			return time.Duration(dev.Int64) * time.Millisecond, "device"
		case grp.Valid:
			return time.Duration(grp.Int64) * time.Millisecond, group
		}
		return time.Duration(net) * time.Millisecond, "network"
	}
	d.Idle, d.IdleLayer = pick(devIdle, groupIdle, netIdle)
	d.Confirm, d.ConfirmLayer = pick(devConfirm, groupConfirm, netConfirm)
	// The minimum (question 240): at least 7 days and two operational lifetimes of the device.
	op, _, err := deviceLifetimes(ctx, q, profile.String)
	if err != nil {
		return nil, err
	}
	least := max(IdleMinimum, 2*op)
	if d.Idle > 0 {
		d.Idle = max(d.Idle, least)
	}
	if d.Confirm > 0 {
		d.Confirm = max(d.Confirm, least, d.Idle)
	}
	if !d.Started {
		return d, nil
	}
	// The idle time starts at the last renewal, the last confirmation, the approval or the gate (the later one); the
	// confirmation time at the last confirmation, the approval or the gate. S-25 (SR-2026-12-02): after the gate of
	// release 0.30 the approval is in confirmed_ms, and state_since_ms does not count (the end of a lapse or of a
	// suspension set it: a login on another device confirmed a lost device).
	var fixed int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`, FeatureFixes030).
		Scan(&fixed); err != nil {
		return nil, err
	}
	if fixed > 0 {
		since = 0
	}
	confirmedFrom := max(confirmed, created, since, start)
	if d.Idle > 0 {
		d.IdleAtMs = max(lastRenewal, confirmedFrom) + d.Idle.Milliseconds()
	}
	if d.Confirm > 0 {
		d.ConfirmDueMs = confirmedFrom + d.Confirm.Milliseconds()
	}
	return d, nil
}

// Refusal is the reason why the node does not renew the certificates at now ("": it renews them).
func (d *Idle) Refusal(now time.Time) string {
	if d == nil || !d.Started {
		return ""
	}
	who := "an admin must confirm this device (magrathea admin device confirm-idle)"
	if d.UserDevice {
		who = "the owner must log in on this device"
	}
	ms := now.UnixMilli()
	switch {
	case d.IdleAtMs > 0 && ms >= d.IdleAtMs:
		return fmt.Sprintf("idle: no renewal for longer than %s; %s", Days(d.Idle), who)
	case d.ConfirmDueMs > 0 && ms >= d.ConfirmDueMs:
		return fmt.Sprintf("confirmation due: no confirmation for %s; %s", Days(d.Confirm), who)
	}
	return ""
}

// Days formats a limit: "30 days", "off".
func Days(d time.Duration) string {
	if d <= 0 {
		return "off"
	}
	if d%(24*time.Hour) == 0 {
		if n := int64(d / (24 * time.Hour)); n != 1 {
			return fmt.Sprintf("%d days", n)
		}
		return "1 day"
	}
	return d.String()
}

// PeerIdleAt returns the time from which a WireGuard peer is idle (plan 58 §6, ADR-0059): the idle limit of its
// owner (the user or the profile, then the network; at least IdleMinimum) after the day of its last contact, its last
// confirmation or the start of the limits (the latest). The day, not the time: the configuration of the bridge
// changes at most once a day for each peer. 0: no limit (off, or the limits did not start).
func PeerIdleAt(ctx context.Context, q Querier, peerID string) (int64, error) {
	var user bool
	var group sql.NullInt64
	var seen, confirmed, netUser, netService, start int64
	err := q.QueryRowContext(ctx, `SELECT p.owner_user_id IS NOT NULL, coalesce(u.idle_ms, r.idle_ms), p.seen_ms,
			p.confirmed_ms, n.idle_user_ms, n.idle_service_ms, n.idle_start_ms
		FROM wireguard_peers p JOIN networks n ON n.id = p.network_id
		LEFT JOIN users u ON u.id = p.owner_user_id LEFT JOIN profiles r ON r.id = p.owner_profile_id
		WHERE p.id = ?`, peerID).Scan(&user, &group, &seen, &confirmed, &netUser, &netService, &start)
	if err != nil || start == 0 {
		return 0, err
	}
	idle := netService
	if user {
		idle = netUser
	}
	if group.Valid {
		idle = group.Int64
	}
	if idle <= 0 {
		return 0, nil
	}
	const day = int64(24 * time.Hour / time.Millisecond)
	return max(seen/day*day, confirmed, start) + max(idle, IdleMinimum.Milliseconds()), nil
}
