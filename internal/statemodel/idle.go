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

// FeatureSessionLimit is the gate of the network access limit (plan 68 §4.10, ADR-0099; the state machine has it):
// the confirmation limit of a user device can be as short as ConfirmMinimumUser, it can be shorter than the idle
// limit, the group layer, the floor of the transition and the confirmation time of question 605.
const FeatureSessionLimit = "check/session-limit"

// ConfirmMinimumUser is the smallest confirmation limit of a user device after the gate (question 591). The idle
// limit and the limits of service devices keep IdleMinimum.
const ConfirmMinimumUser = time.Hour

// ShortLimit is the longest short limit (question 598): the texts of the network access and the rules of plan 68
// for a short limit apply to a confirmation limit of a user device of this length or shorter.
const ShortLimit = 24 * time.Hour

// IdleWarning is the time before the confirmation limit when the device and the admins see a warning (question 242).
const IdleWarning = 14 * 24 * time.Hour

// WarningTime is the warning time of a confirmation limit (plan 68 §4.5, question 602): 1/4 of the limit, at most
// IdleWarning.
func WarningTime(limit time.Duration) time.Duration { return min(IdleWarning, limit/4) }

// Idle are the limits of one device and their times.
type Idle struct {
	UserDevice   bool          // a device with an owner user (else a service device: only a profile)
	Owner        string        // the owner user ("": a service device)
	Profile      string        // the profile of the device ("": none)
	Idle         time.Duration // the effective idle limit (0: off), at least the minimum
	IdleLayer    string        // network, user, profile, device or group:<name>
	Confirm      time.Duration // the effective confirmation limit (0: off)
	ConfirmLayer string
	Started      bool // the gate switched on (networks.idle_start_ms): before it, no limit applies
	// Session: the gate check/session-limit is on (plan 68): the certificates of the device end at the due time.
	Session      bool
	IdleAtMs     int64 // the device is idle from this time (0: off or not started)
	ConfirmDueMs int64 // the confirmation is due at this time (0: off or not started), with the floor
	// FloorMs is the floor of the transition (question 602): the due time is at least this time (0: none).
	FloorMs int64
	// ConfirmFromMs is the start of the confirmation time: the last confirmation, the approval or the start of the
	// limits (0: not started). Without the floor, the confirmation is due at ConfirmFromMs + Confirm.
	ConfirmFromMs int64
}

// Short reports whether the device is a user device with a short limit (question 598).
func (d *Idle) Short() bool {
	return d != nil && d.UserDevice && d.Confirm > 0 && d.Confirm <= ShortLimit
}

// GroupLimit is the value of the group layer of one limit of a user (plan 68 §4.1): the shortest duration of the
// active groups of the user; off only when no group of the user has a duration.
type GroupLimit struct {
	Valid bool   // a group of the user has a value
	Ms    int64  // the value (0: off)
	Group string // the name of the group that gives it
	Count int    // the groups of the user with a value of this limit
}

// UserGroupLimits returns the group layer of the idle limit and of the confirmation limit of a user: only the active
// memberships (user_groups; a proposal of an IdP is not there) of groups that are not deleted.
func UserGroupLimits(ctx context.Context, q Querier, userID string) (idle, confirm GroupLimit, err error) {
	rows, err := q.QueryContext(ctx, `SELECT g.name, g.idle_ms, g.confirm_ms FROM user_groups ug
		JOIN groups g ON g.id = ug.group_id WHERE ug.user_id = ? AND g.deleted_ms IS NULL
			AND (g.idle_ms IS NOT NULL OR g.confirm_ms IS NOT NULL)
		ORDER BY g.name`, userID)
	if err != nil {
		return idle, confirm, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var i, c sql.NullInt64
		if err := rows.Scan(&name, &i, &c); err != nil {
			return idle, confirm, err
		}
		idle.add(name, i)
		confirm.add(name, c)
	}
	return idle, confirm, rows.Err()
}

// add takes the value of one group: the shortest duration wins over a longer one and over off.
func (g *GroupLimit) add(name string, v sql.NullInt64) {
	if !v.Valid {
		return
	}
	g.Count++
	switch {
	case !g.Valid, v.Int64 > 0 && (g.Ms == 0 || v.Int64 < g.Ms):
		g.Valid, g.Ms, g.Group = true, v.Int64, name
	}
}

// OperationalLifetime is the operational lifetime of the certificates of a device of the profile ("": the network
// default).
func OperationalLifetime(ctx context.Context, q Querier, profileID string) (time.Duration, error) {
	op, _, err := deviceLifetimes(ctx, q, profileID)
	return op, err
}

// idleRow is the data of one device for its limits.
type idleRow struct {
	id                                                      string
	user, profile                                           sql.NullString
	devIdle, devConfirm, userIdle, userConfirm              sql.NullInt64
	profIdle, profConfirm                                   sql.NullInt64
	netIdleUser, netIdleService, netConfirmUser, netConfirm int64
	start, created, since, confirmed, floor, accessFrom     int64
	unmanaged                                               bool
	lastRenewal                                             int64
}

// qIdleRows selects the rows of the devices; %s is the expression of the last renewal, the condition follows.
const qIdleRows = `SELECT d.id, d.owner_user_id, d.owner_profile_id, d.idle_ms, d.confirm_ms, u.idle_ms,
		u.confirm_ms, p.idle_ms, p.confirm_ms, n.idle_user_ms, n.idle_service_ms, n.confirm_user_ms,
		n.confirm_service_ms, n.idle_start_ms, d.created_ms, d.state_since_ms, d.confirmed_ms, %[1]s, %[2]s,
		EXISTS (SELECT 1 FROM unmanaged_devices m WHERE m.device_id = d.id), %[3]s
	FROM devices d JOIN networks n ON n.id = d.network_id
	LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN profiles p ON p.id = d.owner_profile_id `

func scanIdleRow(s interface{ Scan(...any) error }, r *idleRow) error {
	return s.Scan(&r.id, &r.user, &r.profile, &r.devIdle, &r.devConfirm, &r.userIdle, &r.userConfirm, &r.profIdle,
		&r.profConfirm, &r.netIdleUser, &r.netIdleService, &r.netConfirmUser, &r.netConfirm, &r.start, &r.created,
		&r.since, &r.confirmed, &r.floor, &r.accessFrom, &r.unmanaged, &r.lastRenewal)
}

// idleGates are the gates that change the computation of the limits.
type idleGates struct{ fixes030, session bool }

func loadIdleGates(ctx context.Context, q Querier) (idleGates, error) {
	var g idleGates
	err := q.QueryRowContext(ctx, `SELECT
			EXISTS (SELECT 1 FROM enabled_features WHERE feature = ?),
			EXISTS (SELECT 1 FROM enabled_features WHERE feature = ?)`, FeatureFixes030, FeatureSessionLimit).
		Scan(&g.fixes030, &g.session)
	return g, err
}

// DeviceIdle returns the limits of a device; nil for a host without limits (a server node, an unmanaged device, an
// unknown device).
func DeviceIdle(ctx context.Context, q Querier, deviceID string) (*Idle, error) {
	if !strings.HasPrefix(deviceID, "dev_") {
		return nil, nil
	}
	gates, err := loadIdleGates(ctx, q)
	if err != nil {
		return nil, err
	}
	var r idleRow
	err = scanIdleRow(q.QueryRowContext(ctx, fmt.Sprintf(qIdleRows, floorExpr(gates), accessExpr(gates), `
			coalesce((SELECT max(c.not_before_ms) FROM issued_certs c WHERE c.device_id = d.id
				AND NOT EXISTS (SELECT 1 FROM issued_cert_groups g WHERE g.fingerprint = c.fingerprint
					AND g.group_name IN ('mg:wireguard-bridge', 'mg:device-service'))), 0)`)+`WHERE d.id = ?`,
		deviceID), &r)
	if errors.Is(err, sql.ErrNoRows) || err == nil && r.unmanaged {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return resolveIdle(ctx, q, &r, gates, &idleCache{}, true)
}

// floorExpr is the floor of the transition: only after the gate (the column is 0 before it, but an older release
// does not read it).
func floorExpr(g idleGates) string {
	if g.session {
		return "d.confirm_floor_ms"
	}
	return "0"
}

// UserDeviceIdle returns the limits of a new user device of the user (without a device value, not started): the
// user, the groups of the user, the network. Plan 68 §4.3 (SEC-01): a join token for a user with a short limit.
func UserDeviceIdle(ctx context.Context, q Querier, userID string) (*Idle, error) {
	gates, err := loadIdleGates(ctx, q)
	if err != nil {
		return nil, err
	}
	r := idleRow{user: sql.NullString{String: userID, Valid: true}}
	err = q.QueryRowContext(ctx, `SELECT u.idle_ms, u.confirm_ms, n.idle_user_ms, n.idle_service_ms, n.confirm_user_ms,
			n.confirm_service_ms FROM users u JOIN networks n ON n.id = u.network_id WHERE u.id = ?`, userID).
		Scan(&r.userIdle, &r.userConfirm, &r.netIdleUser, &r.netIdleService, &r.netConfirmUser, &r.netConfirm)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return resolveIdle(ctx, q, &r, gates, &idleCache{}, false)
}

// accessExpr is the start of the first network access of a device enrolled through an IdP (auth_time, plan 68
// §4.3): only after the gate.
func accessExpr(g idleGates) string {
	if g.session {
		return "d.access_from_ms"
	}
	return "0"
}

// NetworkIdle returns the limits of the managed devices of a network that are not revoked (userID not empty: only the
// devices of this user), by device ID. IdleAtMs is not computed (0): it needs the issue log of each device. The state
// machine compares the limits before and after a change (plan 68 §4.1, §4.4).
func NetworkIdle(ctx context.Context, q Querier, networkID, userID string) (map[string]*Idle, error) {
	gates, err := loadIdleGates(ctx, q)
	if err != nil {
		return nil, err
	}
	query := fmt.Sprintf(qIdleRows, floorExpr(gates), accessExpr(gates), "0") + `WHERE d.network_id = ? AND d.state <> 'revoked'`
	args := []any{networkID}
	if userID != "" {
		query += ` AND d.owner_user_id = ?`
		args = append(args, userID)
	}
	rows, err := q.QueryContext(ctx, query+` ORDER BY d.id`, args...)
	if err != nil {
		return nil, err
	}
	var list []idleRow
	for rows.Next() {
		var r idleRow
		if err := scanIdleRow(rows, &r); err != nil {
			rows.Close()
			return nil, err
		}
		if !r.unmanaged {
			list = append(list, r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make(map[string]*Idle, len(list))
	cache := &idleCache{}
	for i := range list {
		d, err := resolveIdle(ctx, q, &list[i], gates, cache, false)
		if err != nil {
			return nil, err
		}
		out[list[i].id] = d
	}
	return out, nil
}

// idleCache keeps the operational lifetime of each profile ("": the network default) and the group layer of each user.
type idleCache struct {
	lifetimes map[string]time.Duration
	groups    map[string][2]GroupLimit
}

// resolveIdle computes the limits of one device from its row.
func resolveIdle(ctx context.Context, q Querier, r *idleRow, gates idleGates, cache *idleCache, idleAt bool) (*Idle, error) {
	if cache.lifetimes == nil {
		cache.lifetimes, cache.groups = map[string]time.Duration{}, map[string][2]GroupLimit{}
	}
	d := &Idle{UserDevice: r.user.Valid, Started: r.start > 0, Session: gates.session, Owner: r.user.String,
		Profile: r.profile.String}
	// The layers: the device, then the user (a user device) or the profile (a service device), then (after the gate,
	// a user device) the groups of the user, then the network.
	group, groupIdle, groupConfirm, netIdle, netConfirm := "profile", r.profIdle, r.profConfirm, r.netIdleService, r.netConfirm
	if d.UserDevice {
		group, groupIdle, groupConfirm, netIdle, netConfirm = "user", r.userIdle, r.userConfirm, r.netIdleUser, r.netConfirmUser
	}
	var gIdle, gConfirm GroupLimit
	if gates.session && d.UserDevice {
		g, ok := cache.groups[r.user.String]
		if !ok {
			var err error
			if g[0], g[1], err = UserGroupLimits(ctx, q, r.user.String); err != nil {
				return nil, err
			}
			cache.groups[r.user.String] = g
		}
		gIdle, gConfirm = g[0], g[1]
	}
	pick := func(dev, grp sql.NullInt64, groups GroupLimit, net int64) (time.Duration, string) {
		switch {
		case dev.Valid:
			return time.Duration(dev.Int64) * time.Millisecond, "device"
		case grp.Valid:
			return time.Duration(grp.Int64) * time.Millisecond, group
		case groups.Valid:
			return time.Duration(groups.Ms) * time.Millisecond, "group:" + groups.Group
		}
		return time.Duration(net) * time.Millisecond, "network"
	}
	d.Idle, d.IdleLayer = pick(r.devIdle, groupIdle, gIdle, netIdle)
	d.Confirm, d.ConfirmLayer = pick(r.devConfirm, groupConfirm, gConfirm, netConfirm)
	// The minimum (question 240): at least 7 days and two operational lifetimes of the device. After the gate, the
	// confirmation limit of a user device is at least 1 hour and can be shorter than the idle limit (question 591).
	op, ok := cache.lifetimes[r.profile.String]
	if !ok {
		var err error
		if op, _, err = deviceLifetimes(ctx, q, r.profile.String); err != nil {
			return nil, err
		}
		cache.lifetimes[r.profile.String] = op
	}
	least := max(IdleMinimum, 2*op)
	if d.Idle > 0 {
		d.Idle = max(d.Idle, least)
	}
	if d.Confirm > 0 {
		if gates.session && d.UserDevice {
			d.Confirm = max(d.Confirm, ConfirmMinimumUser)
		} else {
			d.Confirm = max(d.Confirm, least, d.Idle)
		}
	}
	if !d.Started {
		return d, nil
	}
	// The idle time starts at the last renewal, the last confirmation, the approval or the gate (the later one); the
	// confirmation time at the last confirmation, the approval or the gate. S-25 (SR-2026-12-02): after the gate of
	// release 0.30 the approval is in confirmed_ms, and state_since_ms does not count (the end of a lapse or of a
	// suspension set it: a login on another device confirmed a lost device).
	since := r.since
	if gates.fixes030 {
		since = 0
	}
	created := r.created
	if gates.session && r.accessFrom > 0 { // question 599: the network access of an IdP enrollment starts at auth_time
		created = min(created, r.accessFrom)
	}
	confirmedFrom := max(r.confirmed, created, since, r.start)
	d.ConfirmFromMs = confirmedFrom
	if d.Idle > 0 && idleAt {
		d.IdleAtMs = max(r.lastRenewal, confirmedFrom) + d.Idle.Milliseconds()
	}
	if d.Confirm > 0 {
		d.FloorMs = r.floor
		d.ConfirmDueMs = max(confirmedFrom+d.Confirm.Milliseconds(), r.floor)
	}
	return d, nil
}

// AccessEndMs is the end of the network access of the device (plan 68 §4.2, question 593): after the gate
// check/session-limit, no certificate of the device is valid after the due time of its confirmation. 0: no end (no
// confirmation limit, the limits did not start, or before the gate).
func (d *Idle) AccessEndMs() int64 {
	if d == nil || !d.Session || !d.Started {
		return 0
	}
	return d.ConfirmDueMs
}

// ShortestShortLimit returns the shortest short confirmation limit of the user devices of a network on any layer (the
// network, a user, a group), at least ConfirmMinimumUser; 0: none. An enrollment through an IdP asks the IdP for a
// fresh authentication for it (plan 68 §4.3, SEC-01): the node does not know the user at the begin. Only after the
// gate check/session-limit.
func ShortestShortLimit(ctx context.Context, q Querier, networkID string) (time.Duration, error) {
	gates, err := loadIdleGates(ctx, q)
	if err != nil || !gates.session {
		return 0, err
	}
	var ms sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT min(v) FROM (
			SELECT confirm_user_ms AS v FROM networks WHERE id = ?1
			UNION ALL SELECT confirm_ms FROM users WHERE network_id = ?1 AND deleted_ms IS NULL
			UNION ALL SELECT confirm_ms FROM groups WHERE network_id = ?1 AND deleted_ms IS NULL)
		WHERE v > 0 AND v <= ?2`, networkID, ShortLimit.Milliseconds()).Scan(&ms); err != nil {
		return 0, err
	}
	if !ms.Valid {
		return 0, nil
	}
	return max(time.Duration(ms.Int64)*time.Millisecond, ConfirmMinimumUser), nil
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
// owner (the user or the profile; after the gate check/session-limit the groups of a user; then the network; at least
// IdleMinimum) after the day of its last contact, its last confirmation or the start of the limits (the latest). The
// day, not the time: the configuration of the bridge changes at most once a day for each peer. 0: no limit (off, or
// the limits did not start).
func PeerIdleAt(ctx context.Context, q Querier, peerID string) (int64, error) {
	var user sql.NullString
	var own sql.NullInt64
	var seen, confirmed, netUser, netService, start int64
	err := q.QueryRowContext(ctx, `SELECT p.owner_user_id, coalesce(u.idle_ms, r.idle_ms), p.seen_ms,
			p.confirmed_ms, n.idle_user_ms, n.idle_service_ms, n.idle_start_ms
		FROM wireguard_peers p JOIN networks n ON n.id = p.network_id
		LEFT JOIN users u ON u.id = p.owner_user_id LEFT JOIN profiles r ON r.id = p.owner_profile_id
		WHERE p.id = ?`, peerID).Scan(&user, &own, &seen, &confirmed, &netUser, &netService, &start)
	if err != nil || start == 0 {
		return 0, err
	}
	idle := netService
	if user.Valid {
		idle = netUser
	}
	switch {
	case own.Valid:
		idle = own.Int64
	case user.Valid: // the group layer (plan 68 §4.7, question 592)
		gates, err := loadIdleGates(ctx, q)
		if err != nil {
			return 0, err
		}
		if gates.session {
			g, _, err := UserGroupLimits(ctx, q, user.String)
			if err != nil {
				return 0, err
			}
			if g.Valid {
				idle = g.Ms
			}
		}
	}
	if idle <= 0 {
		return 0, nil
	}
	const day = int64(24 * time.Hour / time.Millisecond)
	return max(seen/day*day, confirmed, start) + max(idle, IdleMinimum.Milliseconds()), nil
}

// PeerAccess is the end of a WireGuard peer of a user (plan 68 §4.7, questions 596 and 604).
type PeerAccess struct {
	Owner string // the owner user
	EndMs int64  // the end of the lifetime of the peer (end_ms): then it ends
	// AccessEndMs is the end of the network access of the peer: its last confirmation (the creation, the approval or a
	// renewal; at least the start of the limits) plus the effective confirmation limit of its owner (the user, the
	// groups of the user, the network). After it the bridge removes the peer; the peer does not end, and a renewal
	// starts a new network access. 0: no end.
	AccessEndMs int64
}

// PeerAccessEnds returns the end of the network access of each active WireGuard peer of a user in the network that has
// one (only after the gate check/session-limit and the start of the limits). A peer of a profile has none: it is a
// service. A change of a limit or of a group needs no write: the node computes it when it builds the configuration of
// the bridge.
func PeerAccessEnds(ctx context.Context, q Querier, networkID string) (map[string]PeerAccess, error) {
	return peerAccess(ctx, q, `p.network_id = ?`, networkID)
}

// PeerAccessEnd returns the end of the network access of one WireGuard peer (0: none).
func PeerAccessEnd(ctx context.Context, q Querier, peerID string) (int64, error) {
	m, err := peerAccess(ctx, q, `p.id = ?`, peerID)
	return m[peerID].AccessEndMs, err
}

func peerAccess(ctx context.Context, q Querier, cond string, arg any) (map[string]PeerAccess, error) {
	gates, err := loadIdleGates(ctx, q)
	if err != nil || !gates.session {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT p.id, p.owner_user_id, p.confirmed_ms, p.end_ms, n.idle_start_ms
		FROM wireguard_peers p JOIN networks n ON n.id = p.network_id
		WHERE `+cond+` AND p.state = 'active' AND p.owner_user_id IS NOT NULL AND n.idle_start_ms > 0
		ORDER BY p.id`, arg)
	if err != nil {
		return nil, err
	}
	type row struct {
		id, user                string
		confirmed, end, started int64
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.user, &r.confirmed, &r.end, &r.started); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[string]PeerAccess{}
	limits := map[string]*Idle{}
	for _, r := range list {
		d, ok := limits[r.user]
		if !ok {
			if d, err = UserDeviceIdle(ctx, q, r.user); err != nil {
				return nil, err
			}
			limits[r.user] = d
		}
		if d == nil || d.Confirm <= 0 {
			continue
		}
		out[r.id] = PeerAccess{Owner: r.user, EndMs: r.end,
			AccessEndMs: max(r.confirmed, r.started) + d.Confirm.Milliseconds()}
	}
	return out, nil
}
