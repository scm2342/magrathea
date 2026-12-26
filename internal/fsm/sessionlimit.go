package fsm

// The network access limit (release 0.55, plan 68 §4.1 and §4.4, ADR-0099): the state machine compares the limits of
// the devices before and after a change (a change set, a login through an IdP, a change of SCIM). A limit that gets
// shorter gives the floor of the transition (question 602); a limit that gets longer through the groups is high
// (CON-07); a change set that gives a short limit to a user without credentials is refused (question 603). Only after
// the gate check/session-limit.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// limitFloor is a device that gets the floor of the transition.
type limitFloor struct {
	device string
	idle   *statemodel.Idle
	at     int64 // the floor
}

// limitLonger is a limit of a user device that gets longer (not only through the network default).
type limitLonger struct {
	user, what, oldLayer, newLayer string
	device                         string // only for a change of the device layer
	old, now                       time.Duration
}

// limitChanges are the results of a comparison of the limits.
type limitChanges struct {
	floors []limitFloor
	longer []limitLonger
	short  []string // the user devices that get a short limit or a shorter short limit
	after  map[string]*statemodel.Idle
}

// limitsSnapshot returns the limits of the devices of the network (of one user: userID) after the gate; nil before it.
func limitsSnapshot(ctx context.Context, a *apply, networkID, userID string) (map[string]*statemodel.Idle, error) {
	if on, err := sessionLimit(ctx, a); err != nil || !on {
		return nil, err
	}
	return statemodel.NetworkIdle(ctx, a.tx, networkID, userID)
}

// limitTransition compares the limits before (a snapshot) with the limits now: it writes the floor of the transition
// of each device whose due time gets earlier (question 602): the time of the change plus the warning time, at most the
// old due time; a device whose due time passed stays ended. nil before: nothing (before the gate).
func limitTransition(ctx context.Context, a *apply, networkID, userID string, before map[string]*statemodel.Idle,
	now int64) (*limitChanges, error) {
	if before == nil {
		return nil, nil
	}
	after, err := statemodel.NetworkIdle(ctx, a.tx, networkID, userID)
	if err != nil {
		return nil, err
	}
	ch := &limitChanges{after: after}
	ids := make([]string, 0, len(after))
	for id := range after {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		b, n := before[id], after[id]
		if b == nil || !n.Started {
			continue
		}
		if n.UserDevice {
			for _, l := range []struct {
				what               string
				old, now           time.Duration
				oldLayer, newLayer string
			}{{"idle limit", b.Idle, n.Idle, b.IdleLayer, n.IdleLayer},
				{"confirmation limit", b.Confirm, n.Confirm, b.ConfirmLayer, n.ConfirmLayer}} {
				// S-547: the effect counts, for each layer (inherit on a user or a device, a longer value of a
				// user under a longer layer above, the groups). Only the network default keeps its own class
				// (setNetworkIdle: critical).
				network := l.oldLayer == "network" && l.newLayer == "network"
				if !network && longer(l.now.Milliseconds(), l.old.Milliseconds()) {
					d := ""
					if l.oldLayer == "device" || l.newLayer == "device" {
						d = id
					}
					ch.longer = append(ch.longer, limitLonger{user: n.Owner, what: l.what, oldLayer: l.oldLayer,
						newLayer: l.newLayer, device: d, old: l.old, now: l.now})
				}
			}
			if n.Short() && (b.Confirm == 0 || n.Confirm < b.Confirm) {
				ch.short = append(ch.short, id)
			}
		}
		if n.Confirm <= 0 || (b.ConfirmDueMs > 0 && b.ConfirmDueMs <= now) {
			continue // no limit now, or the confirmation was due already: no grace
		}
		base := n.ConfirmFromMs + n.Confirm.Milliseconds()
		if b.Confirm > 0 && base >= b.ConfirmFromMs+b.Confirm.Milliseconds() {
			continue // the due time does not get earlier
		}
		target := now + statemodel.WarningTime(n.Confirm).Milliseconds()
		if b.ConfirmDueMs > 0 {
			target = min(target, b.ConfirmDueMs)
		}
		floor := int64(0)
		if base < target {
			floor = target
			ch.floors = append(ch.floors, limitFloor{device: id, idle: n, at: target})
		}
		if floor != n.FloorMs {
			if _, err := a.tx.ExecContext(ctx, `UPDATE devices SET confirm_floor_ms = ? WHERE id = ?`, floor, id); err != nil {
				return nil, err
			}
		}
	}
	return ch, nil
}

// limitsBefore takes the snapshot of the limits before the operations of a change set (after the gate).
func (c *changeSet) limitsBefore(ctx context.Context) error {
	var err error
	if c.limits, err = limitsSnapshot(ctx, c.apply, c.net.id, ""); err != nil || c.limits == nil {
		return err
	}
	c.peerAccess, err = statemodel.PeerAccessEnds(ctx, c.tx, c.net.id)
	return err
}

// limitsAfter compares the limits after the operations of a change set with the snapshot: the floors, the risk of a
// longer limit through the groups, the refusal of question 603 and the review texts of plan 68 §4.4.
func (c *changeSet) limitsAfter(ctx context.Context, ops []*raftv1.Operation) error {
	ch, err := limitTransition(ctx, c.apply, c.net.id, "", c.limits, c.now)
	if err != nil || ch == nil {
		return err
	}
	c.shortDevices = ch.short
	if err := c.withoutCredentials(ctx, ch); err != nil {
		return err
	}
	if err := c.longerWarnings(ctx, ch); err != nil {
		return err
	}
	if err := c.floorWarnings(ctx, ch); err != nil {
		return err
	}
	if err := c.shortWarnings(ctx, ch); err != nil {
		return err
	}
	if err := c.peerWarnings(ctx); err != nil {
		return err
	}
	c.idleWarnings = append(c.idleWarnings, notShortWarnings(ops)...)
	return nil
}

// peerWarnings: the WireGuard peers whose network access ends earlier after the change set (plan 68 §4.4, question
// 604), only when it ends before the end of the peer. The peers do not get a floor of the transition: a peer is not
// ended after the end of its network access, and the owner renews it.
func (c *changeSet) peerWarnings(ctx context.Context) error {
	after, err := statemodel.PeerAccessEnds(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	var count int
	var first int64
	users := map[string]bool{}
	for id, a := range after {
		b, ok := c.peerAccess[id]
		if a.AccessEndMs >= a.EndMs || a.EndMs <= c.now || (ok && b.AccessEndMs > 0 && b.AccessEndMs <= a.AccessEndMs &&
			b.AccessEndMs < b.EndMs) {
			continue
		}
		count++
		users[a.Owner] = true
		first = earliest(first, max(a.AccessEndMs, c.now))
	}
	if count > 0 {
		c.idleWarnings = append(c.idleWarnings, peerText(count, len(users), first))
	}
	return nil
}

// peerText is the warning about count WireGuard peers of users users that end with the network access of their
// owners (the gallery review L1: one and more). The texts of the review are not in the replicated state.
func peerText(count, users int, first int64) string {
	if count == 1 {
		return fmt.Sprintf("1 WireGuard peer of 1 user ends with the network access of its owner, the first at %s: "+
			"the owner must renew it at each network access (magrathea wireguard renew -all)", timeText(first))
	}
	return fmt.Sprintf("%d WireGuard peers of %s end with the network access of their owners, the first at %s: the "+
		"owners must renew them at each network access (magrathea wireguard renew -all)", count,
		countText(users, "user", "users"), timeText(first))
}

// countText is "1 user" or "2 users".
func countText(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// withoutCredentials refuses a change set that gives a short limit to a user without credentials (no password, no
// passkey, no IdP account), unless the user or the device has its own value (question 603).
func (c *changeSet) withoutCredentials(ctx context.Context, ch *limitChanges) error {
	users := map[string]bool{}
	for _, id := range ch.short {
		if l := ch.after[id].ConfirmLayer; l != "user" && l != "device" {
			users[ch.after[id].Owner] = true
		}
	}
	var without []string
	for _, u := range sortedKeys(users) {
		var login string
		var has bool
		if err := c.tx.QueryRowContext(ctx, `SELECT login, idp_id IS NOT NULL OR EXISTS (SELECT 1 FROM credentials c
			WHERE c.user_id = u.id AND c.type IN ('password', 'webauthn')) FROM users u WHERE id = ?`, u).
			Scan(&login, &has); err != nil {
			return err
		}
		if !has {
			without = append(without, login)
		}
	}
	if len(without) == 0 {
		return nil
	}
	slices.Sort(without)
	return reject("the users %s have no credentials (no password, no passkey, no IdP account): with a confirmation "+
		"limit of 24 hours or shorter they can not start their network access; let them set up credentials first, or "+
		"give them or their devices an own value", nameList(without))
}

// longerWarnings: a limit of a user device that gets longer is high (plan 68 §4.1, CON-07): through the groups (a user
// leaves a group, a group is deleted, a group value gets longer), and (S-547) through a value of the user or of the
// device (inherit, or a longer value).
func (c *changeSet) longerWarnings(ctx context.Context, ch *limitChanges) error {
	seen := map[limitLonger]bool{}
	for _, l := range ch.longer {
		if seen[l] {
			continue
		}
		seen[l] = true
		var login string
		if err := c.tx.QueryRowContext(ctx, `SELECT login FROM users WHERE id = ?`, l.user).Scan(&login); err != nil {
			return err
		}
		if l.device != "" {
			var name string
			if err := c.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, l.device).Scan(&name); err != nil {
				return err
			}
			login = fmt.Sprintf("the device %s of %s", name, login)
		}
		c.idleRisk = max(c.idleRisk, RiskHigh)
		if !strings.HasPrefix(l.oldLayer, "group:") { // the user comes into a group with a longer value
			c.idleWarnings = append(c.idleWarnings, fmt.Sprintf("%s gets the %s of %s of %s (before: %s)", login, l.what,
				limitText(l.now), l.newLayer, limitText(l.old)))
			continue
		}
		c.idleWarnings = append(c.idleWarnings, fmt.Sprintf("%s leaves the %s of %s of %s (now: %s)", login, l.what,
			limitText(l.old), l.oldLayer, limitText(l.now)))
	}
	return nil
}

// floorWarnings: the devices that get the floor of the transition (question 602); the risk class does not change.
func (c *changeSet) floorWarnings(ctx context.Context, ch *limitChanges) error {
	var userDevices, services int
	var first, firstService int64
	users := map[string]bool{}
	for _, f := range ch.floors {
		if f.idle.UserDevice {
			userDevices++
			users[f.idle.Owner] = true
			first = earliest(first, f.at)
		} else {
			services++
			firstService = earliest(firstService, f.at)
		}
	}
	if userDevices > 0 {
		c.idleWarnings = append(c.idleWarnings, floorText(userDevices, len(users), first))
	}
	if services > 0 {
		c.idleWarnings = append(c.idleWarnings, serviceFloorText(services, firstService))
	}
	return nil
}

// floorText is the warning about the user devices that get the floor of the transition (one and more: the gallery
// review L1).
func floorText(devices, users int, first int64) string {
	if devices == 1 {
		return fmt.Sprintf("1 device of 1 user is over this limit: its network access ends at %s unless the user "+
			"logs in", timeText(first))
	}
	if users == 1 {
		return fmt.Sprintf("%d devices of 1 user are over this limit: their network access ends at %s unless the "+
			"user logs in", devices, timeText(first))
	}
	return fmt.Sprintf("%d devices of %d users are over this limit: their network access ends at %s unless the users "+
		"log in", devices, users, timeText(first))
}

// serviceFloorText is the warning about the service devices that get the floor of the transition.
func serviceFloorText(services int, first int64) string {
	if services == 1 {
		return fmt.Sprintf("1 service device is over this limit: its confirmation is due at %s unless an admin "+
			"confirms it", timeText(first))
	}
	return fmt.Sprintf("%d service devices are over this limit: their confirmation is due at %s unless an admin "+
		"confirms them", services, timeText(first))
}

func earliest(a, b int64) int64 {
	if a == 0 {
		return b
	}
	return min(a, b)
}

// hoursText is a duration in the review in hours and minutes ("32 h 3 min"), as admin.DurationText.
func hoursText(d time.Duration) string {
	d = d.Round(time.Minute)
	h, m := int64(d/time.Hour), int64(d%time.Hour/time.Minute)
	if m == 0 {
		return fmt.Sprintf("%d h", h)
	}
	return fmt.Sprintf("%d h %d min", h, m)
}

// timeText is a time in the review (UTC).
func timeText(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02 15:04 UTC") }

// shortWarnings are the texts of the review of a short limit (plan 68 §4.4): the effect, the dependency on the
// quorum, the user devices without a login on the device, the unmanaged devices of the users.
func (c *changeSet) shortWarnings(ctx context.Context, ch *limitChanges) error {
	if len(ch.short) == 0 {
		return nil
	}
	users := map[string]bool{}
	profiles := map[string]bool{}
	for _, id := range ch.short {
		users[ch.after[id].Owner] = true
		profiles[ch.after[id].Profile] = true
	}
	var op time.Duration
	for _, p := range sortedKeys(profiles) {
		l, err := statemodel.OperationalLifetime(ctx, c.tx, p)
		if err != nil {
			return err
		}
		op = max(op, l)
	}
	c.idleWarnings = append(c.idleWarnings,
		fmt.Sprintf("%d user devices get a confirmation limit of 24 hours or shorter: the limit is in effect for all of "+
			"them after at most %s (one operational lifetime)", len(ch.short), hoursText(op)),
		"when the server nodes have no quorum, these users can not start their network access after its end; an "+
			"admin with credentials is not locked out while the server nodes have a quorum")
	var never []string
	for _, id := range ch.short {
		var name string
		var login int64
		if err := c.tx.QueryRowContext(ctx, `SELECT name, login_confirmed_ms FROM devices WHERE id = ?`, id).
			Scan(&name, &login); err != nil {
			return err
		}
		if login == 0 {
			never = append(never, name)
		}
	}
	if len(never) > 0 {
		slices.Sort(never)
		c.idleWarnings = append(c.idleWarnings, fmt.Sprintf("%d of these user devices never had a login of the owner "+
			"on the device: %s; give a device without a person an own value or move it to a profile", len(never),
			nameList(never)))
	}
	// SEC-15 (plan 68 §4.3): the IdPs that did not send auth_time in the last login of these users.
	noAuth := map[string][]string{}
	for _, u := range sortedKeys(users) {
		var idp, login string
		err := c.tx.QueryRowContext(ctx, `SELECT i.name, u.login FROM idp_proofs p JOIN idps i ON i.id = p.idp_id
			JOIN users u ON u.id = p.user_id WHERE p.user_id = ? AND p.auth_time_ms = 0`, u).Scan(&idp, &login)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		noAuth[idp] = append(noAuth[idp], login)
	}
	idps := make([]string, 0, len(noAuth))
	for idp := range noAuth {
		idps = append(idps, idp)
	}
	slices.Sort(idps)
	for _, idp := range idps {
		c.idleWarnings = append(c.idleWarnings, fmt.Sprintf("the IdP %s did not send auth_time in the last login of %d "+
			"of these users (%s): they can not start their network access until the IdP sends it", idp,
			len(noAuth[idp]), nameList(noAuth[idp])))
	}
	var unmanaged []string
	for _, u := range sortedKeys(users) {
		names, err := column(ctx, c.tx, `SELECT d.name FROM devices d JOIN unmanaged_devices m ON m.device_id = d.id
			WHERE d.owner_user_id = ? AND d.state <> 'revoked' ORDER BY d.name`, u)
		if err != nil {
			return err
		}
		unmanaged = append(unmanaged, names...)
	}
	if len(unmanaged) > 0 {
		slices.Sort(unmanaged)
		c.idleWarnings = append(c.idleWarnings, fmt.Sprintf("the unmanaged devices of these users have no "+
			"confirmation limit: %s", nameList(unmanaged)))
	}
	return nil
}

// killSwitchWarnings (S-551, SR-2026-12-26): the user devices of the IdP users that get a short limit and have
// exit.mode required or the kill switch. After the end of the network access the device has only its bootstrap
// certificate, and the kill switch drops all traffic outside the tunnel: the browser on the device can not reach the
// IdP. after is the compiled state after the operations (the groups of the devices).
func (c *changeSet) killSwitchWarnings(ctx context.Context, after *compiled) ([]string, error) {
	if len(c.shortDevices) == 0 {
		return nil, nil
	}
	src, err := statemodel.LoadSettings(ctx, c.tx, c.net.id)
	if err != nil {
		return nil, err
	}
	groups := map[string][]string{}
	for _, h := range after.model.Hosts {
		groups[h.ID] = h.Groups
	}
	var kill []string
	for _, id := range c.shortDevices {
		var name, login string
		var idp bool
		if err := c.tx.QueryRowContext(ctx, `SELECT d.name, u.login, u.idp_id IS NOT NULL FROM devices d
			JOIN users u ON u.id = d.owner_user_id WHERE d.id = ?`, id).Scan(&name, &login, &idp); err != nil {
			return nil, err
		}
		if !idp {
			continue // a password or a passkey: the login goes to the server nodes
		}
		eff, _ := settings.Resolve(src.Entries(id, "", groups[id])) // a user device has no profile
		mode, k := settings.String(eff["exit.mode"].Value), settings.String(eff["exit.kill_switch"].Value)
		if mode == "required" || (mode != "" && mode != "off" && k == "on") {
			kill = append(kill, fmt.Sprintf("%s (%s)", name, login))
		}
	}
	if len(kill) == 0 {
		return nil, nil
	}
	slices.Sort(kill)
	return []string{fmt.Sprintf("%d devices of IdP users have exit.mode required or the kill switch: %s; after the "+
		"end of the network access the browser on these devices can not reach the IdP: the users must log in before "+
		"the end, with magrathea login -idp <name> -device (or -web) and a browser on another device, or with a "+
		"password", len(kill), nameList(kill))}, nil
}

// roleWarnings (S-560, SR-2026-12-26): the WireGuard bridges, the exit nodes and the subnet gateways on the user
// devices that get a short limit. They stop for all their users at the end of the network access of the owner of the
// host, until the owner logs in on it.
func (c *changeSet) roleWarnings(ctx context.Context) ([]string, error) {
	var roles []string
	for _, id := range c.shortDevices {
		rs, err := column(ctx, c.tx, `SELECT x FROM (
				SELECT 'the WireGuard bridge ' || b.name || ' on ' || d.name AS x FROM wireguard_bridges b
				JOIN devices d ON d.id = b.device_id WHERE b.device_id = ?1 AND b.deleted_ms IS NULL
				UNION ALL
				SELECT 'the exit node ' || e.name || ' on ' || d.name FROM exit_nodes e JOIN devices d ON d.id = e.device_id
				WHERE e.device_id = ?1
				UNION ALL
				SELECT 'the subnet gateway of the route ' || r.name || ' on ' || d.name FROM route_gateways g
				JOIN routes r ON r.id = g.route_id JOIN devices d ON d.id = g.device_id WHERE g.device_id = ?1)
			ORDER BY x`, id)
		if err != nil {
			return nil, err
		}
		roles = append(roles, rs...)
	}
	if len(roles) == 0 {
		return nil, nil
	}
	slices.Sort(roles)
	return []string{roleText(roles)}, nil
}

// roleText is the warning about the roles on user devices with a short limit (one and more: the gallery review L1).
func roleText(roles []string) string {
	if len(roles) == 1 {
		return roles[0] + " stops at the end of the network access of the owner of its device, for all its users, " +
			"until the owner logs in on the device: give such a device its own value or move it to a profile"
	}
	return nameList(roles) + " stop at the end of the network access of the owners of their devices, for all their " +
		"users, until the owner logs in on the device: give such a device its own value or move it to a profile"
}

// notShortWarnings: a confirmation limit of more than 24 hours and at most 48 hours is not a short limit (plan 68
// §4.4, USE-10).
func notShortWarnings(ops []*raftv1.Operation) []string {
	for _, op := range ops {
		var ms int64
		switch v := op.GetOp().(type) {
		case *raftv1.Operation_SetIdleLimit:
			ms = v.SetIdleLimit.GetConfirmMs()
		case *raftv1.Operation_SetNetworkIdle:
			ms = v.SetNetworkIdle.GetConfirmUserMs()
		default:
			continue
		}
		if d := time.Duration(ms) * time.Millisecond; d > statemodel.ShortLimit && d <= 2*statemodel.ShortLimit {
			return []string{fmt.Sprintf("a confirmation limit of %s is not a short limit: the texts of the network "+
				"access, the fresh IdP login and connection.end_session do not apply; use %s or less", limitText(d),
				"24h")}
		}
	}
	return nil
}

// ownTokenRisk: a join token for a user with a short limit is medium, also for the own user (plan 68 §4.3, SEC-01).
// A new device gets a new network access without a login on it: without a step-up, a stolen device with a valid login
// session could make one. Only after the gate check/session-limit.
func (c *changeSet) ownTokenRisk(ctx context.Context, userID string) error {
	if on, err := sessionLimit(ctx, c.apply); err != nil || !on {
		return err
	}
	d, err := statemodel.UserDeviceIdle(ctx, c.tx, userID)
	if err != nil || !d.Short() {
		return err
	}
	var login string
	if err := c.tx.QueryRowContext(ctx, `SELECT login FROM users WHERE id = ?`, userID).Scan(&login); err != nil {
		return err
	}
	c.idleRisk = max(c.idleRisk, RiskMedium)
	c.idleWarnings = append(c.idleWarnings, fmt.Sprintf("a new device of %s gets a new network access (confirmation "+
		"limit %s): the token needs a step-up", login, limitText(d.Confirm)))
	return nil
}

// idpLimits runs a change of the memberships of a user by an IdP (the identity rules or SCIM; not a change set): a
// limit that gets shorter gives the floor of the transition (plan 68 §4.4).
func idpLimits(ctx context.Context, a *apply, networkID, userID string, now int64, change func() error) error {
	before, err := limitsSnapshot(ctx, a, networkID, userID)
	if err != nil {
		return err
	}
	if err := change(); err != nil {
		return err
	}
	_, err = limitTransition(ctx, a, networkID, userID, before, now)
	return err
}
