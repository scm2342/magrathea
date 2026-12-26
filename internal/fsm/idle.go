package fsm

// The idle limit and the confirmation limit of devices (release 0.28, plan 35, ADR-0059; questions 238 to 243):
// the network defaults (operation 74), the values of a user, a profile or a device (operation 75), the confirmation
// of a service device by an admin (operation 76), and the confirmation of a user device by a login of its owner
// (command 49, signed by a credential node). statemodel.DeviceIdle computes the limits; the node checks them at each
// renewal.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// featureIdle is the feature of the limits: the gate of operation 74 starts them (networks.idle_start_ms).
var featureIdle = featureOp(74)

// featureSessionLimit is the gate of the network access limit (plan 68, ADR-0099): the confirmation limit of a user
// device from 1 hour, also shorter than the idle limit; the group layer (the subject grp_ of SetIdleLimit); the floor
// of the transition; the confirmation time min(login, state time); the refusal of question 603.
const featureSessionLimit = statemodel.FeatureSessionLimit

// sessionLimit reports whether the rules of the network access limit apply (all server nodes have release 0.55).
func sessionLimit(ctx context.Context, a *apply) (bool, error) {
	return gateOpen(ctx, a, featureSessionLimit)
}

// idleValue checks a value of a limit: -1 inherit (only under the network), 0 off, else at least least; with max
// (the gate check/fixes-0.30, S-33) at most IdleMaximum (a longer value overflows time.Duration).
func idleValue(what string, ms int64, inherit, capped bool, least time.Duration) error {
	switch {
	case ms == -1 && inherit, ms == 0:
		return nil
	case ms < 0:
		return reject("%s: %d ms (-1 inherit, 0 off, or a duration)", what, ms)
	case capped && ms > statemodel.IdleMaximum.Milliseconds():
		return reject("%s: %d ms is longer than the maximum of %s (0: off)", what, ms, statemodel.Days(statemodel.IdleMaximum))
	case time.Duration(ms)*time.Millisecond < least:
		return reject("%s: %s is shorter than the minimum of %s", what, time.Duration(ms)*time.Millisecond,
			limitText(least))
	}
	return nil
}

// confirmLeast is the minimum of a confirmation limit: after the gate of the session limit, 1 hour for a layer of user
// devices (question 591); else IdleMinimum.
func confirmLeast(session, userLayer bool) time.Duration {
	if session && userLayer {
		return statemodel.ConfirmMinimumUser
	}
	return statemodel.IdleMinimum
}

// longer reports whether the value v (-1 inherit, 0 off) gives a longer limit than the value parent of the layer
// above (0 off): off under a duration, or a longer duration.
func longer(v, parent int64) bool {
	switch {
	case v < 0 || parent == 0:
		return false
	case v == 0:
		return true
	}
	return v > parent
}

// setNetworkIdle sets the network defaults (operation 74): a longer value or off is critical, else medium.
func (c *changeSet) setNetworkIdle(ctx context.Context, o *raftv1.SetNetworkIdle) error {
	if err := c.require(rolesAdmin, "SetNetworkIdle"); err != nil {
		return err
	}
	session, err := sessionLimit(ctx, c.apply)
	if err != nil {
		return err
	}
	vals := []struct {
		what  string
		ms    int64
		least time.Duration
	}{{"the idle limit of the user devices", o.GetIdleUserMs(), statemodel.IdleMinimum},
		{"the idle limit of the service devices", o.GetIdleServiceMs(), statemodel.IdleMinimum},
		{"the confirmation limit of the user devices", o.GetConfirmUserMs(), confirmLeast(session, true)},
		{"the confirmation limit of the service devices", o.GetConfirmServiceMs(), statemodel.IdleMinimum}}
	capped, err := fixes030(ctx, c.apply)
	if err != nil {
		return err
	}
	for _, v := range vals {
		if err := idleValue("SetNetworkIdle: "+v.what, v.ms, false, capped, v.least); err != nil {
			return err
		}
	}
	if !session { // plan 68 §4.1: after the gate, the confirmation limit of user devices can be shorter
		if err := confirmNotShorter("SetNetworkIdle: the user devices", o.GetIdleUserMs(), o.GetConfirmUserMs(), session); err != nil {
			return err
		}
	}
	if err := confirmNotShorter("SetNetworkIdle: the service devices", o.GetIdleServiceMs(), o.GetConfirmServiceMs(),
		session); err != nil {
		return err
	}
	var old [4]int64
	if err := c.tx.QueryRowContext(ctx, `SELECT idle_user_ms, idle_service_ms, confirm_user_ms, confirm_service_ms
		FROM networks WHERE id = ?`, c.net.id).Scan(&old[0], &old[1], &old[2], &old[3]); err != nil {
		return err
	}
	for i, v := range vals {
		if longer(v.ms, old[i]) {
			c.idleRisk = max(c.idleRisk, RiskCritical)
			c.idleWarnings = append(c.idleWarnings, fmt.Sprintf("%s becomes longer: %s (before: %s)", v.what,
				days(v.ms), days(old[i])))
		}
	}
	return c.exec(ctx, `UPDATE networks SET idle_user_ms = ?, idle_service_ms = ?, confirm_user_ms = ?,
		confirm_service_ms = ? WHERE id = ?`, o.GetIdleUserMs(), o.GetIdleServiceMs(), o.GetConfirmUserMs(),
		o.GetConfirmServiceMs(), c.net.id)
}

// confirmNotShorter: in one layer, a confirmation limit is not shorter than the idle limit. The text goes into the
// replicated table command_rejections: before the gate check/session-limit it has the format of 0.54 (S-553).
func confirmNotShorter(what string, idle, confirm int64, session bool) error {
	if idle > 0 && confirm > 0 && confirm < idle {
		text := days
		if !session {
			text = func(ms int64) string { return statemodel.Days(time.Duration(ms) * time.Millisecond) }
		}
		return reject("%s: the confirmation limit %s is shorter than the idle limit %s", what, text(confirm), text(idle))
	}
	return nil
}

func days(ms int64) string {
	if ms < 0 {
		return "inherit"
	}
	return limitText(time.Duration(ms) * time.Millisecond)
}

// limitText formats a limit: "30 days", "8 hours", "off".
func limitText(d time.Duration) string {
	switch {
	case d > 0 && d%(24*time.Hour) != 0 && d%time.Hour == 0:
		if d == time.Hour {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", d/time.Hour)
	}
	return statemodel.Days(d)
}

// setIdleLimit sets the limits of a user, a profile, a device or (after the gate of the session limit) a group
// (operation 75): longer than the layer above, or off under a duration, is high; else low. The layer above of a user
// and of a user device includes the group layer (plan 68 §4.1); the layer above of a group is the network.
func (c *changeSet) setIdleLimit(ctx context.Context, o *raftv1.SetIdleLimit) error {
	if err := c.require(rolesAdmin, "SetIdleLimit"); err != nil {
		return err
	}
	capped, err := fixes030(ctx, c.apply)
	if err != nil {
		return err
	}
	session, err := sessionLimit(ctx, c.apply)
	if err != nil {
		return err
	}
	id := o.GetSubjectId()
	// A layer of user devices: a user, a group, or a device with an owner user.
	userLayer := strings.HasPrefix(id, "usr_") || strings.HasPrefix(id, "grp_")
	if strings.HasPrefix(id, "dev_") {
		if userLayer, err = c.exists(ctx, `SELECT 1 FROM devices WHERE id = ? AND owner_user_id IS NOT NULL`, id); err != nil {
			return err
		}
	}
	for _, v := range []struct {
		what  string
		ms    int64
		least time.Duration
	}{{"the idle limit", o.GetIdleMs(), statemodel.IdleMinimum},
		{"the confirmation limit", o.GetConfirmMs(), confirmLeast(session, userLayer)}} {
		if err := idleValue("SetIdleLimit: "+v.what, v.ms, true, capped, v.least); err != nil {
			return err
		}
	}
	if !session || !userLayer {
		if err := confirmNotShorter("SetIdleLimit", o.GetIdleMs(), o.GetConfirmMs(), session); err != nil {
			return err
		}
	}
	var table, name string
	// The values of the layer above (the effective values for a device).
	var parentIdle, parentConfirm int64
	var owner sql.NullString // the owner user of a device
	switch {
	case strings.HasPrefix(id, "usr_"):
		table = "users"
		err = c.tx.QueryRowContext(ctx, `SELECT u.login, n.idle_user_ms, n.confirm_user_ms, u.id FROM users u
			JOIN networks n ON n.id = u.network_id WHERE u.id = ? AND u.network_id = ?`, id, c.net.id).
			Scan(&name, &parentIdle, &parentConfirm, &owner)
	case strings.HasPrefix(id, "grp_") && session:
		table = "groups"
		err = c.tx.QueryRowContext(ctx, `SELECT 'group:' || g.name, n.idle_user_ms, n.confirm_user_ms FROM groups g
			JOIN networks n ON n.id = g.network_id WHERE g.id = ? AND g.network_id = ? AND g.deleted_ms IS NULL`, id,
			c.net.id).Scan(&name, &parentIdle, &parentConfirm)
	case strings.HasPrefix(id, "prf_"):
		table = "profiles"
		err = c.tx.QueryRowContext(ctx, `SELECT p.name, n.idle_service_ms, n.confirm_service_ms FROM profiles p
			JOIN networks n ON n.id = p.network_id WHERE p.id = ? AND p.network_id = ?`, id, c.net.id).
			Scan(&name, &parentIdle, &parentConfirm)
	case strings.HasPrefix(id, "dev_"):
		table = "devices"
		err = c.tx.QueryRowContext(ctx, `SELECT d.name,
				CASE WHEN d.owner_user_id IS NOT NULL THEN coalesce(u.idle_ms, n.idle_user_ms)
					ELSE coalesce(p.idle_ms, n.idle_service_ms) END,
				CASE WHEN d.owner_user_id IS NOT NULL THEN coalesce(u.confirm_ms, n.confirm_user_ms)
					ELSE coalesce(p.confirm_ms, n.confirm_service_ms) END, d.owner_user_id
			FROM devices d JOIN networks n ON n.id = d.network_id
			LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN profiles p ON p.id = d.owner_profile_id
			WHERE d.id = ? AND d.network_id = ?`, id, c.net.id).Scan(&name, &parentIdle, &parentConfirm, &owner)
	case session:
		return reject("SetIdleLimit: %q is not a user, a group, a profile or a device", id)
	default:
		return reject("SetIdleLimit: %q is not a user, a profile or a device", id)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return reject("SetIdleLimit: no %s %q", strings.TrimSuffix(table, "s"), id)
	}
	if err != nil {
		return err
	}
	// After the gate: the group layer is between the user and the network (a user value of a device wins over it).
	if session && owner.Valid {
		gIdle, gConfirm, err := statemodel.UserGroupLimits(ctx, c.tx, owner.String)
		if err != nil {
			return err
		}
		var userIdle, userConfirm sql.NullInt64
		if table == "devices" {
			if err := c.tx.QueryRowContext(ctx, `SELECT idle_ms, confirm_ms FROM users WHERE id = ?`, owner.String).
				Scan(&userIdle, &userConfirm); err != nil {
				return err
			}
		}
		if gIdle.Valid && !userIdle.Valid {
			parentIdle = gIdle.Ms
		}
		if gConfirm.Valid && !userConfirm.Valid {
			parentConfirm = gConfirm.Ms
		}
	}
	for _, l := range []struct {
		what      string
		v, parent int64
	}{{"idle limit", o.GetIdleMs(), parentIdle}, {"confirmation limit", o.GetConfirmMs(), parentConfirm}} {
		if longer(l.v, l.parent) {
			c.idleRisk = max(c.idleRisk, RiskHigh)
			c.idleWarnings = append(c.idleWarnings, fmt.Sprintf("the %s of %s is longer than the layer above: %s "+
				"(above: %s)", l.what, name, days(l.v), days(l.parent)))
		}
	}
	if table == "groups" {
		if err := c.groupLimitReview(ctx, id, name); err != nil {
			return err
		}
	}
	null := func(ms int64) any {
		if ms < 0 {
			return nil // inherit
		}
		return ms
	}
	return c.exec(ctx, `UPDATE `+table+` SET idle_ms = ?, confirm_ms = ? WHERE id = ?`, null(o.GetIdleMs()),
		null(o.GetConfirmMs()), id)
}

// groupLimitReview is the review of a value of a group (plan 68 §4.1, USE-15): a group without users gives no value
// (a device as a member does not count); the users and the devices with an own value keep it.
func (c *changeSet) groupLimitReview(ctx context.Context, groupID, name string) error {
	users, err := column(ctx, c.tx, `SELECT u.login FROM user_groups ug JOIN users u ON u.id = ug.user_id
		WHERE ug.group_id = ? AND u.deleted_ms IS NULL ORDER BY u.login`, groupID)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		c.idleWarnings = append(c.idleWarnings, fmt.Sprintf("%s has no users: its limits apply only to the devices "+
			"of its users (a device as a member gets no value)", name))
		return nil
	}
	who := "users"
	if len(users) == 1 {
		who = "user"
	}
	c.idleWarnings = append(c.idleWarnings, fmt.Sprintf("%s: the limits apply to the devices of %d %s: %s", name,
		len(users), who, nameList(users)))
	own, err := column(ctx, c.tx, `SELECT x FROM (
			SELECT u.login || ' (user)' AS x FROM user_groups ug JOIN users u ON u.id = ug.user_id
			WHERE ug.group_id = ?1 AND u.deleted_ms IS NULL AND (u.idle_ms IS NOT NULL OR u.confirm_ms IS NOT NULL)
			UNION ALL
			SELECT d.name || ' (device)' FROM user_groups ug JOIN devices d ON d.owner_user_id = ug.user_id
			WHERE ug.group_id = ?1 AND d.state <> 'revoked' AND (d.idle_ms IS NOT NULL OR d.confirm_ms IS NOT NULL))
		ORDER BY x`, groupID)
	if err != nil {
		return err
	}
	if len(own) > 0 {
		c.idleWarnings = append(c.idleWarnings, fmt.Sprintf("%s: these users and devices keep their own values: %s",
			name, nameList(own)))
	}
	return nil
}

// nameList gives at most 10 names and the count of the others.
func nameList(names []string) string {
	if len(names) <= 10 {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:10], ", "), len(names)-10)
}

// confirmDevice: an admin or an approver confirms a service device (operation 76; medium).
func (c *changeSet) confirmDevice(ctx context.Context, o *raftv1.ConfirmDevice) error {
	if err := c.require(rolesApprover, "ConfirmDevice"); err != nil {
		return err
	}
	var name, state string
	var user sql.NullString
	err := c.tx.QueryRowContext(ctx, `SELECT name, state, owner_user_id FROM devices WHERE id = ? AND network_id = ?`,
		o.GetDeviceId(), c.net.id).Scan(&name, &state, &user)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("ConfirmDevice: no device %q", o.GetDeviceId())
	}
	if err != nil {
		return err
	}
	if user.Valid {
		return reject("ConfirmDevice: %s is a user device: a login of its owner on the device confirms it", name)
	}
	if state != "active" {
		return reject("ConfirmDevice: %s is %s, not active", name, state)
	}
	if session, err := sessionLimit(ctx, c.apply); err != nil {
		return err
	} else if session { // question 602: the next confirmation clears the floor of the transition
		if err := c.exec(ctx, `UPDATE devices SET confirm_floor_ms = 0 WHERE id = ?`, o.GetDeviceId()); err != nil {
			return err
		}
	}
	return c.exec(ctx, `UPDATE devices SET confirmed_ms = max(confirmed_ms, ?) WHERE id = ?`, c.now, o.GetDeviceId())
}

// applyConfirmDeviceLogin (command 49): a credential node saw a login of the owner on the device.
func applyConfirmDeviceLogin(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyCredentialSigner(ctx, a, net.id); err != nil {
		return err
	}
	r := &raftv1.ConfirmDeviceLogin{}
	if err := proto.Unmarshal(a.env.GetPayload(), r); err != nil {
		return reject("malformed ConfirmDeviceLogin")
	}
	if err := a.fresh(r.GetTimeMs()); err != nil {
		return err
	}
	var owner sql.NullString
	var state string
	err = a.tx.QueryRowContext(ctx, `SELECT owner_user_id, state FROM devices WHERE id = ? AND network_id = ?`,
		r.GetDeviceId(), net.id).Scan(&owner, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("ConfirmDeviceLogin: no device %q", r.GetDeviceId())
	}
	if err != nil {
		return err
	}
	if !owner.Valid || owner.String != r.GetUserId() {
		return reject("ConfirmDeviceLogin: the user %s does not own the device %s", r.GetUserId(), r.GetDeviceId())
	}
	if state != "active" {
		return reject("ConfirmDeviceLogin: the device %s is %s, not active", r.GetDeviceId(), state)
	}
	session, err := sessionLimit(ctx, a)
	if err != nil {
		return err
	}
	if !session {
		_, err = a.tx.ExecContext(ctx, `UPDATE devices SET confirmed_ms = max(confirmed_ms, ?) WHERE id = ?`,
			r.GetTimeMs(), r.GetDeviceId())
		return err
	}
	// Plan 68 §4.3 (SEC-05): the confirmation time is not after the time of the state machine, so a credential node
	// with a clock ahead can not make a network access longer. As S-195: the time of the state (a majority of the
	// nodes, S-177), or the seal minus the tolerance when the time of the state is older (a quiet cluster); the
	// tolerance of the seal is the accepted error, and the leader refuses a seal further ahead (SealAhead). The time of
	// the first confirmation by a login on the device (question 605); the confirmation clears the floor (602).
	at := r.GetTimeMs()
	if a.sealed {
		at = min(at, max(a.hwm, a.env.GetSubmittedMs()-timeToleranceMs))
	}
	if auth := r.GetAuthMs(); auth > 0 { // question 599: the network access of an IdP login starts at auth_time
		at = min(at, auth)
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE devices SET confirmed_ms = max(confirmed_ms, ?1), confirm_floor_ms = 0,
		login_confirmed_ms = CASE WHEN login_confirmed_ms = 0 THEN ?1 ELSE login_confirmed_ms END WHERE id = ?2`, at,
		r.GetDeviceId())
	return err
}

// startIdle starts the limits when the gate of operation 74 switches on (recordEnabled): the idle time and the
// confirmation time of each device count from here, so that no device is idle at the update.
func startIdle(ctx context.Context, a *apply) error {
	at := a.hwm
	if at <= 0 {
		at = 1
	}
	_, err := a.tx.ExecContext(ctx, `UPDATE networks SET idle_start_ms = ? WHERE idle_start_ms = 0`, at)
	return err
}
