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

// idleValue checks a value of a limit: -1 inherit (only under the network), 0 off, else at least the minimum; with max
// (the gate check/fixes-0.30, S-33) at most IdleMaximum (a longer value overflows time.Duration).
func idleValue(what string, ms int64, inherit, capped bool) error {
	switch {
	case ms == -1 && inherit, ms == 0:
		return nil
	case ms < 0:
		return reject("%s: %d ms (-1 inherit, 0 off, or a duration)", what, ms)
	case capped && ms > statemodel.IdleMaximum.Milliseconds():
		return reject("%s: %d ms is longer than the maximum of %s (0: off)", what, ms, statemodel.Days(statemodel.IdleMaximum))
	case time.Duration(ms)*time.Millisecond < statemodel.IdleMinimum:
		return reject("%s: %s is shorter than the minimum of %s", what, time.Duration(ms)*time.Millisecond,
			statemodel.Days(statemodel.IdleMinimum))
	}
	return nil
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
	vals := []struct {
		what string
		ms   int64
	}{{"the idle limit of the user devices", o.GetIdleUserMs()}, {"the idle limit of the service devices",
		o.GetIdleServiceMs()}, {"the confirmation limit of the user devices", o.GetConfirmUserMs()},
		{"the confirmation limit of the service devices", o.GetConfirmServiceMs()}}
	capped, err := fixes030(ctx, c.apply)
	if err != nil {
		return err
	}
	for _, v := range vals {
		if err := idleValue("SetNetworkIdle: "+v.what, v.ms, false, capped); err != nil {
			return err
		}
	}
	if err := confirmNotShorter("SetNetworkIdle: the user devices", o.GetIdleUserMs(), o.GetConfirmUserMs()); err != nil {
		return err
	}
	if err := confirmNotShorter("SetNetworkIdle: the service devices", o.GetIdleServiceMs(), o.GetConfirmServiceMs()); err != nil {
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

// confirmNotShorter: in one layer, a confirmation limit is not shorter than the idle limit.
func confirmNotShorter(what string, idle, confirm int64) error {
	if idle > 0 && confirm > 0 && confirm < idle {
		return reject("%s: the confirmation limit %s is shorter than the idle limit %s", what, days(confirm), days(idle))
	}
	return nil
}

func days(ms int64) string {
	if ms < 0 {
		return "inherit"
	}
	return statemodel.Days(time.Duration(ms) * time.Millisecond)
}

// setIdleLimit sets the limits of a user, a profile or a device (operation 75): longer than the layer above, or off
// under a duration, is high; else low.
func (c *changeSet) setIdleLimit(ctx context.Context, o *raftv1.SetIdleLimit) error {
	if err := c.require(rolesAdmin, "SetIdleLimit"); err != nil {
		return err
	}
	capped, err := fixes030(ctx, c.apply)
	if err != nil {
		return err
	}
	for _, v := range []struct {
		what string
		ms   int64
	}{{"the idle limit", o.GetIdleMs()}, {"the confirmation limit", o.GetConfirmMs()}} {
		if err := idleValue("SetIdleLimit: "+v.what, v.ms, true, capped); err != nil {
			return err
		}
	}
	if err := confirmNotShorter("SetIdleLimit", o.GetIdleMs(), o.GetConfirmMs()); err != nil {
		return err
	}
	id := o.GetSubjectId()
	var table, name string
	// The values of the layer above (the effective values for a device).
	var parentIdle, parentConfirm int64
	switch {
	case strings.HasPrefix(id, "usr_"):
		table = "users"
		err = c.tx.QueryRowContext(ctx, `SELECT u.login, n.idle_user_ms, n.confirm_user_ms FROM users u
			JOIN networks n ON n.id = u.network_id WHERE u.id = ? AND u.network_id = ?`, id, c.net.id).
			Scan(&name, &parentIdle, &parentConfirm)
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
					ELSE coalesce(p.confirm_ms, n.confirm_service_ms) END
			FROM devices d JOIN networks n ON n.id = d.network_id
			LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN profiles p ON p.id = d.owner_profile_id
			WHERE d.id = ? AND d.network_id = ?`, id, c.net.id).Scan(&name, &parentIdle, &parentConfirm)
	default:
		return reject("SetIdleLimit: %q is not a user, a profile or a device", id)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return reject("SetIdleLimit: no %s %q", strings.TrimSuffix(table, "s"), id)
	}
	if err != nil {
		return err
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
	null := func(ms int64) any {
		if ms < 0 {
			return nil // inherit
		}
		return ms
	}
	return c.exec(ctx, `UPDATE `+table+` SET idle_ms = ?, confirm_ms = ? WHERE id = ?`, null(o.GetIdleMs()),
		null(o.GetConfirmMs()), id)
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
	_, err = a.tx.ExecContext(ctx, `UPDATE devices SET confirmed_ms = max(confirmed_ms, ?) WHERE id = ?`, r.GetTimeMs(),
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
