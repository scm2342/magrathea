package fsm

// The limit of the devices of a user (release 0.57, plan 70 §10a, S-606; questions 617 and 621): the network default
// devices.max_per_user (20) and the own value of a user (operation 118). The state machine checks it at each new device
// of a user: a token, an IdP, an access request and an unmanaged device.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// featureDeviceLimit is the gate of the limit: a node of an older release would accept the device. It is also the gate
// of the key maxDevicesPerUser of the network document (a node of an older release refuses the key).
const featureDeviceLimit = "check/device-limit"

// MaxDeviceLimit is the highest limit (0: no limit).
const MaxDeviceLimit = 10000

// UserDevices are the devices of a user and their limit.
type UserDevices struct {
	Login string
	Count int64 // the devices that are not revoked, also the pending ones
	Limit int64 // the limit that applies; 0: no limit
	Own   int64 // the own value of the user; -1: inherit the network default
}

// DeviceLimitWaits reports whether the gate of the limit is not open: no node refuses a device yet (S-612).
func DeviceLimitWaits(ctx context.Context, q querier) (bool, error) {
	var open bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM enabled_features WHERE feature = ?)`, featureDeviceLimit).Scan(&open)
	return !open, err
}

// ReadUserDevices reads the devices and the limit of a user (sql.ErrNoRows: no such user).
func ReadUserDevices(ctx context.Context, q querier, userID string) (UserDevices, error) {
	var d UserDevices
	err := q.QueryRowContext(ctx, `SELECT u.login, (SELECT count(*) FROM devices WHERE owner_user_id = u.id
			AND state <> 'revoked'), coalesce(u.device_limit, n.device_limit), coalesce(u.device_limit, -1)
		FROM users u JOIN networks n ON n.id = u.network_id WHERE u.id = ?`, userID).
		Scan(&d.Login, &d.Count, &d.Limit, &d.Own)
	return d, err
}

// maxHeldDevices is the number of revoked devices of a user whose certificates did not end (S-609): their addresses are
// held until then, so without it a user can fill the pool with "enroll, forget" in a loop. With a limit above half of
// it, two times the limit.
const maxHeldDevices = 40

// checkDeviceLimit refuses a new device of a user who has the permitted number of devices, or too many revoked devices
// that still hold their address at now.
func checkDeviceLimit(ctx context.Context, a *apply, userID string, now int64) error {
	if open, err := gateOpen(ctx, a, featureDeviceLimit); err != nil || !open {
		return err
	}
	d, err := ReadUserDevices(ctx, a.tx, userID)
	if err != nil || d.Limit == 0 {
		return err
	}
	if d.Count >= d.Limit {
		return reject("the user %s has %d devices, and the limit is %d: use \"Forget network\" on a device that "+
			"you do not need, or ask an admin to revoke one or to set a higher limit", d.Login, d.Count, d.Limit)
	}
	var held int64
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM devices d WHERE d.owner_user_id = ? AND d.state = 'revoked'
		AND EXISTS (SELECT 1 FROM issued_certs c WHERE c.device_id = d.id AND c.not_after_ms > ?)`, userID, now).
		Scan(&held); err != nil {
		return err
	}
	if most := max(maxHeldDevices, 2*d.Limit); held >= most {
		return reject("the user %s has %d revoked devices whose addresses are not free yet, and the limit is %d: wait "+
			"until their certificates end, or ask an admin to set a higher limit", d.Login, held, most)
	}
	return nil
}

// moreDevices reports whether the limit v permits more devices than old (0: no limit).
func moreDevices(v, old int64) bool { return old != 0 && (v == 0 || v > old) }

func deviceLimitText(n int64) string {
	if n == 0 {
		return "no limit"
	}
	return fmt.Sprint(n)
}

// setDeviceLimit sets the network default or the own value of a user (operation 118): more devices than before (the
// default) or than the default (a user) is high, else low. The devices that are there stay.
func (c *changeSet) setDeviceLimit(ctx context.Context, o *raftv1.SetDeviceLimit) error {
	if err := c.require(rolesAdmin, "SetDeviceLimit"); err != nil {
		return err
	}
	user := o.GetUserId()
	least := int64(0)
	if user != "" {
		least = -1
	}
	if o.GetMax() < least || o.GetMax() > MaxDeviceLimit {
		return reject("SetDeviceLimit: the limit %d: 1 to %d, 0 (no limit), or for a user -1 (inherit)", o.GetMax(), MaxDeviceLimit)
	}
	var network int64
	if err := c.tx.QueryRowContext(ctx, `SELECT device_limit FROM networks WHERE id = ?`, c.net.id).Scan(&network); err != nil {
		return err
	}
	if user != "" {
		if err := c.mustExist(ctx, "user", user, qUser); err != nil {
			return err
		}
		d, err := ReadUserDevices(ctx, c.tx, user)
		if err != nil {
			return err
		}
		var own any
		limit := network
		if o.GetMax() >= 0 {
			own, limit = o.GetMax(), o.GetMax()
		}
		if moreDevices(limit, network) {
			c.extraRisk = max(c.extraRisk, RiskHigh)
			c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("the device limit of %s is higher than the limit of the "+
				"network: %s (the network: %s)", d.Login, deviceLimitText(limit), deviceLimitText(network)))
		}
		if limit > 0 && d.Count > limit {
			c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("%s has %d devices, more than the new limit %d: they "+
				"stay, and a new device is refused", d.Login, d.Count, limit))
		}
		return c.exec(ctx, `UPDATE users SET device_limit = ? WHERE id = ?`, own, user)
	}
	if moreDevices(o.GetMax(), network) {
		c.extraRisk = max(c.extraRisk, RiskHigh)
		c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("the device limit of each user becomes higher: %s (before: %s)",
			deviceLimitText(o.GetMax()), deviceLimitText(network)))
	}
	if o.GetMax() > 0 {
		above, err := column(ctx, c.tx, `SELECT u.login FROM users u WHERE u.network_id = ? AND u.device_limit IS NULL
			AND u.deleted_ms IS NULL AND (SELECT count(*) FROM devices WHERE owner_user_id = u.id AND state <> 'revoked') > ?
			ORDER BY u.login`, c.net.id, o.GetMax())
		if err != nil {
			return err
		}
		if len(above) > 0 {
			c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("these users have more devices than the new limit %d: %s; "+
				"the devices stay, and a new device is refused", o.GetMax(), nameList(above)))
		}
	}
	return c.exec(ctx, `UPDATE networks SET device_limit = ? WHERE id = ?`, o.GetMax(), c.net.id)
}

// deviceLimitInverse is the undo of setDeviceLimit: the value before.
func (c *changeSet) deviceLimitInverse(ctx context.Context, q querier, o *raftv1.SetDeviceLimit) (*raftv1.SetDeviceLimit, error) {
	old := &raftv1.SetDeviceLimit{UserId: o.GetUserId()}
	if o.GetUserId() == "" {
		return old, q.QueryRowContext(ctx, `SELECT device_limit FROM networks WHERE id = ?`, c.net.id).Scan(&old.Max)
	}
	d, err := ReadUserDevices(ctx, q, o.GetUserId())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil // the operation rejects it
	}
	old.Max = d.Own
	return old, err
}
