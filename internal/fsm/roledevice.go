package fsm

// The roles of a new OIDC device (S-16, H-1 of the second assessment of 2026-12-01; question 229, ADR-0057). An OIDC
// enrollment has the signature of one credential node: one compromised server process could enroll a device for each
// OIDC user and sign a session for it. The setting oidc.role_device limits it: role-waits (default) marks the device,
// and a session of a marked device does not count for a user with a role until an approver confirms the device;
// device-waits makes the device of a user with a role wait; none has no limit.

import (
	"context"
	"slices"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// The values of oidc.role_device.
const (
	RoleDeviceRoleWaits   = "role-waits"
	RoleDeviceDeviceWaits = "device-waits"
	RoleDeviceNone        = "none"
)

// RoleDeviceModes are the values of oidc.role_device.
var RoleDeviceModes = []string{RoleDeviceRoleWaits, RoleDeviceDeviceWaits, RoleDeviceNone}

// OidcRoleDevice returns the setting oidc.role_device of the network.
func OidcRoleDevice(ctx context.Context, q querier, networkID string) (string, error) {
	var mode string
	err := q.QueryRowContext(ctx, `SELECT oidc_role_device FROM networks WHERE id = ?`, networkID).Scan(&mode)
	return mode, err
}

// roleDevice returns the setting for a new OIDC device; empty before the gate of release 0.24.
func roleDevice(ctx context.Context, a *apply, networkID string) (string, error) {
	if on, err := fixes024(ctx, a); err != nil || !on {
		return "", err
	}
	return OidcRoleDevice(ctx, a.tx, networkID)
}

// userHasRole reports whether the user has a role.
func userHasRole(ctx context.Context, a *apply, userID string) (bool, error) {
	return existsTx(ctx, a, `SELECT 1 FROM user_roles WHERE user_id = ?`, userID)
}

// roleDeviceMode is the mode of a new OIDC device after oidc.role_device: device-waits makes the device of a user
// with a role (or of a new user whose rules give a group with critical access) wait for an approver.
func roleDeviceMode(ctx context.Context, a *apply, setting string, o *raftv1.EnrollOidcDevice) (string, error) {
	if setting != RoleDeviceDeviceWaits || o.GetMode() == "approval" || o.GetMode() == "holding" {
		return o.GetMode(), nil
	}
	critical := o.GetNewUser() && len(o.GetProof().GetRules().GetApprove()) > 0
	if !o.GetNewUser() {
		var err error
		if critical, err = userHasRole(ctx, a, o.GetUserId()); err != nil {
			return "", err
		}
	}
	if critical {
		return "approval", nil
	}
	return o.GetMode(), nil
}

// checkRoleDevice refuses a session of an OIDC device that no approver confirmed, when the user has a role (S-16):
// the roles of the user have no effect on this device. Before the gate: nothing.
func checkRoleDevice(ctx context.Context, a *apply, userID, deviceID string) error {
	if on, err := fixes024(ctx, a); err != nil || !on {
		return err
	}
	marked, err := existsTx(ctx, a, `SELECT 1 FROM devices WHERE id = ? AND oidc_unconfirmed = 1`, deviceID)
	if err != nil || !marked {
		return err
	}
	if role, err := userHasRole(ctx, a, userID); err != nil {
		return err
	} else if role {
		return reject("the device %s is an OIDC device that no approver confirmed: the roles of the user have no effect "+
			"on it (oidc.role_device role-waits; magrathea admin device confirm-oidc)", deviceID)
	}
	return nil
}

// setOidcRoleDevice sets oidc.role_device (operation 70, critical).
func (c *changeSet) setOidcRoleDevice(ctx context.Context, o *raftv1.SetOidcRoleDevice) error {
	if err := c.require(rolesAdmin, "SetOidcRoleDevice"); err != nil {
		return err
	}
	if !slices.Contains(RoleDeviceModes, o.GetMode()) {
		return reject("SetOidcRoleDevice: the mode %q (role-waits, device-waits or none)", o.GetMode())
	}
	return c.exec(ctx, `UPDATE networks SET oidc_role_device = ? WHERE id = ?`, o.GetMode(), c.net.id)
}

// confirmOidcDevice confirms an OIDC device (operation 71, high): the roles of its user count on it.
func (c *changeSet) confirmOidcDevice(ctx context.Context, o *raftv1.ConfirmOidcDevice) error {
	if err := c.require(rolesApprover, "ConfirmOidcDevice"); err != nil {
		return err
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM devices WHERE id = ? AND network_id = ? AND oidc_unconfirmed = 1`,
		o.GetDeviceId(), c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("ConfirmOidcDevice: no OIDC device %q that waits for a confirmation", o.GetDeviceId())
	}
	return c.exec(ctx, `UPDATE devices SET oidc_unconfirmed = 0 WHERE id = ?`, o.GetDeviceId())
}
