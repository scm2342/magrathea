package fsm

// The removal of a user (release 0.17, plans/13, question 176): a tombstone. The user is hidden in the lists, and
// the login is free for a new user: login becomes the user ID (never a valid login), the old login is in
// removed_login. The removal revokes the devices and the open tokens of the user, and deletes the credentials, the
// passkeys, the roles and the group memberships.

import (
	"context"
	"database/sql"
	"errors"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/policy"
)

// removeUser is operation 56 (high).
func (c *changeSet) removeUser(ctx context.Context, o *raftv1.RemoveUser) error {
	if err := c.require(rolesAdmin, "RemoveUser"); err != nil {
		return err
	}
	id := o.GetUserId()
	var login string
	var deleted sql.NullInt64
	err := c.tx.QueryRowContext(ctx, `SELECT login, deleted_ms FROM users WHERE id = ? AND network_id = ?`, id, c.net.id).
		Scan(&login, &deleted)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return reject("RemoveUser: user %q does not exist", id)
	case err != nil:
		return err
	case deleted.Valid:
		return reject("RemoveUser: user %q is removed already", id)
	case id == c.author:
		return reject("RemoveUser: you can not remove your own user")
	}
	if isOwner, err := c.exists(ctx, `SELECT 1 FROM user_roles WHERE user_id = ? AND role = 'owner'`, id); err != nil {
		return err
	} else if isOwner {
		if err := c.require(rolesRBAC, "the removal of an owner"); err != nil {
			return err
		}
	}
	// A rule for user:<login> would give a new user with the same login the access of this one: the policy changes
	// first (unlike a deleted group, whose rules only match nothing).
	var text string
	if err := c.tx.QueryRowContext(ctx, `SELECT text FROM policies WHERE network_id = ?`, c.net.id).Scan(&text); err != nil {
		return err
	}
	if p, err := policy.Parse(text); err == nil {
		for _, r := range p.Rules {
			for _, s := range append(append([]policy.Selector{}, r.From...), r.To...) {
				if s.Kind == policy.KindUser && s.Name == login {
					return reject("RemoveUser: the policy names user:%s (line %d): change the policy first", login, r.Line)
				}
			}
		}
	}
	devices, err := column(ctx, c.tx, `SELECT id FROM devices WHERE owner_user_id = ? AND state <> 'revoked' ORDER BY id`, id)
	if err != nil {
		return err
	}
	for _, d := range devices {
		if err := revokeDeviceRows(ctx, c.tx, d, c.now); err != nil {
			return err
		}
		if err := c.endHostServices(ctx, d); err != nil { // S-443
			return err
		}
	}
	if err := c.endWireGuardPeers(ctx, `owner_user_id = ?`, id); err != nil { // plan 58 §6
		return err
	}
	if err := c.exec(ctx, `UPDATE tokens SET revoked_ms = ? WHERE user_id = ? AND revoked_ms IS NULL`, c.now, id); err != nil {
		return err
	}
	for _, table := range []string{"passkey_keys", "credentials", "user_roles", "user_groups", "idp_proofs", "rule_memberships",
		"user_idp_values"} {
		if err := c.exec(ctx, `DELETE FROM `+table+` WHERE user_id = ?`, id); err != nil {
			return err
		}
	}
	return c.exec(ctx, `UPDATE users SET state = 'disabled', deleted_ms = ?, removed_login = login, login = id,
		idp_id = NULL, idp_key = NULL WHERE id = ?`,
		c.now, id)
}
