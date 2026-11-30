package fsm

// The groups of the identity rules (release 0.21, plan 32 §2.7, §7.5, §11.6): the memberships that the rules make,
// the proposals of approve, and the IdP-managed groups.

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// The limits of a result of the rules.
const (
	maxRuleGroups = 256
	maxIdpValues  = 64
	maxIdpValue   = 256
)

// applyRuleGroups sets the memberships of the rules of a user: a group that the rules give is a membership (or a
// proposal with approve); a membership of the rules that they do not give any more goes; a membership that an admin
// made stays. The values of the IdP replace the stored values and give the IdP-managed groups.
func applyRuleGroups(ctx context.Context, a *apply, networkID, userID, idpID string, r *raftv1.RuleGroups, now int64) error {
	if len(r.GetGroups()) > maxRuleGroups || len(r.GetIdpValues()) > maxIdpValues {
		return reject("the rules: too many groups or values")
	}
	for _, v := range r.GetIdpValues() {
		if v == "" || len(v) > maxIdpValue || strings.ContainsFunc(v, isControl) {
			return reject("the rules: a value of the IdP is empty, too long or has control characters")
		}
	}
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM user_idp_values WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, v := range r.GetIdpValues() {
		if _, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_idp_values VALUES (?, ?)`, userID, v); err != nil {
			return err
		}
	}
	want := map[string]bool{} // group ID: with approve
	for _, name := range r.GetGroups() {
		var id string
		err := a.tx.QueryRowContext(ctx, `SELECT id FROM groups WHERE network_id = ? AND name = ? AND deleted_ms IS NULL
			AND idp_id IS NULL`, networkID, name).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			continue // the group was deleted, or it is IdP-managed: nothing to give
		}
		if err != nil {
			return err
		}
		want[id] = slices.Contains(r.GetApprove(), name)
	}
	idpGroups, err := column(ctx, a.tx, `SELECT g.id FROM groups g JOIN user_idp_values v ON v.value = g.idp_value
		WHERE v.user_id = ? AND g.idp_id = ? AND g.deleted_ms IS NULL ORDER BY g.id`, userID, idpID)
	if err != nil {
		return err
	}
	for _, id := range idpGroups {
		want[id] = false
	}
	rows, err := a.tx.QueryContext(ctx, `SELECT group_id, state FROM rule_memberships WHERE user_id = ? ORDER BY group_id`, userID)
	if err != nil {
		return err
	}
	have := map[string]string{}
	for rows.Next() {
		var g, st string
		if err := rows.Scan(&g, &st); err != nil {
			rows.Close()
			return err
		}
		have[g] = st
	}
	rows.Close()
	ids := make([]string, 0, len(have))
	for g := range have {
		ids = append(ids, g)
	}
	slices.Sort(ids)
	for _, g := range ids {
		if _, ok := want[g]; ok {
			continue
		}
		if have[g] == "member" {
			if _, err := a.tx.ExecContext(ctx, `DELETE FROM user_groups WHERE user_id = ? AND group_id = ?`, userID, g); err != nil {
				return err
			}
		}
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM rule_memberships WHERE user_id = ? AND group_id = ?`, userID, g); err != nil {
			return err
		}
	}
	gids := make([]string, 0, len(want))
	for g := range want {
		gids = append(gids, g)
	}
	slices.Sort(gids)
	for _, g := range gids {
		if _, ok := have[g]; ok {
			continue // member, proposed or rejected: unchanged
		}
		var manual int
		if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM user_groups WHERE user_id = ? AND group_id = ?`, userID, g).
			Scan(&manual); err != nil {
			return err
		}
		if manual > 0 {
			continue // a membership of an admin
		}
		state := "member"
		if want[g] {
			state = "proposed"
		} else if _, err := a.tx.ExecContext(ctx, `INSERT INTO user_groups (user_id, group_id) VALUES (?, ?)`, userID, g); err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO rule_memberships VALUES (?, ?, ?, ?)`, userID, g, state, now); err != nil {
			return err
		}
	}
	return nil
}

// decideRuleMembership approves or rejects a proposal of approve (operation 63, high).
func (c *changeSet) decideRuleMembership(ctx context.Context, o *raftv1.DecideRuleMembership) error {
	if err := c.require(rolesAdmin, "DecideRuleMembership"); err != nil {
		return err
	}
	var state string
	err := c.tx.QueryRowContext(ctx, `SELECT r.state FROM rule_memberships r JOIN users u ON u.id = r.user_id
		WHERE r.user_id = ? AND r.group_id = ? AND u.network_id = ?`, o.GetUserId(), o.GetGroupId(), c.net.id).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && state != "proposed") {
		return reject("DecideRuleMembership: no proposal of the user %q in the group %q", o.GetUserId(), o.GetGroupId())
	}
	if err != nil {
		return err
	}
	if !o.GetApprove() {
		return c.exec(ctx, `UPDATE rule_memberships SET state = 'rejected', since_ms = ? WHERE user_id = ? AND group_id = ?`,
			c.now, o.GetUserId(), o.GetGroupId())
	}
	if err := c.exec(ctx, `INSERT OR IGNORE INTO user_groups (user_id, group_id) VALUES (?, ?)`, o.GetUserId(), o.GetGroupId()); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE rule_memberships SET state = 'member', since_ms = ? WHERE user_id = ? AND group_id = ?`,
		c.now, o.GetUserId(), o.GetGroupId())
}

// setGroupIdp makes a group IdP-managed, or local again (operation 64, high).
func (c *changeSet) setGroupIdp(ctx context.Context, o *raftv1.SetGroupIdp) error {
	if err := c.require(rolesAdmin, "SetGroupIdp"); err != nil {
		return err
	}
	if err := c.mustExist(ctx, "group", o.GetGroupId(), qGroup); err != nil {
		return err
	}
	// The memberships of the old IdP go.
	members, err := column(ctx, c.tx, `SELECT user_id FROM rule_memberships WHERE group_id = ? AND state = 'member'
		ORDER BY user_id`, o.GetGroupId())
	if err != nil {
		return err
	}
	var oldIdp sql.NullString
	if err := c.tx.QueryRowContext(ctx, `SELECT idp_id FROM groups WHERE id = ?`, o.GetGroupId()).Scan(&oldIdp); err != nil {
		return err
	}
	if oldIdp.Valid {
		for _, u := range members {
			if err := c.exec(ctx, `DELETE FROM user_groups WHERE user_id = ? AND group_id = ?`, u, o.GetGroupId()); err != nil {
				return err
			}
		}
		if err := c.exec(ctx, `DELETE FROM rule_memberships WHERE group_id = ?`, o.GetGroupId()); err != nil {
			return err
		}
	}
	if o.GetIdpId() == "" {
		if o.GetIdpValue() != "" {
			return reject("SetGroupIdp: a value without an IdP")
		}
		return c.exec(ctx, `UPDATE groups SET idp_id = NULL, idp_value = NULL WHERE id = ?`, o.GetGroupId())
	}
	if err := c.mustExist(ctx, "IdP", o.GetIdpId(), `SELECT 1 FROM idps WHERE id = ? AND network_id = ?`); err != nil {
		return err
	}
	if v := o.GetIdpValue(); v == "" || len(v) > maxIdpValue || strings.ContainsFunc(v, isControl) {
		return reject("SetGroupIdp: the value is empty, longer than %d bytes or has control characters", maxIdpValue)
	}
	if users, err := c.exists(ctx, `SELECT 1 FROM user_groups WHERE group_id = ?`, o.GetGroupId()); err != nil {
		return err
	} else if users {
		return reject("SetGroupIdp: the group has user members: an IdP-managed group gets its users from the IdP")
	}
	var other string
	err = c.tx.QueryRowContext(ctx, `SELECT name FROM groups WHERE idp_id = ? AND idp_value = ? AND id <> ? AND deleted_ms IS NULL`,
		o.GetIdpId(), o.GetIdpValue(), o.GetGroupId()).Scan(&other)
	if err == nil {
		return reject("SetGroupIdp: the group %s has the value of the IdP already", other)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err := c.exec(ctx, `UPDATE groups SET idp_id = ?, idp_value = ? WHERE id = ?`, o.GetIdpId(), o.GetIdpValue(),
		o.GetGroupId()); err != nil {
		return err
	}
	// The memberships apply at once from the stored values (plan 32 §7.5).
	users, err := column(ctx, c.tx, `SELECT u.id FROM users u JOIN user_idp_values v ON v.user_id = u.id
		WHERE u.idp_id = ? AND v.value = ? AND u.deleted_ms IS NULL ORDER BY u.id`, o.GetIdpId(), o.GetIdpValue())
	if err != nil {
		return err
	}
	for _, u := range users {
		if err := c.exec(ctx, `INSERT INTO user_groups (user_id, group_id) VALUES (?, ?)`, u, o.GetGroupId()); err != nil {
			return err
		}
		if err := c.exec(ctx, `INSERT INTO rule_memberships VALUES (?, ?, 'member', ?)`, u, o.GetGroupId(), c.now); err != nil {
			return err
		}
	}
	return nil
}
