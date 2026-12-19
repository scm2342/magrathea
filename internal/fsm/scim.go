package fsm

// SCIM 2.0 (release 0.23, plan 32 §6, §13): the bearer token of an IdP.

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

const qIdp = `SELECT 1 FROM idps WHERE id = ? AND network_id = ?`

// setScimToken sets or removes the SCIM token of an IdP (operation 68, critical): only the SHA-256.
func (c *changeSet) setScimToken(ctx context.Context, o *raftv1.SetScimToken) error {
	if err := c.require(rolesAdmin, "SetScimToken"); err != nil {
		return err
	}
	if err := c.mustExist(ctx, "IdP", o.GetIdpId(), qIdp); err != nil {
		return err
	}
	if o.GetRemove() {
		return c.exec(ctx, `DELETE FROM scim_tokens WHERE idp_id = ?`, o.GetIdpId())
	}
	if len(o.GetTokenHash()) != 32 {
		return reject("SetScimToken: the token hash has 32 bytes (SHA-256)")
	}
	var other string
	switch err := c.tx.QueryRowContext(ctx, `SELECT idp_id FROM scim_tokens WHERE token_hash = ?`, o.GetTokenHash()).
		Scan(&other); {
	case err == nil && other != o.GetIdpId():
		return reject("SetScimToken: another IdP has this token")
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	}
	return c.exec(ctx, `INSERT INTO scim_tokens VALUES (?, ?, ?) ON CONFLICT (idp_id) DO UPDATE
		SET token_hash = excluded.token_hash, created_ms = excluded.created_ms`, o.GetIdpId(), o.GetTokenHash(), c.now)
}

// scimTokenInverse is the inverse of SetScimToken: the old hash, or the removal.
func (c *changeSet) scimTokenInverse(ctx context.Context, o *raftv1.SetScimToken) (*raftv1.Operation, bool, error) {
	old := &raftv1.SetScimToken{IdpId: o.GetIdpId()}
	err := c.tx.QueryRowContext(ctx, `SELECT token_hash FROM scim_tokens WHERE idp_id = ?`, o.GetIdpId()).Scan(&old.TokenHash)
	if errors.Is(err, sql.ErrNoRows) {
		old.Remove = true
	} else if err != nil {
		return nil, false, err
	}
	return &raftv1.Operation{Op: &raftv1.Operation_SetScimToken{SetScimToken: old}}, true, nil
}

// ScimTokenIdp returns the IdP of a SCIM token hash, or "".
func ScimTokenIdp(ctx context.Context, q querier, hash []byte) (string, error) {
	var idp string
	err := q.QueryRowContext(ctx, `SELECT idp_id FROM scim_tokens WHERE token_hash = ?`, hash).Scan(&idp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return idp, err
}

// The limits of SCIM (plan 32 §13.1).
const (
	ScimRequestLifetime = 24 * time.Hour // a request ID is applied one time in this time
	maxScimText         = 256
	maxScimMembers      = 1000
)

// ErrScimDuplicate is the rejection of a request ID that was applied already (the second node gives the answer from
// the state).
const ErrScimDuplicate = "SCIM request applied already"

func applyApplyScim(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyCredentialSigner(ctx, a, net.id); err != nil {
		return err
	}
	o := &raftv1.ApplyScim{}
	if err := proto.Unmarshal(a.env.GetPayload(), o); err != nil {
		return reject("malformed ApplyScim")
	}
	now := o.GetTimeMs()
	if err := a.fresh(now); err != nil {
		return err
	}
	var one int
	if err := a.tx.QueryRowContext(ctx, `SELECT 1 FROM idps WHERE id = ? AND network_id = ?`, o.GetIdpId(), net.id).
		Scan(&one); err != nil {
		return reject("ApplyScim: no IdP %q", o.GetIdpId())
	}
	if id := o.GetRequestId(); id == "" || len(id) > 64 {
		return reject("ApplyScim: the request ID")
	}
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM scim_requests WHERE expires_ms < ?`, now); err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO scim_requests VALUES (?, ?)`, o.GetRequestId(),
		now+ScimRequestLifetime.Milliseconds()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return reject(ErrScimDuplicate)
		}
		return err
	}
	switch c := o.GetChange().(type) {
	case *raftv1.ApplyScim_User:
		return scimUser(ctx, a, net.id, o.GetIdpId(), c.User, now)
	case *raftv1.ApplyScim_Group:
		return scimGroup(ctx, a, o.GetIdpId(), c.Group, now)
	}
	return reject("ApplyScim: no change")
}

func scimText(what, s string) error {
	if len(s) > maxScimText || strings.ContainsFunc(s, isControl) {
		return reject("ApplyScim: the %s is longer than %d bytes or has control characters", what, maxScimText)
	}
	return nil
}

// scimUser creates or changes a user (question 164: only OIDC users of the IdP).
func scimUser(ctx context.Context, a *apply, networkID, idpID string, u *raftv1.ScimUserChange, now int64) error {
	for what, s := range map[string]string{"external ID": u.GetExternalId(), "user name": u.GetUserName(),
		"display name": u.GetDisplayName(), "email": u.GetEmail(), "login": u.GetLogin()} {
		if err := scimText(what, s); err != nil {
			return err
		}
	}
	if u.GetCreate() {
		if u.GetExternalId() == "" || u.GetUserName() == "" {
			return reject("ApplyScim: a new user needs externalId and userName")
		}
		var existing, kind string
		err := a.tx.QueryRowContext(ctx, `SELECT id, kind FROM users WHERE network_id = ? AND idp_id = ? AND idp_key = ?
			AND deleted_ms IS NULL`, networkID, idpID, u.GetExternalId()).Scan(&existing, &kind)
		switch {
		case err == nil: // the OIDC user of this account: SCIM adopts it (question 215)
			if kind != "oidc" || existing != u.GetUserId() {
				return reject("ApplyScim: the account of the IdP belongs to user %s", existing)
			}
			var n int
			if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM scim_users WHERE user_id = ?`, existing).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				return reject("ApplyScim: uniqueness: the user exists in SCIM")
			}
		case errors.Is(err, sql.ErrNoRows): // question 214: a new OIDC user without devices
			if !ids.Valid(ids.User, u.GetUserId()) {
				return reject("ApplyScim: user ID %q invalid", u.GetUserId())
			}
			open, err := loginNamesOpen(ctx, a)
			if err != nil {
				return err
			}
			login, err := FreeLogin(ctx, a.tx, networkID, u.GetLogin(), open)
			if err != nil {
				return err
			}
			name := u.GetDisplayName()
			if name == "" {
				name = login
			}
			if _, err := a.tx.ExecContext(ctx, `INSERT INTO users (id, network_id, login, display_name, email, kind, state,
				created_ms, idp_id, idp_key) VALUES (?, ?, ?, ?, ?, 'oidc', 'active', ?, ?, ?)`, u.GetUserId(), networkID,
				login, name, nullString(u.GetEmail()), now, idpID, u.GetExternalId()); err != nil {
				return err
			}
		default:
			return err
		}
		active := !u.GetSetActive() || u.GetActive()
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO scim_users VALUES (?, ?, ?, ?, ?, ?)`, u.GetUserId(), idpID,
			u.GetUserName(), active, now, now); err != nil {
			return err
		}
		if !active {
			return scimDeactivate(ctx, a, idpID, u.GetUserId(), now)
		}
		return nil
	}
	var active bool
	err := a.tx.QueryRowContext(ctx, `SELECT s.active FROM scim_users s JOIN users u ON u.id = s.user_id
		WHERE s.user_id = ? AND s.idp_id = ? AND u.kind = 'oidc' AND u.idp_id = s.idp_id AND u.deleted_ms IS NULL`,
		u.GetUserId(), idpID).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("ApplyScim: no SCIM user %q of this IdP", u.GetUserId())
	}
	if err != nil {
		return err
	}
	if u.GetSetProfile() {
		if u.GetDisplayName() != "" {
			if _, err := a.tx.ExecContext(ctx, `UPDATE users SET display_name = ? WHERE id = ?`, u.GetDisplayName(),
				u.GetUserId()); err != nil {
				return err
			}
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE users SET email = ? WHERE id = ?`, nullString(u.GetEmail()),
			u.GetUserId()); err != nil {
			return err
		}
		if u.GetUserName() != "" {
			if _, err := a.tx.ExecContext(ctx, `UPDATE scim_users SET user_name = ? WHERE user_id = ?`, u.GetUserName(),
				u.GetUserId()); err != nil {
				return err
			}
		}
	}
	if _, err := a.tx.ExecContext(ctx, `UPDATE scim_users SET updated_ms = ? WHERE user_id = ?`, now, u.GetUserId()); err != nil {
		return err
	}
	if !u.GetSetActive() || u.GetActive() == active {
		return nil
	}
	if _, err := a.tx.ExecContext(ctx, `UPDATE scim_users SET active = ? WHERE user_id = ?`, u.GetActive(), u.GetUserId()); err != nil {
		return err
	}
	if !u.GetActive() {
		return scimDeactivate(ctx, a, idpID, u.GetUserId(), now) // plan 32 §2.4: a login does not resume it
	}
	// Active again: a held deactivation goes; the next login resumes the lapse scim (recordIdpLogin).
	_, err = a.tx.ExecContext(ctx, `DELETE FROM scim_held WHERE user_id = ?`, u.GetUserId())
	return err
}

// scimDeactivate lapses a user that SCIM deactivated, or holds the deactivation (the mass brake, question 192): more
// deactivations in the window than the larger of the percent of the users of the IdP and the minimum.
func scimDeactivate(ctx context.Context, a *apply, idpID, userID string, now int64) error {
	s, err := LoadIdpSettings(ctx, a.tx, idpID)
	if err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM scim_deactivations WHERE idp_id = ? AND at_ms <= ?`, idpID,
		now-s.GetScimMassWindowMs()); err != nil {
		return err
	}
	var done, users int64
	if err := a.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM scim_deactivations WHERE idp_id = ?1),
		(SELECT count(*) FROM users WHERE idp_id = ?1 AND kind = 'oidc' AND deleted_ms IS NULL)`, idpID).
		Scan(&done, &users); err != nil {
		return err
	}
	if done >= max(int64(s.GetScimMassMin()), users*int64(s.GetScimMassPercent())/100) {
		if _, err := a.tx.ExecContext(ctx, `INSERT OR REPLACE INTO scim_held VALUES (?, ?, ?)`, userID, idpID, now); err != nil {
			return err
		}
		var networkID string
		if err := a.tx.QueryRowContext(ctx, `SELECT network_id FROM idps WHERE id = ?`, idpID).Scan(&networkID); err != nil {
			return err
		}
		return webhookEvent(ctx, a, networkID, EventScimHeld, now, "", // release 0.33 (plan 41 §2.3)
			WebhookObject{Type: "idp", ID: idpID, Verified: true}, WebhookObject{Type: "user", ID: userID, Verified: true})
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO scim_deactivations VALUES (?, ?, ?)`, idpID, userID, now); err != nil {
		return err
	}
	return lapseUser(ctx, a, userID, "scim", now)
}

// ScimHeld returns the users whose deactivation the mass brake holds, with the time (plan 32 §13.1).
func ScimHeld(ctx context.Context, q querier, idpID string) ([]string, error) {
	return column(ctx, q, `SELECT user_id FROM scim_held WHERE idp_id = ? ORDER BY held_ms, user_id`, idpID)
}

// decideScimHold applies the held deactivations of an IdP, or drops them (operation 69, high): a rejection keeps the
// users active (the IdP was wrong).
func (c *changeSet) decideScimHold(ctx context.Context, o *raftv1.DecideScimHold) error {
	if err := c.require(rolesApprover, "DecideScimHold"); err != nil {
		return err
	}
	if err := c.mustExist(ctx, "IdP", o.GetIdpId(), qIdp); err != nil {
		return err
	}
	held, err := ScimHeld(ctx, c.tx, o.GetIdpId())
	if err != nil {
		return err
	}
	if len(held) == 0 {
		return reject("DecideScimHold: the IdP has no held deactivations")
	}
	for _, u := range held {
		if o.GetApprove() {
			if err := lapseUser(ctx, c.apply, u, "scim", c.now); err != nil {
				return err
			}
		} else if err := c.exec(ctx, `UPDATE scim_users SET active = 1 WHERE user_id = ?`, u); err != nil {
			return err
		}
	}
	return c.exec(ctx, `DELETE FROM scim_held WHERE idp_id = ?`, o.GetIdpId())
}

// scimGroup creates, changes or deletes a SCIM group (question 216: a candidate value) and sets the IdP-managed
// groups of the users whose membership changed.
func scimGroup(ctx context.Context, a *apply, idpID string, g *raftv1.ScimGroupChange, now int64) error {
	for what, s := range map[string]string{"display name": g.GetDisplayName(), "external ID": g.GetExternalId()} {
		if err := scimText(what, s); err != nil {
			return err
		}
	}
	count := len(g.GetMembers()) + len(g.GetAddMembers()) + len(g.GetRemoveMembers())
	for _, o := range g.GetMemberOps() {
		count += len(o.GetMembers())
	}
	if count > maxScimMembers {
		return reject("ApplyScim: more than %d members in one change", maxScimMembers)
	}
	if len(g.GetMemberOps()) > 0 {
		if on, err := fixes0231(ctx, a); err != nil {
			return err
		} else if !on {
			return reject("ApplyScim: the member operations in order need release 0.23.1 on all server nodes")
		}
		if g.GetReplaceMembers() || len(g.GetMembers())+len(g.GetAddMembers())+len(g.GetRemoveMembers()) > 0 {
			return reject("ApplyScim: the member operations and the member lists in one change")
		}
		for _, o := range g.GetMemberOps() {
			if o.GetOp() != "add" && o.GetOp() != "remove" && o.GetOp() != "replace" {
				return reject("ApplyScim: the member operation %q", o.GetOp())
			}
		}
	}
	var oldMembers []string
	switch {
	case g.GetCreate():
		if !ids.Valid(ids.ScimGroup, g.GetGroupId()) || g.GetDisplayName() == "" {
			return reject("ApplyScim: a new group needs an ID and a displayName")
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO scim_groups VALUES (?, ?, ?, ?, ?, ?)`, g.GetGroupId(), idpID,
			g.GetDisplayName(), g.GetExternalId(), now, now); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return reject("ApplyScim: uniqueness: a group with this displayName exists")
			}
			return err
		}
	default:
		var one int
		if err := a.tx.QueryRowContext(ctx, `SELECT 1 FROM scim_groups WHERE id = ? AND idp_id = ?`, g.GetGroupId(), idpID).
			Scan(&one); err != nil {
			return reject("ApplyScim: no SCIM group %q of this IdP", g.GetGroupId())
		}
		var err error
		if oldMembers, err = column(ctx, a.tx, `SELECT user_id FROM scim_members WHERE group_id = ? ORDER BY user_id`,
			g.GetGroupId()); err != nil {
			return err
		}
	}
	if g.GetDelete() {
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM scim_groups WHERE id = ?`, g.GetGroupId()); err != nil {
			return err
		}
		return syncUsers(ctx, a, idpID, oldMembers, now)
	}
	if g.GetDisplayName() != "" || g.GetExternalId() != "" {
		if _, err := a.tx.ExecContext(ctx, `UPDATE scim_groups SET display_name = coalesce(nullif(?, ''), display_name),
			external_id = coalesce(nullif(?, ''), external_id), updated_ms = ? WHERE id = ?`, g.GetDisplayName(),
			g.GetExternalId(), now, g.GetGroupId()); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return reject("ApplyScim: uniqueness: a group with this displayName exists")
			}
			return err
		}
	}
	ops := g.GetMemberOps()
	if len(ops) == 0 { // the form before release 0.23.1: replace, add, remove
		if g.GetReplaceMembers() {
			ops = append(ops, &raftv1.ScimMemberOp{Op: "replace", Members: g.GetMembers()})
		} else if len(g.GetMembers()) > 0 {
			ops = append(ops, &raftv1.ScimMemberOp{Op: "add", Members: g.GetMembers()})
		}
		ops = append(ops, &raftv1.ScimMemberOp{Op: "add", Members: g.GetAddMembers()},
			&raftv1.ScimMemberOp{Op: "remove", Members: g.GetRemoveMembers()})
	}
	for _, o := range ops {
		if o.GetOp() == "replace" {
			if _, err := a.tx.ExecContext(ctx, `DELETE FROM scim_members WHERE group_id = ?`, g.GetGroupId()); err != nil {
				return err
			}
		}
		for _, u := range o.GetMembers() {
			var err error
			if o.GetOp() == "remove" {
				_, err = a.tx.ExecContext(ctx, `DELETE FROM scim_members WHERE group_id = ? AND user_id = ?`, g.GetGroupId(), u)
			} else {
				// Only OIDC users of this IdP; another ID is ignored (question 164).
				_, err = a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO scim_members SELECT ?, id FROM users
					WHERE id = ? AND kind = 'oidc' AND idp_id = ? AND deleted_ms IS NULL`, g.GetGroupId(), u, idpID)
			}
			if err != nil {
				return err
			}
		}
	}
	newMembers, err := column(ctx, a.tx, `SELECT user_id FROM scim_members WHERE group_id = ? ORDER BY user_id`, g.GetGroupId())
	if err != nil {
		return err
	}
	// A rename changes the value of all members; else only the members that came or went.
	affected := append(oldMembers, newMembers...)
	slices.Sort(affected)
	return syncUsers(ctx, a, idpID, slices.Compact(affected), now)
}

func syncUsers(ctx context.Context, a *apply, idpID string, users []string, now int64) error {
	for _, u := range users {
		if err := syncIdpGroups(ctx, a, u, idpID, now); err != nil {
			return err
		}
	}
	return nil
}

// ScimActive reports whether SCIM permits the user: true without a SCIM record.
func ScimActive(ctx context.Context, q querier, userID string) (bool, error) {
	var active bool // a held deactivation is not applied yet
	err := q.QueryRowContext(ctx, `SELECT active OR EXISTS (SELECT 1 FROM scim_held h WHERE h.user_id = s.user_id)
		FROM scim_users s WHERE s.user_id = ?`, userID).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return active, err
}
