package fsm

// SCIM 2.0 (release 0.23, plan 32 §6, §13): the bearer token of an IdP.

import (
	"context"
	"database/sql"
	"errors"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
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
