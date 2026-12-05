package fsm

// No local credentials for the users of an IdP (release 0.36, plan 32 §2.11, questions 349 to 351). With the setting
// oidc.local_credentials refused, a user with an IdP account has no password, TOTP secret or recovery codes of
// Magrathea: the user logs in only with the IdP (its MFA, its offboarding). Passkeys stay for the step-up after a
// login with the IdP (question 351). A local user (no IdP account, for example the first owner) is not affected. The
// credential nodes refuse the logins with these factors; the state machine refuses the change of the credentials.

import (
	"context"
	"fmt"
	"slices"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/localcred"
)

// The values of oidc.local_credentials (package localcred: also for the frontends without this package).
const (
	LocalCredentialsRefused   = localcred.Refused
	LocalCredentialsPermitted = localcred.Permitted
)

// LocalCredentialsModes are the values of oidc.local_credentials.
var LocalCredentialsModes = localcred.Modes

// localTypes are the types of the local credentials (not the passkeys).
var localTypes = []string{"password", "totp", "recovery"}

// OidcLocalCredentials returns the setting oidc.local_credentials of the network.
func OidcLocalCredentials(ctx context.Context, q querier, networkID string) (string, error) {
	var mode string
	err := q.QueryRowContext(ctx, `SELECT oidc_local_credentials FROM networks WHERE id = ?`, networkID).Scan(&mode)
	return mode, err
}

// UserIdp returns the name of the IdP of the account of a user ("" without an IdP account).
func UserIdp(ctx context.Context, q querier, userID string) (string, error) {
	var name string
	err := q.QueryRowContext(ctx, `SELECT COALESCE((SELECT i.name FROM users u JOIN idps i ON i.id = u.idp_id
		WHERE u.id = ?), '')`, userID).Scan(&name)
	return name, err
}

// LocalCredentialsRefusedFor reports whether the setting refuses the local credentials of the user (refused and an IdP
// account), and the name of the IdP.
func LocalCredentialsRefusedFor(ctx context.Context, q querier, networkID, userID string) (bool, string, error) {
	mode, err := OidcLocalCredentials(ctx, q, networkID)
	if err != nil || mode != LocalCredentialsRefused {
		return false, "", err
	}
	idp, err := UserIdp(ctx, q, userID)
	if err != nil || idp == "" {
		return false, "", err
	}
	return true, idp, nil
}

// IdpUsersWithLocalCredentials is the number of the users of an IdP with a password, a TOTP secret or recovery codes.
func IdpUsersWithLocalCredentials(ctx context.Context, q querier, networkID string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(DISTINCT u.id) FROM users u JOIN credentials c ON c.user_id = u.id
		WHERE u.network_id = ? AND u.idp_id IS NOT NULL AND c.type IN ('password', 'totp', 'recovery')`,
		networkID).Scan(&n)
	return n, err
}

// RefusedText is the error text for a user of an IdP when the setting refuses the local credentials.
func RefusedText(idp string) string { return localcred.RefusedText(idp) }

// setOidcLocalCredentials sets oidc.local_credentials (operation 82): refused -> permitted is high (a login past the
// IdP), else medium. The review says how many users of an IdP have local credentials (their logins stop), and warns
// when no local user has the role owner (an outage of the IdP stops the admin logins; ADR-0002).
func (c *changeSet) setOidcLocalCredentials(ctx context.Context, o *raftv1.SetOidcLocalCredentials) error {
	if err := c.require(rolesAdmin, "SetOidcLocalCredentials"); err != nil {
		return err
	}
	mode := o.GetMode()
	if !slices.Contains(LocalCredentialsModes, mode) {
		return reject("SetOidcLocalCredentials: the mode %q (refused or permitted)", mode)
	}
	old, err := OidcLocalCredentials(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	switch {
	case old == LocalCredentialsRefused && mode == LocalCredentialsPermitted:
		c.extraRisk = max(c.extraRisk, RiskHigh)
		c.extraWarnings = append(c.extraWarnings, "oidc.local_credentials permitted: the users of an IdP can log in "+
			"with a password and TOTP of Magrathea, past the MFA and the offboarding of the IdP")
	case mode == LocalCredentialsRefused && old != mode:
		n, err := IdpUsersWithLocalCredentials(ctx, c.tx, c.net.id)
		if err != nil {
			return err
		}
		// S-135 (SR-2026-12-05): the sessions of a login with a password end (at most 12 hours else).
		if err := c.endLocalSessions(ctx, ""); err != nil {
			return err
		}
		if n > 0 {
			c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("oidc.local_credentials refused: %d users of an IdP "+
				"have a password or TOTP of Magrathea; their logins with it stop (magrathea admin user "+
				"remove-credentials removes it)", n))
		}
	}
	return c.exec(ctx, `UPDATE networks SET oidc_local_credentials = ? WHERE id = ?`, mode, c.net.id)
}

// removeLocalCredentials removes the password, the TOTP secret and the recovery codes of a user of an IdP
// (operation 83, medium): an admin, or the user. A local user keeps them (else the user can not log in).
func (c *changeSet) removeLocalCredentials(ctx context.Context, o *raftv1.RemoveLocalCredentials) error {
	id := o.GetUserId()
	if id != c.author {
		if err := c.require(rolesAdmin, "RemoveLocalCredentials"); err != nil {
			return err
		}
	}
	ok, err := c.exists(ctx, `SELECT 1 FROM users WHERE id = ? AND network_id = ?`, id, c.net.id)
	if err != nil {
		return err
	}
	if !ok {
		return reject("RemoveLocalCredentials: no user %s", id)
	}
	idp, err := UserIdp(ctx, c.tx, id)
	if err != nil {
		return err
	}
	if idp == "" {
		return reject("RemoveLocalCredentials: the user %s has no IdP account; a local user needs the password", id)
	}
	has, err := c.exists(ctx, `SELECT 1 FROM credentials WHERE user_id = ? AND type IN ('password', 'totp', 'recovery')`, id)
	if err != nil {
		return err
	}
	if !has {
		return reject("RemoveLocalCredentials: the user %s has no password, TOTP secret or recovery codes", id)
	}
	return c.exec(ctx, `DELETE FROM credentials WHERE user_id = ? AND type IN ('password', 'totp', 'recovery')`, id)
}

// localOwnerWarnings warns, after the operations, when oidc.local_credentials is refused and no active local user has
// the role owner (S-133, SR-2026-12-05): an outage of the IdP then stops all admin logins. Only for a change set that
// changes the setting or the users (an IdP account, the roles, the state, a removal).
func (c *changeSet) localOwnerWarnings(ctx context.Context, ops []*raftv1.Operation) ([]string, error) {
	touches := false
	for _, op := range ops {
		switch op.GetOp().(type) {
		case *raftv1.Operation_SetOidcLocalCredentials, *raftv1.Operation_SetUserIdp, *raftv1.Operation_SetUserRoles,
			*raftv1.Operation_SetUserState, *raftv1.Operation_RemoveUser:
			touches = true
		}
	}
	if !touches {
		return nil, nil
	}
	mode, err := OidcLocalCredentials(ctx, c.tx, c.net.id)
	if err != nil || mode != LocalCredentialsRefused {
		return nil, err
	}
	local, err := c.exists(ctx, `SELECT 1 FROM users u JOIN user_roles r ON r.user_id = u.id
		WHERE u.network_id = ? AND r.role = 'owner' AND u.idp_id IS NULL AND u.state = 'active'`, c.net.id)
	if err != nil || local {
		return nil, err
	}
	return []string{"oidc.local_credentials refused: no local user has the role owner; an outage of the IdP stops " +
		"all admin logins (the way in: the offline root key)"}, nil
}

// endLocalSessions ends the sessions of the users of an IdP with a password, a TOTP secret or recovery codes (S-135):
// of one user, or ("") of all. Their sessions can come from a login with these credentials; the login with the IdP
// gives a new one. Not the author: the approvals of this change set need its session (it ends after 12 hours).
func (c *changeSet) endLocalSessions(ctx context.Context, userID string) error {
	return c.exec(ctx, `UPDATE users SET sessions_after_ms = max(sessions_after_ms, ?)
		WHERE network_id = ? AND idp_id IS NOT NULL AND (? = '' OR id = ?) AND id <> ?
		AND id IN (SELECT user_id FROM credentials WHERE type IN ('password', 'totp', 'recovery'))`,
		c.now, c.net.id, userID, userID, c.author)
}
