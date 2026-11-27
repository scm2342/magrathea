package fsm

// The authentication settings of a network (release 0.12; plans/13, plans/29, question 133): the methods and the
// step-up for the critical changes.

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"google.golang.org/protobuf/proto"
)

// Step-up policies for the risk class critical (question 133).
const (
	StepUpAny      = "any"
	StepUpWebAuthn = "webauthn"
)

// querier is a transaction or a database.
type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// authMethods returns the methods of the network.
func authMethods(ctx context.Context, q querier, networkID string) (map[string]bool, error) {
	ms, err := column(ctx, q, `SELECT method FROM network_auth_methods WHERE network_id = ?`, networkID)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, m := range ms {
		out[m] = true
	}
	return out, nil
}

func stepUpPolicy(ctx context.Context, q querier, networkID string) (string, error) {
	var p string
	err := q.QueryRowContext(ctx, `SELECT step_up_critical FROM networks WHERE id = ?`, networkID).Scan(&p)
	return p, err
}

// adminsWithoutPasskey are the logins of the active owners and admins without a passkey; with keys, without a
// passkey whose public key is in the state (F21: the state machine checks the assertions with it).
func adminsWithoutPasskey(ctx context.Context, q querier, networkID string, keys bool) ([]string, error) {
	table := `credentials c WHERE c.user_id = u.id AND c.type = 'webauthn'`
	if keys {
		table = `passkey_keys c WHERE c.user_id = u.id`
	}
	return column(ctx, q, `SELECT u.login FROM users u WHERE u.network_id = ? AND u.state = 'active'
		AND EXISTS (SELECT 1 FROM user_roles r WHERE r.user_id = u.id AND r.role IN ('owner', 'admin'))
		AND NOT EXISTS (SELECT 1 FROM `+table+`)
		ORDER BY u.login`, networkID)
}

// setAuthMethods sets the methods of the network (plans/13). The first credentials of a user need a password and
// TOTP (question 140): they stay on. A method that is turned off loses its data (the records of all users).
func (c *changeSet) setAuthMethods(ctx context.Context, o *raftv1.SetAuthMethods) error {
	if err := c.require(rolesAdmin, "SetAuthMethods"); err != nil {
		return err
	}
	want := map[string]bool{}
	for _, m := range o.GetMethods() {
		if !authMethodKnown[m] || want[m] {
			return reject("authentication method %q unknown or twice (password, totp, recovery, webauthn)", m)
		}
		want[m] = true
	}
	if !want["password"] || !want["totp"] {
		return reject("password and totp stay on: the first credentials of a user need them (question 140)")
	}
	have, err := authMethods(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	if have["webauthn"] && !want["webauthn"] {
		p, err := stepUpPolicy(ctx, c.tx, c.net.id)
		if err != nil {
			return err
		}
		if needsPasskeys(p) {
			return reject("the step-up for critical changes needs passkeys: set it to any first")
		}
	}
	for m := range have {
		if want[m] {
			continue
		}
		// The data of the method goes (plans/13): a compromised node then has no data of it.
		if err := c.exec(ctx, `DELETE FROM credentials WHERE type = ? AND user_id IN (SELECT id FROM users WHERE network_id = ?)`,
			m, c.net.id); err != nil {
			return err
		}
	}
	if err := c.exec(ctx, `DELETE FROM network_auth_methods WHERE network_id = ?`, c.net.id); err != nil {
		return err
	}
	for _, m := range sortedKeys(want) {
		if err := c.exec(ctx, `INSERT INTO network_auth_methods VALUES (?, ?)`, c.net.id, m); err != nil {
			return err
		}
	}
	return nil
}

// setStepUpCritical sets the step-up of the critical changes (question 133). webauthn needs the method, and a
// passkey of each active owner and admin.
func (c *changeSet) setStepUpCritical(ctx context.Context, o *raftv1.SetStepUpCritical) error {
	if err := c.require(rolesAdmin, "SetStepUpCritical"); err != nil {
		return err
	}
	keys, err := c.enabled(ctx, featurePasskeyApproval)
	if err != nil {
		return err
	}
	switch o.GetPolicy() {
	case StepUpAny:
	case StepUpWebAuthn, StepUpWebAuthnHigh:
		if o.GetPolicy() == StepUpWebAuthnHigh && !keys {
			lack, err := featureLack(ctx, c.apply, featurePasskeyApproval)
			if err != nil {
				return err
			}
			return reject("the policy webauthn-high needs a newer Magrathea on the nodes %s", strings.Join(lack, ", "))
		}
		ms, err := authMethods(ctx, c.tx, c.net.id)
		if err != nil {
			return err
		}
		if !ms["webauthn"] {
			return reject("passkeys are off in this network (auth.methods without webauthn)")
		}
		lack, err := adminsWithoutPasskey(ctx, c.tx, c.net.id, keys)
		if err != nil {
			return err
		}
		if len(lack) > 0 {
			return reject("these owners and admins have no passkey yet: %s", strings.Join(lack, ", "))
		}
	default:
		return reject("step-up policy %q (any, webauthn or webauthn-high)", o.GetPolicy())
	}
	return c.exec(ctx, `UPDATE networks SET step_up_critical = ? WHERE id = ?`, o.GetPolicy(), c.net.id)
}

// passkeyStepUp checks an approval of a critical change under the policy webauthn: the last login or step-up of
// the session was with a passkey (question 133).
func passkeyStepUp(s *signv1.Signed) error {
	sess := &signv1.Session{}
	if err := proto.Unmarshal(s.GetBody(), sess); err != nil {
		return reject("malformed session")
	}
	if !slices.Contains(sess.GetStepUpAuth(), "webauthn") {
		return reject("a critical change needs a step-up with a passkey (auth.step_up.critical webauthn): " +
			"use a passkey in the GUI, or magrathea login -webauthn")
	}
	return nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// setStepUpEachChange sets auth.step_up.each_change (question 141): each change set needs a step-up for it.
func (c *changeSet) setStepUpEachChange(ctx context.Context, o *raftv1.SetStepUpEachChange) error {
	if err := c.require(rolesAdmin, "SetStepUpEachChange"); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE networks SET step_up_each_change = ? WHERE id = ?`, o.GetEnabled(), c.net.id)
}

// stepUpEachChange reports the setting auth.step_up.each_change (question 141).
func stepUpEachChange(ctx context.Context, q querier, networkID string) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT step_up_each_change FROM networks WHERE id = ?`, networkID).Scan(&on)
	return on, err
}
