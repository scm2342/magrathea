package fsm

// The enrollment with OIDC (release 0.21, plan 32 §5.3): a credential node checked the ID token and evaluated the
// identity rules; the state machine checks the device as for a token, the IdP account, and the user, or makes the user
// at the first login (just-in-time).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/identity"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// maxLoginSuffix is the largest suffix of a login of a new OIDC user (login-2 … login-99).
const maxLoginSuffix = 99

// FreeLogin returns the first free login from base: base, base-2, base-3, … (a just-in-time user, plan 32 §5.3).
func FreeLogin(ctx context.Context, q querier, networkID, base string) (string, error) {
	if len(base) > 60 {
		base = base[:60]
	}
	for i := 1; i <= maxLoginSuffix; i++ {
		login := base
		if i > 1 {
			login = fmt.Sprintf("%s-%d", base, i)
		}
		if !validName(login) || login == "any" {
			continue
		}
		var one int
		err := q.QueryRowContext(ctx, `SELECT 1 FROM users WHERE network_id = ? AND (login = ? OR removed_login = ?)`,
			networkID, login, login).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return login, nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", reject("no free login from %q", base)
}

func applyEnrollOidcDevice(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	// Only a credential node talks to the IdP (question 211).
	var cred bool
	if err := a.tx.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ?`, a.env.GetSigner()).Scan(&cred); err != nil {
		return err
	}
	if !cred {
		return reject("an enrollment with OIDC comes only from a credential node")
	}
	o := &raftv1.EnrollOidcDevice{}
	if err := proto.Unmarshal(a.env.GetPayload(), o); err != nil {
		return reject("malformed EnrollOidcDevice")
	}
	p := o.GetDevice()
	if p == nil || len(p.GetTokenHash()) != 0 || len(p.GetTokenProof()) != 0 {
		return reject("EnrollOidcDevice: a device without a token")
	}
	if err := checkNewDevice(ctx, a, p); err != nil {
		return err
	}
	// The body of the device: for this IdP, with these keys and this name.
	body := &apiv1.EnrollBody{}
	if err := proto.Unmarshal(p.GetEnrollBody(), body); err != nil || len(body.GetTokenHash()) != 0 ||
		body.GetDeviceName() != p.GetName() || string(body.GetNebulaPubkey()) != string(p.GetNebulaPubkey()) ||
		string(body.GetSigningPubkey()) != string(p.GetSigningPubkey()) {
		return reject("EnrollOidcDevice: the enrollment body is not for this device")
	}
	var idpName string
	err = a.tx.QueryRowContext(ctx, `SELECT name FROM idps WHERE id = ? AND network_id = ?`, o.GetIdpId(), net.id).Scan(&idpName)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("EnrollOidcDevice: no IdP %q", o.GetIdpId())
	}
	if err != nil {
		return err
	}
	if body.GetIdp() != idpName {
		return reject("EnrollOidcDevice: the body is for the IdP %q", body.GetIdp())
	}
	if k := o.GetIdpKey(); k == "" || len(k) > maxIdpKey {
		return reject("EnrollOidcDevice: the account key")
	}
	if !slices.Contains(identity.Modes, o.GetMode()) {
		return reject("EnrollOidcDevice: the mode %q", o.GetMode())
	}
	state, restrictedUntil, err := modeState(ctx, a, net.id, o.GetMode(), p.GetTimeMs())
	if err != nil {
		return err
	}
	var existing string
	err = a.tx.QueryRowContext(ctx, `SELECT id FROM users WHERE network_id = ? AND idp_id = ? AND idp_key = ?`, net.id,
		o.GetIdpId(), o.GetIdpKey()).Scan(&existing)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if o.GetNewUser() {
		if existing != "" {
			return reject("EnrollOidcDevice: the account of the IdP has a user already")
		}
		if err := a.makeOidcUser(ctx, net.id, o); err != nil {
			return err
		}
	} else {
		var userState string
		var deleted sql.NullInt64
		if existing != o.GetUserId() {
			return reject("EnrollOidcDevice: the user is not the user of the account")
		}
		if err := a.tx.QueryRowContext(ctx, `SELECT state, deleted_ms FROM users WHERE id = ?`, existing).
			Scan(&userState, &deleted); err != nil {
			return err
		}
		if userState != "active" || deleted.Valid {
			return reject("EnrollOidcDevice: the user is not active")
		}
	}
	user := sql.NullString{String: o.GetUserId(), Valid: true}
	return enrollRows(ctx, a, net, p, "", user, sql.NullString{}, sql.NullString{}, state, restrictedUntil)
}

// makeOidcUser makes the user of the first login (just-in-time): kind oidc, active, the first free login, the
// groups of the grant rules.
func (a *apply) makeOidcUser(ctx context.Context, networkID string, o *raftv1.EnrollOidcDevice) error {
	if !ids.Valid(ids.User, o.GetUserId()) {
		return reject("EnrollOidcDevice: user ID %q invalid", o.GetUserId())
	}
	login, err := FreeLogin(ctx, a.tx, networkID, o.GetLogin())
	if err != nil {
		return err
	}
	name := o.GetDisplayName()
	if name == "" {
		name = login
	}
	if len(name) > 200 || len(o.GetEmail()) > 254 {
		return reject("EnrollOidcDevice: the display name or the email is too long")
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO users (id, network_id, login, display_name, email, kind, state,
		created_ms, idp_id, idp_key) VALUES (?, ?, ?, ?, ?, 'oidc', 'active', ?, ?, ?)`, o.GetUserId(), networkID, login, name,
		nullString(o.GetEmail()), o.GetDevice().GetTimeMs(), o.GetIdpId(), o.GetIdpKey()); err != nil {
		return err
	}
	for _, g := range o.GetGroups() {
		var gid string
		err := a.tx.QueryRowContext(ctx, `SELECT id FROM groups WHERE network_id = ? AND name = ? AND deleted_ms IS NULL`,
			networkID, g).Scan(&gid)
		if errors.Is(err, sql.ErrNoRows) {
			continue // the group was deleted after the evaluation: nothing to give
		}
		if err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_groups (user_id, group_id) VALUES (?, ?)`,
			o.GetUserId(), gid); err != nil {
			return err
		}
	}
	return nil
}
