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
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/identity"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// maxLoginSuffix is the largest suffix of a login of a new OIDC user (login-2 … login-99).
const maxLoginSuffix = 99

// FreeLogin returns the first free login from base: base, base-2, base-3, … (a just-in-time user, plan 32 §5.3).
// loginNames is the gate of question 520: a login is also not the name of a device, a node or a peer.
func FreeLogin(ctx context.Context, q querier, networkID, base string, loginNames bool) (string, error) {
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
		err := hostNameFree(ctx, q, networkID, nameLogin, login, "", loginNames)
		if err != nil && asRejection(err) == nil {
			return "", err
		}
		if err != nil {
			continue
		}
		var one int
		err = q.QueryRowContext(ctx, `SELECT 1 FROM users WHERE network_id = ? AND (login = ? OR removed_login = ?)`,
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
	if err := verifyCredentialSigner(ctx, a, net.id); err != nil {
		return err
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
	// S-16: the limit for a new OIDC device of a user with a role (release 0.24).
	roleSetting, err := roleDevice(ctx, a, net.id)
	if err != nil {
		return err
	}
	mode, err := roleDeviceMode(ctx, a, roleSetting, o)
	if err != nil {
		return err
	}
	state, restrictedUntil, err := modeState(ctx, a, net.id, mode, p.GetTimeMs())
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
		if ok, err := ScimActive(ctx, a.tx, existing); err != nil {
			return err
		} else if !ok {
			return reject("EnrollOidcDevice: the IdP deactivated the user through SCIM")
		}
	}
	user := sql.NullString{String: o.GetUserId(), Valid: true}
	profile := sql.NullString{String: o.GetProfileId(), Valid: o.GetProfileId() != ""}
	if profile.Valid {
		var one int
		if err := a.tx.QueryRowContext(ctx, `SELECT 1 FROM profiles WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`,
			o.GetProfileId(), net.id).Scan(&one); err != nil {
			return reject("EnrollOidcDevice: no profile %q", o.GetProfileId())
		}
		// S-347: the profile of a cluster has only the proxies of the cluster (checkK8s).
		var cluster string
		err := a.tx.QueryRowContext(ctx, `SELECT name FROM k8s_clusters WHERE profile_id = ?`, o.GetProfileId()).Scan(&cluster)
		switch {
		case err == nil:
			return reject("EnrollOidcDevice: the profile is the profile of a Kubernetes cluster (%s): only its proxies have it",
				cluster)
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
	}
	if err := enrollRows(ctx, a, net, p, "", user, profile, sql.NullString{}, state, restrictedUntil); err != nil {
		return err
	}
	if roleSetting != "" && roleSetting != RoleDeviceNone { // S-16: no approver confirmed the device yet
		if _, err := a.tx.ExecContext(ctx, `UPDATE devices SET oidc_unconfirmed = 1 WHERE id = ?`, p.GetDeviceId()); err != nil {
			return err
		}
	}
	if pr := o.GetProof(); pr != nil { // release 0.21 (plan 32 §2.2)
		if pr.GetUserId() != o.GetUserId() || pr.GetIdpId() != o.GetIdpId() {
			return reject("EnrollOidcDevice: the proof is for another user")
		}
		if err := recordIdpLogin(ctx, a, net.id, pr); err != nil {
			return err
		}
		if err := joinGrace(ctx, a); err != nil { // the identity rules can put the new device into a required scope
			return err
		}
	}
	return enrollAuthTime(ctx, a, o)
}

// oidcAuthTimeSkew is the permitted difference of auth_time before the begin of an IdP login (as the node).
const oidcAuthTimeSkew = 5_000

// enrollAuthTime: a new device with a short confirmation limit needs a fresh authentication at the IdP (plan 68 §4.3,
// SEC-01): auth_time at or after the begin of the login (prompt=login), or at most 1/2 of the limit before it. Its
// network access starts at auth_time (question 599), and the enrollment is its first login of the owner on the device
// (question 605). Only after the gate check/session-limit; the limit of the device is computed after the groups of
// the identity rules.
func enrollAuthTime(ctx context.Context, a *apply, o *raftv1.EnrollOidcDevice) error {
	if on, err := sessionLimit(ctx, a); err != nil || !on {
		return err
	}
	id, at := o.GetDevice().GetDeviceId(), o.GetDevice().GetTimeMs()
	d, err := statemodel.DeviceIdle(ctx, a.tx, id)
	if err != nil {
		return err
	}
	if !d.Short() {
		_, err = a.tx.ExecContext(ctx, `UPDATE devices SET login_confirmed_ms = ? WHERE id = ?`, at, id)
		return err
	}
	auth := o.GetProof().GetAuthAtMs()
	least := o.GetOidcBegunMs() - oidcAuthTimeSkew
	if !o.GetPromptLogin() {
		least -= (d.Confirm / 2).Milliseconds()
	}
	if auth <= 0 || o.GetOidcBegunMs() <= 0 || auth < least {
		return reject("EnrollOidcDevice: the IdP did not ask for the login again (auth_time), and this network gives "+
			"the device a confirmation limit of %s: start magrathea join again (the IdP must ask for the credentials)",
			limitText(d.Confirm))
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE devices SET access_from_ms = ?, login_confirmed_ms = ? WHERE id = ?`,
		min(auth, at), at, id)
	return err
}

// makeOidcUser makes the user of the first login (just-in-time): kind oidc, active, the first free login, the
// groups of the grant rules.
func (a *apply) makeOidcUser(ctx context.Context, networkID string, o *raftv1.EnrollOidcDevice) error {
	if !ids.Valid(ids.User, o.GetUserId()) {
		return reject("EnrollOidcDevice: user ID %q invalid", o.GetUserId())
	}
	open, err := loginNamesOpen(ctx, a)
	if err != nil {
		return err
	}
	login, err := FreeLogin(ctx, a.tx, networkID, o.GetLogin(), open)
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
	return nil
}

// loginResumes are the lapse reasons that a login resumes (plan 32 §2.4); scim needs SCIM first.
var loginResumes = map[string]bool{"refused": true, "logout": true, "max-age": true, "rules": true, "restore": true,
	"unreachable": true}

// recordIdpLogin renews the IdP proof of the user (plan 32 §2.2) and resumes a lapse that a login resumes.
func recordIdpLogin(ctx context.Context, a *apply, networkID string, r *raftv1.RecordIdpLogin) error {
	if r.GetTimeMs() <= 0 || r.GetAuthAtMs() < 0 {
		return reject("RecordIdpLogin: the times")
	}
	if len(r.GetSealedRefreshToken()) > maxSealedSecret*4 {
		return reject("RecordIdpLogin: the refresh token is too long")
	}
	var idp sql.NullString
	var state string
	err := a.tx.QueryRowContext(ctx, `SELECT idp_id, state FROM users WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`,
		r.GetUserId(), networkID).Scan(&idp, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("RecordIdpLogin: no user %q", r.GetUserId())
	}
	if err != nil {
		return err
	}
	if idp.String != r.GetIdpId() || (state != "active" && state != "invited") {
		return reject("RecordIdpLogin: the user has no active account of this IdP")
	}
	if state == "invited" { // the first login of an invited user with a linked account: as the first credentials
		if _, err := a.tx.ExecContext(ctx, `UPDATE users SET state = 'active' WHERE id = ?`, r.GetUserId()); err != nil {
			return err
		}
	}
	if !idpClientKinds[r.GetClientKind()] {
		return reject("RecordIdpLogin: the client kind %q", r.GetClientKind())
	}
	scimActive, err := ScimActive(ctx, a.tx, r.GetUserId())
	if err != nil {
		return err
	}
	if !scimActive {
		return reject("RecordIdpLogin: the IdP deactivated the user through SCIM")
	}
	var reason sql.NullString
	err = a.tx.QueryRowContext(ctx, `SELECT lapse_reason FROM idp_proofs WHERE user_id = ?`, r.GetUserId()).Scan(&reason)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	lapse, lapseMs := any(nil), any(nil)
	resumes := reason.Valid && (loginResumes[reason.String] || reason.String == "scim") // scim: SCIM is active again
	if reason.Valid && !resumes {
		lapse = reason.String // stays: for example scim
		if err := a.tx.QueryRowContext(ctx, `SELECT lapse_ms FROM idp_proofs WHERE user_id = ?`, r.GetUserId()).
			Scan(&lapseMs); err != nil {
			return err
		}
	}
	// A login without a lapse that stays resumes the marked devices: also of a user without a proof yet (a lapse scim
	// of a user that SCIM pre-created, or that enrolled without a login).
	if !reason.Valid || resumes {
		if err := resumeDevices(ctx, a, r.GetUserId(), r.GetTimeMs()); err != nil {
			return err
		}
	}
	if r.GetRules() != nil {
		if err := applyRuleGroups(ctx, a, networkID, r.GetUserId(), r.GetIdpId(), r.GetRules(), r.GetTimeMs()); err != nil {
			return err
		}
	}
	authAt := r.GetAuthAtMs()
	if authAt == 0 {
		authAt = r.GetTimeMs()
	}
	// S-05: the claim sub of the account (back-channel logout), from release 0.23.1.
	var subject any
	if r.GetSubject() != "" {
		if fixed, err := fixes0231(ctx, a); err != nil {
			return err
		} else if fixed {
			if len(r.GetSubject()) > 256 {
				return reject("RecordIdpLogin: the subject is too long")
			}
			subject = r.GetSubject()
		}
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO idp_proofs (user_id, idp_id, client_kind, refresh_token, account_at_ms,
		seen_at_ms, auth_at_ms, lapse_reason, lapse_ms, subject) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET idp_id = excluded.idp_id, client_kind = excluded.client_kind,
			refresh_token = excluded.refresh_token, account_at_ms = excluded.account_at_ms, seen_at_ms = excluded.seen_at_ms,
			auth_at_ms = excluded.auth_at_ms, lapse_reason = excluded.lapse_reason, lapse_ms = excluded.lapse_ms,
			subject = coalesce(excluded.subject, CASE WHEN idp_id = excluded.idp_id THEN subject END)`,
		r.GetUserId(), r.GetIdpId(), r.GetClientKind(), nullBytes(r.GetSealedRefreshToken()), r.GetTimeMs(), r.GetTimeMs(),
		authAt, lapse, lapseMs, subject)
	if err != nil {
		return err
	}
	// SEC-15 (plan 68 §4.3): whether the IdP sent auth_time (after the gate; NULL before it: unknown).
	if on, err := sessionLimit(ctx, a); err != nil || !on {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE idp_proofs SET auth_time_ms = ? WHERE user_id = ?`, r.GetAuthAtMs(),
		r.GetUserId())
	return err
}

func applyRecordIdpLogin(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyCredentialSigner(ctx, a, net.id); err != nil {
		return err
	}
	r := &raftv1.RecordIdpLogin{}
	if err := proto.Unmarshal(a.env.GetPayload(), r); err != nil {
		return reject("malformed RecordIdpLogin")
	}
	if err := a.fresh(r.GetTimeMs()); err != nil {
		return err
	}
	return recordIdpLogin(ctx, a, net.id, r)
}

// verifyCredentialSigner checks that a credential node signed the entry: only they talk to the IdP (question 211).
func verifyCredentialSigner(ctx context.Context, a *apply, networkID string) error {
	if err := verifyNodeSigner(ctx, a, networkID); err != nil {
		return err
	}
	var cred bool
	if err := a.tx.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ?`, a.env.GetSigner()).Scan(&cred); err != nil {
		return err
	}
	if !cred {
		return reject("only a credential node talks to the IdP")
	}
	return nil
}

// MaxRefreshBatch is the largest number of results of one RecordIdpRefresh.
const MaxRefreshBatch = 500

// lapseReasons are the reasons that the refresher writes (plan 32 §2.4).
var lapseReasons = map[string]bool{"refused": true, "unreachable": true, "max-age": true, "rules": true}

// lapseUser lapses the user (plan 32 §2.4): the reason in the proof, and the active devices become lapsed with the
// mark (their operational certificates go on the blocklist). A lapse that exists stays (the first reason counts).
func lapseUser(ctx context.Context, a *apply, userID, reason string, now int64) error {
	if _, err := a.tx.ExecContext(ctx, `UPDATE idp_proofs SET lapse_reason = ?, lapse_ms = ? WHERE user_id = ?
		AND lapse_reason IS NULL`, reason, now, userID); err != nil {
		return err
	}
	if reason == "scim" {
		// S-02: a SCIM deactivation ends the sessions of the user (also after a reactivation: a new login).
		if fixed, err := fixes0231(ctx, a); err != nil {
			return err
		} else if fixed {
			if _, err := a.tx.ExecContext(ctx, `UPDATE users SET sessions_after_ms = max(sessions_after_ms, ?) WHERE id = ?`,
				now, userID); err != nil {
				return err
			}
		}
	}
	_, err := a.tx.ExecContext(ctx, `UPDATE devices SET state = 'lapsed', lapsed_with_owner = 1, state_since_ms = ?
		WHERE owner_user_id = ? AND state = 'active'`, now, userID)
	return err
}

// resumeDevices makes the marked lapsed devices of the user active again (the end of a lapse).
func resumeDevices(ctx context.Context, a *apply, userID string, now int64) error {
	_, err := a.tx.ExecContext(ctx, `UPDATE devices SET state = 'active', lapsed_with_owner = 0, state_since_ms = ?
		WHERE owner_user_id = ? AND state = 'lapsed' AND lapsed_with_owner = 1`, now, userID)
	return err
}

func applyRecordIdpRefresh(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyCredentialSigner(ctx, a, net.id); err != nil {
		return err
	}
	r := &raftv1.RecordIdpRefresh{}
	if err := proto.Unmarshal(a.env.GetPayload(), r); err != nil {
		return reject("malformed RecordIdpRefresh")
	}
	if n := len(r.GetResults()); n == 0 || n > MaxRefreshBatch {
		return reject("RecordIdpRefresh: %d results (1 to %d)", n, MaxRefreshBatch)
	}
	now := r.GetTimeMs()
	if err := a.fresh(now); err != nil {
		return err
	}
	// One refresher (plan 32 §2.6): only the holder of the lease.
	if holder, until, err := RefresherHolder(ctx, a.tx, net.id); err != nil {
		return err
	} else if holder != a.env.GetSigner() || until < now {
		return reject("RecordIdpRefresh: the node has not the refresher lease")
	}
	for i, x := range r.GetResults() {
		var idp sql.NullString
		var reason sql.NullString
		err := a.tx.QueryRowContext(ctx, `SELECT u.idp_id, p.lapse_reason FROM users u JOIN idp_proofs p ON p.user_id = u.id
			WHERE u.id = ? AND u.network_id = ? AND u.deleted_ms IS NULL`, x.GetUserId(), net.id).Scan(&idp, &reason)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && idp.String != x.GetIdpId()) {
			continue // the user, the account or the proof is gone since the refresh: nothing to record
		}
		if err != nil {
			return err
		}
		switch {
		case x.GetLapse() != "":
			if !lapseReasons[x.GetLapse()] || x.GetConfirmed() || x.GetResume() {
				return reject("result %d: the lapse %q", i, x.GetLapse())
			}
			if err := lapseUser(ctx, a, x.GetUserId(), x.GetLapse(), now); err != nil {
				return err
			}
		case x.GetConfirmed():
			if len(x.GetSealedRefreshToken()) > maxSealedSecret*4 {
				return reject("result %d: the refresh token is too long", i)
			}
			if _, err := a.tx.ExecContext(ctx, `UPDATE idp_proofs SET account_at_ms = ?,
				refresh_token = coalesce(?, refresh_token) WHERE user_id = ?`, now, nullBytes(x.GetSealedRefreshToken()),
				x.GetUserId()); err != nil {
				return err
			}
			if x.GetRules() != nil {
				if err := applyRuleGroups(ctx, a, net.id, x.GetUserId(), x.GetIdpId(), x.GetRules(), now); err != nil {
					return err
				}
			}
			// The resume of unreachable without the user (question 197); a refused token stays refused.
			if x.GetResume() && reason.String == "unreachable" {
				if _, err := a.tx.ExecContext(ctx, `UPDATE idp_proofs SET lapse_reason = NULL, lapse_ms = NULL
					WHERE user_id = ?`, x.GetUserId()); err != nil {
					return err
				}
				if err := resumeDevices(ctx, a, x.GetUserId(), now); err != nil {
					return err
				}
			}
		default:
			return reject("result %d: neither confirmed nor a lapse", i)
		}
	}
	return nil
}

// RefresherLease is the longest refresher lease (plan 32 §2.6).
const RefresherLease = 5 * time.Minute

func applyTakeRefresherLease(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyCredentialSigner(ctx, a, net.id); err != nil {
		return err
	}
	r := &raftv1.TakeRefresherLease{}
	if err := proto.Unmarshal(a.env.GetPayload(), r); err != nil {
		return reject("malformed TakeRefresherLease")
	}
	if err := a.fresh(r.GetTimeMs()); err != nil {
		return err
	}
	fix033, err := fixes033(ctx, a)
	if err != nil {
		return err
	}
	if fix033 {
		if err := a.notAhead(r.GetTimeMs()); err != nil { // S-69
			return err
		}
	}
	if r.GetUntilMs() <= r.GetTimeMs() || r.GetUntilMs() > r.GetTimeMs()+RefresherLease.Milliseconds() {
		return reject("TakeRefresherLease: until 0 to 5 minutes after the time")
	}
	holder, until, err := RefresherHolder(ctx, a.tx, net.id)
	if err != nil {
		return err
	}
	if holder != "" && holder != a.env.GetSigner() && until >= r.GetTimeMs() {
		active := true
		if fix033 { // S-69: the lease of a node that is not an active credential node is free
			if active, err = activeCredentialNode(ctx, a, holder); err != nil {
				return err
			}
		}
		if active {
			return reject("the refresher lease is of the node %s until %d", holder, until)
		}
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO refresher_lease VALUES (?, ?, ?) ON CONFLICT (network_id) DO UPDATE
		SET node_id = excluded.node_id, until_ms = excluded.until_ms`, net.id, a.env.GetSigner(), r.GetUntilMs())
	return err
}

// RefresherHolder returns the node of the refresher lease and its end (none: "").
func RefresherHolder(ctx context.Context, q querier, networkID string) (string, int64, error) {
	var node string
	var until int64
	err := q.QueryRowContext(ctx, `SELECT node_id, until_ms FROM refresher_lease WHERE network_id = ?`, networkID).
		Scan(&node, &until)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, nil
	}
	return node, until, err
}
