package fsm

// The OIDC identity providers (release 0.21, plan 32 §11.1): an IdP with its clients, and the IdP account of a
// user. The state machine never verifies an ID token: only the credential nodes talk to the IdP (question 211). The
// secret of a client is sealed to the credential key; the state machine keeps the sealed bytes.

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/identity"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// The limits of an IdP.
const (
	maxIssuer       = 512
	maxClientID     = 256
	maxSealedSecret = 1024
	maxIdpKey       = 256
)

// The couplings of plan 32 §2.3 and the kinds of the clients (§3).
var (
	idpCouplings   = map[string]bool{"account": true, "session": true, "login-only": true}
	idpClientKinds = map[string]bool{"browser": true, "device": true, "web": true}
	claimName      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)

// checkIssuer checks the issuer URL: HTTPS (plain HTTP only with insecure), a host, no query and no fragment.
func checkIssuer(issuer string, insecure bool) error {
	u, err := url.Parse(issuer)
	switch {
	case err != nil || len(issuer) > maxIssuer || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Opaque != "":
		return reject("issuer %q: not a URL with a host, without a query and a fragment", issuer)
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && insecure:
		return nil
	case u.Scheme == "http":
		return reject("issuer %q: plain HTTP needs insecure_http (only for tests)", issuer)
	}
	return reject("issuer %q: the scheme must be https", issuer)
}

func checkIdp(o *raftv1.PutIdp) error {
	if !ids.Valid(ids.Idp, o.GetId()) {
		return reject("IdP ID %q invalid", o.GetId())
	}
	if !validName(o.GetName()) {
		return reject("IdP name %q is not a DNS label", o.GetName())
	}
	if err := checkIssuer(o.GetIssuer(), o.GetInsecureHttp()); err != nil {
		return err
	}
	if !claimName.MatchString(o.GetKeyClaim()) || !claimName.MatchString(o.GetLoginClaim()) {
		return reject("the key claim %q and the login claim %q: 1 to 64 letters, digits, '_', '.', ':' or '-'",
			o.GetKeyClaim(), o.GetLoginClaim())
	}
	if !idpCouplings[o.GetCoupling()] {
		return reject("coupling %q: account, session or login-only", o.GetCoupling())
	}
	if len(o.GetClients()) == 0 {
		return reject("IdP %s: at least one client", o.GetName())
	}
	seen := map[string]bool{}
	for _, cl := range o.GetClients() {
		k := cl.GetKind()
		switch {
		case !idpClientKinds[k]:
			return reject("client kind %q: browser, device or web", k)
		case seen[k]:
			return reject("two clients of the kind %s", k)
		case cl.GetClientId() == "" || len(cl.GetClientId()) > maxClientID || strings.ContainsFunc(cl.GetClientId(), isControl):
			return reject("client %s: the client ID is empty, too long or has control characters", k)
		case cl.GetAuth() == "none" && len(cl.GetSealedSecret()) != 0:
			return reject("client %s: a public client (auth none) has no secret", k)
		case cl.GetAuth() == "secret" && (len(cl.GetSealedSecret()) == 0 || len(cl.GetSealedSecret()) > maxSealedSecret):
			return reject("client %s: auth secret needs the sealed secret (at most %d bytes)", k, maxSealedSecret)
		case cl.GetAuth() != "none" && cl.GetAuth() != "secret":
			return reject("client %s: auth %q: none or secret", k, cl.GetAuth())
		}
		seen[k] = true
	}
	return nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// The defaults of the liveness settings (plan 32 §2.9).
const (
	DefaultRefreshInterval  = time.Hour
	DefaultBrowserMaxAge    = 30 * 24 * time.Hour
	DefaultUnreachableGrace = 24 * time.Hour
	DefaultMassRefusalPct   = 20
	DefaultMassRefusalMin   = 5
	DefaultMaxIdpGroups     = 16
	DefaultScimMassPct      = 10
	DefaultScimMassMin      = 20
	DefaultScimMassWindow   = time.Hour
	minRefreshInterval      = 5 * time.Minute
	maxIdpSettingDuration   = 365 * 24 * time.Hour
)

// IdpSettings returns the settings with the defaults for the fields 0 or empty, and checks them. The coupling
// session sets the logout effect devices (question 181).
func IdpSettings(s *raftv1.IdpSettings, coupling string) (*raftv1.IdpSettings, error) {
	out := &raftv1.IdpSettings{RefreshIntervalMs: s.GetRefreshIntervalMs(), BrowserMaxAgeMs: s.GetBrowserMaxAgeMs(),
		AuthMaxAgeMs: s.GetAuthMaxAgeMs(), UnreachableGraceMs: s.GetUnreachableGraceMs(),
		UnreachableResume: s.GetUnreachableResume(), MassRefusalPercent: s.GetMassRefusalPercent(),
		MassRefusalMin: s.GetMassRefusalMin(), LogoutEffect: s.GetLogoutEffect(), MaxIdpGroups: s.GetMaxIdpGroups(),
		ScimMassPercent: s.GetScimMassPercent(), ScimMassMin: s.GetScimMassMin(), ScimMassWindowMs: s.GetScimMassWindowMs()}
	def := func(v *int64, d time.Duration) {
		if *v == 0 {
			*v = d.Milliseconds()
		}
	}
	def(&out.RefreshIntervalMs, DefaultRefreshInterval)
	def(&out.BrowserMaxAgeMs, DefaultBrowserMaxAge)
	def(&out.UnreachableGraceMs, DefaultUnreachableGrace)
	if out.UnreachableResume == "" {
		out.UnreachableResume = "auto"
	}
	if out.MassRefusalPercent == 0 {
		out.MassRefusalPercent = DefaultMassRefusalPct
	}
	if out.MassRefusalMin == 0 {
		out.MassRefusalMin = DefaultMassRefusalMin
	}
	if out.LogoutEffect == "" {
		out.LogoutEffect = "sessions"
	}
	if coupling == "session" {
		out.LogoutEffect = "devices"
	}
	if out.MaxIdpGroups == 0 {
		out.MaxIdpGroups = DefaultMaxIdpGroups
	}
	if out.ScimMassPercent == 0 {
		out.ScimMassPercent = DefaultScimMassPct
	}
	if out.ScimMassMin == 0 {
		out.ScimMassMin = DefaultScimMassMin
	}
	def(&out.ScimMassWindowMs, DefaultScimMassWindow)
	maxMs := maxIdpSettingDuration.Milliseconds()
	switch {
	case out.RefreshIntervalMs < minRefreshInterval.Milliseconds() || out.RefreshIntervalMs > 7*24*time.Hour.Milliseconds():
		return nil, reject("refresh interval: 5 minutes to 7 days")
	case out.BrowserMaxAgeMs != -1 && (out.BrowserMaxAgeMs < time.Hour.Milliseconds() || out.BrowserMaxAgeMs > maxMs):
		return nil, reject("browser max age: off, or 1 hour to 365 days")
	case out.AuthMaxAgeMs < 0 || out.AuthMaxAgeMs > maxMs || (out.AuthMaxAgeMs > 0 && out.AuthMaxAgeMs < time.Minute.Milliseconds()):
		return nil, reject("auth max age: off, or 1 minute to 365 days")
	case out.UnreachableGraceMs != -1 && (out.UnreachableGraceMs < time.Hour.Milliseconds() || out.UnreachableGraceMs > maxMs):
		return nil, reject("unreachable grace: unlimited, or 1 hour to 365 days")
	case out.UnreachableResume != "auto" && out.UnreachableResume != "login":
		return nil, reject("unreachable resume: auto or login")
	case out.MassRefusalPercent > 100 || out.MassRefusalMin > 100000:
		return nil, reject("mass refusal: a percent of at most 100")
	case out.LogoutEffect != "sessions" && out.LogoutEffect != "devices":
		return nil, reject("logout effect: sessions or devices")
	case out.MaxIdpGroups > 64:
		return nil, reject("max IdP groups: at most 64")
	case out.ScimMassPercent > 100 || out.ScimMassMin > 100000:
		return nil, reject("SCIM mass brake: a percent of at most 100")
	case out.ScimMassWindowMs < time.Minute.Milliseconds() || out.ScimMassWindowMs > 7*24*time.Hour.Milliseconds():
		return nil, reject("SCIM mass window: 1 minute to 7 days")
	}
	return out, nil
}

// idpSettingsCols are the columns of the settings, in the order of setIdpSettings.
const idpSettingsCols = `refresh_interval_ms, browser_max_age_ms, auth_max_age_ms, unreachable_grace_ms, unreachable_resume,
	mass_refusal_percent, mass_refusal_min, logout_effect, max_idp_groups, scim_mass_percent, scim_mass_min,
	scim_mass_window_ms`

func (c *changeSet) setIdpSettings(ctx context.Context, id string, s *raftv1.IdpSettings) error {
	return c.exec(ctx, `UPDATE idps SET refresh_interval_ms = ?, browser_max_age_ms = ?, auth_max_age_ms = ?,
		unreachable_grace_ms = ?, unreachable_resume = ?, mass_refusal_percent = ?, mass_refusal_min = ?, logout_effect = ?,
		max_idp_groups = ?, scim_mass_percent = ?, scim_mass_min = ?, scim_mass_window_ms = ? WHERE id = ?`,
		s.GetRefreshIntervalMs(), s.GetBrowserMaxAgeMs(), s.GetAuthMaxAgeMs(), s.GetUnreachableGraceMs(),
		s.GetUnreachableResume(), s.GetMassRefusalPercent(), s.GetMassRefusalMin(), s.GetLogoutEffect(),
		s.GetMaxIdpGroups(), s.GetScimMassPercent(), s.GetScimMassMin(), s.GetScimMassWindowMs(), id)
}

// LoadIdpSettings returns the settings of an IdP.
func LoadIdpSettings(ctx context.Context, q querier, id string) (*raftv1.IdpSettings, error) {
	s := &raftv1.IdpSettings{}
	err := q.QueryRowContext(ctx, `SELECT `+idpSettingsCols+` FROM idps WHERE id = ?`, id).Scan(&s.RefreshIntervalMs,
		&s.BrowserMaxAgeMs, &s.AuthMaxAgeMs, &s.UnreachableGraceMs, &s.UnreachableResume, &s.MassRefusalPercent,
		&s.MassRefusalMin, &s.LogoutEffect, &s.MaxIdpGroups, &s.ScimMassPercent, &s.ScimMassMin, &s.ScimMassWindowMs)
	return s, err
}

// putIdp adds an IdP or replaces its settings and clients (operation 59, critical). The issuer of an IdP with
// users does not change: the keys of the users are values of the old issuer.
// keepSealed returns o with the current sealed secret in each client with keep_sealed (plan 43 §3.4: a document has
// only a reference, and the ciphertext does not leave the nodes). With the gate check/config-document only (an older
// node would drop the secret).
func (c *changeSet) keepSealed(ctx context.Context, o *raftv1.PutIdp) (*raftv1.PutIdp, error) {
	if !slices.ContainsFunc(o.GetClients(), (*raftv1.IdpClient).GetKeepSealed) {
		return o, nil
	}
	if open, err := gateOpen(ctx, c.apply, featureConfigDocument); err != nil {
		return nil, err
	} else if !open {
		return nil, reject("keep_sealed needs release 0.40 on all server nodes")
	}
	// S-207 (SR-2026-12-09): a kept secret only for the same issuer and the same transport: else the credential nodes
	// would send the secret of the old IdP to new endpoints.
	var issuer string
	var insecure bool
	err := c.tx.QueryRowContext(ctx, `SELECT issuer, insecure_http FROM idps WHERE id = ? AND network_id = ?`, o.GetId(),
		c.net.id).Scan(&issuer, &insecure)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil && (issuer != o.GetIssuer() || insecure != o.GetInsecureHttp()) {
		return nil, reject("keep_sealed with another issuer (or insecure_http): give the client secret again (-secret)")
	}
	out := proto.Clone(o).(*raftv1.PutIdp)
	for _, cl := range out.GetClients() {
		if !cl.GetKeepSealed() {
			continue
		}
		if len(cl.GetSealedSecret()) != 0 {
			return nil, reject("client %s: keep_sealed and a new sealed secret", cl.GetKind())
		}
		err = c.tx.QueryRowContext(ctx, `SELECT secret FROM idp_clients WHERE idp_id = ? AND kind = ? AND auth = 'secret'
			AND secret IS NOT NULL`, o.GetId(), cl.GetKind()).Scan(&cl.SealedSecret)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, reject("client %s: no sealed secret to keep (set it with -secret)", cl.GetKind())
		}
		if err != nil {
			return nil, err
		}
		cl.KeepSealed = false
	}
	return out, nil
}

func (c *changeSet) putIdp(ctx context.Context, o *raftv1.PutIdp) error {
	if err := c.require(rolesAdmin, "PutIdp"); err != nil {
		return err
	}
	o, err := c.keepSealed(ctx, o)
	if err != nil {
		return err
	}
	if err := checkIdp(o); err != nil {
		return err
	}
	settings, err := IdpSettings(o.GetSettings(), o.GetCoupling())
	if err != nil {
		return err
	}
	if err := c.reservedAny(ctx, "IdP name", o.GetName()); err != nil {
		return err
	}
	var other string
	err = c.tx.QueryRowContext(ctx, `SELECT name FROM idps WHERE network_id = ? AND id <> ? AND (name = ? OR issuer = ?)`,
		c.net.id, o.GetId(), o.GetName(), o.GetIssuer()).Scan(&other)
	if err == nil {
		return reject("the IdP %s has the name or the issuer already", other)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var oldIssuer string
	err = c.tx.QueryRowContext(ctx, `SELECT issuer FROM idps WHERE id = ? AND network_id = ?`, o.GetId(), c.net.id).Scan(&oldIssuer)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if err := c.exec(ctx, `INSERT INTO idps (id, network_id, name, issuer, key_claim, login_claim, coupling, insecure_http,
			created_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, o.GetId(), c.net.id, o.GetName(), o.GetIssuer(), o.GetKeyClaim(),
			o.GetLoginClaim(), o.GetCoupling(), o.GetInsecureHttp(), c.now); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		if oldIssuer != o.GetIssuer() {
			if used, err := c.exists(ctx, `SELECT 1 FROM users WHERE idp_id = ?`, o.GetId()); err != nil {
				return err
			} else if used {
				return reject("IdP %s: the issuer of an IdP with users does not change (remove the links first)", o.GetName())
			}
		}
		if err := c.exec(ctx, `UPDATE idps SET name = ?, issuer = ?, key_claim = ?, login_claim = ?, coupling = ?,
			insecure_http = ? WHERE id = ?`, o.GetName(), o.GetIssuer(), o.GetKeyClaim(), o.GetLoginClaim(), o.GetCoupling(),
			o.GetInsecureHttp(), o.GetId()); err != nil {
			return err
		}
		if err := c.exec(ctx, `DELETE FROM idp_clients WHERE idp_id = ?`, o.GetId()); err != nil {
			return err
		}
	}
	for _, cl := range o.GetClients() {
		if err := c.exec(ctx, `INSERT INTO idp_clients VALUES (?, ?, ?, ?, ?)`, o.GetId(), cl.GetKind(), cl.GetClientId(),
			cl.GetAuth(), nullBytes(cl.GetSealedSecret())); err != nil {
			return err
		}
	}
	return c.setIdpSettings(ctx, o.GetId(), settings)
}

func nullBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// removeIdp removes an IdP without users (operation 60, critical).
func (c *changeSet) removeIdp(ctx context.Context, o *raftv1.RemoveIdp) error {
	if err := c.require(rolesAdmin, "RemoveIdp"); err != nil {
		return err
	}
	if err := c.mustExist(ctx, "IdP", o.GetId(), `SELECT 1 FROM idps WHERE id = ? AND network_id = ?`); err != nil {
		return err
	}
	if used, err := c.exists(ctx, `SELECT 1 FROM users WHERE idp_id = ?`, o.GetId()); err != nil {
		return err
	} else if used {
		return reject("the IdP %s has users: remove their links first (magrathea admin user idp)", o.GetId())
	}
	var name string
	if err := c.tx.QueryRowContext(ctx, `SELECT name FROM idps WHERE id = ?`, o.GetId()).Scan(&name); err != nil {
		return err
	}
	if used, err := c.exists(ctx, `SELECT 1 FROM groups WHERE idp_id = ? AND deleted_ms IS NULL`, o.GetId()); err != nil {
		return err
	} else if used {
		return reject("IdP-managed groups name the IdP %s: make them local first (magrathea admin group idp)", name)
	}
	text, err := IdentityRules(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	if r, err := identity.Parse(text); err == nil && slices.Contains(r.Idps(), name) {
		return reject("the identity rules name the IdP %s: change them first", name)
	}
	if err := c.exec(ctx, `DELETE FROM idp_clients WHERE idp_id = ?`, o.GetId()); err != nil {
		return err
	}
	return c.exec(ctx, `DELETE FROM idps WHERE id = ?`, o.GetId())
}

// setUserIdp links a user to an account of an IdP, or removes the link (operation 61, critical). The link of a user
// with a role needs the role owner: the account of the IdP gets the roles (as SetUserRoles).
func (c *changeSet) setUserIdp(ctx context.Context, o *raftv1.SetUserIdp) error {
	if err := c.require(rolesAdmin, "SetUserIdp"); err != nil {
		return err
	}
	var deleted sql.NullInt64
	err := c.tx.QueryRowContext(ctx, `SELECT deleted_ms FROM users WHERE id = ? AND network_id = ?`, o.GetUserId(), c.net.id).
		Scan(&deleted)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return reject("SetUserIdp: user %q does not exist", o.GetUserId())
	case err != nil:
		return err
	case deleted.Valid:
		return reject("SetUserIdp: user %q is removed", o.GetUserId())
	}
	if o.GetIdpId() == "" {
		if o.GetIdpKey() != "" {
			return reject("SetUserIdp: a key without an IdP")
		}
		if err := c.exec(ctx, `DELETE FROM idp_proofs WHERE user_id = ?`, o.GetUserId()); err != nil {
			return err
		}
		return c.exec(ctx, `UPDATE users SET idp_id = NULL, idp_key = NULL WHERE id = ?`, o.GetUserId())
	}
	if withRole, err := c.exists(ctx, `SELECT 1 FROM user_roles WHERE user_id = ?`, o.GetUserId()); err != nil {
		return err
	} else if withRole {
		if err := c.require(rolesRBAC, "the IdP account of a user with a role"); err != nil {
			return err
		}
	}
	if err := c.mustExist(ctx, "IdP", o.GetIdpId(), `SELECT 1 FROM idps WHERE id = ? AND network_id = ?`); err != nil {
		return err
	}
	if k := o.GetIdpKey(); k == "" || len(k) > maxIdpKey || strings.ContainsFunc(k, isControl) {
		return reject("SetUserIdp: the key is empty, longer than %d bytes or has control characters", maxIdpKey)
	}
	var other string
	err = c.tx.QueryRowContext(ctx, `SELECT login FROM users WHERE idp_id = ? AND idp_key = ? AND id <> ?`, o.GetIdpId(),
		o.GetIdpKey(), o.GetUserId()).Scan(&other)
	if err == nil {
		return reject("SetUserIdp: the account of the IdP belongs to the user %s", other)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// Another account: the proof of the old one goes.
	if err := c.exec(ctx, `DELETE FROM idp_proofs WHERE user_id = ? AND user_id NOT IN
		(SELECT id FROM users WHERE id = ? AND idp_id = ? AND idp_key = ?)`, o.GetUserId(), o.GetUserId(), o.GetIdpId(),
		o.GetIdpKey()); err != nil {
		return err
	}
	if err := c.exec(ctx, `UPDATE users SET idp_id = ?, idp_key = ? WHERE id = ?`, o.GetIdpId(), o.GetIdpKey(),
		o.GetUserId()); err != nil {
		return err
	}
	// S-135 (SR-2026-12-05): under oidc.local_credentials refused, the sessions of a login with a password end.
	if mode, err := OidcLocalCredentials(ctx, c.tx, c.net.id); err != nil || mode != LocalCredentialsRefused {
		return err
	}
	return c.endLocalSessions(ctx, o.GetUserId())
}

// loadIdp returns the IdP as a PutIdp (the inverse of an operation), or nil.
func loadIdp(ctx context.Context, q querier, id string) (*raftv1.PutIdp, error) {
	o := &raftv1.PutIdp{Id: id}
	err := q.QueryRowContext(ctx, `SELECT name, issuer, key_claim, login_claim, coupling, insecure_http FROM idps WHERE id = ?`,
		id).Scan(&o.Name, &o.Issuer, &o.KeyClaim, &o.LoginClaim, &o.Coupling, &o.InsecureHttp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if o.Settings, err = LoadIdpSettings(ctx, q, id); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT kind, client_id, auth, secret FROM idp_clients WHERE idp_id = ? ORDER BY kind`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		cl := &raftv1.IdpClient{}
		if err := rows.Scan(&cl.Kind, &cl.ClientId, &cl.Auth, &cl.SealedSecret); err != nil {
			return nil, err
		}
		o.Clients = append(o.Clients, cl)
	}
	return o, rows.Err()
}

// idpBefore is the operation that restores the IdP id as it is now (or removes it).
func (c *changeSet) idpBefore(ctx context.Context, id string) (*raftv1.Operation, bool, error) {
	old, err := loadIdp(ctx, c.tx, id)
	if err != nil {
		return nil, false, err
	}
	if old == nil {
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveIdp{RemoveIdp: &raftv1.RemoveIdp{Id: id}}}, true, nil
	}
	return &raftv1.Operation{Op: &raftv1.Operation_PutIdp{PutIdp: old}}, true, nil
}

// idpInverse is the inverse of the IdP operations.
func (c *changeSet) idpInverse(ctx context.Context, op *raftv1.Operation) (*raftv1.Operation, bool, error) {
	switch o := op.GetOp().(type) {
	case *raftv1.Operation_PutIdp:
		return c.idpBefore(ctx, o.PutIdp.GetId())
	case *raftv1.Operation_RemoveIdp:
		return c.idpBefore(ctx, o.RemoveIdp.GetId())
	case *raftv1.Operation_SetIdentityRules:
		text, err := IdentityRules(ctx, c.tx, c.net.id)
		if err != nil {
			return nil, false, err
		}
		return &raftv1.Operation{Op: &raftv1.Operation_SetIdentityRules{SetIdentityRules: &raftv1.SetIdentityRules{Text: text}}}, true, nil
	case *raftv1.Operation_SetUserIdp:
		var idp, key sql.NullString
		if err := c.tx.QueryRowContext(ctx, `SELECT idp_id, idp_key FROM users WHERE id = ?`, o.SetUserIdp.GetUserId()).
			Scan(&idp, &key); err != nil {
			return nilIfMissing(err)
		}
		return &raftv1.Operation{Op: &raftv1.Operation_SetUserIdp{SetUserIdp: &raftv1.SetUserIdp{
			UserId: o.SetUserIdp.GetUserId(), IdpId: idp.String, IdpKey: key.String}}}, true, nil
	}
	return nil, false, nil
}

// setIdentityRules sets the identity rules (operation 62, critical; plan 32 §7.4). The state machine checks the
// lines and the names of the IdPs, groups and profiles; the server nodes type-check the CEL expressions.
func (c *changeSet) setIdentityRules(ctx context.Context, o *raftv1.SetIdentityRules) error {
	if err := c.require(rolesAdmin, "SetIdentityRules"); err != nil {
		return err
	}
	r, err := identity.Parse(o.GetText())
	if err != nil {
		return reject("identity rules: %v", err)
	}
	for _, idp := range r.Idps() {
		if ok, err := c.exists(ctx, `SELECT 1 FROM idps WHERE network_id = ? AND name = ?`, c.net.id, idp); err != nil {
			return err
		} else if !ok {
			return reject("identity rules: no IdP %s", idp)
		}
	}
	for _, g := range r.Grant {
		if g.Group == "" {
			continue
		}
		if ok, err := c.exists(ctx, `SELECT 1 FROM groups WHERE network_id = ? AND name = ? AND deleted_ms IS NULL`, c.net.id,
			g.Group); err != nil {
			return err
		} else if !ok {
			return reject("identity rules: line %d: no group %s", g.Line, g.Group)
		}
	}
	for _, e := range r.Enroll {
		if e.Profile == "" {
			continue
		}
		if ok, err := c.exists(ctx, `SELECT 1 FROM profiles WHERE network_id = ? AND name = ? AND deleted_ms IS NULL`, c.net.id,
			e.Profile); err != nil {
			return err
		} else if !ok {
			return reject("identity rules: line %d: no profile %s", e.Line, e.Profile)
		}
	}
	return c.exec(ctx, `UPDATE networks SET identity_rules = ? WHERE id = ?`, o.GetText(), c.net.id)
}

// IdentityRules returns the text of the identity rules of the network.
func IdentityRules(ctx context.Context, q querier, networkID string) (string, error) {
	var text string
	err := q.QueryRowContext(ctx, `SELECT identity_rules FROM networks WHERE id = ?`, networkID).Scan(&text)
	return text, err
}
