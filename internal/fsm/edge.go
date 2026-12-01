package fsm

// The attachments of the network to edges (release 0.22, plan 32 §4.3, §4.4).

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"regexp"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

var edgeNetworkPath = regexp.MustCompile(`/n/[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// CheckEdgeURLs checks the public URL of an attachment (https://<host>[<prefix>]/n/<network>) and the relay URL
// (empty, or an HTTPS URL).
func CheckEdgeURLs(public, relay string) error {
	u, err := url.Parse(public)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!edgeNetworkPath.MatchString(u.Path) || len(public) > 512 {
		return reject("edge: the public URL %q is not https://<host>[<prefix>]/n/<network>", public)
	}
	if relay == "" {
		return nil
	}
	r, err := url.Parse(relay)
	if err != nil || r.Scheme != "https" || r.Host == "" || r.User != nil || r.RawQuery != "" || r.Fragment != "" ||
		r.Path != "" || len(relay) > 512 {
		return reject("edge: the relay URL %q is not https://<host>[:<port>] (no path)", relay)
	}
	return nil
}

// setEdgeAttachment attaches the network to an edge, or detaches it (operation 65, high).
func (c *changeSet) setEdgeAttachment(ctx context.Context, o *raftv1.SetEdgeAttachment) error {
	if err := c.require(rolesAdmin, "SetEdgeAttachment"); err != nil {
		return err
	}
	if o.GetRemove() {
		if err := c.mustExist(ctx, "edge attachment", o.GetPublicUrl(),
			`SELECT 1 FROM edge_attachments WHERE public_url = ? AND network_id = ?`); err != nil {
			return err
		}
		return c.exec(ctx, `DELETE FROM edge_attachments WHERE public_url = ?`, o.GetPublicUrl())
	}
	if err := CheckEdgeURLs(o.GetPublicUrl(), o.GetRelayUrl()); err != nil {
		return err
	}
	if n := len(o.GetSpki()); n != 0 && n != 32 {
		return reject("edge: the pin of the TLS key: 32 bytes (SHA-256)")
	}
	return c.exec(ctx, `INSERT INTO edge_attachments VALUES (?, ?, ?, ?, ?) ON CONFLICT (public_url) DO UPDATE
		SET relay_url = excluded.relay_url, spki = excluded.spki`, o.GetPublicUrl(), c.net.id, o.GetRelayUrl(),
		nullBytes(o.GetSpki()), c.now)
}

// edgeInverse is the inverse of SetEdgeAttachment.
func (c *changeSet) edgeInverse(ctx context.Context, o *raftv1.SetEdgeAttachment) (*raftv1.Operation, bool, error) {
	old := &raftv1.SetEdgeAttachment{PublicUrl: o.GetPublicUrl()}
	err := c.tx.QueryRowContext(ctx, `SELECT relay_url, spki FROM edge_attachments WHERE public_url = ?`, o.GetPublicUrl()).
		Scan(&old.RelayUrl, &old.Spki)
	if errors.Is(err, sql.ErrNoRows) {
		old.Remove = true
	} else if err != nil {
		return nil, false, err
	}
	return &raftv1.Operation{Op: &raftv1.Operation_SetEdgeAttachment{SetEdgeAttachment: old}}, true, nil
}

// WebCodeLifetime is the time of a code of the flow web in the state (and of a begun web login).
const WebCodeLifetime = 10 * time.Minute

// MaxWebCodes is the limit of the begun web logins and their codes in the state (S-11).
const MaxWebCodes = 1000

func applyRecordWebCode(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyCredentialSigner(ctx, a, net.id); err != nil {
		return err
	}
	r := &raftv1.RecordWebCode{}
	if err := proto.Unmarshal(a.env.GetPayload(), r); err != nil {
		return reject("malformed RecordWebCode")
	}
	if err := a.fresh(r.GetTimeMs()); err != nil {
		return err
	}
	fixed, err := fixes0231(ctx, a)
	if err != nil {
		return err
	}
	if r.GetBegin() && !fixed {
		return reject("RecordWebCode: the begin of a web login needs release 0.23.1 on all server nodes")
	}
	if len(r.GetStateHash()) != 32 || len(r.GetSealedCode()) > 4096 || (len(r.GetSealedCode()) == 0) != r.GetBegin() {
		return reject("RecordWebCode: the state hash or the code")
	}
	var one int
	if err := a.tx.QueryRowContext(ctx, `SELECT 1 FROM idps WHERE id = ? AND network_id = ?`, r.GetIdpId(), net.id).
		Scan(&one); err != nil {
		return reject("RecordWebCode: no IdP %q", r.GetIdpId())
	}
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM oidc_web_codes WHERE expires_ms < ?`, r.GetTimeMs()); err != nil {
		return err
	}
	if fixed {
		return recordWebCode(ctx, a, r)
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM oidc_web_codes WHERE state_hash = ?`, r.GetStateHash()).
		Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return reject("RecordWebCode: the state has a code already")
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO oidc_web_codes VALUES (?, ?, ?, ?)`, r.GetStateHash(), r.GetIdpId(),
		r.GetSealedCode(), r.GetTimeMs()+WebCodeLifetime.Milliseconds())
	return err
}

// recordWebCode is RecordWebCode from release 0.23.1 (S-11): a begin records the hash of the state (at most
// MaxWebCodes rows); a code needs the begun state of the same IdP. Thus a callback of the edge without a begun login
// (no authentication) writes nothing.
func recordWebCode(ctx context.Context, a *apply, r *raftv1.RecordWebCode) error {
	var sealed []byte
	var idp string
	err := a.tx.QueryRowContext(ctx, `SELECT sealed, idp_id FROM oidc_web_codes WHERE state_hash = ?`, r.GetStateHash()).
		Scan(&sealed, &idp)
	found := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	expires := r.GetTimeMs() + WebCodeLifetime.Milliseconds()
	if r.GetBegin() {
		var n int
		if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM oidc_web_codes`).Scan(&n); err != nil {
			return err
		}
		switch {
		case found:
			return reject("RecordWebCode: the state is begun already")
		case n >= MaxWebCodes:
			return reject("RecordWebCode: %d web logins are open (the limit); try again in some minutes", n)
		}
		_, err := a.tx.ExecContext(ctx, `INSERT INTO oidc_web_codes VALUES (?, ?, X'', ?)`, r.GetStateHash(), r.GetIdpId(),
			expires)
		return err
	}
	switch {
	case !found || idp != r.GetIdpId():
		return reject("RecordWebCode: no web login began with this state")
	case len(sealed) > 0:
		return reject("RecordWebCode: the state has a code already")
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE oidc_web_codes SET sealed = ?, expires_ms = ? WHERE state_hash = ?`,
		r.GetSealedCode(), expires, r.GetStateHash())
	return err
}

func applyRecordLogout(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyCredentialSigner(ctx, a, net.id); err != nil {
		return err
	}
	r := &raftv1.RecordLogout{}
	if err := proto.Unmarshal(a.env.GetPayload(), r); err != nil {
		return reject("malformed RecordLogout")
	}
	now := r.GetTimeMs()
	if err := a.fresh(now); err != nil {
		return err
	}
	if r.GetJti() == "" || len(r.GetJti()) > 256 || len(r.GetUserIds()) > 100 {
		return reject("RecordLogout: the jti or the users")
	}
	var effect string
	if err := a.tx.QueryRowContext(ctx, `SELECT logout_effect FROM idps WHERE id = ? AND network_id = ?`, r.GetIdpId(), net.id).
		Scan(&effect); err != nil {
		return reject("RecordLogout: no IdP %q", r.GetIdpId())
	}
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM logout_tokens WHERE expires_ms < ?`, now); err != nil {
		return err
	}
	if ok, err := existsTx(ctx, a, `SELECT 1 FROM logout_tokens WHERE idp_id = ? AND jti = ?`, r.GetIdpId(), r.GetJti()); err != nil {
		return err
	} else if ok {
		return reject("RecordLogout: the logout token was used already")
	}
	// The jti is kept until its end, at most one day.
	exp := min(max(r.GetExpiresMs(), now), now+24*time.Hour.Milliseconds())
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO logout_tokens VALUES (?, ?, ?)`, r.GetIdpId(), r.GetJti(), exp); err != nil {
		return err
	}
	for _, u := range r.GetUserIds() {
		if ok, err := existsTx(ctx, a, `SELECT 1 FROM users WHERE id = ? AND idp_id = ?`, u, r.GetIdpId()); err != nil {
			return err
		} else if !ok {
			continue
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE users SET sessions_after_ms = ? WHERE id = ?`, now, u); err != nil {
			return err
		}
		if effect == "devices" {
			if err := lapseUser(ctx, a, u, "logout", now); err != nil {
				return err
			}
		}
	}
	return nil
}

func existsTx(ctx context.Context, a *apply, q string, args ...any) (bool, error) {
	var one int
	err := a.tx.QueryRowContext(ctx, q, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
