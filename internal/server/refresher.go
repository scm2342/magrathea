package server

// The refresher (release 0.21, plan 32 §2.5, §2.6): one credential node at a time (the refresher lease) refreshes the
// refresh token of each OIDC user in the interval of its IdP, reads the claims again, and writes the results: the
// account is confirmed, or the user lapses. It also checks the browser age and the authentication age.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/identity/rules"
	"golang.org/x/oauth2"
)

// The pace of the refresher.
const (
	refresherEvery      = time.Minute
	maxRefreshesPerStep = 100
	refresherLeaseRenew = 2 * time.Minute // renew the lease when less is left
	massRefusalWindow   = time.Hour
)

// refresherState is the memory of the refresher on this node: the last step, the first failure of each IdP (the
// grace of an IdP that does not answer, §2.5), and the refusals of the last hour (the brake).
type refresherState struct {
	mu       sync.Mutex
	interval time.Duration // only for the VM tests: the refresh interval and the pace instead of the settings
	last     time.Time
	failing  map[string]time.Time   // IdP ID: the first failure without an answer since the last answer
	refusals map[string][]time.Time // IdP ID: the refusals of the last hour
	faulty   map[string]string      // IdP ID: the error of the client registration (an alert)
	braked   map[string]bool        // IdP ID: the brake of mass refusals is on
}

// refreshOutcome is the result of one refresh.
type refreshOutcome int

const (
	refreshOK refreshOutcome = iota
	refreshRefused
	refreshUnreachable
	refreshFaulty
)

// classify sorts an error of the token endpoint (plan 32 §2.5).
func classify(err error) refreshOutcome {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		switch re.ErrorCode {
		case "invalid_grant":
			return refreshRefused
		case "invalid_client", "unauthorized_client", "invalid_scope", "invalid_request":
			return refreshFaulty
		}
		if re.Response != nil {
			switch c := re.Response.StatusCode; {
			case c == http.StatusUnauthorized || c == http.StatusForbidden:
				return refreshFaulty
			case c == http.StatusTooManyRequests || c >= 500:
				return refreshUnreachable
			}
		}
		return refreshFaulty
	}
	var ne net.Error
	if errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) {
		return refreshUnreachable
	}
	return refreshUnreachable
}

type dueProof struct {
	user, login, kind, idpID, client string
	token                            []byte
	accountAt, seenAt, authAt        int64
	lapse                            string
}

// SetRefreshInterval sets the refresh interval and the pace of the refresher, instead of the settings of the IdPs:
// only for the VM tests (MAGRATHEA_OIDC_REFRESH_INTERVAL).
func (s *Server) SetRefreshInterval(d time.Duration) {
	s.refresher.mu.Lock()
	s.refresher.interval = d
	s.refresher.mu.Unlock()
}

// RefreshStep is one step of the refresher (servernode calls it often; it acts once in refresherEvery). leader:
// this node is the Raft leader; a credential node that is not the leader takes the lease only when it is free for
// longer than a lease (the leader is not a credential node, or it does not refresh).
func (s *Server) RefreshStep(ctx context.Context, leader bool) error {
	if pub, priv := s.credentialKey(); pub == nil || priv == nil {
		return nil
	}
	now := s.cfg.Now()
	st := &s.refresher
	st.mu.Lock()
	every := refresherEvery
	if st.interval > 0 {
		every = min(every, st.interval)
	}
	if now.Sub(st.last) < every {
		st.mu.Unlock()
		return nil
	}
	st.last = now
	if st.failing == nil {
		st.failing, st.refusals, st.faulty, st.braked = map[string]time.Time{}, map[string][]time.Time{},
			map[string]string{}, map[string]bool{}
	}
	st.mu.Unlock()
	n, err := s.network(ctx)
	if err != nil {
		return err
	}
	var idps int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM idps WHERE network_id = ?`, n.id).Scan(&idps); err != nil || idps == 0 {
		return err
	}
	holder, until, err := fsm.RefresherHolder(ctx, s.cfg.State, n.id)
	if err != nil {
		return err
	}
	switch {
	case holder == s.cfg.NodeID && until-now.UnixMilli() > refresherLeaseRenew.Milliseconds():
	case holder == s.cfg.NodeID, holder == "" && leader, until < now.UnixMilli() && leader,
		until < now.Add(-fsm.RefresherLease).UnixMilli():
		entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_TAKE_REFRESHER_LEASE,
			&raftv1.TakeRefresherLease{TimeMs: now.UnixMilli(), UntilMs: now.Add(fsm.RefresherLease).UnixMilli()})
		if err != nil {
			return err
		}
		if err := s.apply(ctx, entry); err != nil {
			return err // without quorum: no refresh (§2.6)
		}
	default:
		return nil
	}
	results, err := s.refreshDue(ctx, n.id, now)
	if err != nil || len(results) == 0 {
		return err
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_REFRESH,
		&raftv1.RecordIdpRefresh{TimeMs: s.cfg.Now().UnixMilli(), Results: results})
	if err != nil {
		return err
	}
	// Plan 68 §4.1: a refresh evaluates the identity rules again; S-559: only for the users of the refresh.
	users := make([]string, 0, len(results))
	for _, r := range results {
		users = append(users, r.GetUserId())
	}
	slices.Sort(users)
	users = slices.Compact(users)
	before := s.limitsBefore(ctx, users)
	if err := s.apply(ctx, entry); err != nil {
		return err
	}
	s.limitsLonger(ctx, "idp:refresh", "idp", users, before)
	return nil
}

// refreshDue refreshes the users whose refresh is due, and checks the ages; it returns the results.
func (s *Server) refreshDue(ctx context.Context, networkID string, now time.Time) ([]*raftv1.IdpRefreshResult, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT u.id, u.login, u.kind, p.idp_id, p.client_kind, p.refresh_token,
			p.account_at_ms, p.seen_at_ms, p.auth_at_ms, coalesce(p.lapse_reason, '')
		FROM idp_proofs p JOIN users u ON u.id = p.user_id
		WHERE u.network_id = ? AND u.state = 'active' AND u.deleted_ms IS NULL AND u.idp_id = p.idp_id
			AND (p.lapse_reason IS NULL OR p.lapse_reason = 'unreachable')
		ORDER BY p.account_at_ms, u.id`, networkID)
	if err != nil {
		return nil, err
	}
	var due []dueProof
	for rows.Next() {
		var d dueProof
		if err := rows.Scan(&d.user, &d.login, &d.kind, &d.idpID, &d.client, &d.token, &d.accountAt, &d.seenAt, &d.authAt,
			&d.lapse); err != nil {
			rows.Close()
			return nil, err
		}
		due = append(due, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	idps := map[string]*idpRow{}
	settings := map[string]*raftv1.IdpSettings{}
	var out []*raftv1.IdpRefreshResult
	refreshed := 0
	nowMs := now.UnixMilli()
	for _, d := range due {
		idp, ok := idps[d.idpID]
		if !ok {
			if idp, err = s.loadIdp(ctx, "id", d.idpID); err != nil {
				return nil, err
			}
			idps[d.idpID] = idp
			if settings[d.idpID], err = fsm.LoadIdpSettings(ctx, s.cfg.State, d.idpID); err != nil {
				return nil, err
			}
		}
		set := settings[d.idpID]
		if idp == nil {
			continue
		}
		res := &raftv1.IdpRefreshResult{UserId: d.user, IdpId: d.idpID}
		// The browser check and the authentication age (plan 32 §2.3, signals 3 and 4): a lapse max-age.
		if d.lapse == "" && ((set.GetBrowserMaxAgeMs() > 0 && d.seenAt+set.GetBrowserMaxAgeMs() < nowMs) ||
			(set.GetAuthMaxAgeMs() > 0 && d.authAt+set.GetAuthMaxAgeMs() < nowMs)) {
			res.Lapse = "max-age"
			out = append(out, res)
			continue
		}
		interval := set.GetRefreshIntervalMs()
		s.refresher.mu.Lock()
		if s.refresher.interval > 0 {
			interval = s.refresher.interval.Milliseconds()
		}
		s.refresher.mu.Unlock()
		if len(d.token) == 0 || idp.coupling == "login-only" || nowMs-d.accountAt < interval ||
			refreshed >= maxRefreshesPerStep {
			continue
		}
		refreshed++
		outcome, token, claims, err := s.refreshOne(ctx, idp, d)
		switch outcome {
		case refreshOK:
			s.refresher.mu.Lock()
			delete(s.refresher.failing, d.idpID)
			delete(s.refresher.faulty, d.idpID)
			s.refresher.mu.Unlock()
			res.Confirmed, res.SealedRefreshToken = true, token
			res.Resume = d.lapse == "unreachable" && set.GetUnreachableResume() == "auto"
			if claims != nil { // the claims of the new ID token: the rules again (§2.7)
				id := &oidcIdentity{idp: idp, claims: claims}
				if r, err := s.evaluateRules(ctx, id, rules.User{Login: d.login, Kind: d.kind}); err == nil && r != nil && r.Denied {
					res = &raftv1.IdpRefreshResult{UserId: d.user, IdpId: d.idpID, Lapse: "rules"}
				} else if err == nil {
					res.Rules = id.rules // the groups of the new claims (§2.7)
				}
			}
			out = append(out, res)
		case refreshRefused:
			if s.braked(ctx, d.idpID, idp.name, set, now) {
				continue
			}
			s.log.Info("the IdP refused the refresh token", "user", d.user, "idp", idp.name)
			res.Lapse = "refused"
			out = append(out, res)
		case refreshFaulty:
			s.refresher.mu.Lock()
			if _, ok := s.refresher.faulty[d.idpID]; !ok {
				s.log.Warn("alert: the client registration of the IdP is faulty", "idp", idp.name, "error", err)
				s.metrics.alerts.WithLabelValues("idp_faulty").Inc()
				s.audit(ctx, "idp:"+idp.name, auditIdpFaulty, d.idpID, map[string]any{"error": errText(err)})
			}
			s.refresher.faulty[d.idpID] = errText(err)
			s.refresher.mu.Unlock()
			fallthrough // the same grace as an IdP that does not answer (§2.5)
		case refreshUnreachable:
			s.refresher.mu.Lock()
			first, ok := s.refresher.failing[d.idpID]
			if !ok {
				first = now
				s.refresher.failing[d.idpID] = now
				s.log.Warn("the IdP does not answer the refresh", "idp", idp.name, "error", err)
			}
			s.refresher.mu.Unlock()
			s.metrics.alerts.WithLabelValues("idp_unreachable").Inc()
			if g := set.GetUnreachableGraceMs(); g > 0 && d.lapse == "" && now.Sub(first).Milliseconds() >= g {
				res.Lapse = "unreachable"
				out = append(out, res)
			}
		}
	}
	return out, nil
}

// braked counts a refusal and reports whether the brake of mass refusals holds the lapses of the IdP (plan 32 §2.5).
func (s *Server) braked(ctx context.Context, idpID, name string, set *raftv1.IdpSettings, now time.Time) bool {
	var users int
	_ = s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM idp_proofs WHERE idp_id = ?`, idpID).Scan(&users)
	st := &s.refresher
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.braked[idpID] {
		return true
	}
	var recent []time.Time
	for _, t := range st.refusals[idpID] {
		if now.Sub(t) < massRefusalWindow {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	st.refusals[idpID] = recent
	limit := max(int(set.GetMassRefusalMin()), users*int(set.GetMassRefusalPercent())/100)
	if len(recent) > limit {
		st.braked[idpID] = true
		s.log.Warn("alert: many refusals of the IdP in an hour: the lapses stop (the cause is probably the IdP); "+
			"restart the node after a check", "idp", name, "refusals", len(recent))
		s.metrics.alerts.WithLabelValues("idp_mass_refusal").Inc()
		return true
	}
	return false
}

// refreshOne refreshes the token of one user: the new token sealed (nil: the IdP gave none), the claims of a new ID
// token (nil: none).
func (s *Server) refreshOne(ctx context.Context, idp *idpRow, d dueProof) (refreshOutcome, []byte, map[string]any, error) {
	sec, err := credential.Open(s.credentialPub(), s.credentialPriv(), d.token, d.user, credential.IdpRefreshID)
	if err != nil || sec.GetIdpRefreshToken() == "" {
		return refreshRefused, nil, nil, errors.New("the refresh token can not be read")
	}
	c, ok := idp.clients[d.client]
	if !ok {
		return refreshFaulty, nil, nil, errors.New("the client of the token is gone")
	}
	p, err := s.oidcProvider(ctx, idp)
	if err != nil {
		return refreshUnreachable, nil, nil, err
	}
	cfg, err := s.oauthConfig(idp, c, p, "")
	if err != nil {
		return refreshFaulty, nil, nil, err
	}
	octx := s.oidcContext(ctx)
	tok, err := cfg.TokenSource(octx, &oauth2.Token{RefreshToken: sec.GetIdpRefreshToken()}).Token()
	if err != nil {
		return classify(err), nil, nil, err
	}
	var claims map[string]any
	if raw, _ := tok.Extra("id_token").(string); raw != "" {
		idt, err := p.Verifier(&oidc.Config{ClientID: c.clientID, Now: s.cfg.Now}).Verify(octx, raw)
		if err != nil {
			return refreshFaulty, nil, nil, err
		}
		if err := idt.Claims(&claims); err != nil {
			return refreshFaulty, nil, nil, err
		}
		if k, _ := claims[idp.keyClaim].(string); k != "" {
			var key string
			_ = s.cfg.State.QueryRowContext(ctx, `SELECT idp_key FROM users WHERE id = ?`, d.user).Scan(&key)
			if k != key {
				return refreshRefused, nil, nil, errors.New("the ID token is for another account")
			}
		}
	}
	var sealed []byte
	if tok.RefreshToken != "" && tok.RefreshToken != sec.GetIdpRefreshToken() {
		if sealed, err = credential.Seal(s.credentialPub(), &raftv1.CredentialSecret{Version: 1, UserId: d.user,
			CredentialId: credential.IdpRefreshID, Secret: &raftv1.CredentialSecret_IdpRefreshToken{IdpRefreshToken: tok.RefreshToken}}); err != nil {
			return refreshFaulty, nil, nil, err
		}
	}
	return refreshOK, sealed, claims, nil
}
