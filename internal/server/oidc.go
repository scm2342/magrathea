package server

// The login with OIDC (release 0.21, plan 32 §3 and §11.1). Only a credential node talks to the IdP (question
// 211): it has the credential key, which opens the secrets of the clients. The node makes state, nonce and the PKCE
// verifier, seals them to the credential key in a challenge that it signs, and checks the ID token. The state
// machine never verifies an ID token.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"connectrpc.com/connect"
	"github.com/coreos/go-oidc/v3/oidc"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/identity"
	"github.com/scm2342/magrathea/internal/identity/rules"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/textsafe"
	"golang.org/x/oauth2"
	"google.golang.org/protobuf/proto"
)

// The times of an OIDC login.
const (
	OidcChallengeLifetime = 10 * time.Minute
	oidcProviderMaxAge    = time.Hour       // the discovery document and the keys in memory (plan 32 §11.1)
	oidcAuthTimeSkew      = 5 * time.Second // auth_time of a step-up: at most this much before the begin
	oidcHTTPTimeout       = 15 * time.Second
	maxOidcAnswer         = 64 << 10
)

// OidcCallbackPath is the path of the loopback redirect of a frontend (plan 32 §3).
const OidcCallbackPath = "/oidc/callback"

// OidcScopes are the scopes of a login.
var OidcScopes = []string{oidc.ScopeOpenID, "profile", "email"}

type idpRow struct {
	id, name, issuer, keyClaim, loginClaim, coupling string
	insecure                                         bool
	clients                                          map[string]idpClientRow
}

type idpClientRow struct {
	kind, clientID, auth string
	secret               []byte
}

// loadIdp returns the IdP with the name or the ID (by), or nil.
func (s *Server) loadIdp(ctx context.Context, by, value string) (*idpRow, error) {
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	col := "name"
	if by == "id" {
		col = "id"
	}
	r := &idpRow{clients: map[string]idpClientRow{}}
	err = s.cfg.State.QueryRowContext(ctx, `SELECT id, name, issuer, key_claim, login_claim, coupling, insecure_http
		FROM idps WHERE network_id = ? AND `+col+` = ?`, n.id, value).Scan(&r.id, &r.name, &r.issuer, &r.keyClaim,
		&r.loginClaim, &r.coupling, &r.insecure)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT kind, client_id, auth, secret FROM idp_clients WHERE idp_id = ?`, r.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c idpClientRow
		if err := rows.Scan(&c.kind, &c.clientID, &c.auth, &c.secret); err != nil {
			return nil, err
		}
		r.clients[c.kind] = c
	}
	return r, rows.Err()
}

// client returns the client of the flow: browser for the loopback redirect; device for the device grant, else
// browser (one public client can have both flows, as at Keycloak).
func (r *idpRow) client(flow string) (idpClientRow, bool) {
	if flow == "web" { // the HTTPS redirect URI of the edge (plan 32 §12.3): only the client web
		c, ok := r.clients["web"]
		return c, ok
	}
	if flow == "device" {
		if c, ok := r.clients["device"]; ok {
			return c, true
		}
	}
	c, ok := r.clients["browser"]
	return c, ok
}

// oidcProviders keeps the discovery document and the keys of each issuer in memory, for at most an hour. The
// remote key set fetches the keys again at an unknown kid.
type oidcProviders struct {
	mu sync.Mutex
	m  map[string]oidcProvider
}

type oidcProvider struct {
	p       *oidc.Provider
	fetched time.Time
}

// oidcHTTP is the HTTP client to the IdPs: no redirects (a token endpoint does not redirect). With
// Config.OidcPublicOnly, it connects only to public addresses, without a proxy (S-20).
func (s *Server) oidcHTTP() *http.Client {
	c := &http.Client{Timeout: oidcHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if s.cfg.OidcPublicOnly {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		t.DialContext = (&net.Dialer{Timeout: oidcHTTPTimeout, Control: publicOnly}).DialContext
		c.Transport = t
	}
	return c
}

// publicOnly refuses a connection to an address that is not public (the Control of a net.Dialer; S-20).
func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	if !PublicAddr(a) {
		return fmt.Errorf("the address %s of the IdP is not public (-oidc-public-only)", a)
	}
	return nil
}

// sharedSpace is the shared address space of carrier-grade NAT (RFC 6598).
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// PublicAddr reports whether a is a public unicast address: not the loopback, a private, link-local, shared,
// multicast or unspecified address.
func PublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !sharedSpace.Contains(a) &&
		!(a.Is4() && a.As4()[0] == 0)
}

// oidcContext is ctx with the HTTP client to the IdPs, for go-oidc and oauth2.
func (s *Server) oidcContext(ctx context.Context) context.Context {
	h := s.oidcHTTP()
	return context.WithValue(oidc.ClientContext(ctx, h), oauth2.HTTPClient, h)
}

// oidcProvider returns the discovery document and the keys of the IdP. Each endpoint of the document must be HTTPS
// (plain HTTP only when the IdP has insecure_http; S-20).
func (s *Server) oidcProvider(ctx context.Context, idp *idpRow) (*oidc.Provider, error) {
	issuer := idp.issuer
	now := s.cfg.Now()
	s.oidcCache.mu.Lock()
	if p, ok := s.oidcCache.m[issuer]; ok && now.Sub(p.fetched) < oidcProviderMaxAge {
		s.oidcCache.mu.Unlock()
		return p.p, nil
	}
	s.oidcCache.mu.Unlock()
	p, err := oidc.NewProvider(s.oidcContext(ctx), issuer)
	if err == nil {
		err = checkEndpoints(p, idp.insecure)
	}
	if err != nil {
		s.log.Warn("the discovery of the IdP failed", "issuer", issuer, "error", err)
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("the IdP %s is not available: %w", issuer, err))
	}
	s.oidcCache.mu.Lock()
	if s.oidcCache.m == nil {
		s.oidcCache.m = map[string]oidcProvider{}
	}
	s.oidcCache.m[issuer] = oidcProvider{p: p, fetched: now}
	s.oidcCache.mu.Unlock()
	return p, nil
}

// checkEndpoints checks the URLs of the discovery document (jwks_uri and each *_endpoint): an absolute URL with a
// host, HTTPS (or HTTP when insecure).
func checkEndpoints(p *oidc.Provider, insecure bool) error {
	var doc map[string]any
	if err := p.Claims(&doc); err != nil {
		return err
	}
	for k, v := range doc {
		if k != "jwks_uri" && !strings.HasSuffix(k, "_endpoint") {
			continue
		}
		raw, ok := v.(string)
		if !ok {
			return fmt.Errorf("the discovery document: %s is not a URL", k)
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || u.User != nil || !(u.Scheme == "https" || insecure && u.Scheme == "http") {
			return fmt.Errorf("the discovery document: %s %q is not an HTTPS URL", k, raw)
		}
	}
	return nil
}

// oauthConfig is the OAuth 2.0 configuration of the client; it opens the secret with the credential key.
func (s *Server) oauthConfig(idp *idpRow, c idpClientRow, p *oidc.Provider, redirect string) (*oauth2.Config, error) {
	ep := p.Endpoint()
	scopes := OidcScopes
	if idp.coupling == "account" { // an offline token: a logout at the IdP does not end it (plan 32 §2.3)
		scopes = append(slices.Clone(OidcScopes), oidc.ScopeOfflineAccess)
	}
	cfg := &oauth2.Config{ClientID: c.clientID, Endpoint: ep, RedirectURL: redirect, Scopes: scopes}
	cfg.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	if c.auth == "secret" {
		sec, err := credential.Open(s.credentialPub(), s.credentialPriv(), c.secret, credential.IdpSecretUser(idp.id), c.kind)
		if err != nil || sec.GetIdpClientSecret() == "" {
			s.log.Error("the secret of the OIDC client can not be read", "idp", idp.name, "client", c.kind)
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("the secret of the client %s of the "+
				"IdP %s is not sealed to the credential key of this network", c.kind, idp.name))
		}
		cfg.ClientSecret = sec.GetIdpClientSecret()
		cfg.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	}
	return cfg, nil
}

func randomText() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// BeginOidcLogin begins a login (or a step-up) with an IdP (plan 32 §11.1).
func (a *authService) BeginOidcLogin(ctx context.Context, req *connect.Request[apiv1.BeginOidcLoginRequest]) (*connect.Response[apiv1.BeginOidcLoginResponse], error) {
	if err := a.credentialNode(); err != nil {
		return nil, err
	}
	d := deviceFrom(ctx)
	if d.state != "active" && d.state != "lapsed" { // a lapsed device resumes with the login (plan 32 §2.4)
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("login only from an active device"))
	}
	m := req.Msg
	ch := &signv1.OidcChallenge{DeviceId: d.id, OsUser: d.osUser}
	if m.GetStepUp() {
		sess, err := requireSession(ctx, false, a.s.cfg.Now())
		if err != nil {
			return nil, err
		}
		if h := m.GetChangeSetHash(); len(h) != 0 && len(h) != 32 {
			return nil, invalid("change_set_hash: 32 bytes")
		}
		ch.SessionId, ch.ChangeSetHash = sess.GetSessionId(), m.GetChangeSetHash()
	} else {
		// Plan 68 §4.3 (questions 594 and 600): a login with a short limit of the device asks for a fresh
		// authentication.
		idle, err := statemodel.DeviceIdle(ctx, a.s.cfg.State, d.id)
		if err != nil {
			return nil, err
		}
		var limit time.Duration
		if idle.Short() && idle.Session {
			limit = idle.Confirm
		}
		freshParameters(ch, m.GetFlow(), limit, m.GetPromptLogin())
	}
	resp, err := a.s.beginOidc(ctx, ch, m.GetIdp(), m.GetFlow(), m.GetPort(), m.GetStepUp())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// beginOidc fills the challenge ch (with its binding: the device, or the body of an enrollment) for the IdP and the
// flow, and returns the authorization URL or the user code of the device grant, with the signed challenge.
func (s *Server) beginOidc(ctx context.Context, ch *signv1.OidcChallenge, idpName, flow string, port uint32, stepUp bool) (*apiv1.BeginOidcLoginResponse, error) {
	now := s.cfg.Now()
	ch.Version, ch.Flow, ch.IssuerNodeId = 1, flow, s.cfg.NodeID
	ch.BegunMs, ch.ExpiresMs = now.UnixMilli(), now.Add(OidcChallengeLifetime).UnixMilli()
	switch flow {
	case "loopback":
		if port == 0 || port > 65535 {
			return nil, invalid("loopback: the port of the frontend (1 to 65535)")
		}
		ch.RedirectUri = fmt.Sprintf("http://127.0.0.1:%d%s", port, OidcCallbackPath)
	case "device":
	case "web": // the redirect URI of the edge (plan 32 §12.3)
		var public string
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT public_url FROM edge_attachments ORDER BY public_url LIMIT 1`).
			Scan(&public); err != nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the flow web needs an edge "+
				"(magrathea admin edge attach)"))
		}
		ch.RedirectUri = public + "/oidc/callback"
	default:
		return nil, invalid("flow: loopback, device or web")
	}
	idp, err := s.loadIdp(ctx, "name", idpName)
	if err != nil {
		return nil, err
	}
	if idp == nil {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("the network has no IdP %q", idpName))
	}
	c, ok := idp.client(flow)
	if !ok {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("the IdP %s has no client for the flow %s "+
			"(magrathea admin idp put)", idp.name, flow))
	}
	ch.IdpId = idp.id
	p, err := s.oidcProvider(ctx, idp)
	if err != nil {
		return nil, err
	}
	cfg, err := s.oauthConfig(idp, c, p, ch.GetRedirectUri())
	if err != nil {
		return nil, err
	}
	sec := &signv1.OidcSecret{CodeVerifier: oauth2.GenerateVerifier()}
	if sec.State, err = randomText(); err != nil {
		return nil, err
	}
	if sec.Nonce, err = randomText(); err != nil {
		return nil, err
	}
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(sec.GetCodeVerifier())}
	switch {
	case stepUp: // the IdP asks for the credentials again (plan 32 §11.1)
		opts = append(opts, oauth2.SetAuthURLParam("max_age", "0"), oauth2.SetAuthURLParam("prompt", "login"))
	default: // plan 68 §4.3: a fresh authentication for a short limit (freshParameters)
		if ms := ch.GetMaxAgeMs(); ms > 0 {
			opts = append(opts, oauth2.SetAuthURLParam("max_age", strconv.FormatInt(ms/1000, 10)))
		}
		if ch.GetPromptLogin() {
			opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
		}
	}
	resp := &apiv1.BeginOidcLoginResponse{}
	if flow == "loopback" || flow == "web" {
		resp.AuthorizationUrl = cfg.AuthCodeURL(sec.GetState(), append(opts, oidc.Nonce(sec.GetNonce()))...)
		if flow == "web" {
			resp.IntervalMs = 2000 // the frontend polls until the edge brought the code (plan 32 §12.3)
		}
	} else {
		if cfg.Endpoint.DeviceAuthURL == "" {
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("the IdP %s has no device grant", idp.name))
		}
		// PKCE also in the device request (spike S7-3: Keycloak needs it when the client enforces PKCE).
		da, err := cfg.DeviceAuth(s.oidcContext(ctx), opts...)
		if err != nil {
			s.log.Info("the device authorization of the IdP failed", "idp", idp.name, "error", err)
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("the IdP %s refused the device grant: %w", idp.name, err))
		}
		sec.DeviceCode = da.DeviceCode
		resp.UserCode, resp.VerificationUri, resp.VerificationUriComplete = da.UserCode, da.VerificationURI, da.VerificationURIComplete
		resp.IntervalMs = da.Interval * 1000
		if da.Interval <= 0 {
			resp.IntervalMs = 5000 // RFC 8628 3.2
		}
		if !da.Expiry.IsZero() && da.Expiry.UnixMilli() < ch.ExpiresMs {
			ch.ExpiresMs = da.Expiry.UnixMilli()
		}
	}
	raw, err := proto.Marshal(sec)
	if err != nil {
		return nil, err
	}
	if ch.Sealed, err = credential.SealBytes(s.credentialPub(), raw); err != nil {
		return nil, err
	}
	if flow == "web" {
		if err := s.beginWeb(ctx, ch.GetIdpId(), sec.GetState()); err != nil {
			return nil, err
		}
	}
	signed, err := sign.SignMessage(sign.PurposeOidc, ch, s.signer)
	if err != nil {
		return nil, err
	}
	resp.Challenge, resp.ExpiresMs = signed, ch.GetExpiresMs()
	return resp, nil
}

// freshParameters sets the parameters of a fresh authentication in the challenge of a login or an enrollment (plan
// 68 §4.3, questions 594 and 600): with a short confirmation limit, max_age = 1/2 of the limit (the network access
// starts at auth_time, so it is at least 1/2 of the limit), and prompt=login for the flows web and device (a link or
// a user code that a thief sends to the owner then needs the credentials of the owner, SEC-04). prompt: the frontend
// asks for prompt=login (USE-11).
func freshParameters(ch *signv1.OidcChallenge, flow string, limit time.Duration, prompt bool) {
	if limit > 0 {
		ch.MaxAgeMs = (limit / 2).Milliseconds()
		prompt = prompt || flow != "loopback"
	}
	ch.PromptLogin = prompt
}

// freshAuth reports whether the auth_time of the ID token satisfies the parameters of the challenge (plan 68 §4.3): a
// challenge without parameters, or an ID token without auth_time, is not a fresh authentication.
func freshAuth(ch *signv1.OidcChallenge, claims map[string]any) bool {
	at := authTimeMs(claims)
	if at == 0 || (ch.GetMaxAgeMs() == 0 && !ch.GetPromptLogin()) {
		return false
	}
	least := ch.GetBegunMs() - oidcAuthTimeSkew.Milliseconds()
	if !ch.GetPromptLogin() {
		least -= ch.GetMaxAgeMs()
	}
	return at >= least
}

// checkIdentityRules type-checks the CEL expressions of each SetIdentityRules (plan 32 §7.3): before the change
// set, because the state machine does not run CEL.
func checkIdentityRules(ops []*raftv1.Operation) error {
	for _, op := range ops {
		o := op.GetSetIdentityRules()
		if o == nil {
			continue
		}
		r, err := identity.Parse(o.GetText())
		if err == nil {
			_, err = rules.Compile(r)
		}
		if err != nil {
			return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("identity rules: %w", err))
		}
	}
	return nil
}

// identityRules returns the compiled identity rules of the network (nil: none). The node keeps the last compiled
// text in memory.
func (s *Server) identityRules(ctx context.Context) (*rules.Compiled, *identity.Rules, error) {
	n, err := s.network(ctx)
	if err != nil {
		return nil, nil, err
	}
	text, err := fsm.IdentityRules(ctx, s.cfg.State, n.id)
	if err != nil || text == "" {
		return nil, nil, err
	}
	s.rulesMu.Lock()
	defer s.rulesMu.Unlock()
	if s.rulesText == text && s.rulesCompiled != nil {
		return s.rulesCompiled, s.rulesParsed, nil
	}
	r, err := identity.Parse(text)
	if err != nil {
		return nil, nil, err
	}
	c, err := rules.Compile(r)
	if err != nil {
		return nil, nil, err
	}
	s.rulesText, s.rulesCompiled, s.rulesParsed = text, c, r
	return c, r, nil
}

// openOidcChallenge checks a challenge: signed by an active node, not expired; it returns the challenge and its
// secret part. The caller checks the binding (the device, or the body of an enrollment).
func (s *Server) openOidcChallenge(ctx context.Context, signed *signv1.Signed) (*signv1.OidcChallenge, *signv1.OidcSecret, error) {
	bad := connect.NewError(connect.CodeUnauthenticated, errors.New("the OIDC login is not valid (start again)"))
	ch := &signv1.OidcChallenge{}
	if err := proto.Unmarshal(signed.GetBody(), ch); err != nil {
		return nil, nil, bad
	}
	var key []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT api_pubkey FROM nodes WHERE id = ? AND state = 'active'`,
		ch.GetIssuerNodeId()).Scan(&key); err != nil {
		return nil, nil, bad
	}
	if err := sign.VerifyAll(sign.PurposeOidc, signed, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}); err != nil {
		return nil, nil, bad
	}
	if ch.GetVersion() != 1 || ch.GetExpiresMs() <= s.cfg.Now().UnixMilli() {
		return nil, nil, bad
	}
	raw, err := credential.OpenBytes(s.credentialPub(), s.credentialPriv(), ch.GetSealed())
	sec := &signv1.OidcSecret{}
	if err != nil || proto.Unmarshal(raw, sec) != nil || sec.GetState() == "" {
		return nil, nil, bad
	}
	return ch, sec, nil
}

// oidcAnswer is the parameters of the redirect (loopback); empty for a poll of the device grant.
type oidcAnswer struct{ state, code, err string }

// oidcIdentity is the checked ID token of a login or an enrollment.
type oidcIdentity struct {
	idp     *idpRow
	claims  map[string]any
	key     string             // the value of the key claim
	refresh string             // the refresh token (empty: none, or the coupling login-only)
	client  string             // the kind of the client of the flow
	rules   *raftv1.RuleGroups // the result of the grant rules (evaluateRules; nil: not evaluated)
}

// ruleGroupsOf is the result of the grant rules for the state (plan 32 §11.6); no rules: no groups.
func ruleGroupsOf(res *rules.Result) *raftv1.RuleGroups {
	if res == nil {
		return &raftv1.RuleGroups{}
	}
	return &raftv1.RuleGroups{Groups: res.Groups, Approve: res.Approve, IdpValues: res.IdpGroups}
}

// idpProof is the IdP proof of the login for the user (plan 32 §2.2): the refresh token sealed to the credential key.
func (s *Server) idpProof(id *oidcIdentity, userID string) (*raftv1.RecordIdpLogin, error) {
	r := &raftv1.RecordIdpLogin{UserId: userID, IdpId: id.idp.id, ClientKind: id.client, TimeMs: s.cfg.Now().UnixMilli(),
		Rules: id.rules}
	if at, ok := id.claims["auth_time"].(float64); ok && at > 0 {
		r.AuthAtMs = int64(at) * 1000
	}
	if sub, ok := id.claims["sub"].(string); ok && len(sub) <= 256 {
		r.Subject = sub // S-05: back-channel logout
	}
	if id.refresh != "" && id.idp.coupling != "login-only" {
		sealed, err := credential.Seal(s.credentialPub(), &raftv1.CredentialSecret{Version: 1, UserId: userID,
			CredentialId: credential.IdpRefreshID, Secret: &raftv1.CredentialSecret_IdpRefreshToken{IdpRefreshToken: id.refresh}})
		if err != nil {
			return nil, err
		}
		r.SealedRefreshToken = sealed
	}
	return r, nil
}

// recordLogin writes the IdP proof of a login (a login works also without quorum: then the proof is not renewed).
func (s *Server) recordLogin(ctx context.Context, id *oidcIdentity, userID string) error {
	r, err := s.idpProof(id, userID)
	if err == nil {
		var entry []byte
		if entry, err = nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN, r); err == nil {
			before := s.limitsBefore(ctx, []string{userID}) // plan 68 §4.1: the memberships of the identity rules
			if err = s.apply(ctx, entry); err == nil {
				s.limitsLonger(ctx, "idp:"+id.idp.name, "idp", []string{userID}, before)
			}
		}
	}
	if err != nil {
		s.log.Warn("the IdP proof of the login is not recorded", "user", userID, "idp", id.idp.name, "error", err)
	}
	return err
}

// completeOidc exchanges the code (or polls the device grant), and checks the ID token: the signature, iss, aud,
// azp, exp, the nonce, the key claim. fail makes the error of a refusal (with the audit event of the caller).
// pending: the device grant waits for the user.
func (s *Server) completeOidc(ctx context.Context, ch *signv1.OidcChallenge, sec *signv1.OidcSecret, ans oidcAnswer,
	fail func(idp, why string) error) (id *oidcIdentity, pending bool, err error) {
	idp, err := s.loadIdp(ctx, "id", ch.GetIdpId())
	if err != nil {
		return nil, false, err
	}
	if idp == nil {
		return nil, false, connect.NewError(connect.CodeNotFound, errors.New("the IdP of the login was removed"))
	}
	refuse := func(why string) (*oidcIdentity, bool, error) { return nil, false, fail(idp.name, why) }
	c, ok := idp.client(ch.GetFlow())
	if !ok {
		return nil, false, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("the IdP %s has no client for "+
			"the flow %s", idp.name, ch.GetFlow()))
	}
	p, err := s.oidcProvider(ctx, idp)
	if err != nil {
		return nil, false, err
	}
	cfg, err := s.oauthConfig(idp, c, p, ch.GetRedirectUri())
	if err != nil {
		return nil, false, err
	}
	var tok *oauth2.Token
	octx := s.oidcContext(ctx)
	now := s.cfg.Now()
	switch ch.GetFlow() {
	case "loopback":
		if ans.err != "" {
			return refuse("the IdP answered " + textsafe.Clean(truncate(ans.err, 100)))
		}
		if subtle.ConstantTimeCompare([]byte(ans.state), []byte(sec.GetState())) != 1 || ans.code == "" {
			return refuse("the state of the redirect is not the state of the login")
		}
		if !s.oidcUsed.use(sec.GetState(), ch.GetExpiresMs(), now.UnixMilli()) {
			return refuse("the login was completed already")
		}
		if tok, err = cfg.Exchange(octx, ans.code, oauth2.VerifierOption(sec.GetCodeVerifier())); err != nil {
			return refuse("the code exchange: " + oauthError(err))
		}
	case "web":
		h := sha256.Sum256([]byte(sec.GetState()))
		var sealed []byte
		err := s.cfg.State.QueryRowContext(ctx, `SELECT sealed FROM oidc_web_codes WHERE state_hash = ? AND expires_ms > ?
			AND length(sealed) > 0`, h[:], now.UnixMilli()).Scan(&sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, true, nil // the browser is not back yet
		}
		if err != nil {
			return nil, false, err
		}
		code, err := credential.OpenBytes(s.credentialPub(), s.credentialPriv(), sealed)
		if err != nil {
			return refuse("the code of the edge can not be read")
		}
		if !s.oidcUsed.use(sec.GetState(), ch.GetExpiresMs(), now.UnixMilli()) {
			return refuse("the login was completed already")
		}
		if tok, err = cfg.Exchange(octx, string(code), oauth2.VerifierOption(sec.GetCodeVerifier())); err != nil {
			return refuse("the code exchange: " + oauthError(err))
		}
	case "device":
		var wait bool
		tok, wait, err = pollDevice(octx, s.oidcHTTP(), cfg, sec.GetDeviceCode(), sec.GetCodeVerifier())
		if wait {
			return nil, true, nil
		}
		if err != nil {
			return refuse("the device grant: " + err.Error())
		}
		if !s.oidcUsed.use(sec.GetState(), ch.GetExpiresMs(), now.UnixMilli()) {
			return refuse("the login was completed already")
		}
	default:
		return refuse("flow")
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return refuse("the IdP gave no ID token")
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: c.clientID, Now: s.cfg.Now}).Verify(octx, rawID)
	if err != nil {
		return refuse("the ID token: " + err.Error())
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return refuse("the claims of the ID token")
	}
	if ch.GetFlow() != "device" && subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(sec.GetNonce())) != 1 {
		return refuse("the nonce of the ID token")
	}
	if azp, _ := claims["azp"].(string); (azp != "" && azp != c.clientID) || (azp == "" && len(idt.Audience) > 1) {
		return refuse("the authorized party (azp) of the ID token is not the client")
	}
	key, _ := claims[idp.keyClaim].(string)
	if key == "" || len(key) > 256 {
		return refuse("the ID token has no claim " + idp.keyClaim + " (a string of at most 256 bytes)")
	}
	return &oidcIdentity{idp: idp, claims: claims, key: key, refresh: tok.RefreshToken, client: c.kind}, false, nil
}

// evaluateRules evaluates the identity rules for the account (nil: the network has no rules).
func (s *Server) evaluateRules(ctx context.Context, id *oidcIdentity, u rules.User) (*rules.Result, error) {
	c, r, err := s.identityRules(ctx)
	if err != nil {
		s.log.Error("the identity rules can not be compiled", "error", err)
		return nil, errors.New("the identity rules of the network can not be checked on this node")
	}
	if c == nil {
		id.rules = ruleGroupsOf(nil)
		return nil, nil
	}
	kept, warn := rules.Keep(r, id.idp.name, id.claims)
	maxGroups := 0
	if set, err := fsm.LoadIdpSettings(ctx, s.cfg.State, id.idp.id); err == nil {
		maxGroups = int(set.GetMaxIdpGroups())
	}
	res := c.Evaluate(id.idp.name, kept, u, maxGroups)
	id.rules = ruleGroupsOf(&res)
	for _, w := range append(warn, res.Errors...) {
		s.log.Warn("identity rules", "idp", id.idp.name, "login", u.Login, "warning", w)
		s.metrics.alerts.WithLabelValues("identity_rules").Inc()
	}
	return &res, nil
}

// CompleteOidcLogin checks the answer of the IdP and returns the session (plan 32 §11.1).
func (a *authService) CompleteOidcLogin(ctx context.Context, req *connect.Request[apiv1.CompleteOidcLoginRequest]) (*connect.Response[apiv1.CompleteOidcLoginResponse], error) {
	if err := a.credentialNode(); err != nil {
		return nil, err
	}
	d := deviceFrom(ctx)
	if d.state != "active" && d.state != "lapsed" { // a lapsed device resumes with the login (plan 32 §2.4)
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("login only from an active device"))
	}
	ch, sec, err := a.s.openOidcChallenge(ctx, req.Msg.GetChallenge())
	if err != nil {
		return nil, err
	}
	if ch.GetDeviceId() != d.id || ch.GetOsUser() != d.osUser || len(ch.GetEnrollBodyHash()) != 0 {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("the OIDC login is not valid (start again)"))
	}
	actor := ""
	fail := func(idp, why string) error {
		if actor == "" {
			actor = "idp:" + idp
		}
		a.s.log.Info("OIDC login failed", "idp", idp, "device", d.id, "reason", why)
		a.s.audit(ctx, actor, auditLoginFailed, d.id, map[string]any{"source": req.Peer().Addr, "idp": idp, "error": why})
		a.s.metrics.logins.WithLabelValues(connect.CodeUnauthenticated.String()).Inc()
		return connect.NewError(connect.CodeUnauthenticated, errors.New("OIDC login failed: "+why))
	}
	id, pending, err := a.s.completeOidc(ctx, ch, sec, oidcAnswer{state: req.Msg.GetState(), code: req.Msg.GetCode(),
		err: req.Msg.GetError()}, fail)
	if pending {
		return connect.NewResponse(&apiv1.CompleteOidcLoginResponse{Pending: true}), nil
	}
	if err != nil {
		return nil, err
	}
	idp := id.idp
	n, err := a.s.network(ctx)
	if err != nil {
		return nil, err
	}
	var userID, login, kind, userState string
	err = a.s.cfg.State.QueryRowContext(ctx, `SELECT id, login, kind, state FROM users WHERE network_id = ? AND idp_id = ?
		AND idp_key = ? AND state IN ('active', 'invited') AND deleted_ms IS NULL`, n.id, idp.id, id.key).Scan(&userID, &login,
		&kind, &userState)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail(idp.name, fmt.Sprintf("no active user has the account %q of the IdP %s (the first login is the "+
			"enrollment of a device: magrathea join; or an admin links it: magrathea admin user idp)",
			truncate(textsafe.Clean(id.key), 100), idp.name))
	}
	if err != nil {
		return nil, err
	}
	actor = userID
	// S-02: a user that SCIM deactivated gets no session and no step-up.
	if ok, err := fsm.ScimActive(ctx, a.s.cfg.State, userID); err != nil {
		return nil, err
	} else if !ok {
		return nil, fail(idp.name, "the IdP deactivated the user (SCIM)")
	}
	res, err := a.s.evaluateRules(ctx, id, rules.User{Login: login, Kind: kind})
	if err != nil {
		return nil, fail(idp.name, err.Error())
	}
	if res != nil && res.Denied {
		return nil, fail(idp.name, "the identity rules deny the user")
	}
	now := a.s.cfg.Now()
	claims := id.claims
	// The IdP proof of the login (RecordIdpLogin) before the session (S-02): a refusal of the state machine is a
	// refusal of the login; without quorum, only an active user gets a session (the first login activates the user:
	// it needs quorum).
	if err := a.s.recordLogin(ctx, id, userID); connect.CodeOf(err) == connect.CodeFailedPrecondition {
		return nil, fail(idp.name, err.Error())
	} else if err != nil && (userState == "invited" || connect.CodeOf(err) != connect.CodeUnavailable) {
		return nil, err
	}
	factor := []string{"oidc:" + idp.name}
	if ch.GetSessionId() != "" { // a step-up
		sess, err := requireSession(ctx, false, now)
		if err != nil {
			return nil, err
		}
		if sess.GetSessionId() != ch.GetSessionId() || sess.GetUserId() != userID {
			return nil, fail(idp.name, "the account of the IdP is not the user of the session")
		}
		if !authInFlow(ch, claims) {
			return nil, fail(idp.name, "the IdP did not ask for the credentials again (auth_time)")
		}
		next := proto.Clone(sess).(*signv1.Session)
		next.IssuerNodeId = a.s.cfg.NodeID
		next.StepUpUntilMs = now.Add(StepUpLifetime).UnixMilli()
		next.StepUpAuth = factor
		next.StepUpChangeSet = ch.GetChangeSetHash()
		signed, err := a.issue(next)
		if err != nil {
			return nil, err
		}
		a.s.audit(ctx, userID, auditStepUp, sess.GetSessionId(), map[string]any{"source": req.Peer().Addr, "idp": idp.name})
		return connect.NewResponse(&apiv1.CompleteOidcLoginResponse{Session: signed}), nil
	}
	sid, err := ids.New(ids.Session, now)
	if err != nil {
		return nil, err
	}
	session := &signv1.Session{Version: 1, SessionId: sid, UserId: userID, DeviceId: d.id, OsUser: d.osUser,
		IssuerNodeId: a.s.cfg.NodeID, IssuedMs: now.UnixMilli(), ExpiresMs: now.Add(SessionLifetime).UnixMilli(),
		Auth: factor}
	// S-545: the login is a step-up only when the IdP asked for the credentials in this flow (as the step-up above);
	// a live IdP session in the browser is no step-up.
	if authInFlow(ch, claims) {
		session.StepUpUntilMs, session.StepUpAuth = now.Add(StepUpLifetime).UnixMilli(), factor
	}
	signed, err := a.issue(session)
	if err != nil {
		return nil, err
	}
	a.s.metrics.logins.WithLabelValues("ok").Inc()
	a.s.log.Info("login", "user", userID, "device", d.id, "session", sid, "idp", idp.name)
	// Release 0.28 (plan 35); plan 68 §4.3: the network access starts at auth_time (question 599).
	confirmation := a.s.confirmLogin(ctx, userID, d.id, authTimeMs(claims), freshAuth(ch, claims))
	if confirmation.GetReason() == "auth-time" {
		a.s.idpAuthTimeAudit(ctx, idp)
	}
	a.s.audit(ctx, userID, auditLogin, sid, map[string]any{"device": d.id, "os_user": d.osUser, "source": req.Peer().Addr,
		"factors": factor})
	return connect.NewResponse(&apiv1.CompleteOidcLoginResponse{Session: signed, Confirmation: confirmation}), nil
}

// idpAuthTimeAudit writes once a day for each IdP that a login did not start a network access because the IdP did not
// ask for the login again (plan 68 §4.3, USE-11).
func (s *Server) idpAuthTimeAudit(ctx context.Context, idp *idpRow) {
	now := s.cfg.Now()
	if last, ok := s.idpAuthSeen.Load(idp.id); ok && now.Sub(last.(time.Time)) < 24*time.Hour {
		return
	}
	s.idpAuthSeen.Store(idp.id, now)
	s.log.Warn("the IdP did not ask for the login again (auth_time): no network access", "idp", idp.name)
	s.audit(ctx, "idp:"+idp.name, auditIdpAuthTime, idp.id, map[string]any{"idp": idp.name})
	s.recordAlertAsync(fsm.EventIdpAuthTime, idp.id) // S-567
}

// authInFlow reports whether the IdP asked for the credentials in this flow: auth_time is at or after the begin of
// the flow (with the skew of the clocks). No auth_time is not in the flow.
func authInFlow(ch *signv1.OidcChallenge, claims map[string]any) bool {
	at := authTimeMs(claims)
	return at > 0 && at >= ch.GetBegunMs()-oidcAuthTimeSkew.Milliseconds()
}

// authTimeMs is the claim auth_time of an ID token in milliseconds (0: none).
func authTimeMs(claims map[string]any) int64 {
	if at, ok := claims["auth_time"].(float64); ok && at > 0 {
		return int64(at) * 1000
	}
	return 0
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// oauthError is the error code of the IdP (RFC 6749 5.2), or a short text.
func oauthError(err error) string {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && re.ErrorCode != "" {
		return textsafe.Clean(truncate(re.ErrorCode+" "+re.ErrorDescription, 200))
	}
	return truncate(err.Error(), 200)
}

// pollDevice asks the token endpoint once for the token of a device grant (RFC 8628 3.4). pending: the user did
// not confirm yet.
func pollDevice(ctx context.Context, h *http.Client, cfg *oauth2.Config, deviceCode, verifier string) (*oauth2.Token, bool, error) {
	v := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {deviceCode},
		"code_verifier": {verifier}}
	if cfg.ClientSecret == "" {
		v.Set("client_id", cfg.ClientID)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint.TokenURL, strings.NewReader(v.Encode()))
	if err != nil {
		return nil, false, err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "application/json")
	if cfg.ClientSecret != "" {
		r.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(cfg.ClientSecret))
	}
	resp, err := h.Do(r)
	if err != nil {
		return nil, false, errors.New("the token endpoint is not available")
	}
	defer resp.Body.Close()
	var t struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		IDToken      string `json:"id_token"`
		Error        string `json:"error"`
		Description  string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOidcAnswer)).Decode(&t); err != nil {
		return nil, false, fmt.Errorf("the answer of the token endpoint (HTTP %d)", resp.StatusCode)
	}
	switch {
	case resp.StatusCode == http.StatusOK && t.AccessToken != "":
		tok := &oauth2.Token{AccessToken: t.AccessToken, TokenType: t.TokenType, RefreshToken: t.RefreshToken}
		if t.ExpiresIn > 0 {
			tok.Expiry = time.Now().Add(time.Duration(t.ExpiresIn) * time.Second)
		}
		return tok.WithExtra(map[string]any{"id_token": t.IDToken}), false, nil
	case t.Error == "authorization_pending" || t.Error == "slow_down":
		return nil, true, nil
	case t.Error != "":
		return nil, false, errors.New(textsafe.Clean(truncate(t.Error+" "+t.Description, 200)))
	}
	return nil, false, fmt.Errorf("the answer of the token endpoint (HTTP %d)", resp.StatusCode)
}

// ListIdps returns the IdPs without the secrets (plan 32).
func (a *adminService) ListIdps(ctx context.Context, _ *connect.Request[apiv1.ListIdpsRequest]) (*connect.Response[apiv1.ListIdpsResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT i.id, i.name, i.issuer, i.key_claim, i.login_claim, i.coupling,
			i.insecure_http, (SELECT count(*) FROM users u WHERE u.idp_id = i.id),
			(SELECT count(*) FROM users u JOIN idp_proofs p ON p.user_id = u.id
				WHERE u.idp_id = i.id AND u.deleted_ms IS NULL AND p.auth_time_ms = 0),
			(SELECT count(*) FROM users u JOIN idp_proofs p ON p.user_id = u.id
				WHERE u.idp_id = i.id AND u.deleted_ms IS NULL AND p.auth_time_ms > 0)
		FROM idps i WHERE i.network_id = ? ORDER BY i.name`, n.id)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListIdpsResponse{}
	for rows.Next() {
		i := &apiv1.Idp{}
		if err := rows.Scan(&i.Id, &i.Name, &i.Issuer, &i.KeyClaim, &i.LoginClaim, &i.Coupling, &i.InsecureHttp, &i.Users,
			&i.LoginsWithoutAuthTime, &i.LoginsWithAuthTime); err != nil {
			rows.Close()
			return nil, err
		}
		resp.Idps = append(resp.Idps, i)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, i := range resp.Idps {
		rows, err := s.cfg.State.QueryContext(ctx, `SELECT kind, client_id, auth, secret FROM idp_clients WHERE idp_id = ?
			ORDER BY kind`, i.GetId())
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			c := &apiv1.IdpClientInfo{}
			if err := rows.Scan(&c.Kind, &c.ClientId, &c.Auth, &c.SealedSecret); err != nil {
				rows.Close()
				return nil, err
			}
			c.HasSecret = len(c.SealedSecret) > 0
			i.Clients = append(i.Clients, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if i.Settings, err = fsm.LoadIdpSettings(ctx, s.cfg.State, i.GetId()); err != nil {
			return nil, err
		}
	}
	if resp.OidcRoleDevice, err = fsm.OidcRoleDevice(ctx, s.cfg.State, n.id); err != nil { // S-16
		return nil, err
	}
	if resp.OidcLocalCredentials, err = fsm.OidcLocalCredentials(ctx, s.cfg.State, n.id); err != nil { // release 0.36
		return nil, err
	}
	nLocal, err := fsm.IdpUsersWithLocalCredentials(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}
	resp.IdpUsersWithLocalCredentials = uint32(nLocal)
	if resp.IdentityRules, err = fsm.IdentityRules(ctx, s.cfg.State, n.id); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// ListIdpGroups returns the candidates and the IdP-managed groups of an IdP, and the memberships of approve
// (plan 32 §11.6).
func (a *adminService) ListIdpGroups(ctx context.Context, req *connect.Request[apiv1.ListIdpGroupsRequest]) (*connect.Response[apiv1.ListIdpGroupsResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListIdpGroupsResponse{}
	if name := req.Msg.GetIdp(); name != "" {
		idp, err := s.loadIdp(ctx, "name", name)
		if err != nil {
			return nil, err
		}
		if idp == nil {
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("the network has no IdP %q", name))
		}
		if resp.Candidates, err = s.idpCandidates(ctx, idp.id); err != nil {
			return nil, err
		}
		rows, err := s.cfg.State.QueryContext(ctx, `SELECT g.name, g.idp_value, (SELECT count(*) FROM user_groups ug
			WHERE ug.group_id = g.id) FROM groups g WHERE g.idp_id = ? AND g.deleted_ms IS NULL ORDER BY g.name`, idp.id)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			g := &apiv1.IdpManagedGroup{}
			if err := rows.Scan(&g.Group, &g.Value, &g.Users); err != nil {
				rows.Close()
				return nil, err
			}
			resp.Groups = append(resp.Groups, g)
		}
		rows.Close()
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT u.login, u.id, g.name, g.id, r.state, r.since_ms FROM rule_memberships r
		JOIN users u ON u.id = r.user_id JOIN groups g ON g.id = r.group_id
		WHERE u.network_id = ? AND r.state IN ('proposed', 'rejected') ORDER BY r.state, u.login, g.name`, n.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		m := &apiv1.RuleMembership{}
		if err := rows.Scan(&m.Login, &m.UserId, &m.Group, &m.GroupId, &m.State, &m.SinceMs); err != nil {
			return nil, err
		}
		resp.Memberships = append(resp.Memberships, m)
	}
	return connect.NewResponse(resp), rows.Err()
}

// idpCandidates are the values of an IdP without a group: the values of the claims and the SCIM groups (release
// 0.23, question 216); a user counts one time for a value.
func (s *Server) idpCandidates(ctx context.Context, idpID string) ([]*apiv1.IdpValue, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT value, count(DISTINCT user_id) FROM (
			SELECT v.value, v.user_id FROM user_idp_values v JOIN users u ON u.id = v.user_id
			WHERE u.idp_id = ?1 AND u.deleted_ms IS NULL
			UNION ALL
			SELECT s.display_name, m.user_id FROM scim_groups s LEFT JOIN scim_members m ON m.group_id = s.id
			WHERE s.idp_id = ?1)
		WHERE NOT EXISTS (SELECT 1 FROM groups g WHERE g.idp_id = ?1 AND g.idp_value = value AND g.deleted_ms IS NULL)
		GROUP BY value ORDER BY count(DISTINCT user_id) DESC, value LIMIT 500`, idpID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*apiv1.IdpValue
	for rows.Next() {
		c := &apiv1.IdpValue{}
		if err := rows.Scan(&c.Value, &c.Users); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
