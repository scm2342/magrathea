// Package oidctest is an OIDC identity provider for the tests (plan 32): discovery, keys (ES256), the
// authorization endpoint (it approves at once, as a browser with a live session at the IdP), the code exchange with
// PKCE S256, and the device grant. Only tests use it.
package oidctest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// IdP is the identity provider. Set the fields of the next login before the login.
type IdP struct {
	Server   *httptest.Server
	Issuer   string
	ClientID string

	mu       sync.Mutex
	key      *ecdsa.PrivateKey
	Subject  string         // the claim sub of the next login
	Claims   map[string]any // more claims of the next login
	AuthTime time.Time      // the claim auth_time of the next login (zero: now)
	codes    map[string]grant
	refresh  map[string]grant   // by refresh token (each refresh rotates it)
	devices  map[string]*device // by device code
	// RefuseRefresh: the token endpoint refuses each refresh token (invalid_grant, as after a disable).
	RefuseRefresh bool
	// Refreshes counts the refreshes.
	Refreshes int
	// Requests are the parameters of the authorization and device requests (for the checks of a test).
	Requests []url.Values
}

type grant struct {
	nonce, challenge, sub string
	claims                map[string]any
	authTime              time.Time
}

type device struct {
	userCode string
	approved bool
	grant    grant
}

// New starts the IdP over plain HTTP (the issuer needs insecure_http).
func New(clientID string) *IdP {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	i := &IdP{ClientID: clientID, key: key, Subject: "sub-1", codes: map[string]grant{}, devices: map[string]*device{},
		refresh: map[string]grant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", i.discovery)
	mux.HandleFunc("/keys", i.keys)
	mux.HandleFunc("/auth", i.auth)
	mux.HandleFunc("/device", i.device)
	mux.HandleFunc("/token", i.token)
	i.Server = httptest.NewServer(mux)
	i.Issuer = i.Server.URL
	return i
}

// Close stops the IdP.
func (i *IdP) Close() { i.Server.Close() }

func (i *IdP) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": i.Issuer, "authorization_endpoint": i.Issuer + "/auth", "token_endpoint": i.Issuer + "/token",
		"device_authorization_endpoint": i.Issuer + "/device", "jwks_uri": i.Issuer + "/keys",
		"id_token_signing_alg_values_supported": []string{"ES256"}, "response_types_supported": []string{"code"},
		"subject_types_supported": []string{"public"},
	})
}

func (i *IdP) keys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &i.key.PublicKey, KeyID: "k1",
		Algorithm: "ES256", Use: "sig"}}})
}

func random() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (i *IdP) next(nonce, challenge string) grant {
	return grant{nonce: nonce, challenge: challenge, sub: i.Subject, claims: i.Claims, authTime: i.AuthTime}
}

// auth approves at once: it redirects to redirect_uri with a code and the state.
func (i *IdP) auth(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	i.mu.Lock()
	i.Requests = append(i.Requests, q)
	if q.Get("client_id") != i.ClientID || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		i.mu.Unlock()
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	code := random()
	i.codes[code] = i.next(q.Get("nonce"), q.Get("code_challenge"))
	i.mu.Unlock()
	u, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "redirect_uri", http.StatusBadRequest)
		return
	}
	v := u.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (i *IdP) device(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	i.mu.Lock()
	defer i.mu.Unlock()
	i.Requests = append(i.Requests, r.PostForm)
	if r.PostForm.Get("client_id") != i.ClientID || r.PostForm.Get("code_challenge_method") != "S256" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	dc := random()
	d := &device{userCode: fmt.Sprintf("U%d", len(i.devices)+1), grant: grant{challenge: r.PostForm.Get("code_challenge")}}
	i.devices[dc] = d
	writeJSON(w, http.StatusOK, map[string]any{"device_code": dc, "user_code": d.userCode,
		"verification_uri": i.Issuer + "/activate", "expires_in": 600, "interval": 1})
}

// Approve confirms the device grant with the user code, for the user of the next login.
func (i *IdP) Approve(userCode string) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, d := range i.devices {
		if d.userCode == userCode {
			d.approved = true
			challenge := d.grant.challenge
			d.grant = i.next("", challenge)
			return true
		}
	}
	return false
}

func pkce(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (i *IdP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f := r.PostForm
	i.mu.Lock()
	defer i.mu.Unlock()
	if f.Get("client_id") != i.ClientID {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	var g grant
	switch f.Get("grant_type") {
	case "authorization_code":
		var ok bool
		g, ok = i.codes[f.Get("code")]
		delete(i.codes, f.Get("code"))
		if !ok || pkce(f.Get("code_verifier")) != g.challenge {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
	case "urn:ietf:params:oauth:grant-type:device_code":
		d, ok := i.devices[f.Get("device_code")]
		switch {
		case !ok || pkce(f.Get("code_verifier")) != d.grant.challenge:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		case !d.approved:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "authorization_pending"})
			return
		}
		delete(i.devices, f.Get("device_code"))
		g = d.grant
	case "refresh_token":
		var ok bool
		g, ok = i.refresh[f.Get("refresh_token")]
		delete(i.refresh, f.Get("refresh_token"))
		if !ok || i.RefuseRefresh {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		i.Refreshes++
		g.nonce = ""
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	idToken, err := i.IDToken(g.sub, g.nonce, g.authTime, g.claims)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	rt := random()
	i.refresh[rt] = g
	writeJSON(w, http.StatusOK, map[string]any{"access_token": random(), "token_type": "Bearer", "expires_in": 300,
		"refresh_token": rt, "id_token": idToken})
}

// RefreshToken returns a new refresh token for the subject (as after a login).
func (i *IdP) RefreshToken(sub string) string {
	i.mu.Lock()
	defer i.mu.Unlock()
	rt := random()
	i.refresh[rt] = grant{sub: sub}
	return rt
}

// LogoutToken signs a back-channel logout token for the subject (OpenID Connect Back-Channel Logout 1.0).
func (i *IdP) LogoutToken(sub, jti string) (string, error) {
	now := time.Now()
	c := map[string]any{"iss": i.Issuer, "aud": i.ClientID, "sub": sub, "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(),
		"jti": jti, "events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}}
	return i.sign(c)
}

func (i *IdP) sign(c map[string]any) (string, error) {
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: i.key, KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", err
	}
	jws, err := s.Sign(payload)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
}

// IDToken signs an ID token for the client.
func (i *IdP) IDToken(sub, nonce string, authTime time.Time, extra map[string]any) (string, error) {
	now := time.Now()
	if authTime.IsZero() {
		authTime = now
	}
	c := map[string]any{"iss": i.Issuer, "aud": i.ClientID, "azp": i.ClientID, "sub": sub, "iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(), "auth_time": authTime.Unix()}
	if nonce != "" {
		c["nonce"] = nonce
	}
	for k, v := range extra {
		c[k] = v
	}
	return i.sign(c)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
