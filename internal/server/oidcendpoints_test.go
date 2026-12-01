package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
)

// TestOidcEndpointsHTTPS (S-20, release 0.25.2): each endpoint of the discovery document must be HTTPS; plain HTTP
// only for an IdP with insecure_http.
func TestOidcEndpointsHTTPS(t *testing.T) {
	var token string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": base, "authorization_endpoint": base + "/auth",
			"token_endpoint": token, "jwks_uri": base + "/keys", "id_token_signing_alg_values_supported": []string{"ES256"}})
	}))
	defer srv.Close()
	ctx := oidc.ClientContext(context.Background(), srv.Client())
	for _, c := range []struct {
		token    string
		insecure bool
		ok       bool
	}{
		{srv.URL + "/token", false, true},
		{"http://10.0.0.1/token", false, false},
		{"http://10.0.0.1/token", true, true},
		{"file:///etc/passwd", true, false},
		{"https:///token", false, false},
	} {
		token = c.token
		p, err := oidc.NewProvider(ctx, srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkEndpoints(p, c.insecure); (err == nil) != c.ok {
			t.Errorf("token_endpoint %q, insecure %v: %v", c.token, c.insecure, err)
		}
	}
}

// TestOidcPublicOnly (S-20): -oidc-public-only refuses the internal addresses.
func TestOidcPublicOnly(t *testing.T) {
	for addr, public := range map[string]bool{"127.0.0.1": false, "10.1.2.3": false, "192.168.1.1": false,
		"172.16.0.1": false, "169.254.169.254": false, "100.64.1.1": false, "0.0.0.0": false, "0.1.2.3": false,
		"::1": false, "fd00::1": false, "fe80::1": false, "::ffff:127.0.0.1": false, "224.0.0.1": false,
		"1.1.1.1": true, "2606:4700::1111": true, "::ffff:8.8.8.8": true} {
		if got := PublicAddr(netip.MustParseAddr(addr)); got != public {
			t.Errorf("%s: public %v, want %v", addr, got, public)
		}
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	s := &Server{cfg: Config{OidcPublicOnly: true}}
	_, err := s.oidcHTTP().Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "not public") {
		t.Errorf("a connection to the loopback: %v", err)
	}
	s.cfg.OidcPublicOnly = false
	resp, err := s.oidcHTTP().Get(srv.URL)
	if err != nil {
		t.Fatalf("without the option: %v", err)
	}
	resp.Body.Close()
}
