package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestDiscover (release 0.22, plan 32 §5.1): the document of the domain, a network by name, more than one network,
// and the domain arguments.
func TestDiscover(t *testing.T) {
	doc := map[string]any{"v": 2, "kind": "discovery", "networks": []map[string]any{
		{"network": "prod", "descriptor": "MGJ1:prod", "methods": []string{"oidc"}},
		{"network": "dev", "descriptor": "MGJ1:dev"}}}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/magrathea":
			_ = json.NewEncoder(w).Encode(doc)
		case "/n/ops/.well-known/magrathea":
			_ = json.NewEncoder(w).Encode(map[string]any{"v": 2, "kind": "discovery",
				"networks": []map[string]any{{"network": "ops", "descriptor": "MGJ1:ops"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	host := strings.TrimPrefix(ts.URL, "https://")
	c := ts.Client()
	// The test server is on an IP address: the domain is the host with the port (only the test).
	if _, err := Discover(context.Background(), c, host); !errors.As(err, new(*ErrManyNetworks)) {
		t.Fatalf("two networks: %v", err)
	}
	if en, err := Discover(context.Background(), c, host+"/ops"); err != nil || en.Descriptor != "MGJ1:ops" {
		t.Fatalf("a network by name: %v %v", en, err)
	}
	if _, err := Discover(context.Background(), c, host+"/none"); err == nil {
		t.Error("an unknown network")
	}
	for arg, want := range map[string]bool{"example.org": true, "example.org/prod": true, "join.example.org": true,
		"example": false, "MGJ1:x": false, "./file.mgjoin": false, "example.org/Prod/x": false} {
		if IsDomain(arg) != want {
			t.Errorf("IsDomain(%q) = %v", arg, !want)
		}
	}
}
