package k8soperator

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/k8sapi"
)

// TestIdentityConditions (plan 66 §4): the operator writes the condition Identity of the effective identity of the
// caller (Active, or WaitsFor<reason>, or Off after it was on), and IdentityWaitsForProxyProtocol when the namespace
// entry permits the identity and the Service has not the annotation magrathea.io/proxy-protocol: v2.
func TestIdentityConditions(t *testing.T) {
	kube, mg := newFakeKube(), newFakeMagrathea()
	srv := httptest.NewServer(kube)
	defer srv.Close()
	cfg := testConfig(t)
	o, err := New(cfg, &k8sapi.Client{Base: srv.URL, HTTP: srv.Client()}, mg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }
	o.lookup = func(string) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil }
	step := func() {
		t.Helper()
		now = now.Add(cfg.Resync)
		if err := o.Reconcile(context.Background()); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
	}
	kube.addService("tools", "gitlab", "svc-1", map[string]string{annProxyProtocol: "v2"},
		ServicePort{Protocol: "TCP", Port: 443, TargetPort: json.RawMessage(`8443`)})
	step()
	step()
	id := mg.enroll("tools", "gitlab")
	set := func(state, waits string) {
		mg.mu.Lock()
		mg.pubs[id].Identity, mg.pubs[id].IdentityWaits = state, waits
		mg.mu.Unlock()
		step()
	}
	cond := func(typ string) *Condition { return condition(kube.service("tools", "gitlab"), typ) }
	if c := cond("Identity"); c != nil {
		t.Errorf("Identity without the permission: %+v", c)
	}
	for _, tc := range []struct{ state, waits, reason string }{
		{"waits", "gate", "WaitsForGate"},
		{"waits", "capability", "WaitsForCapability"},
		{"waits", "limit", "WaitsForLimit"},
		{"active", "", "Active"},
	} {
		set(tc.state, tc.waits)
		c := cond("Identity")
		if want := map[bool]string{true: "True", false: "False"}[tc.state == "active"]; c == nil ||
			c.Status != want || c.Reason != tc.reason || c.Message == "" {
			t.Errorf("%s %s: Identity %+v, want %s %s", tc.state, tc.waits, c, want, tc.reason)
		}
		if c := cond("IdentityWaitsForProxyProtocol"); c != nil && c.Status == "True" {
			t.Errorf("%s %s: IdentityWaitsForProxyProtocol %+v", tc.state, tc.waits, c)
		}
	}
	// Without the annotation.
	set("waits", "annotation")
	if c := cond("Identity"); c == nil || c.Status != "False" || c.Reason != "WaitsForProxyProtocol" {
		t.Errorf("Identity without the annotation: %+v", c)
	}
	if c := cond("IdentityWaitsForProxyProtocol"); c == nil || c.Status != "True" {
		t.Errorf("IdentityWaitsForProxyProtocol: %+v", c)
	}
	// Off after on: the conditions say it.
	set("off", "")
	if c := cond("Identity"); c == nil || c.Status != "False" || c.Reason != "Off" {
		t.Errorf("Identity off: %+v", c)
	}
	if c := cond("IdentityWaitsForProxyProtocol"); c == nil || c.Status != "False" {
		t.Errorf("IdentityWaitsForProxyProtocol off: %+v", c)
	}
}
