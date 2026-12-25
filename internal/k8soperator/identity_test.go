package k8soperator

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/k8sapi"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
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

// TestIdentityMap (plan 66 §5): the operator writes the ConfigMap magrathea-identity in the namespace of each Service
// whose publication has the identity of the caller: only the key chain (the chain file of the manifests of
// GetCluster; S-520); each such Service owns it. It writes it again only after a change (a new manifest within
// identityCheck, S-521) or at the resync, and removes it when no Service of the namespace has the identity.
func TestIdentityMap(t *testing.T) {
	kube, mg := newFakeKube(), newFakeMagrathea()
	mg.manifests = []*signv1.Signed{signedtest.Manifest()}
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
	step := func(d time.Duration) {
		t.Helper()
		now = now.Add(d)
		if err := o.Reconcile(context.Background()); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
	}
	for _, name := range []string{"gitlab", "wiki"} {
		kube.addService("tools", name, "svc-"+name, map[string]string{annProxyProtocol: "v2"},
			ServicePort{Protocol: "TCP", Port: 443, TargetPort: json.RawMessage(`8443`)})
	}
	step(cfg.Resync)
	step(cfg.Resync)
	set := func(svc, state string) {
		id := mg.enroll("tools", svc)
		mg.mu.Lock()
		mg.pubs[id].Identity = state
		mg.mu.Unlock()
	}
	set("gitlab", "off")
	set("wiki", "off")
	step(cfg.Resync)
	path := "/api/v1/namespaces/tools/configmaps/" + identityMap
	if m := kube.object(path); m != nil {
		t.Fatalf("a ConfigMap without the identity: %v", m)
	}
	data := func() map[string]any {
		t.Helper()
		m := kube.object(path)
		if m == nil {
			t.Fatal("no ConfigMap")
		}
		d, _ := m["data"].(map[string]any)
		return d
	}
	set("gitlab", "active")
	step(cfg.Resync)
	chain, _ := signed.ChainFile(mg.manifests)
	d := data()
	// S-520: only the chain. The pin and the field service are literal in the pod template: a value of the ConfigMap
	// must not set the pin that verifies the chain of the same ConfigMap.
	if d["chain"] != string(chain) || len(d) != 1 {
		t.Errorf("the ConfigMap: %v", d)
	}
	owners := func() []string {
		t.Helper()
		refs, _ := kube.object(path)["metadata"].(map[string]any)["ownerReferences"].([]any)
		var uids []string
		for _, r := range refs {
			uids = append(uids, r.(map[string]any)["uid"].(string))
		}
		return uids
	}
	if o := owners(); len(o) != 1 || o[0] != "svc-gitlab" {
		t.Errorf("the owners: %v", o)
	}
	if _, err := signed.ParseChain([]byte(d["chain"].(string))); err != nil {
		t.Errorf("the chain: %v", err)
	}
	// No change: no write.
	kube.takeWrites()
	step(time.Second)
	for _, w := range kube.takeWrites() {
		if strings.Contains(w, "configmaps") {
			t.Errorf("a write without a change: %s", w)
		}
	}
	// S-521: a new manifest (a rotation of the node keys) comes into the ConfigMap within identityCheck, not only at
	// the resync: the verifiers of the backends need the new chain for the new statements of the proxies.
	mg.mu.Lock()
	mg.manifests = append(slices.Clone(mg.manifests), &signv1.Signed{Body: []byte("the manifest version 2")})
	mg.mu.Unlock()
	chain2, _ := signed.ChainFile(mg.manifests)
	o.mu.Lock()
	o.dirty = false // as with ready proxies: no GetCluster each minute for them
	o.mu.Unlock()
	step(identityCheck)
	if d := data(); d["chain"] != string(chain2) {
		t.Errorf("the chain after a new manifest is not in the ConfigMap within %s", identityCheck)
	}
	// A waiting identity has the entry too (the sidecar is ready when it becomes active).
	set("wiki", "waits")
	step(cfg.Resync)
	if o := owners(); len(o) != 2 || o[0] != "svc-gitlab" || o[1] != "svc-wiki" {
		t.Errorf("two Services: %v", o)
	}
	set("gitlab", "off")
	set("wiki", "off")
	step(cfg.Resync)
	if m := kube.object(path); m != nil {
		t.Errorf("the ConfigMap after the identity: %v", m)
	}
}
