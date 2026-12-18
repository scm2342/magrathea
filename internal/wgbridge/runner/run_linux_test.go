package runner

import (
	"os"
	"path/filepath"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"google.golang.org/protobuf/proto"
)

// TestNoRestart (S-416): a change of the peers, of the DNS or of the Nebula configuration of the identity does not
// restart the bridge (the peers keep their sessions); a change of the port, the pools or the keys does.
func TestNoRestart(t *testing.T) {
	base := &apiv1.WireGuardBridgeConfig{BridgeId: "wgb_x", Name: "home", ListenPort: 51820, PublicKey: "k",
		Pools: []string{"10.99.0.0/24", "fd99::/64"}, NebulaConfig: []byte("a"),
		Dns: &apiv1.ZoneView{Zone: "home.internal"}}
	raw := func(f func(c *apiv1.WireGuardBridgeConfig)) []byte {
		c := proto.Clone(base).(*apiv1.WireGuardBridgeConfig)
		f(c)
		b, err := proto.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	a := raw(func(*apiv1.WireGuardBridgeConfig) {})
	for name, f := range map[string]func(c *apiv1.WireGuardBridgeConfig){
		"peers":  func(c *apiv1.WireGuardBridgeConfig) { c.Peers = []*apiv1.WireGuardPeerConfig{{Id: "wgp_1"}} },
		"dns":    func(c *apiv1.WireGuardBridgeConfig) { c.Dns.Records = []*apiv1.ZoneRecord{{Name: "nas"}} },
		"nebula": func(c *apiv1.WireGuardBridgeConfig) { c.NebulaConfig = []byte("b") },
	} {
		if !samePeerless(a, raw(f)) {
			t.Errorf("%s: a restart", name)
		}
	}
	for name, f := range map[string]func(c *apiv1.WireGuardBridgeConfig){
		"port":  func(c *apiv1.WireGuardBridgeConfig) { c.ListenPort = 51821 },
		"pools": func(c *apiv1.WireGuardBridgeConfig) { c.Pools = []string{"10.99.1.0/24", "fd99:0:0:1::/64"} },
		"key":   func(c *apiv1.WireGuardBridgeConfig) { c.PublicKey = "l" },
	} {
		if samePeerless(a, raw(f)) {
			t.Errorf("%s: no restart", name)
		}
	}
}

// TestIdentityChanges (S-416): the runner sees a new Nebula configuration of the identity and a new certificate behind
// the same path (a renewal), and reloads Nebula.
func TestIdentityChanges(t *testing.T) {
	dir := t.TempDir()
	yml, crt := filepath.Join(dir, "wgb_x.yml"), filepath.Join(dir, "wgb_x.crt")
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(yml, "pki:\n  cert: "+crt+"\n  key: k\n")
	write(crt, "one")
	_, s1, err := readIdentity(yml)
	if err != nil {
		t.Fatal(err)
	}
	if _, s, _ := readIdentity(yml); s != s1 {
		t.Error("no change, another sum")
	}
	write(crt, "two")
	_, s2, err := readIdentity(yml)
	if err != nil || s2 == s1 {
		t.Errorf("a new certificate: %v, the same sum %v", err, s2 == s1)
	}
	write(yml, "pki:\n  cert: "+crt+"\n  key: k\nfirewall: {}\n")
	if _, s3, _ := readIdentity(yml); s3 == s2 {
		t.Error("a new configuration: the same sum")
	}
}
