package nebulacfg

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

const base = `pki:
  disconnect_invalid: true
  blocklist:
    - 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0
static_host_map:
  10.87.0.1:
    - vpn.example.com:4242
lighthouse:
  am_lighthouse: false
  interval: 60
  hosts:
    - 10.87.0.1
listen:
  host: '[::]'
  port: 0
punchy:
  punch: true
  respond: true
tun:
  unsafe_routes:
    - route: 192.168.2.0/24
      via:
        - gateway: 10.87.0.20
          weight: 1
firewall:
  outbound:
    - port: any
      proto: any
      host: any
  inbound:
    - port: "22"
      proto: tcp
      group: u:alice
    - proto: icmp
      host: laptop.alice.home.internal
    - port: 8000-8100
      proto: tcp
      group: web
      local_cidr: 192.168.2.0/24
    - port: any
      proto: any
      group: web
      local_cidr: any
`

func TestParseAndCheck(t *testing.T) {
	c, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckDevice(); err != nil {
		t.Fatal(err)
	}
	out, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(out)
	if err != nil {
		t.Fatalf("the output does not parse: %v\n%s", err, out)
	}
	if again.CheckDevice() != nil || len(again.Firewall.Inbound) != 4 || again.Tun == nil {
		t.Errorf("round trip:\n%s", out)
	}
}

func TestRefused(t *testing.T) {
	for _, c := range []struct{ name, from, to string }{
		{"sshd", "punchy:", "sshd:\n  enabled: true\npunchy:"},
		{"a key in a section", "  punch: true", "  punch: true\n  delay: 1s"},
		{"a device as a relay", "firewall:", "relay:\n  am_relay: true\nfirewall:"},
		{"a relay that is not a lighthouse", "firewall:", "relay:\n  relays:\n    - 10.87.0.9\n  use_relays: true\nfirewall:"},
		{"a relay that is not an address", "firewall:", "relay:\n  relays:\n    - relay.example.com\n  use_relays: true\nfirewall:"},
		{"a key of relay", "firewall:", "relay:\n  relays:\n    - 10.87.0.1\n  use_relays: true\n  forward: true\nfirewall:"},
		{"a second document", "firewall:\n  outbound:", "---\nsshd:\n  enabled: true\n---\nfirewall:\n  outbound:"},
		{"lighthouse", "am_lighthouse: false", "am_lighthouse: true"},
		{"a listen port", "port: 0", "port: 4242"},
		{"a listen address", "host: '[::]'", "host: 192.0.2.1"},
		{"a lighthouse outside the host map", "hosts:\n    - 10.87.0.1", "hosts:\n    - 10.87.0.9"},
		{"an endpoint", "vpn.example.com:4242", "vpn.example.com"},
		{"a fingerprint", "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0", "nope"},
		{"a protocol", "proto: icmp", "proto: gre"},
		{"a port", `port: "22"`, `port: "22,23"`},
		{"host and group", "group: u:alice", "group: u:alice\n      host: x"},
		{"an inbound host any (S-334)", "group: u:alice", "host: any"},
		{"an inbound group any (S-334)", "group: u:alice", "group: any"},
		{"a local cidr", "local_cidr: 192.168.2.0/24", "local_cidr: office"},
		{"a route", "route: 192.168.2.0/24", "route: office"},
		{"a gateway", "gateway: 10.87.0.20", "gateway: gw1"},
		{"a weight", "weight: 1", "weight: 0"},
		{"a cidr that is not a prefix", "group: u:alice", "cidr: 10.99.0.2"},
		{"group and cidr", "group: u:alice", "group: u:alice\n      cidr: 10.99.0.2/32"},
		{"an MTU", "          weight: 1", "          weight: 1\n      mtu: 100"},
	} {
		yml := strings.Replace(base, c.from, c.to, 1)
		if yml == base {
			t.Fatalf("%s: no change", c.name)
		}
		cfg, err := Parse([]byte(yml))
		if err == nil {
			err = cfg.CheckDevice()
		}
		if err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

// TestAgreementHash: two nodes agree when only the version, the CA bundle and the blocklists differ; another
// firewall rule is a different configuration. The merge has the union of the blocklists.
func TestAgreementHash(t *testing.T) {
	const fp2 = "1111111111111111111111111111111111111111111111111111111111111111"
	a := &apiv1.ConfigBundle{ConfigVersion: 7, NebulaConfig: []byte(base), CaBundle: []byte("ca of n1"),
		Blocklist: [][]byte{{0x0f}}, ConfigHash: []byte{1}}
	b := &apiv1.ConfigBundle{ConfigVersion: 9, NebulaConfig: []byte(strings.Replace(base,
		"    - 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0\n", "    - "+fp2+"\n", 1)),
		CaBundle: []byte("ca of n2"), Blocklist: [][]byte{{0x11}}, ConfigHash: []byte{2}}
	ha, err := AgreementHash(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := AgreementHash(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(ha) != string(hb) {
		t.Error("no agreement for bundles that differ only in the version, the CA bundle and the blocklist")
	}
	c := &apiv1.ConfigBundle{NebulaConfig: []byte(strings.Replace(base, "group: u:alice", "group: u:mallory", 1))}
	if hc, _ := AgreementHash(c); string(hc) == string(ha) {
		t.Error("agreement for another firewall rule")
	}
	d := &apiv1.ConfigBundle{NebulaConfig: []byte(base), ExitNode: true}
	if hd, _ := AgreementHash(d); string(hd) == string(ha) {
		t.Error("agreement for another exit node setting")
	}
	m, err := MergeBlocklists(a, b)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(m.GetNebulaConfig())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.PKI.Blocklist) != 2 || len(m.GetBlocklist()) != 2 || m.GetConfigVersion() != 7 {
		t.Errorf("merge: %v, %d entries, version %d", cfg.PKI.Blocklist, len(m.GetBlocklist()), m.GetConfigVersion())
	}
	if hm, _ := AgreementHash(m); string(hm) != string(ha) {
		t.Error("the merge changed more than the blocklist")
	}
}

// TestRelays (ADR-0051): a device uses the relays that are its lighthouses (the server nodes); it is no relay.
func TestRelays(t *testing.T) {
	yml := strings.Replace(base, "firewall:", "relay:\n  relays:\n    - 10.87.0.1\n  use_relays: true\nfirewall:", 1)
	c, err := Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckDevice(); err != nil {
		t.Fatal(err)
	}
	if c.Relay == nil || !c.Relay.UseRelays || len(c.Relay.Relays) != 1 || c.Relay.AmRelay {
		t.Fatalf("relay %+v", c.Relay)
	}
	out, _ := c.Marshal()
	if !strings.Contains(string(out), "use_relays: true") || strings.Contains(string(out), "am_relay") {
		t.Errorf("output:\n%s", out)
	}
	// Without relays: no section (the default of Nebula, use_relays true, has no relay to use).
	plain, _ := Parse([]byte(base))
	if out, _ := plain.Marshal(); strings.Contains(string(out), "relay") {
		t.Errorf("a relay section without relays:\n%s", out)
	}
}

// TestWireGuardRules (plan 58 §3): a rule with cidr and a route with the MTU 1280 are valid in a device configuration.
func TestWireGuardRules(t *testing.T) {
	yml := strings.Replace(base, "      group: u:alice", "      cidr: 10.99.0.2/32", 1)
	yml = strings.Replace(yml, "          weight: 1", "          weight: 1\n      mtu: 1280", 1)
	cfg, err := Parse([]byte(yml))
	if err == nil {
		err = cfg.CheckDevice()
	}
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Firewall.Inbound[0].CIDR != "10.99.0.2/32" || cfg.Tun.UnsafeRoutes[0].MTU != 1280 {
		t.Errorf("parsed: %+v %+v", cfg.Firewall.Inbound[0], cfg.Tun.UnsafeRoutes[0])
	}
}

// TestAgreementOfBridges (S-409): the blocklist in the Nebula configuration of a WireGuard bridge is local to each
// node, as the blocklist of the bundle: two nodes agree, and the merge gives the bridge the union.
func TestAgreementOfBridges(t *testing.T) {
	const fp2 = "1111111111111111111111111111111111111111111111111111111111111111"
	other := strings.Replace(base, "    - 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0\n", "    - "+fp2+"\n", 1)
	bundle := func(bridge string) *apiv1.ConfigBundle {
		return &apiv1.ConfigBundle{NebulaConfig: []byte(base), WireguardBridges: []*apiv1.WireGuardBridgeConfig{
			{Name: "home", NebulaConfig: []byte(bridge)}}}
	}
	a, b := bundle(base), bundle(other)
	ha, err := AgreementHash(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := AgreementHash(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(ha) != string(hb) {
		t.Error("no agreement for bridges that differ only in the blocklist")
	}
	c := bundle(strings.Replace(base, "group: u:alice", "group: u:mallory", 1))
	if hc, _ := AgreementHash(c); string(hc) == string(ha) {
		t.Error("agreement for another firewall rule of a bridge")
	}
	m, err := MergeBlocklists(a, b)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(m.GetWireguardBridges()[0].GetNebulaConfig())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.PKI.Blocklist) != 2 {
		t.Errorf("the blocklist of the bridge after the merge: %v", cfg.PKI.Blocklist)
	}
	if hm, _ := AgreementHash(m); string(hm) != string(ha) {
		t.Error("the merge changed more than the blocklist")
	}
	// S-412: the keys of the peers that a node revoked locally are local too; the merge gives the union.
	a.WireguardBridges[0].RevokedKeys = []string{"k1"}
	b.WireguardBridges[0].RevokedKeys = []string{"k2", "k1"}
	if hr, _ := AgreementHash(a); string(hr) != string(ha) {
		t.Error("no agreement for bridges that differ only in the revoked keys")
	}
	if m, err := MergeBlocklists(a, b); err != nil || !slices.Equal(m.GetWireguardBridges()[0].GetRevokedKeys(),
		[]string{"k1", "k2"}) {
		t.Errorf("the revoked keys after the merge: %v %v", m.GetWireguardBridges()[0].GetRevokedKeys(), err)
	}
	if _, err := MergeBlocklists(a, bundle(base)); err != nil {
		t.Fatal(err)
	}
	if _, err := MergeBlocklists(a, &apiv1.ConfigBundle{NebulaConfig: []byte(base)}); err != nil {
		t.Errorf("a merge with a bundle without the bridge: %v", err)
	}
}

// TestAgreementOfServices (S-472): the blocklist in the Nebula configuration of a service identity is local to each
// node, as the blocklist of a bridge (S-409): two nodes agree, and the merge gives the service the union.
func TestAgreementOfServices(t *testing.T) {
	const fp2 = "1111111111111111111111111111111111111111111111111111111111111111"
	other := strings.Replace(base, "    - 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0\n", "    - "+fp2+"\n", 1)
	bundle := func(svc string) *apiv1.ConfigBundle {
		return &apiv1.ConfigBundle{NebulaConfig: []byte(base), Services: []*apiv1.ServiceConfig{
			{IdentityId: "id1", Name: "web", NebulaConfig: []byte(svc)}}}
	}
	a, b := bundle(base), bundle(other)
	ha, err := AgreementHash(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := AgreementHash(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(ha) != string(hb) {
		t.Error("no agreement for services that differ only in the blocklist")
	}
	c := bundle(strings.Replace(base, "group: u:alice", "group: u:mallory", 1))
	if hc, _ := AgreementHash(c); string(hc) == string(ha) {
		t.Error("agreement for another firewall rule of a service")
	}
	m, err := MergeBlocklists(a, b)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(m.GetServices()[0].GetNebulaConfig())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.PKI.Blocklist) != 2 {
		t.Errorf("the blocklist of the service after the merge: %v", cfg.PKI.Blocklist)
	}
	if hm, _ := AgreementHash(m); string(hm) != string(ha) {
		t.Error("the merge changed more than the blocklist")
	}
	if _, err := MergeBlocklists(a, &apiv1.ConfigBundle{NebulaConfig: []byte(base)}); err != nil {
		t.Errorf("a merge with a bundle without the service: %v", err)
	}
}

// TestNebulaConfigsOfTheBundle (S-472): AgreementHash and MergeBlocklists know each Nebula configuration in the
// bundle. A new field nebula_config (a new kind of identity) makes this test fail until both handle it.
func TestNebulaConfigsOfTheBundle(t *testing.T) {
	var found []string
	var walk func(md protoreflect.MessageDescriptor, prefix string, depth int)
	walk = func(md protoreflect.MessageDescriptor, prefix string, depth int) {
		if depth > 4 {
			return
		}
		fs := md.Fields()
		for i := range fs.Len() {
			f := fs.Get(i)
			if f.Name() == "nebula_config" {
				found = append(found, prefix+string(f.Name()))
			}
			if f.Message() != nil {
				walk(f.Message(), prefix+string(f.Name())+".", depth+1)
			}
		}
	}
	walk((&apiv1.ConfigBundle{}).ProtoReflect().Descriptor(), "", 0)
	slices.Sort(found)
	if want := []string{"nebula_config", "services.nebula_config", "wireguard_bridges.nebula_config"}; !slices.Equal(
		found, want) {
		t.Errorf("the Nebula configurations of the bundle: %v, handled: %v", found, want)
	}
}
