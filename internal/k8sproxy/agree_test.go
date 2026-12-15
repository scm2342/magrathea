package k8sproxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// testChain is a verified manifest chain with the nodes n1, n2 and n3 (each with an API endpoint and a TLS pin).
func testChain(t *testing.T, off bool) *manifest.Chain {
	c, _ := testChainSigners(t, off)
	return c
}

// testChainSigners is testChain with the signers of the nodes.
func testChainSigners(t *testing.T, off bool) (*manifest.Chain, []sign.Signer) {
	t.Helper()
	m := &signv1.Manifest{NetworkId: "net_1", ConfigAgreementOff: off}
	var ss []sign.Signer
	for _, id := range []string{"n1", "n2", "n3"} {
		s, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: id, Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: s.Public().Key,
			CaCertificate: []byte(id + "\n"), ApiEndpoints: []string{"https://" + id + ":4243"},
			TlsSpkiHash: []byte("pin-" + id)})
		ss = append(ss, s)
	}
	body, err := manifest.First(m)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := sign.Sign(sign.PurposeManifest, body, ss...)
	if err != nil {
		t.Fatal(err)
	}
	c, err := manifest.New(v1, manifest.Fingerprint(v1))
	if err != nil {
		t.Fatal(err)
	}
	return c, ss
}

// bundleWith is the test configuration with another inbound port, a version and a blocklist entry.
func bundleWith(t *testing.T, port string, version uint64, blocked string) *apiv1.ConfigBundle {
	t.Helper()
	cfg, err := nebulacfg.Parse([]byte(deviceYAML))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Firewall.Inbound[0].Port = port
	if blocked != "" {
		cfg.PKI.Blocklist = append(cfg.PKI.Blocklist, blocked)
	}
	raw, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return &apiv1.ConfigBundle{NebulaConfig: raw, ConfigVersion: version, ConfigHash: []byte(port)}
}

const deviceYAML = `pki:
  disconnect_invalid: true
static_host_map:
  10.87.0.1:
    - n1:4242
lighthouse:
  interval: 60
  hosts:
    - 10.87.0.1
listen:
  host: '[::]'
  port: 0
firewall:
  outbound:
    - port: any
      proto: any
      host: any
  inbound:
    - port: "443"
      proto: tcp
      group: mg:member
`

// TestAgreement (S-334 of SR-2026-12-15): the proxy applies a new configuration of a node only when a second node has
// the same agreement hash (the union of the blocklists), as the agent (ADR-0043); not an older version; with the
// agreement off or one node, at once.
func TestAgreement(t *testing.T) {
	const fp1 = "1111111111111111111111111111111111111111111111111111111111111111"
	const fp2 = "2222222222222222222222222222222222222222222222222222222222222222"
	p := &Proxy{log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: time.Now, chain: testChain(t, false),
		bundle: bundleWith(t, "443", 5, "")}
	answers := map[string]*apiv1.ConfigBundle{}
	asked := map[string]bool{}
	p.fetch = func(_ context.Context, tg target) (*apiv1.ConfigBundle, error) {
		asked[tg.node] = true
		if b, ok := answers[tg.node]; ok {
			return b, nil
		}
		return nil, errors.New("not reachable")
	}
	ctx := context.Background()
	next := bundleWith(t, "8443", 6, fp1)
	// n2 has the old configuration, n3 does not answer: no agreement.
	answers["n2"] = bundleWith(t, "443", 5, "")
	if got, err := p.agreed(ctx, next, "n1"); err != nil || got != nil {
		t.Fatalf("applied without a second node: %v %v", got, err)
	}
	if asked["n1"] || !asked["n2"] || !asked["n3"] {
		t.Errorf("asked %v: the other nodes, not the sender", asked)
	}
	// n3 agrees with another local blocklist entry: the union.
	answers["n3"] = bundleWith(t, "8443", 6, fp2)
	got, err := p.agreed(ctx, next, "n1")
	if err != nil || got == nil {
		t.Fatalf("no agreement: %v", err)
	}
	cfg, err := nebulacfg.Parse(got.GetNebulaConfig())
	if err != nil || strings.Join(cfg.PKI.Blocklist, ",") != fp1+","+fp2 || cfg.Firewall.Inbound[0].Port != "8443" {
		t.Errorf("the merged configuration %v %v", cfg, err)
	}
	// An older version: refused, also with the agreement.
	if err := p.newer(bundleWith(t, "8443", 4, "")); err == nil {
		t.Error("an older version was accepted")
	}
	// The agreement off, or one node: at once.
	p.chain = testChain(t, true)
	clear(asked)
	if got, err := p.agreed(ctx, bundleWith(t, "9443", 7, ""), "n1"); err != nil || got == nil || len(asked) != 0 {
		t.Errorf("with the agreement off: %v %v %v", got, err, asked)
	}
	if got, err := (&Proxy{log: p.log}).agreed(ctx, next, "n1"); err != nil || got == nil {
		t.Errorf("without a chain (one node): %v %v", got, err)
	}
}

// TestFollowManifests (S-338 of SR-2026-12-15): the proxy follows the manifest chain after the enrollment: a removed
// node is not a target and its TLS pin goes; the pins of the configuration count only before the chain.
func TestFollowManifests(t *testing.T) {
	c, ss := testChainSigners(t, false)
	p := &Proxy{log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: time.Now, pins: [][]byte{[]byte("pin-config")}}
	if pins := p.allPins(); len(pins) != 1 {
		t.Errorf("the pins before the chain: %q", pins)
	}
	p.chain = c
	if pins := p.allPins(); len(pins) != 3 || strings.Contains(string(slices.Concat(pins...)), "pin-config") {
		t.Errorf("the pins of the chain: %q", pins)
	}
	// Version 2 without n3, signed by the voters of version 1.
	m2 := proto.Clone(c.Current()).(*signv1.Manifest)
	m2.Nodes = m2.Nodes[:2]
	body, err := c.Next(m2)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := sign.Sign(sign.PurposeManifest, body, ss...)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := p.addManifests(c.Signed(0)[:1])
	if err != nil || changed {
		t.Errorf("an old manifest again: %v %v", changed, err)
	}
	if _, err := p.addManifests([]*signv1.Signed{{Body: body}}); err == nil {
		t.Error("an unsigned manifest was accepted")
	}
	if changed, err := p.addManifests([]*signv1.Signed{v2}); err != nil || !changed {
		t.Fatalf("version 2: %v %v", changed, err)
	}
	for _, tg := range p.targets(true) {
		if tg.node == "n3" {
			t.Error("the removed node is a target")
		}
	}
	if pins := p.allPins(); len(pins) != 2 || strings.Contains(string(slices.Concat(pins...)), "pin-n3") {
		t.Errorf("the pins after the removal: %q", pins)
	}
}
