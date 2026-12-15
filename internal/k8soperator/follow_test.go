package k8soperator

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestFollowManifests (S-338 of SR-2026-12-15): the operator verifies the manifest chain of GetCluster from the
// network fingerprint and uses the TLS pins of its nodes: the pin of a removed node goes; a chain of another network
// changes nothing.
func TestFollowManifests(t *testing.T) {
	m := &signv1.Manifest{NetworkId: "net_1"}
	var ss []sign.Signer
	for _, id := range []string{"n1", "n2", "n3"} {
		s, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: id, Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: s.Public().Key,
			CaCertificate: []byte(id + "\n"), TlsSpkiHash: []byte("pin-" + id)})
		ss = append(ss, s)
	}
	body, _ := manifest.First(m)
	v1, err := sign.Sign(sign.PurposeManifest, body, ss...)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := manifest.New(v1, manifest.Fingerprint(v1))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Cluster: "k8c_1"}
	cfg.Network.ID, cfg.Network.Fingerprint = "net_1", hex.EncodeToString(manifest.Fingerprint(v1))
	cfg.Network.Pins = []string{hex.EncodeToString([]byte("pin-config-0123456789abcdef01234"))}
	c, err := newClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	has := func(pin string) bool { return strings.Contains(string(slices.Concat(c.currentPins()...)), pin) }
	if !has("pin-config") || has("pin-n1") {
		t.Errorf("the pins before the chain: %q", c.currentPins())
	}
	// A chain of another network: refused.
	other := proto.Clone(m).(*signv1.Manifest)
	other.NetworkId = "net_2"
	ob, _ := manifest.First(other)
	ov1, _ := sign.Sign(sign.PurposeManifest, ob, ss...)
	if err := c.follow([]*signv1.Signed{ov1}); err == nil || has("pin-n1") {
		t.Errorf("a chain of another fingerprint: %v", err)
	}
	if err := c.follow(chain.Signed(0)); err != nil || !has("pin-n3") || has("pin-config") {
		t.Fatalf("the chain: %v %q", err, c.currentPins())
	}
	m2 := proto.Clone(chain.Current()).(*signv1.Manifest)
	m2.Nodes = m2.Nodes[:2]
	b2, err := chain.Next(m2)
	if err != nil {
		t.Fatal(err)
	}
	v2, _ := sign.Sign(sign.PurposeManifest, b2, ss...)
	if err := c.follow([]*signv1.Signed{v1, v2}); err != nil || has("pin-n3") || !has("pin-n2") {
		t.Errorf("after the removal of n3: %v %q", err, c.currentPins())
	}
}
