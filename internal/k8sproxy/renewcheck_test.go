package k8sproxy

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestRenewalChecked (S-622): the proxy takes a renewed certificate only when it is for the key of the proxy and a
// CA of the manifest chain signed it; else it asks the next node.
func TestRenewalChecked(t *testing.T) {
	now := time.Now()
	ca, _ := pki.NewCA("n1", 24*time.Hour, now)
	other, _ := pki.NewCA("other", 24*time.Hour, now)
	caPEM, _, err := ca.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	key, _, _ := sign.GenerateEd25519()
	body, err := manifest.First(&signv1.Manifest{NetworkId: "net_1", Nodes: []*signv1.ManifestNode{{Id: "n1",
		Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: key.Public().Key, CaCertificate: caPEM}}})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sign.Sign(sign.PurposeManifest, body, key)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := manifest.New(signed, manifest.Fingerprint(signed))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := NewKeys()
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: time.Now, keys: keys, chain: chain}
	pub, _ := keys.NebulaPublic()
	foreign, _, _ := pki.NewNebulaKey()
	issue := func(c *pki.CA, k []byte) []byte {
		x, err := c.Issue(pki.HostCertRequest{Name: "web.k8s", Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.17/16")},
			Groups: []string{"mg:service"}, PublicKey: k, Lifetime: time.Hour}, now)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := x.MarshalPEM()
		return b
	}
	if err := p.checkRenewed(issue(ca, pub)); err != nil {
		t.Fatalf("a good certificate: %v", err)
	}
	for name, crt := range map[string][]byte{"another key": issue(ca, foreign), "another CA": issue(other, pub),
		"garbage": []byte("x")} {
		if err := p.checkRenewed(crt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
