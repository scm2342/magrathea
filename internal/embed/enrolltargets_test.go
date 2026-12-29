package embed

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestEnrollTargets (S-630): the enrollment asks the endpoints of the join text with its pins first, then the API
// endpoints of the other nodes of the verified chain with their pins, so that one stopped node does not stop it.
func TestEnrollTargets(t *testing.T) {
	m := &signv1.Manifest{NetworkId: "net_1"}
	var keys []sign.Signer
	for i, id := range []string{"n1", "n2"} {
		k, _, _ := sign.GenerateEd25519()
		keys = append(keys, k)
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: id, Role: signv1.ManifestNode_ROLE_VOTER,
			ApiPubkey: k.Public().Key, CaCertificate: []byte(id + "\n"),
			ApiEndpoints: []string{fmt.Sprintf("https://%s:4243", id)}, TlsSpkiHash: bytes.Repeat([]byte{byte(i + 1)}, 32)})
	}
	body, err := manifest.First(m)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sign.Sign(sign.PurposeManifest, body, keys...)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := manifest.New(signed, manifest.Fingerprint(signed))
	if err != nil {
		t.Fatal(err)
	}
	in := &Instance{desc: &signv1.Descriptor{Endpoints: []string{"https://n1:4243", "https://10.0.0.1:4243"},
		Pins: [][]byte{bytes.Repeat([]byte{1}, 32)}}}
	var got []string
	for _, x := range in.enrollTargets(nil) {
		got = append(got, x.url)
	}
	if want := []string{"https://n1:4243", "https://10.0.0.1:4243"}; !slices.Equal(got, want) {
		t.Errorf("without a chain: %q, want %q", got, want)
	}
	got = nil
	ts := in.enrollTargets(chain)
	for _, x := range ts {
		got = append(got, x.url)
	}
	if want := []string{"https://n1:4243", "https://10.0.0.1:4243", "https://n2:4243"}; !slices.Equal(got, want) {
		t.Fatalf("with the chain: %q, want %q", got, want)
	}
	if !bytes.Equal(ts[2].pins[0], bytes.Repeat([]byte{2}, 32)) || len(ts[2].pins) != 1 {
		t.Errorf("the pins of n2: %x", ts[2].pins)
	}
}
