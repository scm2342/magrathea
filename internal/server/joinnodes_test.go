package server

import (
	"bytes"
	"slices"
	"testing"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestClassJoinNodes (S-630): the join text of a class has the endpoints of this node first, then the API endpoints of
// the other active nodes of the manifest, and the pins of all of them.
func TestClassJoinNodes(t *testing.T) {
	m := &signv1.Manifest{Nodes: []*signv1.ManifestNode{
		{Id: "n1", ApiEndpoints: []string{"https://n1:4243"}, TlsSpkiHash: bytes.Repeat([]byte{1}, 32)},
		{Id: "n2", ApiEndpoints: []string{"https://n2:4243", "https://n1:4243"}, TlsSpkiHash: bytes.Repeat([]byte{2}, 32)},
		{Id: "n3", TlsSpkiHash: bytes.Repeat([]byte{3}, 32)}, // no API endpoint
	}}
	eps, pins := joinNodes(m, "n1", []string{"https://n1:4243"}, bytes.Repeat([]byte{1}, 32))
	if want := []string{"https://n1:4243", "https://n2:4243"}; !slices.Equal(eps, want) {
		t.Errorf("endpoints %q, want %q", eps, want)
	}
	if len(pins) != 2 || !bytes.Equal(pins[0], bytes.Repeat([]byte{1}, 32)) || !bytes.Equal(pins[1], bytes.Repeat([]byte{2}, 32)) {
		t.Errorf("pins %x", pins)
	}
}
