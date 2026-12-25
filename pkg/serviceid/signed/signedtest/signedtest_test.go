package signedtest

import (
	"encoding/hex"
	"testing"

	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
)

// TestNetworkFingerprint: signed.TestNetwork is the fingerprint of the test manifest (the keys are fixed).
func TestNetworkFingerprint(t *testing.T) {
	if got := hex.EncodeToString(manifest.Fingerprint(Manifest())); got != signed.TestNetwork {
		t.Fatalf("the fingerprint of the test network is %s, signed.TestNetwork is %s", got, signed.TestNetwork)
	}
}
