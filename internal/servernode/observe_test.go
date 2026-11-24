package servernode

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/server"
)

func tunnel(t *testing.T, fp, issuer byte, name, network string) nebulactl.Tunnel {
	t.Helper()
	raw := map[string]any{"vpnAddrs": []string{network}, "localIndex": int(fp), "cert": map[string]any{
		"fingerprint": hex.EncodeToString(bytes.Repeat([]byte{fp}, 32)),
		"details": map[string]any{"name": name, "networks": []string{network},
			"issuer": hex.EncodeToString(bytes.Repeat([]byte{issuer}, 32))}}}
	b, _ := json.Marshal(raw)
	var tn nebulactl.Tunnel
	if err := json.Unmarshal(b, &tn); err != nil {
		t.Fatal(err)
	}
	return tn
}

// TestUnlogged (question 99): a certificate of a cluster CA that no issue log has is reported after the grace
// time; a logged certificate, a certificate of another CA and the own certificate of a node are not.
func TestUnlogged(t *testing.T) {
	cas := map[string]server.ClusterCA{hex.EncodeToString(bytes.Repeat([]byte{0xca}, 32)): {Node: "nod_1",
		IP4: netip.MustParseAddr("10.87.0.1")}}
	tunnels := []nebulactl.Tunnel{
		tunnel(t, 1, 0xca, "laptop.alice.home.internal", "10.87.0.16/16"), // logged
		tunnel(t, 2, 0xca, "rogue.home.internal", "10.87.0.99/16"),        // not logged
		tunnel(t, 3, 0xcb, "other.example", "10.87.0.17/16"),              // another CA
		tunnel(t, 4, 0xca, "n1", "10.87.0.1/16"),                          // the node itself
	}
	known := func(fp []byte) bool { return fp[0] == 1 }
	seen := map[string]time.Time{}
	t0 := time.Unix(1_800_000_000, 0)
	if got := unlogged(tunnels, cas, known, seen, t0, 10*time.Minute); len(got) != 0 || len(seen) != 1 {
		t.Fatalf("first sight: %v, seen %v", got, seen)
	}
	if got := unlogged(tunnels, cas, known, seen, t0.Add(9*time.Minute), 10*time.Minute); len(got) != 0 {
		t.Fatalf("within the grace time: %v", got)
	}
	got := unlogged(tunnels, cas, known, seen, t0.Add(10*time.Minute), 10*time.Minute)
	if len(got) != 1 || got[0].name != "rogue.home.internal" || !got[0].firstSeen.Equal(t0) || got[0].fingerprint[0] != 2 {
		t.Fatalf("after the grace time: %+v", got)
	}
	// The tunnel is gone: the entry is removed.
	unlogged(tunnels[:1], cas, known, seen, t0.Add(11*time.Minute), 10*time.Minute)
	if len(seen) != 0 {
		t.Errorf("seen after the tunnel closed: %v", seen)
	}
}
