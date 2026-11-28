package server

import (
	"strings"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/pki"
)

// TestCAExpiryWarnings (F11 of plan 30): node list warns when the newest CA of a node ends in less than five
// months (the rotation of ADR-0047 starts at six months and did not happen), and strongly in less than one month.
func TestCAExpiryWarnings(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	node := func(name string, life time.Duration) *signv1.ManifestNode {
		ca, err := pki.NewCA(name, life, now.Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		pem, _ := ca.Cert.MarshalPEM()
		return &signv1.ManifestNode{Name: name, CaCertificate: pem}
	}
	ws := caExpiryWarnings([]*signv1.ManifestNode{node("n1", 2*365*24*time.Hour), node("n2", 90*24*time.Hour),
		node("n3", 10*24*time.Hour)}, now)
	text := strings.Join(ws, "\n")
	if len(ws) != 2 || strings.Contains(text, "n1") || !strings.Contains(text, "n2") || !strings.Contains(text, "n3") {
		t.Fatalf("warnings:\n%s", text)
	}
	if !strings.Contains(text, "URGENT") || strings.Count(text, "URGENT") != 1 {
		t.Errorf("one urgent warning (n3):\n%s", text)
	}
	// ADR-0047: the newest CA counts. A node with a next CA of 2 years is good; 160 days is no warning yet (the
	// rotation starts at 180 days); a waiting rotation warns.
	n4 := node("n4", 10*24*time.Hour)
	n4.NextCaCertificate = node("n4", 2*365*24*time.Hour).GetCaCertificate()
	n5 := node("n5", 160*24*time.Hour)
	ws = caExpiryWarnings([]*signv1.ManifestNode{n4, n5}, now)
	if len(ws) != 0 {
		t.Errorf("warnings for n4 and n5: %v", ws)
	}
	if w := strings.Join(caRotationWarnings([]string{"n5"}, true), "\n"); !strings.Contains(w, "n5") ||
		!strings.Contains(w, "magrathea admin node rotate-ca n5") {
		t.Errorf("waiting rotation: %q", w)
	}
}
