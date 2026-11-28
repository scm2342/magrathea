package server

import (
	"strings"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/pki"
)

// TestCAExpiryWarnings (F11 of plan 30): node list warns when the CA of a node ends in less than six months (plan
// 08), and strongly when it ends in less than one month.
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
}
