package admin

import (
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestLivePathAgo (GUI review 0.54 group B: R3 H2): the age of a live path is the short text of the other ages
// ("3h ago"), not a Go duration ("498828h0m0s ago").
func TestLivePathAgo(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	p := &apiv1.LivePath{From: "laptop", To: "nas", Kind: "direct", Reporter: "n1",
		SeenMs: now.Add(-3*time.Hour - 20*time.Minute).UnixMilli()}
	if got, want := LivePathText(p, now), "laptop -> nas: direct (server node n1; 3h ago)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	p.SeenMs = now.Add(-20 * 24 * time.Hour).UnixMilli()
	if got, want := LivePathText(p, now), "laptop -> nas: direct (server node n1; 20d ago)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
