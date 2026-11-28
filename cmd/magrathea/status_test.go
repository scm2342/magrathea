package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestManifestLine: the line of the freshness statement in magrathea status (ADR-0043).
func TestManifestLine(t *testing.T) {
	now := time.Date(2026, 11, 27, 22, 0, 0, 0, time.UTC)
	if l := manifestLine(3, 0, 0, now); !strings.Contains(l, "no freshness statement") {
		t.Error(l)
	}
	if l := manifestLine(3, 3, now.Add(-2*time.Hour).UnixMilli(), now); !strings.Contains(l, "2h0m0s ago") || strings.Contains(l, "WARNING") {
		t.Error(l)
	}
	if l := manifestLine(3, 3, now.Add(-8*24*time.Hour).UnixMilli(), now); !strings.Contains(l, "WARNING") {
		t.Error(l)
	}
	if l := manifestLine(4, 3, now.Add(-time.Hour).UnixMilli(), now); !strings.Contains(l, "not confirmed yet") ||
		strings.Contains(l, "confirmed by the voters at") {
		t.Error(l)
	}
}

// TestRouteLines (plan 31, question 169): the routes in magrathea status; a route whose network is a local network
// of the host: the local network wins (the metric), unless the route is forced.
func TestRouteLines(t *testing.T) {
	yml := []byte(`tun:
  unsafe_routes:
    - route: 192.168.2.0/24
      via: 10.87.0.17
      metric: 30000
    - route: 10.20.0.0/16
      via: 10.87.0.17
    - route: 172.16.0.0/12
      via: 10.87.0.18
      metric: 30000
    - route: 192.168.9.0/24
      via: 10.87.0.17
    - route: 0.0.0.0/0
      via: 10.87.0.18
      install: false
`)
	locals := map[string][]netip.Prefix{
		"eth2":  {netip.MustParsePrefix("192.168.2.0/24")},
		"wlan0": {netip.MustParsePrefix("10.20.5.0/24")},
		"eth3":  {netip.MustParsePrefix("192.168.9.0/24")},
	}
	got := strings.Join(routeLines(yml, locals), "\n")
	for _, want := range []string{
		"192.168.2.0/24 on the local network of eth2 (the local network wins; routes.forced: the overlay)",
		"10.20.0.0/16 through the overlay, but 10.20.5.0/24 of wlan0 stays local",
		"172.16.0.0/12 through the overlay",
		"192.168.9.0/24 through the overlay (forced: it replaces the route of the local network of eth3)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("without %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "0.0.0.0/0") {
		t.Errorf("the route of the exit node (not installed):\n%s", got)
	}
}
