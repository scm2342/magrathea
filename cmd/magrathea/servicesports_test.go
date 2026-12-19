package main

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/devservice"
)

// TestParseServicePorts (plan 61 §8): -port of services publish is a list of ports, each with an optional local backend.
func TestParseServicePorts(t *testing.T) {
	ports, backends, err := devservice.ParsePorts("443, 8443=[::1]:9443,80=127.0.0.1:8080")
	if err != nil || !slices.Equal(ports, []uint32{443, 8443, 80}) ||
		!maps.Equal(backends, map[uint32]string{8443: "[::1]:9443", 80: "127.0.0.1:8080"}) {
		t.Errorf("%v %v %v", ports, backends, err)
	}
	for _, bad := range []string{"", ",", "0", "65536", "http", "=127.0.0.1:80"} {
		if _, _, err := devservice.ParsePorts(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

// TestServiceUserFlags (plan 61 §8, use 3): -to with the keyword own, -for and -until, and the flags of allow.
func TestServiceUserFlags(t *testing.T) {
	if g, own := devservice.ParseAudience("own, team,web"); !own || !slices.Equal(g, []string{"team", "web"}) {
		t.Errorf("parseAudience: %v %v", g, own)
	}
	for v, want := range map[string]time.Duration{"": 0, "30m": 30 * time.Minute, "8h": 8 * time.Hour,
		"7d": 7 * 24 * time.Hour} {
		if d, err := devservice.ParseLifetime(v); err != nil || d != want {
			t.Errorf("devservice.ParseLifetime(%q): %v %v", v, d, err)
		}
	}
	for _, bad := range []string{"0d", "-1h", "0s", "x", "1.5d"} {
		if _, err := devservice.ParseLifetime(bad); err == nil {
			t.Errorf("devservice.ParseLifetime(%q): no error", bad)
		}
	}
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	if u, err := devservice.ParseUntil("2d", now); err != nil || !u.Equal(now.Add(48*time.Hour)) {
		t.Errorf("parseUntil 2d: %v %v", u, err)
	}
	if u, err := devservice.ParseUntil("2026-12-24T18:00:00Z", now); err != nil || u.Hour() != 18 {
		t.Errorf("parseUntil RFC 3339: %v %v", u, err)
	}
	if _, err := devservice.ParseUntil("tomorrow", now); err == nil {
		t.Error("parseUntil tomorrow: no error")
	}
	r, err := devservice.AllowRequest(false, "3000-3999, 8080", "own,team", "7d", now)
	if a := r.GetAllow(); err != nil || len(a.GetPorts()) != 2 || a.GetPorts()[0].GetTo() != 3999 ||
		a.GetPorts()[1].GetFrom() != 8080 || !a.GetOwn() || a.GetUntilMs() != now.Add(7*24*time.Hour).UnixMilli() {
		t.Errorf("allowRequest: %v %v", r, err)
	}
	if r, err := devservice.AllowRequest(true, "", "", "", now); err != nil || !r.GetClear() {
		t.Errorf("allowRequest -clear: %v %v", r, err)
	}
	for _, c := range [][3]string{{"", "own", "7d"}, {"3000-2000", "own", "7d"}, {"0-10", "own", "7d"},
		{"3000", "", "7d"}, {"3000", "own", ""}} {
		if _, err := devservice.AllowRequest(false, c[0], c[1], c[2], now); err == nil {
			t.Errorf("allowRequest %v: no error", c)
		}
	}
	if _, err := devservice.AllowRequest(true, "3000", "", "", now); err == nil {
		t.Error("-clear with -ports: no error")
	}
}
