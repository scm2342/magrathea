package main

import (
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
