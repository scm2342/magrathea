package server

import (
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/fsm"
)

// TestHideStaleRelays: an old relay entry of Nebula on a server node (RelaysThroughMe) is hidden when a device of the
// pair reported a direct tunnel at that time (the bug report of 2026-12-25); the real relay and the history stay.
func TestHideStaleRelays(t *testing.T) {
	min := time.Minute.Milliseconds()
	t0 := int64(1_000_000_000)
	rows := []pathRow{
		// The relay was real at t0: the device reported it.
		{from: "a", to: "b", source: "node", kind: "relay", relay: "n1", reporter: "n1", seen: t0, sameLAN: true},
		{from: "a", to: "b", source: "device", kind: "relay", relay: "n1", reporter: "a", seen: t0 - min},
		// At t0+3m the tunnel became direct; Nebula keeps the relay, and the node resends it at t0+4m.
		{from: "b", to: "a", source: "device", kind: "direct", reporter: "b", seen: t0 + 3*min},
		{from: "a", to: "b", source: "node", kind: "relay", relay: "n1", reporter: "n1", seen: t0 + 4*min, sameLAN: true},
		// A pair without device reports keeps its relay row.
		{from: "c", to: "d", source: "node", kind: "relay", relay: "n1", reporter: "n1", seen: t0 + 4*min},
		// A direct report that is too old says nothing about the relay row.
		{from: "e", to: "f", source: "device", kind: "direct", reporter: "e", seen: t0},
		{from: "e", to: "f", source: "node", kind: "relay", relay: "n1", reporter: "n1",
			seen: t0 + fsm.PathStale.Milliseconds() + min},
		// The own tunnel of a node through a relay (from = reporter) is a fact of the node: it stays.
		{from: "n2", to: "g", source: "node", kind: "relay", relay: "n1", reporter: "n2", seen: t0 + 4*min},
		{from: "g", to: "n2", source: "device", kind: "direct", reporter: "g", seen: t0 + 3*min},
	}
	got := hideStaleRelays(rows)
	hidden := map[int]bool{3: true}
	var want []pathRow
	for i, r := range rows {
		if !hidden[i] {
			want = append(want, r)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("got %d rows, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}
