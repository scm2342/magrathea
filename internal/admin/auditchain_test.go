package admin

import (
	"context"
	"testing"
	"time"
)

// TestAuditChainOfANode (F22 of plan 30): the events of a real node are in the hash chain, and the reader checks
// it.
func TestAuditChainOfANode(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	for i := 0; i < 150; i++ {
		events, err := alice.AuditEvents(ctx, time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		chained, links, err := CheckAuditChain(events)
		if err != nil {
			t.Fatal(err)
		}
		if chained >= 2 && links >= 1 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("no events in the hash chain")
}
