package fsm

import (
	"testing"
)

// TestGatekeeperPrivacyFacts (plan 79 §4.9): the facts of the privacy notice count the gatekeepers that are not
// revoked and the ones with the right presence; before the gate nothing (the text of 0.59).
func TestGatekeeperPrivacyFacts(t *testing.T) {
	n := newGkNet(t)
	netID := n.f.payload.GetNetworkId()
	s := n.settings(n.managed)
	s.Presence = true
	gk, _ := n.createGatekeeper("wonko", s)
	n.createGatekeeper("other", n.settings(n.managed))
	f, err := privacyFacts(ctx, n.db, netID)
	if err != nil || f.Gatekeepers != 2 || f.GatekeeperPresence != 1 {
		t.Fatalf("the facts: %d %d %v", f.Gatekeepers, f.GatekeeperPresence, err)
	}
	n.exec(`UPDATE gatekeepers SET revoked_ms = 1 WHERE id = ?`, gk)
	if f, err = privacyFacts(ctx, n.db, netID); err != nil || f.Gatekeepers != 1 || f.GatekeeperPresence != 0 {
		t.Fatalf("after a revocation: %d %d %v", f.Gatekeepers, f.GatekeeperPresence, err)
	}
	n.exec(`DELETE FROM enabled_features WHERE feature = ?`, featureGatekeeper)
	if f, err = privacyFacts(ctx, n.db, netID); err != nil || f.Gatekeepers != 0 {
		t.Fatalf("before the gate: %d %v", f.Gatekeepers, err)
	}
}
