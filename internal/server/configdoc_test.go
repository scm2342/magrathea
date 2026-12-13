package server

import (
	"context"
	"crypto/sha256"
	"slices"
	"testing"
	"time"
)

// TestReplacedProposals (S-300, SR-2026-12-13b): the audit record "withdrawn: replaced" goes only to a proposal that
// the replace rejected, not to one that an approver rejected at the same time (its record names the approver).
func TestReplacedProposals(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	var netID, user string
	if err := e.state.QueryRow(`SELECT id FROM networks`).Scan(&netID); err != nil {
		t.Fatal(err)
	}
	if err := e.state.QueryRow(`SELECT id FROM users ORDER BY id LIMIT 1`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"cs_replaced", "cs_by_approver", "cs_open"} {
		h := sha256.Sum256([]byte(id))
		state := map[string]string{"cs_open": "proposed"}[id]
		if state == "" {
			state = "rejected"
		}
		if _, err := e.state.Exec(`INSERT INTO change_sets (id, network_id, base_revision, author_user_id, state, signed,
			hash, created_ms, expires_ms, document) VALUES (?, ?, 1, ?, ?, x'00', ?, 1, 2, x'00')`, id, netID, user, state,
			h[:]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.state.Exec(`INSERT INTO change_set_approvals (change_set_id, user_id, decision, signed, time_ms)
		VALUES ('cs_by_approver', ?, 'reject', x'00', 1)`, user); err != nil {
		t.Fatal(err)
	}
	got, err := e.srv.replacedProposals(ctx, []string{"cs_replaced", "cs_by_approver", "cs_open"})
	if err != nil || !slices.Equal(got, []string{"cs_replaced"}) {
		t.Errorf("the replaced proposals: %v %v", got, err)
	}
}
