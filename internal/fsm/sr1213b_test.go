package fsm

import (
	"math"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestS299ExpiryOverflow (SR-2026-12-13b): the limit of the expiry of S-280 does not overflow: a creation time near
// the minimum of int64 with the maximum expiry made a proposal that never expires.
func TestS299ExpiryOverflow(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	for name, f := range map[string]func(c *raftv1.ChangeSet){
		"overflow": func(c *raftv1.ChangeSet) { c.CreatedMs, c.ExpiresMs = math.MinInt64+1, math.MaxInt64 },
		"negative": func(c *raftv1.ChangeSet) { c.CreatedMs = -1 },
		"before":   func(c *raftv1.ChangeSet) { c.ExpiresMs = c.GetCreatedMs() - 1 },
	} {
		if res := n.apply(n.proposeEdit(n.owner, ops(n.group("g-"+name)), f)); res.Reason == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}
