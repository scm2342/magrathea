package fsm

import (
	"slices"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestWorkloadSuspendReview (S-636, SR-2026-12-29): the review of a suspension says that the instances do not renew,
// and when the expiry step removes the first and the last of them.
func TestWorkloadSuspendReview(t *testing.T) {
	n := newWorkloadNet(t)
	w := n.class()
	mustApply(t, n.applyV2(ops(w)))
	day, hour := 24*time.Hour.Milliseconds(), time.Hour.Milliseconds()
	n.instance(w.Id, "mem", "memory", n.now, n.now+day)
	n.instance(w.Id, "file", "file", n.now, n.now+day)
	rv, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetWorkloadClassState{ClassId: w.Id, State: "suspended"}),
		n.now)
	if err != nil {
		t.Fatal(err)
	}
	// the outage budget of the profile (1h) plus one hour after the end of the memory instance
	first := time.UnixMilli(n.now + day + 2*hour).UTC().Format(time.RFC3339)
	last := time.UnixMilli(n.now + 2*day).UTC().Format(time.RFC3339)
	if !slices.ContainsFunc(rv.Warnings, func(s string) bool {
		return strings.Contains(s, "2 instances") && strings.Contains(s, first) && strings.Contains(s, last)
	}) {
		t.Errorf("the review of the suspension (%s, %s): %q", first, last, rv.Warnings)
	}
}
