package agent

import (
	"context"
	"testing"
	"time"
)

// TestOldVoterNode (ADR-0063): a node that is not a voter of the newest manifest of the agent is an old voter; after
// it served an older manifest, the agent asks it last for 10 minutes.
func TestOldVoterNode(t *testing.T) {
	n := startNode(t)
	now := time.Now()
	a := newAgent(t.TempDir(), func() time.Time { return now })
	if _, err := a.Join(context.Background(), n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	voter := a.chain.Current().GetNodes()[0].GetId()
	if a.oldVoter(voter) || !a.oldVoter("nod_unknown") {
		t.Errorf("oldVoter: the voter %v, an unknown node %v", a.oldVoter(voter), a.oldVoter("nod_unknown"))
	}
	a.oldVoters.Store(voter, now)
	if !a.recentOldVoter(voter) {
		t.Error("not a recent old voter")
	}
	a.testTargets = nil
	ts := a.targets()
	if len(ts) == 0 || ts[len(ts)-1].node != voter {
		t.Errorf("the old voter is not last: %v", ts)
	}
	now = now.Add(11 * time.Minute)
	if a.recentOldVoter(voter) {
		t.Error("an old voter after 10 minutes")
	}
}
