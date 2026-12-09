package fsm

import (
	"fmt"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// TestRolloutDoneSealAhead (S-195, SR-2026-12-09): one node can not end a rollout as done at once with a seal time at
// the tolerance ahead (SealAhead accepts it): the canary phase counts with the time of the state.
func TestRolloutDoneSealAhead(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	n.addProfileToken("fleet", "auto", 0)
	for i := range 25 {
		mustApply(t, n.apply(n.enroll("fleet", fmt.Sprintf("web%02d", i), nil)))
	}
	data, _ := n.propose(n.owner, ops(&raftv1.SetPolicy{Text: "allow from any to any tcp/22\n"}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	var start uint64
	_ = n.db.QueryRow(`SELECT start_index FROM rollouts`).Scan(&start)
	env := &raftv1.Envelope{}
	_ = proto.Unmarshal(n.rolloutCmd(raftv1.CommandType_COMMAND_TYPE_END_ROLLOUT, &raftv1.EndRollout{StartIndex: start,
		State: "done"}), env)
	ms := n.now + timeToleranceMs // the leader accepts this seal time
	entry := sealEnvelope(t, env, n.nodeID(), ms, n.f.node)
	if err := SealAhead(entry, time.UnixMilli(n.now)); err != nil {
		t.Fatalf("the leader refuses the seal: %v", err)
	}
	res := n.apply(entry)
	var state string
	_ = n.db.QueryRow(`SELECT state FROM rollouts`).Scan(&state)
	if !res.Rejected() || state == "done" {
		t.Fatalf("the rollout is %s at once, without a canary report (reason %q)", state, res.Reason)
	}
}
