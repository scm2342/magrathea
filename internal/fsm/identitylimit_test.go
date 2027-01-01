package fsm

import (
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestIdentityLimitAlert (ADR-0104 item 9): the alert alert.identity_limit of the leader is a webhook event with the
// object of the identity (its type and its name from the state), only after the gate check/fixes-0.60 (a node of an
// older release refuses the kind). The object must be a service identity, a publication or a workload class of the
// network.
func TestIdentityLimitAlert(t *testing.T) {
	set := &raftv1.SetWebhook{Url: "https://hooks.example.com", Events: []string{EventIdentityLimit},
		SealedSecret: make([]byte, 80), SealedUrl: make([]byte, 80)}
	alert := func(n *adminNet, id string) []byte {
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ALERT,
			&raftv1.RecordAlert{Kind: EventIdentityLimit, TimeMs: n.now, ObjectId: id})
	}
	webhook := func(n *adminNet) {
		n.exec(`INSERT INTO webhooks (network_id, url, events, sealed_secret, set_ms, sealed_url)
			SELECT id, 'https://hooks.example.com', '', x'04', 1, x'05' FROM networks`)
	}
	t.Run("before the gate", func(t *testing.T) {
		n := newAdminNet(t)
		n.oldNode(FeatureFixes060)
		webhook(n)
		wantReject(t, n.apply(alert(n, "wlc_x")), "check/fixes-0.60")
		wantReject(t, n.apply(n.changeSetV2(n.owner, ops(set), v2{stepUp: true, effects: make([]byte, 32)})),
			"check/fixes-0.60")
	})
	n := newWorkloadNet(t)
	w := n.class()
	w.Identity = true
	mustApply(t, n.applyV2(ops(w)))
	webhook(n.adminNet)
	wantReject(t, n.apply(alert(n.adminNet, "dev_x")), "service identity, a publication or a workload class")
	wantReject(t, n.apply(alert(n.adminNet, "wlc_unknown")), "unknown workload_class")
	mustApply(t, n.apply(alert(n.adminNet, w.Id)))
	var objects string
	if err := n.db.QueryRow(`SELECT objects FROM webhook_events WHERE kind = ?`, EventIdentityLimit).
		Scan(&objects); err != nil || !strings.Contains(objects, `{"type":"workload_class","id":"`+w.Id+`","name":"app",`) {
		t.Fatalf("the event: %q %v", objects, err)
	}
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(set), v2{stepUp: true})))
}

