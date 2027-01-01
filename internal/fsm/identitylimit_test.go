package fsm

import (
	"fmt"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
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

// TestIdentityLimitReview (ADR-0104 item 9): the review warns when a change set brings a service identity or a workload
// class to 80 % of the limit or over it (over it: the host gets no table, each caller is unknown); not for a change
// that does not add callers, and not below 80 %.
func TestIdentityLimitReview(t *testing.T) {
	defer func(m int) { MaxIdentityCallers = m }(MaxIdentityCallers)
	limitWarning := func(t *testing.T, n *adminNet, list []*raftv1.Operation, want string) {
		t.Helper()
		rv, err := Preview(ctx, n.db, n.owner.user, list, n.now)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, w := range rv.Warnings {
			if strings.Contains(w, "of the limit") || strings.Contains(w, "than the limit") {
				got = append(got, w)
			}
		}
		if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || !strings.Contains(got[0], want)) {
			t.Errorf("the warnings of the limit: %q, want %q", got, want)
		}
	}
	// callers is the number of the callers of the first identity with the option in the current state.
	callers := func(t *testing.T, n *adminNet) int {
		t.Helper()
		s, err := compileState(ctx, n.db, n.netID())
		if err != nil {
			t.Fatal(err)
		}
		keys, err := statemodel.LoadCallerKeys(ctx, n.db)
		if err != nil {
			t.Fatal(err)
		}
		list, err := identityCallers(ctx, n.db, n.netID(), s, &identityModes{keys: keys})
		if err != nil || len(list) != 1 || list[0].n == 0 {
			t.Fatalf("the callers: %+v %v", list, err)
		}
		return list[0].n
	}

	t.Run("service", func(t *testing.T) {
		MaxIdentityCallers = 2000
		n := newAdminNet(t)
		n.enableAll()
		web1, _ := n.serviceHost("web1", true)
		share := n.group("share-git")
		mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles},
			&raftv1.SetPolicy{Text: "allow from any to group:share-git tcp/443\n"}), nil)))
		id := newID(t, ids.DeviceService, n.f.now)
		svc := func(identity bool) *raftv1.PutService {
			return &raftv1.PutService{Id: id, Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{443},
				Groups: []string{share.Id}, Identity: identity}
		}
		mustApply(t, n.apply(n.changeSet(n.owner, ops(svc(true)), nil)))
		c := callers(t, n)
		mustApply(t, n.apply(n.changeSet(n.owner, ops(svc(false)), nil)))
		limitWarning(t, n, ops(svc(true)), "")
		MaxIdentityCallers = c // 100 %
		limitWarning(t, n, ops(svc(true)), fmt.Sprintf("the service identity gitlab.web1: %d callers, 100 %% of the "+
			"limit %d (with more callers, the host gets no table, and each caller is unknown)", c, c))
		MaxIdentityCallers = c - 1
		limitWarning(t, n, ops(svc(true)), fmt.Sprintf("the service identity gitlab.web1: %d callers, more than the "+
			"limit %d: the host gets no table, and each caller is unknown", c, c-1))
		// A change that does not add callers: no warning.
		mustApply(t, n.apply(n.changeSet(n.owner, ops(svc(true)), nil)))
		limitWarning(t, n, ops(n.group("other")), "")
		// The policy adds the callers again.
		mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from any to any icmp\n"}), nil)))
		limitWarning(t, n, ops(&raftv1.SetPolicy{Text: "allow from any to group:share-git tcp/443\n"}),
			"more than the limit")
	})

	t.Run("workload", func(t *testing.T) {
		MaxIdentityCallers = 2000
		n := newWorkloadNet(t)
		w := n.class()
		mustApply(t, n.applyV2(ops(w, &raftv1.SetPolicy{Text: "allow from any to group:app tcp/80\n"})))
		n.instance(w.Id, "a", "memory", n.now, n.now+3600_000)
		n.instance(w.Id, "b", "memory", n.now, n.now+3600_000)
		w.Identity = true
		mustApply(t, n.applyV2(ops(w)))
		c := callers(t, n.adminNet)
		w.Identity = false
		mustApply(t, n.applyV2(ops(w)))
		w.Identity = true
		MaxIdentityCallers = c*5/4 + 1 // below 80 %
		limitWarning(t, n.adminNet, ops(w), "")
		MaxIdentityCallers = c * 5 / 4 // 80 % or more
		limitWarning(t, n.adminNet, ops(w), fmt.Sprintf("the workload class app: %d callers, %d %% of the limit",
			c, c*100/MaxIdentityCallers))
	})
}
