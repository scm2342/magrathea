package fsm

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
)

// workloadNet is a network with the profile app of a class (the group app, strict outbound) and a group web.
type workloadNet struct {
	*adminNet
	prof, appGroup, webGroup string
}

func newWorkloadNet(t *testing.T) *workloadNet {
	t.Helper()
	n := &workloadNet{adminNet: newAdminNet(t)}
	n.enableAll()
	g, web := n.group("app"), n.group("web")
	p := n.profile("app", g.Id)
	p.Flags, p.StrictOutbound = nil, true
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, web, p), nil)))
	n.prof, n.appGroup, n.webGroup = p.Id, g.Id, web.Id
	return n
}

// class is a valid PutWorkloadClass of the class app.
func (n *workloadNet) class() *raftv1.PutWorkloadClass {
	return &raftv1.PutWorkloadClass{Id: newID(n.t, ids.WorkloadClass, n.f.now), Name: "app", ProfileId: n.prof,
		MaxInstances: 10}
}

// classToken is a valid CreateWorkloadToken for the class with the value.
func (n *workloadNet) classToken(class, value string, uses uint32) *raftv1.CreateWorkloadToken {
	return &raftv1.CreateWorkloadToken{Id: newID(n.t, ids.WorkloadToken, n.f.now), ClassId: class,
		Hash: tokenHash(value), ProofPubkey: joindesc.TokenProofKey(value).Public().Key, MaxUses: uses,
		ExpiresMs: n.now + time.Hour.Milliseconds()}
}

// applyV2 applies a change set version 2 of the owner with a step-up, or returns the rejection of its preview.
func (n *workloadNet) applyV2(list []*raftv1.Operation) Result {
	if _, err := Preview(ctx, n.db, n.owner.user, list, n.now); err != nil {
		return Result{Reason: err.Error()}
	}
	return n.apply(n.changeSetV2(n.owner, list, v2{stepUp: true}))
}

// TestWorkloadTokenNotForDevices (DR-4 of plan 73): a token of a class never enrolls a normal device, and a value is
// never the value of a class token and of a join token.
func TestWorkloadTokenNotForDevices(t *testing.T) {
	n := newWorkloadNet(t)
	w := n.class()
	mustApply(t, n.applyV2(ops(w)))
	mustApply(t, n.applyV2(ops(n.classToken(w.Id, "wl-secret", 5))))
	res := n.apply(n.enroll("wl-secret", "laptop", proofOf(t, "wl-secret", nil)))
	if res.Reason == "" {
		t.Fatal("a class token enrolled a device")
	}
	if n.count(`SELECT count(*) FROM devices WHERE name = 'laptop'`) != 0 {
		t.Error("the device is in the state")
	}
	// The same hash in both tables: refused in both directions.
	wantReject(t, n.applyV2(ops(n.token("wl-secret", "user", n.owner.user, "auto", 1))), "hash of a class token")
	mustApply(t, n.applyV2(ops(n.token("join-secret", "user", n.owner.user, "auto", 1))))
	wantReject(t, n.applyV2(ops(n.classToken(w.Id, "join-secret", 1))), "hash of a join token")
}

func TestWorkloadClassPut(t *testing.T) {
	n := newWorkloadNet(t)
	w := n.class()
	if r := (&changeSet{}).operationsRisk(ops(w)); r != RiskCritical {
		t.Errorf("risk %v, want critical", r)
	}
	mustApply(t, n.applyV2(ops(w)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetRemoveWorkloadClass().GetClassId() != w.Id {
		t.Errorf("the undo of a new class %v", u)
	}
	var life int64
	var state string
	if err := n.db.QueryRow(`SELECT token_lifetime_ms, state FROM workload_classes WHERE id = ?`, w.Id).Scan(&life,
		&state); err != nil || life != defWorkloadTokenLife.Milliseconds() || state != "active" {
		t.Fatalf("class %d %s %v", life, state, err)
	}
	// A change keeps the other fields with keep; the undo has the class before.
	mustApply(t, n.applyV2(ops(&raftv1.PutWorkloadClass{Id: w.Id, Name: "app", ProfileId: n.prof, Identity: true,
		Keep: []string{"max_instances", "token_lifetime_ms"}})))
	got, err := WorkloadClassOf(ctx, n.db, w.Id)
	if err != nil || got.GetMaxInstances() != 10 || !got.GetIdentity() || got.GetTokenLifetimeMs() != 0 {
		t.Fatalf("after keep: %v %v", got, err)
	}
	if u := n.lastUndo(); len(u) != 1 || u[0].GetPutWorkloadClass().GetIdentity() {
		t.Errorf("the undo of a change %v", u)
	}
	renamed := proto.Clone(w).(*raftv1.PutWorkloadClass)
	renamed.Name = "app2"
	wantReject(t, n.applyV2(ops(renamed)), "name of a class does not change")
	for _, c := range []struct {
		edit func(*raftv1.PutWorkloadClass)
		want string
	}{
		{func(o *raftv1.PutWorkloadClass) { o.MaxInstances = 0 }, "instances"},
		{func(o *raftv1.PutWorkloadClass) { o.MaxInstances = 1001 }, "instances"},
		{func(o *raftv1.PutWorkloadClass) { o.TokenLifetimeMs = (31 * 24 * time.Hour).Milliseconds() }, "token lifetime"},
		{func(o *raftv1.PutWorkloadClass) { o.Name = "Bad_Name" }, "DNS label"},
		{func(o *raftv1.PutWorkloadClass) { o.Name = "any" }, "reserved"},
		{func(o *raftv1.PutWorkloadClass) { o.K8SNamespace = "apps" }, "Kubernetes binding"},
		{func(o *raftv1.PutWorkloadClass) { o.Keep = []string{"name"} }, "keep"},
	} {
		o := n.class()
		o.Name = "other"
		c.edit(o)
		wantReject(t, n.applyV2(ops(o)), c.want)
	}
	// The label is reserved: not the name of another class, and a device or a user can not get it.
	same := n.class()
	wantReject(t, n.applyV2(ops(same)), "the name of a workload class")
	wantReject(t, n.applyV2(ops(&raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "app", DisplayName: "x"})),
		"workload class")
	// The profile of a class is not the profile of another class.
	other := n.class()
	other.Name = "other"
	wantReject(t, n.applyV2(ops(other)), "profile of another class")
}

// TestWorkloadClassRules: the profile of a class has strict outbound and no join token, and its groups are
// destination-only (plan 73 §2, §12).
func TestWorkloadClassRules(t *testing.T) {
	n := newWorkloadNet(t)
	w := n.class()
	mustApply(t, n.applyV2(ops(w)))
	wantReject(t, n.applyV2(ops(n.token("p-tok", "profile", n.prof, "auto", 1))), "workload class app must stay")
	wantReject(t, n.applyV2(ops(&raftv1.SetGroupMembers{GroupId: n.appGroup, UserIds: []string{n.owner.user}})),
		"group of a workload class")
	other := n.profile("other", n.appGroup)
	wantReject(t, n.applyV2(ops(other)), "group of a workload class")
	wantReject(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from group:app to group:web tcp/443\n"})),
		"destination-only")
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from group:web to group:app tcp/443\n"})))
}

func TestWorkloadTokens(t *testing.T) {
	n := newWorkloadNet(t)
	w := n.class()
	mustApply(t, n.applyV2(ops(w)))
	one, many := n.classToken(w.Id, "one", 1), n.classToken(w.Id, "many", 5)
	if r := (&changeSet{}).operationsRisk(ops(one)); r != RiskMedium {
		t.Errorf("risk of a token with one use %v", r)
	}
	if r := (&changeSet{}).operationsRisk(ops(many)); r != RiskHigh {
		t.Errorf("risk of a token with more uses %v", r)
	}
	mustApply(t, n.applyV2(ops(one, many)))
	for _, c := range []struct {
		edit func(*raftv1.CreateWorkloadToken)
		want string
	}{
		{func(o *raftv1.CreateWorkloadToken) { o.MaxUses = 0 }, "uses"},
		{func(o *raftv1.CreateWorkloadToken) { o.ProofPubkey = nil }, "proof key"},
		{func(o *raftv1.CreateWorkloadToken) { o.ExpiresMs = n.now + (25 * time.Hour).Milliseconds() }, "lifetime"},
		{func(o *raftv1.CreateWorkloadToken) { o.Instance = "Not A Label" }, "DNS label"},
		{func(o *raftv1.CreateWorkloadToken) { o.ClassId = newID(t, ids.WorkloadClass, n.f.now) }, "no class"},
	} {
		o := n.classToken(w.Id, "x-"+c.want, 1)
		c.edit(o)
		wantReject(t, n.applyV2(ops(o)), c.want)
	}
	if u := n.lastUndo(); len(u) != 2 || u[0].GetRevokeWorkloadToken().GetTokenId() == "" {
		t.Errorf("the undo of the tokens %v", u)
	}
	rev := &raftv1.RevokeWorkloadToken{TokenId: one.Id}
	if r := (&changeSet{}).operationsRisk(ops(rev)); r != RiskLow {
		t.Errorf("risk of a revocation %v", r)
	}
	mustApply(t, n.applyV2(ops(rev)))
	wantReject(t, n.applyV2(ops(rev)), "no token")
	// Suspend (low) and resume (high).
	sus := &raftv1.SetWorkloadClassState{ClassId: w.Id, State: "suspended"}
	res := &raftv1.SetWorkloadClassState{ClassId: w.Id, State: "active"}
	if (&changeSet{}).operationsRisk(ops(sus)) != RiskLow || (&changeSet{}).operationsRisk(ops(res)) != RiskHigh {
		t.Error("the risk of the state")
	}
	mustApply(t, n.applyV2(ops(sus)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetWorkloadClassState().GetState() != "active" {
		t.Errorf("the undo of a suspend %v", u)
	}
	// The removal takes the tokens with it.
	mustApply(t, n.applyV2(ops(&raftv1.RemoveWorkloadClass{ClassId: w.Id})))
	if n.count(`SELECT count(*) FROM workload_tokens`) != 0 || n.count(`SELECT count(*) FROM workload_classes`) != 0 {
		t.Error("the class or its tokens stay")
	}
}

// TestWorkloadClassK8s (DR-9): the binding to a ServiceAccount of a pinned cluster; not the namespace of the proxies,
// not the operator; the cluster can not go while a class names it.
func TestWorkloadClassK8s(t *testing.T) {
	k := newK8sNet(t)
	cl := k.cluster()
	mustApply(t, k.putCluster(cl))
	g := k.group("app")
	p := k.profile("app", g.Id)
	p.Flags, p.StrictOutbound = nil, true
	mustApply(t, k.applyV2(ops(g, p)))
	w := &raftv1.PutWorkloadClass{Id: newID(t, ids.WorkloadClass, k.f.now), Name: "app", ProfileId: p.Id,
		MaxInstances: 3, K8SClusterId: cl.Id, K8SNamespace: "magrathea-system", K8SServiceAccount: "app",
		K8SServiceAccountUid: "0f0e"}
	wantReject(t, k.applyV2(ops(w)), "namespace of the proxies")
	w.K8SNamespace, w.K8SServiceAccount = "magrathea-system", "magrathea-operator"
	wantReject(t, k.applyV2(ops(w)), "")
	w.K8SNamespace, w.K8SServiceAccount = "apps", "app"
	mustApply(t, k.applyV2(ops(w)))
	wantReject(t, k.applyV2(ops(&raftv1.RemoveK8SCluster{ClusterId: cl.Id})), "workload class names the cluster")
	if !strings.HasPrefix(w.Id, ids.WorkloadClass+"_") {
		t.Error(w.Id)
	}
}

// TestWorkloadTokenClockSkew: the client sets the end of a token with its own clock (the default: the token lifetime
// of the class). A client clock ahead of the server nodes by less than the permitted skew is not refused; a token
// longer than the lifetime by more than the skew is.
func TestWorkloadTokenClockSkew(t *testing.T) {
	n := newWorkloadNet(t)
	w := n.class()
	mustApply(t, n.applyV2(ops(w)))
	life := w.GetTokenLifetimeMs()
	if life == 0 {
		life = (24 * time.Hour).Milliseconds()
	}
	ahead := n.classToken(w.Id, "wl-ahead", 1)
	ahead.ExpiresMs = n.now + life + time.Second.Milliseconds()
	mustApply(t, n.applyV2(ops(ahead)))
	long := n.classToken(w.Id, "wl-long", 1)
	long.ExpiresMs = n.now + life + time.Hour.Milliseconds()
	if res := n.applyV2(ops(long)); !strings.Contains(res.Reason, "token lifetime") {
		t.Errorf("a token longer than the lifetime: %q", res.Reason)
	}
}
