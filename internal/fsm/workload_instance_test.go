package fsm

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// instance puts an instance of the class into the state (the enrollment of step d comes later): an active device of
// the profile of the class with the name <name>.<class>, and an operational certificate from notBefore to notAfter
// (none when notAfter is 0). It returns the device ID.
func (n *workloadNet) instance(class, name, keys string, notBefore, notAfter int64) string {
	n.t.Helper()
	netID := n.f.payload.GetNetworkId()
	host, ip4, ip6, err := NextDeviceAddrs(ctx, n.db, netID, n.now)
	if err != nil {
		n.t.Fatal(err)
	}
	dev := newID(n.t, ids.Device, n.f.now)
	var className string
	if err := n.db.QueryRow(`SELECT name FROM workload_classes WHERE id = ?`, class).Scan(&className); err != nil {
		n.t.Fatal(err)
	}
	n.exec(`INSERT INTO devices (id, network_id, name, owner_user_id, owner_profile_id, state, nebula_pubkey,
		signing_pubkey, signing_key_id, key_epoch, host_number, ip4, ip6, created_ms, suspended_with_owner,
		restricted_until_ms, state_since_ms) VALUES (?, ?, ?, NULL, ?, 'active', ?, ?, ?, 0, ?, ?, ?, ?, 0, NULL, ?)`,
		dev, netID, name+"."+className, n.prof, randKey(n.t), randKey(n.t), randKey(n.t)[:16], host, ip4.String(),
		ip6.String(), n.now, n.now)
	n.exec(`INSERT INTO ip_allocations (network_id, host_number, device_id) VALUES (?, ?, ?)`,
		netID, host, dev)
	n.exec(`INSERT INTO workload_instances (device_id, class_id, name, keys, enrolled_ms) VALUES (?, ?, ?, ?, ?)`,
		dev, class, name, keys, n.now)
	if notAfter != 0 {
		n.exec(`INSERT INTO issued_certs VALUES (?, ?, ?, ?, 'operational', ?, ?, 0, NULL)`, randKey(n.t), netID, dev,
			n.f.manifest.GetNodes()[0].GetId(), notBefore, notAfter)
	}
	return dev
}

// TestWorkloadInstanceModel (plan 73 §2, DR-13): an instance has mg:service in place of mg:member, no outbound rule,
// and the name <instance>.<class>.<zone>; the profile of the class may have it; the maximum does not go below the
// number of instances; a revoked instance leaves its class.
func TestWorkloadInstanceModel(t *testing.T) {
	n := newWorkloadNet(t)
	w := n.class()
	mustApply(t, n.applyV2(ops(w)))
	dev := n.instance(w.Id, "i1", "file", n.now, n.now+time.Hour.Milliseconds())
	n.instance(w.Id, "i2", "file", n.now, n.now+time.Hour.Milliseconds())
	// A change set: the invariants of the classes permit the instances in the profile.
	mustApply(t, n.applyV2(ops(n.group("other"))))
	netID := n.f.payload.GetNetworkId()
	model, err := statemodel.Model(ctx, n.db, netID, "home.arpa", statemodel.CanonicalAPIPort)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(model.Hosts, func(h policy.Host) bool { return h.ID == dev })
	if i < 0 {
		t.Fatal("the instance is not in the model")
	}
	h := model.Hosts[i]
	if !h.Workload || !slices.Contains(h.Groups, pki.GroupService) || slices.Contains(h.Groups, pki.GroupMember) ||
		h.CertName != "i1.app.home.arpa" {
		t.Errorf("the host of the instance: %+v", h)
	}
	pol, err := policy.Parse("allow from any to group:app tcp/443\n")
	if err != nil {
		t.Fatal(err)
	}
	out, err := policy.Compile(pol, model)
	if err != nil {
		t.Fatal(err)
	}
	if hc := out.Hosts[dev]; hc == nil || len(hc.Firewall.Outbound) != 0 || hc.Firewall.Outbound == nil ||
		len(hc.Firewall.Inbound) == 0 {
		t.Errorf("the firewall of the instance: %+v", hc)
	}

	// DR-10: the maximum does not go below the number of instances.
	low := proto.Clone(w).(*raftv1.PutWorkloadClass)
	low.MaxInstances = 1
	wantReject(t, n.applyV2(ops(low)), "2 instances")

	// A revoked instance leaves its class: its name and its place are free.
	mustApply(t, n.applyV2(ops(&raftv1.SetDeviceState{DeviceId: dev, State: "revoked"})))
	if n.count(`SELECT count(*) FROM workload_instances WHERE class_id = ?`, w.Id) != 1 {
		t.Error("the revoked instance is in its class")
	}
	mustApply(t, n.applyV2(ops(low)))
}

// TestWorkloadInstanceExpiry (plan 73 DR-1, question 631): the expiry step revokes an instance with its keys only in
// memory one hour after the end of its certificate, and an instance with a key directory after one more lifetime.
// The removal of the class revokes the rest.
func TestWorkloadInstanceExpiry(t *testing.T) {
	n := newWorkloadNet(t)
	w := n.class()
	mustApply(t, n.applyV2(ops(w)))
	day, hour := 24*time.Hour.Milliseconds(), time.Hour.Milliseconds()
	end := n.now + day
	mem := n.instance(w.Id, "mem", "memory", n.now, end)
	file := n.instance(w.Id, "file", "file", n.now, end)
	other := n.instance(w.Id, "other", "encrypted", n.now, end+10*day)
	state := func(id string) string {
		t.Helper()
		var s string
		if err := n.db.QueryRow(`SELECT state FROM devices WHERE id = ?`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	mustApply(t, n.apply(n.expiryStep(end)))
	if state(mem) != "active" {
		t.Error("the memory instance ended at the end of its certificate (no grace)")
	}
	// The grace: the outage budget of the profile (1h) plus one hour; the step has the time of a full hour.
	mustApply(t, n.apply(n.expiryStep(end+3*hour)))
	if state(mem) != "revoked" || state(file) != "active" {
		t.Errorf("after the grace: memory %s, file %s", state(mem), state(file))
	}
	mustApply(t, n.apply(n.expiryStep(end+day+hour)))
	if state(file) != "revoked" || state(other) != "active" {
		t.Errorf("after one more lifetime: file %s, other %s", state(file), state(other))
	}
	if n.count(`SELECT count(*) FROM workload_instances`) != 1 {
		t.Error("the ended instances are in the class")
	}
	mustApply(t, n.applyV2(ops(&raftv1.RemoveWorkloadClass{ClassId: w.Id})))
	if state(other) != "revoked" || n.count(`SELECT count(*) FROM workload_instances`) != 0 {
		t.Errorf("after the removal of the class: %s", state(other))
	}
}

// enrollWorkload is an ENROLL_WORKLOAD of the node with a new instance key; edit changes the body before it is
// signed, and the command after it.
func (n *workloadNet) enrollWorkload(token, instance string, edit func(*apiv1.WorkloadEnrollBody),
	editCmd func(*raftv1.EnrollWorkload)) []byte {
	t := n.t
	t.Helper()
	signer, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	b := &apiv1.WorkloadEnrollBody{Version: 1, NetworkFingerprint: n.m.cfg.NetworkFingerprint,
		TokenHash: tokenHash(token), Class: "app", NebulaPubkey: randKey(t), SigningPubkey: signer.Public().Key,
		TimeMs: n.now, Keys: "file"}
	if edit != nil {
		edit(b)
	}
	signed, err := sign.SignMessage(sign.PurposeWorkloadEnroll, b, signer)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := sign.Sign(sign.PurposeWorkloadToken, signed.GetBody(), joindesc.TokenProofKey(token))
	if err != nil {
		t.Fatal(err)
	}
	_, ip4, ip6, err := NextDeviceAddrs(ctx, n.db, n.f.payload.GetNetworkId(), n.now)
	if err != nil {
		t.Fatal(err)
	}
	p := &raftv1.EnrollWorkload{DeviceId: newID(t, ids.Device, n.f.now), Ip4: ip4.String(), Ip6: ip6.String(),
		TimeMs: n.now, Body: signed, TokenProof: proof.GetSignatures(), Instance: instance}
	if editCmd != nil {
		editCmd(p)
	}
	return n.nodeCommand(n.f.node, n.f.manifest.GetNodes()[0].GetId(), raftv1.CommandType_COMMAND_TYPE_ENROLL_WORKLOAD, p)
}

// TestEnrollWorkloadChecks (plan 73 §3, §4, §13): the state machine checks the enrollment of an instance itself: the
// signatures of the instance key and of the token, the class, the keys (memory needs a ServiceAccount), the instance
// name, and the maximum.
func TestEnrollWorkloadChecks(t *testing.T) {
	n := newWorkloadNet(t)
	w := n.class()
	w.MaxInstances = 2
	mustApply(t, n.applyV2(ops(w)))
	mustApply(t, n.applyV2(ops(n.classToken(w.Id, "mgw_many", 10))))
	for _, c := range []struct {
		name, instance string
		edit           func(*apiv1.WorkloadEnrollBody)
		editCmd        func(*raftv1.EnrollWorkload)
		want           string
	}{
		{"memory", "a", func(b *apiv1.WorkloadEnrollBody) { b.Keys = "memory" }, nil, "key directory"},
		{"another class", "a", func(b *apiv1.WorkloadEnrollBody) { b.Class = "db" }, nil, "for the class app"},
		{"another network", "a", func(b *apiv1.WorkloadEnrollBody) { b.NetworkFingerprint = randKey(t) }, nil,
			"another network"},
		{"not the name of the body", "a", func(b *apiv1.WorkloadEnrollBody) { b.Instance = "b" }, nil, "not the name"},
		{"no label", "A_", nil, nil, "DNS label"},
		{"another instance key", "a", nil, func(p *raftv1.EnrollWorkload) {
			p.Body.Signatures = n.enrollWorkloadSignatures(t)
		}, "instance key"},
		{"no token proof", "a", nil, func(p *raftv1.EnrollWorkload) { p.TokenProof = nil }, "token proof"},
	} {
		wantReject(t, n.apply(n.enrollWorkload("mgw_many", c.instance, c.edit, c.editCmd)), c.want)
	}
	mustApply(t, n.apply(n.enrollWorkload("mgw_many", "a", nil, nil)))
	wantReject(t, n.apply(n.enrollWorkload("mgw_many", "a", nil, nil)), "has an instance a")
	mustApply(t, n.apply(n.enrollWorkload("mgw_many", "b", nil, nil)))
	wantReject(t, n.apply(n.enrollWorkload("mgw_many", "c", nil, nil)), "maximum of 2")
	if n.count(`SELECT uses FROM workload_tokens`) != 2 {
		t.Error("the uses of the token")
	}
	// The model: the new instances are service hosts.
	if n.count(`SELECT count(*) FROM workload_instances i JOIN devices d ON d.id = i.device_id
		WHERE d.name IN ('a.app', 'b.app') AND d.owner_profile_id = ?`, n.prof) != 2 {
		t.Error("the devices of the instances")
	}
}

// enrollWorkloadSignatures are signatures of another key over a body.
func (n *workloadNet) enrollWorkloadSignatures(t *testing.T) []*signv1.Signature {
	other, _, _ := sign.GenerateEd25519()
	s, _ := sign.Sign(sign.PurposeWorkloadEnroll, []byte("x"), other)
	return s.GetSignatures()
}

// TestEnrollWorkloadK8s (plan 73 §13 d3, DR-2, DR-9): an instance enrolls with the statement of the signer on a token
// of the ServiceAccount of the class; the instance name is the pod. The same pod enrolls again into its device with a
// newer token; the same token or an older one is a replay. A statement of another ServiceAccount, of other keys, or
// with a token proof too is refused.
func TestEnrollWorkloadK8s(t *testing.T) {
	k := newK8sNet(t)
	cl := k.cluster()
	mustApply(t, k.putCluster(cl))
	g := k.group("app")
	p := k.profile("app", g.Id)
	p.Flags, p.StrictOutbound = nil, true
	mustApply(t, k.applyV2(ops(g, p)))
	w := &raftv1.PutWorkloadClass{Id: newID(t, ids.WorkloadClass, k.f.now), Name: "app", ProfileId: p.Id,
		MaxInstances: 3, K8SClusterId: cl.Id, K8SNamespace: "apps", K8SServiceAccount: "app", K8SServiceAccountUid: "0f0e"}
	mustApply(t, k.applyV2(ops(w)))
	netID := k.f.payload.GetNetworkId()
	enroll := func(pod string, hash byte, iat int64, edit func(*signv1.K8SEnrollment, *raftv1.EnrollWorkload)) ([]byte, []byte) {
		t.Helper()
		signer, _, _ := sign.GenerateEd25519()
		b := &apiv1.WorkloadEnrollBody{Version: 1, NetworkFingerprint: k.m.cfg.NetworkFingerprint, Class: "app",
			NebulaPubkey: randKey(t), SigningPubkey: signer.Public().Key, TimeMs: k.now, Keys: "memory"}
		body, _ := sign.SignMessage(sign.PurposeWorkloadEnroll, b, signer)
		st := &signv1.K8SEnrollment{Version: 1, NetworkId: netID, NodeId: k.nodeID(), WorkloadClassId: w.Id,
			NebulaPubkey: b.NebulaPubkey, SigningPubkey: b.SigningPubkey, TokenHash: bytes.Repeat([]byte{hash}, 32),
			TokenIatMs: iat, Namespace: "apps", ServiceAccount: "app", ServiceAccountUid: "0f0e", Pod: pod, TimeMs: k.now}
		_, ip4, ip6, err := NextDeviceAddrs(ctx, k.db, netID, k.now)
		if err != nil {
			t.Fatal(err)
		}
		c := &raftv1.EnrollWorkload{DeviceId: newID(t, ids.Device, k.f.now), Ip4: ip4.String(), Ip6: ip6.String(),
			TimeMs: k.now, Body: body, Instance: pod}
		if edit != nil {
			edit(st, c)
		}
		c.K8SEnrollment, _ = sign.SignMessage(sign.PurposeK8sEnrollment, st, k.f.node)
		return k.nodeCommand(k.f.node, k.nodeID(), raftv1.CommandType_COMMAND_TYPE_ENROLL_WORKLOAD, c), b.NebulaPubkey
	}
	data, _ := enroll("pod-a", 1, 1000, nil)
	mustApply(t, k.apply(data))
	var dev, keys string
	if err := k.db.QueryRow(`SELECT device_id, keys FROM workload_instances WHERE name = 'pod-a'`).Scan(&dev, &keys); err != nil ||
		keys != "memory" {
		t.Fatalf("the instance: %q %v", keys, err)
	}
	data, _ = enroll("pod-a", 1, 2000, nil)
	wantReject(t, k.apply(data), "replay")
	data, _ = enroll("pod-a", 2, 500, nil)
	wantReject(t, k.apply(data), "replay")
	data, nebula := enroll("pod-a", 3, 3000, nil)
	mustApply(t, k.apply(data))
	var key []byte
	if err := k.db.QueryRow(`SELECT nebula_pubkey FROM devices WHERE id = ?`, dev).Scan(&key); err != nil ||
		!bytes.Equal(key, nebula) || k.count(`SELECT count(*) FROM workload_instances`) != 1 {
		t.Errorf("the slot of the pod: %v", err)
	}
	for _, c := range []struct {
		edit func(*signv1.K8SEnrollment, *raftv1.EnrollWorkload)
		want string
	}{
		{func(st *signv1.K8SEnrollment, _ *raftv1.EnrollWorkload) { st.ServiceAccount = "other" }, "ServiceAccount of the class"},
		{func(st *signv1.K8SEnrollment, _ *raftv1.EnrollWorkload) { st.NebulaPubkey = randKey(t) }, "other keys"},
		{func(st *signv1.K8SEnrollment, _ *raftv1.EnrollWorkload) { st.Pod = "pod-c" }, "not the pod"},
		{func(_ *signv1.K8SEnrollment, c *raftv1.EnrollWorkload) {
			c.TokenProof = []*signv1.Signature{{}}
		}, "exactly one"},
		{func(st *signv1.K8SEnrollment, _ *raftv1.EnrollWorkload) { st.PublicationId = "k8p_x" }, "not for a workload class"},
	} {
		data, _ := enroll("pod-b", 9, 9000, c.edit)
		wantReject(t, k.apply(data), c.want)
	}
}

// TestWorkloadRemoveReview (plan 73 DR-15): the review of the removal of a class says how many instances it revokes,
// with their names.
func TestWorkloadRemoveReview(t *testing.T) {
	n := newWorkloadNet(t)
	w := n.class()
	mustApply(t, n.applyV2(ops(w)))
	end := n.now + 24*time.Hour.Milliseconds()
	n.instance(w.Id, "a", "file", n.now, end)
	n.instance(w.Id, "b", "memory", n.now, end)
	rv, err := Preview(context.Background(), n.db, n.owner.user, ops(&raftv1.RemoveWorkloadClass{ClassId: w.Id}), n.now)
	if err != nil {
		t.Fatal(err)
	}
	want := "the removal of the workload class app revokes its 2 instances: a.app, b.app"
	if !slices.Contains(rv.Warnings, want) {
		t.Errorf("the review: %q, want %q", rv.Warnings, want)
	}
}
