package server

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// kindsEnv is a network with a Kubernetes publication tools/gitlab (its proxy reports the capabilities and the
// annotation), a workload class app with the option identity and one instance (it reports the capability), the
// profile web with a token (more devices), the group dev of the owner, and the policy: the group dev reaches both.
// The end of the warm-up is in the past: both hosts get the mode certificate.
type kindsEnv struct {
	*k8sTestEnv
	proxy, instance  string // the devices
	pub, class       string // the publication and the class
	dev, prf, value  string // the group dev, the profile web and the value of its token
	user, appProfile string
	k8sOn            *raftv1.PutK8SCluster // the cluster with the field identity
	classOp          *raftv1.PutWorkloadClass
	sctx             context.Context
}

func newKindsEnv(t *testing.T) *kindsEnv {
	t.Helper()
	x := &kindsEnv{k8sTestEnv: newK8sTestEnv(t)}
	e, owner, kc, cluster, client := x.e, x.owner, x.kc, x.cluster, x.client
	ctx := context.Background()
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&x.user); err != nil {
		t.Fatal(err)
	}
	x.sctx = context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: x.user,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})

	// The publication and its proxy (as TestK8sIdentityTable).
	opKey, _, _ := sign.GenerateEd25519()
	login, err := client.Login(ctx, connect.NewRequest(&apiv1.K8SServiceLoginRequest{ClusterId: cluster.Id,
		Token: kc.token("magrathea-system", "magrathea-operator", "sa-op"), PublicKey: opKey.Public().Key}))
	if err != nil {
		t.Fatal(err)
	}
	x.pub = mustID(ids.Publication)
	pub := &raftv1.PublishService{Id: x.pub, ClusterId: cluster.Id, Namespace: "tools", Service: "gitlab",
		ServiceUid: "svc-1", ServiceAccount: ids.K8sProxyName(x.pub), ServiceAccountUid: "sa-gitlab",
		Ports: []*raftv1.K8SPort{{Protocol: "tcp", Port: 443}}, Groups: []string{"db"}}
	r, _ := sign.SignMessage(sign.PurposeK8sRequest, &raftv1.K8SRequest{Version: 1, NetworkId: e.net.NetworkID,
		ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli(), Change: &raftv1.K8SRequest_Publish{Publish: pub}}, opKey)
	if _, err := client.Submit(ctx, connect.NewRequest(&apiv1.K8SServiceSubmitRequest{Session: login.Msg.GetSession(),
		Request: r})); err != nil {
		t.Fatal(err)
	}
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	dk, _, _ := sign.GenerateEd25519()
	res, err := client.EnrollProxy(ctx, connect.NewRequest(&apiv1.K8SServiceEnrollProxyRequest{PublicationId: x.pub,
		Token: kc.token("magrathea-system", ids.K8sProxyName(x.pub), "sa-gitlab"), NebulaPubkey: nk.PublicKey().Bytes(),
		SigningPubkey: dk.Public().Key}))
	if err != nil {
		t.Fatal(err)
	}
	x.proxy = res.Msg.GetDeviceId()
	x.k8sOn = proto.Clone(cluster).(*raftv1.PutK8SCluster)
	x.k8sOn.Namespaces[0].Identity = []string{"git*"}

	// The group dev of the owner, the profile web with its token, the workload class app.
	x.dev, x.prf = mustID(ids.Group), mustID(ids.Profile)
	app := mustID(ids.Group)
	x.appProfile, x.class = mustID(ids.Profile), mustID(ids.WorkloadClass)
	x.value, _ = NewToken(rand.Reader)
	h := sha256.Sum256([]byte(x.value))
	x.classOp = &raftv1.PutWorkloadClass{Id: x.class, Name: "app", ProfileId: x.appProfile, MaxInstances: 3,
		Identity: true}
	if res := e.changeSet(owner, op(&raftv1.CreateGroup{Id: x.dev, Name: "dev"}),
		op(&raftv1.SetGroupMembers{GroupId: x.dev, UserIds: []string{x.user}}),
		op(&raftv1.PutProfile{Id: x.prf, Name: "web", OutageBudgetMs: 24 * 3600_000, BootstrapLifetimeMs: 90 * 24 * 3600_000,
			ApprovalMode: "auto", GroupIds: []string{x.dev}}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: x.prf, ApprovalMode: "auto",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(x.value)}),
		op(&raftv1.CreateGroup{Id: app, Name: "app"}),
		op(&raftv1.PutProfile{Id: x.appProfile, Name: "app", OutageBudgetMs: 24 * 3600_000,
			BootstrapLifetimeMs: 24 * 3600_000, ApprovalMode: "auto", GroupIds: []string{app}, StrictOutbound: true}),
		op(x.classOp), op(x.k8sOn),
		op(&raftv1.SetPolicy{Text: "allow from group:dev to group:db tcp/443\nallow from group:dev to group:app tcp/443\n" +
			"allow from any to any icmp\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.classToken(owner, x.class, "mgw_kinds", "", 1)
	req, _, _ := e.workloadRequest("mgw_kinds", "", "web")
	resp, err := e.enrollClient().EnrollWorkload(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	x.instance = resp.Msg.GetEnrollment().GetDeviceId()
	for _, d := range []string{x.proxy, x.instance} {
		if _, err := e.state.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms,
			custom_settings, posture, features) SELECT ?, network_id, id, 1, 0, x'', '' FROM nodes LIMIT 1
			ON CONFLICT (device_id) DO NOTHING`, d); err != nil {
			t.Fatal(err)
		}
	}
	posture, _ := proto.Marshal(&apiv1.Posture{K8SProxyProtocol: "v2"})
	if _, err := e.state.Exec(`UPDATE device_postures SET posture = ? WHERE device_id = ?`, posture, x.proxy); err != nil {
		t.Fatal(err)
	}
	x.capable(true)
	if _, err := e.state.Exec(`UPDATE networks SET identity_cert_from_ms = 1`); err != nil {
		t.Fatal(err)
	}
	dropConfigCache(e)
	return x
}

// capable sets the capability device/service-identity-cert of the proxy and of the instance.
func (x *kindsEnv) capable(on bool) {
	x.e.t.Helper()
	proxy := []string{devfeature.ServiceIdentitySigned}
	var inst []string
	if on {
		proxy, inst = append(proxy, devfeature.ServiceIdentityCert), []string{devfeature.ServiceIdentityCert}
	}
	setHostFeatures(x.e.t, x.e, x.proxy, proxy...)
	setHostFeatures(x.e.t, x.e, x.instance, inst...)
}

// tables returns the configurations of the proxy and of the instance.
func (x *kindsEnv) tables() (k8s, workload *apiv1.K8SIdentityConfig) {
	x.e.t.Helper()
	dropConfigCache(x.e)
	snap, err := x.e.srv.config(context.Background())
	if err != nil {
		x.e.t.Fatal(err)
	}
	return snap.bundles[x.proxy].GetK8SIdentity(), snap.bundles[x.instance].GetWorkloadIdentity()
}

// states returns the publication and the class in the admin lists.
func (x *kindsEnv) states() (*apiv1.K8SPublication, *apiv1.WorkloadClassInfo) {
	x.e.t.Helper()
	l, err := (&adminService{x.e.srv}).ListK8SClusters(x.sctx, connect.NewRequest(&apiv1.ListK8SClustersRequest{}))
	if err != nil {
		x.e.t.Fatal(err)
	}
	w, err := (&adminService{x.e.srv}).ListWorkloadClasses(x.sctx, connect.NewRequest(&apiv1.ListWorkloadClassesRequest{}))
	if err != nil {
		x.e.t.Fatal(err)
	}
	return l.Msg.GetClusters()[0].GetPublications()[0], w.Msg.GetClasses()[0]
}

// TestK8sWorkloadIdentityCertMode (plan 77 §4.3, §4.7): a Kubernetes proxy and an instance of a workload class with
// the capability get the mode certificate after the warm-up: the rows only for the server nodes and the reduced
// callers, and the path of the certificate. Without the capability, during the warm-up and when strict they get the
// table; the admin lists show the mode, the reason and the end of the warm-up.
func TestK8sWorkloadIdentityCertMode(t *testing.T) {
	x := newKindsEnv(t)
	k8s, wl := x.tables()
	for _, c := range []*apiv1.K8SIdentityConfig{k8s, wl} {
		if c.GetMode() != callertable.ModeCertificate || c.GetCertPath() == nil {
			t.Fatalf("the mode certificate: %v", c)
		}
		for _, r := range c.GetCallers() {
			if r.GetKind() != "node" && r.GetCertName() != "" {
				t.Errorf("a row of a caller without a reduction: %v", r)
			}
		}
		if p := c.GetCertPath(); strings.Join(p.GetAudience(), ",") != "dev" || p.GetZone() != "home.internal" {
			t.Errorf("the path of the certificate: %v", p)
		}
	}
	pub, class := x.states()
	if pub.GetIdentity() != identityActive || pub.GetIdentityMode() != statemodel.IdentityModeCertificate ||
		pub.GetIdentityCertFromMs() != 1 || class.GetIdentityMode() != statemodel.IdentityModeCertificate ||
		class.GetIdentityCertFromMs() != 1 {
		t.Errorf("the states: %v\n%v", pub, class)
	}

	// The warm-up: the table with the reason and the end.
	end := time.Now().Add(31 * 24 * time.Hour).UnixMilli()
	if _, err := x.e.state.Exec(`UPDATE networks SET identity_cert_from_ms = ?`, end); err != nil {
		t.Fatal(err)
	}
	k8s, wl = x.tables()
	if k8s.GetMode() != callertable.ModeTable || k8s.GetCertPath() != nil || wl.GetMode() != callertable.ModeTable ||
		wl.GetCertPath() != nil || len(wl.GetCallers()) == 0 {
		t.Errorf("the warm-up: %v\n%v", k8s, wl)
	}
	pub, class = x.states()
	if pub.GetIdentityModeReason() != statemodel.ModeReasonWarmUp || pub.GetIdentityCertFromMs() != end ||
		class.GetIdentityModeReason() != statemodel.ModeReasonWarmUp {
		t.Errorf("the states in the warm-up: %v\n%v", pub, class)
	}
	if _, err := x.e.state.Exec(`UPDATE networks SET identity_cert_from_ms = 1`); err != nil {
		t.Fatal(err)
	}

	// A proxy and an instance without the capability: the table.
	x.capable(false)
	k8s, wl = x.tables()
	if k8s.GetMode() != callertable.ModeTable || wl.GetMode() != callertable.ModeTable {
		t.Errorf("without the capability: %q %q", k8s.GetMode(), wl.GetMode())
	}
	pub, class = x.states()
	if pub.GetIdentityModeReason() != statemodel.ModeReasonCapability ||
		class.GetIdentityModeReason() != statemodel.ModeReasonCapability ||
		class.GetIdentityMode() != statemodel.IdentityModeTable {
		t.Errorf("the reason without the capability: %v\n%v", pub, class)
	}
	x.capable(true)

	// identity: strict: the table on a host with the capability.
	strict := proto.Clone(x.k8sOn).(*raftv1.PutK8SCluster)
	strict.Namespaces[0].IdentityStrict = []string{"gitlab"}
	cls := proto.Clone(x.classOp).(*raftv1.PutWorkloadClass)
	cls.IdentityStrict = true
	if res := x.e.changeSet(x.owner, op(strict), op(cls)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	k8s, wl = x.tables()
	if k8s.GetMode() != callertable.ModeTable || wl.GetMode() != callertable.ModeTable || len(wl.GetCallers()) == 0 {
		t.Errorf("strict: %v\n%v", k8s, wl)
	}
	pub, class = x.states()
	if pub.GetIdentityMode() != statemodel.IdentityModeStrict || class.GetIdentityMode() != statemodel.IdentityModeStrict {
		t.Errorf("the mode strict: %v\n%v", pub, class)
	}
}

// TestIdentityCertKindsBeforeGate (plan 77 §4.3): before the gate the configurations of the proxy and of the instance
// have no mode (the bundles of release 0.59, the same agreement hash).
func TestIdentityCertKindsBeforeGate(t *testing.T) {
	x := newKindsEnv(t)
	if _, err := x.e.state.Exec(`DELETE FROM enabled_features WHERE feature = ?`, "services/identity-cert"); err != nil {
		t.Fatal(err)
	}
	k8s, wl := x.tables()
	if k8s.GetMode() != "" || k8s.GetCertPath() != nil || wl.GetMode() != "" || wl.GetCertPath() != nil {
		t.Errorf("before the gate: %v\n%v", k8s, wl)
	}
	pub, class := x.states()
	if pub.GetIdentityMode() != "" || class.GetIdentityMode() != "" {
		t.Errorf("the states before the gate: %v\n%v", pub, class)
	}
}

// TestIdentityOracleKinds (plan 77 §6, ADR-0104 task 1) is TestIdentityOracle for a Kubernetes proxy and an instance
// of a workload class: after each change, for each certificate that can exist, the identity of the mode certificate
// is a subset of the identity of the table of today (the same kind, device, node and login, or unknown; the groups a
// subset).
func TestIdentityOracleKinds(t *testing.T) {
	x := newKindsEnv(t)
	e, c := x.e, x.owner
	ctx := context.Background()
	if err := e.srv.KeepLease(ctx, 8); err != nil {
		t.Fatal(err)
	}
	web2 := e.enroll(x.value, "web2")
	web3 := e.enroll(x.value, "web3")
	type cert struct {
		what string
		peer *callertable.PeerCert
		src  []netip.Addr
	}
	var certs []cert
	seen := map[string]bool{}
	known := map[string]int{} // the lookups with an identity of the mode certificate
	collect := func(step string) {
		t.Helper()
		list, err := column(ctx, e.state, `SELECT id FROM devices UNION ALL SELECT id FROM nodes ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range list {
			en, err := statemodel.Entitlement(ctx, e.state, id)
			if err != nil || en == nil || !en.GetOperational() {
				continue
			}
			p, src := peerOf(t, en)
			k := fmt.Sprint(p.Name, p.Key, p.Groups, p.Networks)
			if !seen[k] {
				seen[k] = true
				certs = append(certs, cert{step + ": " + id, p, src})
			}
		}
		// Question 660: a certificate of the local queue of a node (the groups of the token of the profile web).
		tok, err := column(ctx, e.state, `SELECT id FROM tokens WHERE profile_id = ?`, x.prf)
		if err != nil || len(tok) == 0 {
			t.Fatal(err)
		}
		te, err := statemodel.Entitlement(ctx, e.state, tok[0])
		if err != nil || te == nil {
			t.Fatal(err)
		}
		hosts, err := column(ctx, e.state, `SELECT host_number FROM ip_leases ORDER BY host_number`)
		if err != nil || len(hosts) == 0 {
			t.Fatalf("the lease: %v %v", hosts, err)
		}
		nw, _ := e.srv.network(ctx)
		for _, h := range hosts {
			var num uint32
			if _, err := fmt.Sscan(h, &num); err != nil {
				t.Fatal(err)
			}
			a4, a6, err := statemodel.HostAddrs(nw.cidr4, nw.cidr6, num)
			if err != nil {
				t.Fatal(err)
			}
			p := &callertable.PeerCert{Name: "web2." + nw.zone, Key: []byte("queue"), Groups: te.GetGroups(),
				Networks: []netip.Prefix{netip.PrefixFrom(a4, nw.cidr4.Bits()), netip.PrefixFrom(a6, nw.cidr6.Bits())}}
			k := fmt.Sprint(p.Name, p.Groups, p.Networks)
			if !seen[k] {
				seen[k] = true
				certs = append(certs, cert{step + ": queue " + h, p, []netip.Addr{a4, a6}})
			}
		}
	}
	check := func(step string) {
		t.Helper()
		collect(step)
		k8s, wl := x.tables()
		nw, _ := e.srv.network(ctx)
		model, err := statemodel.Model(ctx, e.state, nw.id, nw.zone, e.srv.cfg.APIPort)
		if err != nil {
			t.Fatal(err)
		}
		text, _ := statemodel.Policy(ctx, e.state, nw.id)
		pol, _ := policy.Parse(text)
		out, err := policy.Compile(pol, model)
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := statemodel.LoadCallerKeys(ctx, e.state)
		for _, k := range []struct {
			kind, self string
			cfg        *apiv1.K8SIdentityConfig
		}{{"k8s", x.proxy, k8s}, {"workload", x.instance, wl}} {
			if k.cfg.GetMode() != callertable.ModeCertificate {
				t.Fatalf("%s %s: the mode: %v", step, k.kind, k.cfg)
			}
			oldT := callertable.TableOf("net", k.cfg.GetService(), keys.ServiceCallers(model, out.Hosts[k.self], k.self, ""))
			newT := callertable.TableOf("net", k.cfg.GetService(), k.cfg.GetCallers()).WithCert(k.cfg.GetMode(),
				k.cfg.GetCertPath())
			for _, ct := range certs {
				for _, a := range ct.src {
					n, o := newT.Lookup(a, ct.peer), oldT.Lookup(a, ct.peer)
					if n.Kind == serviceid.KindUnknown {
						continue
					}
					known[k.kind]++
					if n.Kind != o.Kind || n.Device != o.Device || n.Node != o.Node || n.Login != o.Login {
						t.Errorf("%s %s: the certificate %s from %s: the mode certificate %+v, the table %+v", step,
							k.kind, ct.what, a, n, o)
						continue
					}
					for _, g := range n.Groups {
						if !slices.Contains(o.Groups, g) {
							t.Errorf("%s %s: the certificate %s from %s: the group %s is not in the table %+v", step,
								k.kind, ct.what, a, g, o)
						}
					}
				}
			}
		}
	}
	check("start")
	for _, s := range []struct {
		step string
		ops  []*raftv1.Operation
	}{
		{"a removed group of a user", []*raftv1.Operation{op(&raftv1.SetGroupMembers{GroupId: x.dev})}},
		{"the group again", []*raftv1.Operation{op(&raftv1.SetGroupMembers{GroupId: x.dev, UserIds: []string{x.user}})}},
		{"a group removed from the profile", []*raftv1.Operation{op(&raftv1.PutProfile{Id: x.prf, Name: "web",
			OutageBudgetMs: 24 * 3600_000, BootstrapLifetimeMs: 90 * 24 * 3600_000, ApprovalMode: "auto"})}},
		{"a rename", []*raftv1.Operation{op(&raftv1.RenameDevice{DeviceId: web2.id, Name: "web2b"}),
			op(&raftv1.SetDeviceGroups{DeviceId: web2.id, GroupIds: []string{x.dev}})}},
		{"a revocation", []*raftv1.Operation{op(&raftv1.SetDeviceState{DeviceId: web3.id, State: "revoked"})}},
		{"a rule to any", []*raftv1.Operation{op(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/443\n" +
			"allow from any to group:app tcp/443\nallow from any to any icmp\n"})}},
		{"a suspension", []*raftv1.Operation{op(&raftv1.SetDeviceState{DeviceId: web2.id, State: "suspended"})}},
	} {
		if res := e.changeSet(c, s.ops...); res.Rejected() {
			t.Fatalf("%s: %s", s.step, res.Reason)
		}
		check(s.step)
	}
	if known["k8s"] == 0 || known["workload"] == 0 {
		t.Errorf("no identity of the mode certificate: %v", known)
	}
	if len(certs) < 10 {
		t.Errorf("only %d certificates", len(certs))
	}
}
