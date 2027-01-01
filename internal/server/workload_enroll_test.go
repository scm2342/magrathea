package server

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/embed"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/telemetry"
)

// workloadEnv is a network with the owner device laptop, the class app (the profile app with the group app, strict
// outbound) and the policy "allow from any to group:app tcp/443".
func workloadEnv(t *testing.T) (*env, *agent, string) {
	t.Helper()
	e := newEnv(t, time.Second)
	if err := e.srv.ReportVersion(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	prf, grp, class := mustID(ids.Profile), mustID(ids.Group), mustID(ids.WorkloadClass)
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: grp, Name: "app"}),
		op(&raftv1.PutProfile{Id: prf, Name: "app", OutageBudgetMs: 24 * 3600_000, BootstrapLifetimeMs: 24 * 3600_000,
			ApprovalMode: "auto", GroupIds: []string{grp}, StrictOutbound: true}),
		op(&raftv1.PutWorkloadClass{Id: class, Name: "app", ProfileId: prf, MaxInstances: 3}),
		op(&raftv1.SetPolicy{Text: "allow from any to group:app tcp/443\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	return e, laptop, class
}

// classToken makes a class token with the value value.
func (e *env) classToken(owner *agent, class, value, instance string, uses uint32) {
	e.t.Helper()
	h := sha256.Sum256([]byte(value))
	if res := e.changeSet(owner, op(&raftv1.CreateWorkloadToken{Id: mustID(ids.WorkloadToken), ClassId: class,
		Hash: h[:], ProofPubkey: e.proofKey(value), Instance: instance, MaxUses: uses,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})); res.Rejected() {
		e.t.Fatal(res.Reason)
	}
}

// workloadRequest is a signed EnrollWorkloadRequest of a new instance key.
func (e *env) workloadRequest(token, class, instance string) (*apiv1.EnrollWorkloadRequest, []byte, sign.Signer) {
	t := e.t
	t.Helper()
	signer, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	nk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(token))
	body := &apiv1.WorkloadEnrollBody{Version: 1, NetworkFingerprint: e.net.Fingerprint, TokenHash: h[:], Class: class,
		Instance: instance, NebulaPubkey: nk.PublicKey().Bytes(), SigningPubkey: signer.Public().Key,
		TimeMs: time.Now().UnixMilli(), Keys: "file", VersionText: "test"}
	signed, err := sign.SignMessage(sign.PurposeWorkloadEnroll, body, signer)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := sign.Sign(sign.PurposeWorkloadToken, signed.GetBody(), joindesc.TokenProofKey(token))
	if err != nil {
		t.Fatal(err)
	}
	return &apiv1.EnrollWorkloadRequest{Body: signed, TokenProof: proof.GetSignatures()}, body.GetNebulaPubkey(), signer
}

// TestEnrollWorkload (plan 73 §3, §13): an instance enrolls with a class token through the public API and gets an
// operational certificate with mg:service and the name <instance>.<class>.<zone>; a device of a user gets the shared
// name of the class. A used token, a join token, a wrong proof and a suspended class are refused. A token with a fixed
// instance name enrolls again into the same device (a slot) with new keys.
func TestEnrollWorkload(t *testing.T) {
	e, laptop, class := workloadEnv(t)
	ctx := context.Background()
	c := e.enrollClient()
	e.classToken(laptop, class, "mgw_one", "", 1)
	req, nebula, webKey := e.workloadRequest("mgw_one", "app", "web")
	resp, err := c.EnrollWorkload(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	opc := parseCert(t, resp.Msg.GetEnrollment().GetCerts().GetOperationalCert())
	if opc.Name() != "web.app.home.internal" || !slices.Equal(opc.Groups(), []string{"app", "mg:service"}) ||
		string(opc.PublicKey()) != string(nebula) {
		t.Errorf("the certificate of the instance: %s %v", opc.Name(), opc.Groups())
	}
	dev := resp.Msg.GetEnrollment().GetDeviceId()
	var keys string
	if err := e.state.QueryRow(`SELECT keys FROM workload_instances WHERE device_id = ? AND name = 'web'`, dev).
		Scan(&keys); err != nil || keys != "file" {
		t.Errorf("the instance row: %q %v", keys, err)
	}
	// The shared name in the zone of the laptop (it reaches group:app).
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range snap.bundles[laptop.id].GetDns().GetRecords() {
		if r.GetType() == "A" && strings.Contains(r.GetName(), "app.home.internal") {
			names = append(names, r.GetName())
		}
	}
	if slices.Sort(names); strings.Join(names, " ") != "app.home.internal web.app.home.internal" {
		t.Errorf("the names of the instance for the laptop: %v", names)
	}
	if fw := snap.bundles[dev]; fw == nil {
		t.Error("no configuration of the instance")
	}

	// Refused: the used token, a join token, a wrong proof.
	again, _, _ := e.workloadRequest("mgw_one", "app", "web2")
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(again)); err == nil ||
		!strings.Contains(err.Error(), "no uses left") {
		t.Errorf("the used token: %v", err)
	}
	join, _, _ := e.workloadRequest(e.net.OwnerToken, "app", "x")
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(join)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("a join token: %v", err)
	}
	e.classToken(laptop, class, "mgw_slot", "db", 2)
	bad, _, _ := e.workloadRequest("mgw_slot", "app", "db")
	bad.TokenProof = req.GetTokenProof()
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(bad)); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("a wrong proof: %v", err)
	}

	// The slot: the second use gets the same device, with new keys. A body with a class token can leave out the class
	// name: the token names its class.
	first, _, _ := e.workloadRequest("mgw_slot", "", "")
	r1, err := c.EnrollWorkload(ctx, connect.NewRequest(first))
	if err != nil {
		t.Fatal(err)
	}
	second, nebula2, _ := e.workloadRequest("mgw_slot", "app", "")
	r2, err := c.EnrollWorkload(ctx, connect.NewRequest(second))
	if err != nil {
		t.Fatal(err)
	}
	op2 := parseCert(t, r2.Msg.GetEnrollment().GetCerts().GetOperationalCert())
	if r1.Msg.GetEnrollment().GetDeviceId() != r2.Msg.GetEnrollment().GetDeviceId() || r1.Msg.GetInstance() != "db" || op2.Name() != "db.app.home.internal" ||
		string(op2.PublicKey()) != string(nebula2) {
		t.Errorf("the slot: %v %v %s", r1.Msg, r2.Msg, op2.Name())
	}

	// A suspended class enrolls no instance.
	if res := e.changeSet(laptop, op(&raftv1.SetWorkloadClassState{ClassId: class, State: "suspended"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.classToken(laptop, class, "mgw_late", "", 1)
	late, _, _ := e.workloadRequest("mgw_late", "app", "")
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(late)); err == nil || !strings.Contains(err.Error(), "suspended") {
		t.Errorf("a suspended class: %v", err)
	}
	// ... and renews no certificate of an instance.
	web := apiv1connect.NewAgentServiceClient(apiclient.New([][]byte{e.net.TLSPin}, webKey, e.net.NodeID), e.url)
	if _, err := web.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err == nil ||
		!strings.Contains(err.Error(), "suspended") {
		t.Errorf("the renewal in a suspended class: %v", err)
	}
}

// TestEnrollWorkloadK8s (plan 73 §13 d3): an instance enrolls with a token of the ServiceAccount of its class; the
// instance name is the pod, and the keys can be only in memory. The same token for another key, a token of another
// ServiceAccount, and a class without a ServiceAccount are refused.
func TestEnrollWorkloadK8s(t *testing.T) {
	k := newK8sTestEnv(t)
	e, ctx := k.e, context.Background()
	prf, grp, class := mustID(ids.Profile), mustID(ids.Group), mustID(ids.WorkloadClass)
	if res := e.changeSet(k.owner, op(&raftv1.CreateGroup{Id: grp, Name: "app"}),
		op(&raftv1.PutProfile{Id: prf, Name: "app", OutageBudgetMs: 3600_000, BootstrapLifetimeMs: 600_000,
			ApprovalMode: "auto", GroupIds: []string{grp}, StrictOutbound: true}),
		op(&raftv1.PutWorkloadClass{Id: class, Name: "app", ProfileId: prf, MaxInstances: 3,
			K8SClusterId: k.cluster.Id, K8SNamespace: "apps", K8SServiceAccount: "api", K8SServiceAccountUid: "sa-2"}),
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	c := e.enrollClient()
	request := func(token string) *apiv1.EnrollWorkloadRequest {
		t.Helper()
		req, _, _ := e.workloadRequest("unused", "app", "")
		b := &apiv1.WorkloadEnrollBody{}
		if err := proto.Unmarshal(req.GetBody().GetBody(), b); err != nil {
			t.Fatal(err)
		}
		signer, _, _ := sign.GenerateEd25519()
		b.TokenHash, b.Keys, b.SigningPubkey = nil, "memory", signer.Public().Key
		signed, err := sign.SignMessage(sign.PurposeWorkloadEnroll, b, signer)
		if err != nil {
			t.Fatal(err)
		}
		return &apiv1.EnrollWorkloadRequest{Body: signed, K8SToken: token}
	}
	tok := k.kc.token("apps", "api", "sa-2")
	resp, err := c.EnrollWorkload(ctx, connect.NewRequest(request(tok)))
	if err != nil {
		t.Fatal(err)
	}
	opc := parseCert(t, resp.Msg.GetEnrollment().GetCerts().GetOperationalCert())
	if resp.Msg.GetInstance() != "pod-x" || opc.Name() != "pod-x.app.home.internal" ||
		!slices.Equal(opc.Groups(), []string{"app", "mg:service"}) {
		t.Errorf("the instance of the pod: %s %s %v", resp.Msg.GetInstance(), opc.Name(), opc.Groups())
	}
	var keys string
	if err := e.state.QueryRow(`SELECT keys FROM workload_instances WHERE name = 'pod-x'`).Scan(&keys); err != nil ||
		keys != "memory" {
		t.Errorf("the keys of the instance: %q %v", keys, err)
	}
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(request(tok))); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("the token for another key: %v", err)
	}
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(request(k.kc.token("apps", "other", "sa-3")))); connect.CodeOf(err) !=
		connect.CodeUnauthenticated {
		t.Errorf("another ServiceAccount: %v", err)
	}
	// The ServiceAccount mode needs the class name in the body.
	noClass := request(k.kc.token("apps", "api", "sa-2"))
	b := &apiv1.WorkloadEnrollBody{}
	if err := proto.Unmarshal(noClass.GetBody().GetBody(), b); err != nil {
		t.Fatal(err)
	}
	signer, _, _ := sign.GenerateEd25519()
	b.Class, b.SigningPubkey = "", signer.Public().Key
	if noClass.Body, err = sign.SignMessage(sign.PurposeWorkloadEnroll, b, signer); err != nil {
		t.Fatal(err)
	}
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(noClass)); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("no class name with a ServiceAccount token: %v", err)
	}
	// A class token and a ServiceAccount token together: refused.
	both := request(k.kc.token("apps", "api", "sa-2"))
	both.TokenProof = []*signv1.Signature{{}}
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(both)); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("both credentials: %v", err)
	}
	// Plan 73 §14: the join text of the class (no token, the class name); not for a token or an IdP at the same time.
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, k.owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	as := &adminService{e.srv}
	e.srv.cfg.APIEndpoints = []string{e.url} // the endpoint of the join text (the test server has none)
	jr, err := as.MakeJoinDescriptor(sctx, connect.NewRequest(&apiv1.MakeJoinDescriptorRequest{WorkloadClass: "app"}))
	if err != nil {
		t.Fatal(err)
	}
	sd, err := joindesc.Parse(jr.Msg.GetText())
	if err != nil {
		t.Fatal(err)
	}
	d, err := joindesc.Peek(sd)
	if err != nil || d.GetWorkloadClass() != "app" || len(d.GetTokenHash()) != 0 || sd.GetToken() != "" ||
		time.Until(time.UnixMilli(d.GetExpiresMs())) < 364*24*time.Hour {
		t.Errorf("the descriptor of the class: %v %v", d, err)
	}
	for _, bad := range []*apiv1.MakeJoinDescriptorRequest{{WorkloadClass: "none"},
		{WorkloadClass: "app", TokenHash: make([]byte, 32)}, {WorkloadClass: "app", ValidMs: -1}} {
		if _, err := as.MakeJoinDescriptor(sctx, connect.NewRequest(bad)); err == nil {
			t.Errorf("refused: %v", bad)
		}
	}
	// The library core with this join text and a token file of the pod: the class comes from the join text; the keys
	// stay in memory.
	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte(k.kc.token("apps", "api", "sa-2")), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := embed.Start(embed.Config{Join: jr.Msg.GetText(), K8sTokenFile: tokFile, Version: "test", Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Stop()
	wait(t, in)
	if st := in.Status(); !st.Enrolled || !strings.HasSuffix(st.Name, ".app.home.internal") || st.Keys != embed.KeysMemory {
		t.Errorf("the instance of the ServiceAccount: %+v", st)
	}
}

// TestWorkloadJoinTokenClass (plan 73 §14): a class without a ServiceAccount gets no join text without a token.
func TestWorkloadJoinTokenClass(t *testing.T) {
	e, laptop, _ := workloadEnv(t)
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(context.Background(), sessionKey{}, &signv1.Session{UserId: user,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	_, err := (&adminService{e.srv}).MakeJoinDescriptor(sctx,
		connect.NewRequest(&apiv1.MakeJoinDescriptorRequest{WorkloadClass: "app"}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("a class with tokens: %v", err)
	}
}

// TestWorkloadIdentityTable (plan 73 §6): the bundle of an instance of a class with the option identity has the table
// of its callers (the laptop); without the option, none. The admin list has the effective identity of the class.
func TestWorkloadIdentityTable(t *testing.T) {
	e, laptop, class := workloadEnv(t)
	ctx := context.Background()
	e.classToken(laptop, class, "mgw_id", "", 1)
	req, _, _ := e.workloadRequest("mgw_id", "", "web")
	resp, err := e.enrollClient().EnrollWorkload(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	dev := resp.Msg.GetEnrollment().GetDeviceId()
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.bundles[dev].GetWorkloadIdentity() != nil {
		t.Error("a table without the option identity")
	}
	var prf string
	if err := e.state.QueryRow(`SELECT profile_id FROM workload_classes WHERE id = ?`, class).Scan(&prf); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(laptop, op(&raftv1.PutWorkloadClass{Id: class, Name: "app", ProfileId: prf, MaxInstances: 3,
		Identity: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if snap, err = e.srv.config(ctx); err != nil {
		t.Fatal(err)
	}
	id := snap.bundles[dev].GetWorkloadIdentity()
	if id.GetService() != "app" || len(id.GetCallers()) != 1 || id.GetCallers()[0].GetName() != "laptop" ||
		id.GetCallers()[0].GetKind() != "device" {
		t.Errorf("the table of the instance: %v", id)
	}
	if snap.bundles[laptop.id].GetWorkloadIdentity() != nil {
		t.Error("a table in the bundle of a device")
	}
	// Plan 74 step f: the effective identity of the class in the admin list; over the limit: no table, waits.
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	effective := func(want string) {
		t.Helper()
		r, err := (&adminService{e.srv}).ListWorkloadClasses(sctx, connect.NewRequest(&apiv1.ListWorkloadClassesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		w := r.Msg.GetClasses()[0]
		if got := strings.TrimSuffix(w.GetIdentityState()+" "+w.GetIdentityWaits(), " "); got != want {
			t.Errorf("the effective identity of the class: %q, want %q", got, want)
		}
	}
	effective("active")
	fsm.MaxIdentityCallers = 0
	defer func() { fsm.MaxIdentityCallers = 2000 }()
	e.srv.cacheMu.Lock()
	e.srv.cache = nil
	e.srv.cacheMu.Unlock()
	if snap, err = e.srv.config(ctx); err != nil || snap.bundles[dev].GetWorkloadIdentity() != nil {
		t.Errorf("a table over the limit: %v", err)
	}
	effective("waits limit")
	// ADR-0104 item 9: the metrics name the class.
	text, err := telemetry.Text(e.reg)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`magrathea_identity_callers{id="` + class + `",kind="workload",name="app"} 1`,
		`magrathea_identity_waiting{id="` + class + `",kind="workload",name="app",reason="limit"} 1`} {
		if !strings.Contains(text, w+"\n") {
			t.Errorf("metrics: no %q", w)
		}
	}
}

// TestWorkloadSharedNameCap (plan 73 DR-11): the shared name of a class has the addresses of at most maxSharedAddrs
// instances: those with the newest operational certificate.
func TestWorkloadSharedNameCap(t *testing.T) {
	e, laptop, class := workloadEnv(t)
	ctx := context.Background()
	c := e.enrollClient()
	devs := map[string]string{}
	for _, inst := range []string{"a", "b"} {
		e.classToken(laptop, class, "mgw_"+inst, "", 1)
		req, _, _ := e.workloadRequest("mgw_"+inst, "", inst)
		resp, err := c.EnrollWorkload(ctx, connect.NewRequest(req))
		if err != nil {
			t.Fatal(err)
		}
		devs[inst] = resp.Msg.GetEnrollment().GetDeviceId()
	}
	defer func(m int) { maxSharedAddrs = m }(maxSharedAddrs)
	maxSharedAddrs = 1
	shared := func(newer string) {
		t.Helper()
		older := map[string]string{"a": "b", "b": "a"}[newer]
		if _, err := e.srv.ReplicateIssueLogOnce(ctx); err != nil { // the issue log into the state
			t.Fatal(err)
		}
		var n int
		if err := e.state.QueryRow(`SELECT count(*) FROM issued_certs WHERE device_id IN (?, ?) AND kind = 'operational'`,
			devs["a"], devs["b"]).Scan(&n); err != nil || n < 2 {
			t.Fatalf("the issued certificates in the state: %d %v", n, err)
		}
		for inst, at := range map[string]int64{newer: 2_000_000, older: 1_000_000} {
			if _, err := e.state.Exec(`UPDATE issued_certs SET not_before_ms = ? WHERE device_id = ?`, at,
				devs[inst]); err != nil {
				t.Fatal(err)
			}
		}
		e.srv.cacheMu.Lock()
		e.srv.cache = nil
		e.srv.cacheMu.Unlock()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var owners []string
		for _, r := range snap.bundles[laptop.id].GetDns().GetRecords() {
			if r.GetName() == "app.home.internal" && r.GetType() == "A" {
				owners = append(owners, r.GetValue())
			}
		}
		var want string
		if err := e.state.QueryRow(`SELECT name FROM devices WHERE id = ?`, devs[newer]).Scan(&want); err != nil {
			t.Fatal(err)
		}
		var addr string
		for _, r := range snap.bundles[laptop.id].GetDns().GetRecords() {
			if r.GetName() == want+".home.internal" && r.GetType() == "A" {
				addr = r.GetValue()
			}
		}
		if len(owners) != 1 || owners[0] != addr {
			t.Errorf("the shared name with the newer instance %s (%s): %v", newer, addr, owners)
		}
	}
	shared("b")
	shared("a")
}

// TestWorkloadMetrics (plan 73 §13 d5): the gauges of a class for the alerts "a class is full" and "a token is used
// up": the instances, the maximum, the uses left of the open tokens, and the valid tokens with more than one use that
// are used up.
func TestWorkloadMetrics(t *testing.T) {
	e, laptop, class := workloadEnv(t)
	ctx := context.Background()
	c := e.enrollClient()
	e.classToken(laptop, class, "mgw_multi", "", 2)
	for _, inst := range []string{"a", "b"} {
		req, _, _ := e.workloadRequest("mgw_multi", "", inst)
		if _, err := c.EnrollWorkload(ctx, connect.NewRequest(req)); err != nil {
			t.Fatal(err)
		}
	}
	metrics := func(want ...string) {
		t.Helper()
		text, err := telemetry.Text(e.reg)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(text, w+"\n") {
				t.Errorf("metrics: no %q", w)
			}
		}
	}
	metrics(`magrathea_workload_instances{class="app"} 2`, `magrathea_workload_instances_max{class="app"} 3`,
		`magrathea_workload_token_uses_left{class="app"} 0`, `magrathea_workload_tokens_used_up{class="app"} 1`)
	e.classToken(laptop, class, "mgw_one", "", 1)
	metrics(`magrathea_workload_token_uses_left{class="app"} 1`, `magrathea_workload_tokens_used_up{class="app"} 1`)
}

// TestWorkloadDeviceList (plan 73 DR-15): the device list shows an instance with its class and the place of its keys.
func TestWorkloadDeviceList(t *testing.T) {
	e, laptop, class := workloadEnv(t)
	ctx := context.Background()
	e.classToken(laptop, class, "mgw_a", "", 1)
	req, _, _ := e.workloadRequest("mgw_a", "", "a")
	resp, err := e.enrollClient().EnrollWorkload(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	list, err := (&adminService{e.srv}).ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range list.Msg.GetDevices() {
		switch d.GetId() {
		case resp.Msg.GetEnrollment().GetDeviceId():
			found = true
			if d.GetWorkloadClass() != "app" || d.GetWorkloadKeys() != "file" {
				t.Errorf("the instance: class %q, keys %q", d.GetWorkloadClass(), d.GetWorkloadKeys())
			}
		case laptop.id:
			if d.GetWorkloadClass() != "" {
				t.Errorf("the laptop is an instance of %q", d.GetWorkloadClass())
			}
		}
	}
	if !found {
		t.Error("the instance is not in the list")
	}
}

// TestWorkloadSlotLimit (S-651, SR-2026-12-29; plan 73 DR-10): at most 6 enrollments in an hour into one instance
// name, also with other tokens; the seventh gets "too many" and does not go into the Raft log. A token that is not
// open does not take from the budget.
func TestWorkloadSlotLimit(t *testing.T) {
	e, laptop, class := workloadEnv(t)
	ctx := context.Background()
	c := e.enrollClient()
	// A used-up token (without a fixed name) does not take from the budget of the name of another instance.
	e.classToken(laptop, class, "mgw_used", "", 1)
	used, _, _ := e.workloadRequest("mgw_used", "app", "x")
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(used)); err != nil {
		t.Fatal(err)
	}
	refused, _, _ := e.workloadRequest("mgw_used", "app", "db")
	if _, err := c.EnrollWorkload(ctx, connect.NewRequest(refused)); connect.CodeOf(err) != connect.CodeFailedPrecondition ||
		!strings.Contains(err.Error(), "no uses left") {
		t.Fatalf("the used-up token: %v", err)
	}
	for i := range 7 {
		value := "mgw_slot" + string(rune('a'+i))
		e.classToken(laptop, class, value, "db", 1)
		req, _, _ := e.workloadRequest(value, "app", "")
		_, err := c.EnrollWorkload(ctx, connect.NewRequest(req))
		switch {
		case i < 6 && err != nil:
			t.Fatalf("enrollment %d into the slot: %v", i+1, err)
		case i == 6 && connect.CodeOf(err) != connect.CodeResourceExhausted:
			t.Fatalf("the seventh enrollment into the slot in an hour: %v", err)
		}
	}
	var uses int
	if err := e.state.QueryRow(`SELECT uses FROM workload_tokens WHERE hash = ?`,
		func() []byte { h := sha256.Sum256([]byte("mgw_slotg")); return h[:] }()).Scan(&uses); err != nil || uses != 0 {
		t.Errorf("the token of the refused enrollment: %d uses, %v", uses, err)
	}
}

// TestRevokeFreeNameToken (S-654, SR-2026-12-29b A-01): the revocation of an instance that a class token without a
// fixed name enrolled lasts: the token is revoked too, so the same application does not enroll again into the name.
func TestRevokeFreeNameToken(t *testing.T) {
	e, laptop, class := workloadEnv(t)
	ctx := context.Background()
	e.classToken(laptop, class, "mgw_free", "", 3)
	req, _, _ := e.workloadRequest("mgw_free", "app", "web")
	resp, err := e.enrollClient().EnrollWorkload(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	old := resp.Msg.GetEnrollment().GetDeviceId()
	res := e.changeSet(laptop, op(&raftv1.SetDeviceState{DeviceId: old, State: "revoked"}))
	if res.Rejected() {
		t.Fatal(res.Reason)
	}
	req, _, _ = e.workloadRequest("mgw_free", "app", "web")
	if resp2, err := e.enrollClient().EnrollWorkload(ctx, connect.NewRequest(req)); err == nil {
		t.Errorf("the revoked instance enrolled again with the same token: old device %s, new device %s", old,
			resp2.Msg.GetEnrollment().GetDeviceId())
	}
}
