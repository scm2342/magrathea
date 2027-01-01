package server

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/telemetry"
	"google.golang.org/protobuf/proto"
)

// TestK8sIdentityTable (plan 66 §4, ADR-0097): the proxy of a publication that the field identity of its namespace
// entry permits gets the table of its callers in its bundle (the same rows as a service of a device), with the
// device name of the proxy, only when it reports device/service-identity-signed and the table has at most the limit
// of rows. The admin lists show the effective state; a change of the field is an audit event.
func TestK8sIdentityTable(t *testing.T) {
	x := newK8sTestEnv(t)
	e, owner, kc, cluster, client := x.e, x.owner, x.kc, x.cluster, x.client
	ctx := context.Background()
	opKey, _, _ := sign.GenerateEd25519()
	login, err := client.Login(ctx, connect.NewRequest(&apiv1.K8SServiceLoginRequest{ClusterId: cluster.Id,
		Token: kc.token("magrathea-system", "magrathea-operator", "sa-op"), PublicKey: opKey.Public().Key}))
	if err != nil {
		t.Fatal(err)
	}
	pubID := mustID(ids.Publication)
	pub := &raftv1.PublishService{Id: pubID, ClusterId: cluster.Id, Namespace: "tools", Service: "gitlab",
		ServiceUid: "svc-1", ServiceAccount: ids.K8sProxyName(pubID), ServiceAccountUid: "sa-gitlab",
		Ports: []*raftv1.K8SPort{{Protocol: "tcp", Port: 443}}, Groups: []string{"db"}}
	r, _ := sign.SignMessage(sign.PurposeK8sRequest, &raftv1.K8SRequest{Version: 1, NetworkId: e.net.NetworkID,
		ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli(), Change: &raftv1.K8SRequest_Publish{Publish: pub}}, opKey)
	if _, err := client.Submit(ctx, connect.NewRequest(&apiv1.K8SServiceSubmitRequest{Session: login.Msg.GetSession(),
		Request: r})); err != nil {
		t.Fatal(err)
	}
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	dk, _, _ := sign.GenerateEd25519()
	res, err := client.EnrollProxy(ctx, connect.NewRequest(&apiv1.K8SServiceEnrollProxyRequest{PublicationId: pubID,
		Token: kc.token("magrathea-system", ids.K8sProxyName(pubID), "sa-gitlab"), NebulaPubkey: nk.PublicKey().Bytes(),
		SigningPubkey: dk.Public().Key}))
	if err != nil {
		t.Fatal(err)
	}
	proxy := res.Msg.GetDeviceId()
	if res := e.changeSet(owner, op(&raftv1.SetPolicy{Text: "allow from device:laptop to group:db tcp/443\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	check := func(state, waits string, rows int) {
		t.Helper()
		e.srv.cacheMu.Lock() // a posture report changes the state without a change set here
		e.srv.cache = nil
		e.srv.cacheMu.Unlock()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		id := snap.bundles[proxy].GetK8SIdentity()
		switch {
		case rows < 0 && id != nil:
			t.Errorf("%s %s: the bundle of the proxy has a table %v", state, waits, id)
		case rows >= 0 && (id == nil || len(id.GetCallers()) != rows || id.GetService() != "gitlab.tools.prod"):
			t.Errorf("%s: the table %v, want %d rows", state, id, rows)
		}
		if b := snap.bundles[owner.id].GetK8SIdentity(); b != nil {
			t.Errorf("the bundle of the laptop has a table: %v", b)
		}
		l, err := (&adminService{e.srv}).ListK8SClusters(sctx, connect.NewRequest(&apiv1.ListK8SClustersRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		p := l.Msg.GetClusters()[0].GetPublications()[0]
		if p.GetIdentity() != state || p.GetIdentityWaits() != waits {
			t.Errorf("ListK8sClusters: %q %q, want %q %q", p.GetIdentity(), p.GetIdentityWaits(), state, waits)
		}
		d, err := (&adminService{e.srv}).ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		for _, dev := range d.Msg.GetDevices() {
			if dev.GetId() == proxy && (dev.GetK8SIdentity() != state || dev.GetK8SIdentityWaits() != waits) {
				t.Errorf("ListDevices: %q %q, want %q %q", dev.GetK8SIdentity(), dev.GetK8SIdentityWaits(), state, waits)
			}
		}
	}
	check("off", "", -1)

	// The permission: the table waits for the capability of the proxy.
	before, err := e.srv.k8sIdentityFields(ctx)
	if err != nil {
		t.Fatal(err)
	}
	on := proto.Clone(cluster).(*raftv1.PutK8SCluster)
	on.Namespaces[0].Identity = []string{"git*"}
	if res := e.changeSet(owner, op(on)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.srv.auditK8sIdentity(ctx, user, "cs", before)
	if !slices.Contains(e.auditActions(), auditK8sIdentity) {
		t.Errorf("no audit event of the change of the permission: %v", e.auditActions())
	}
	check("waits", "capability", -1)
	// The status report of the proxy (plan 66 §4): the capability, then the annotation. A proxy is not an active
	// device of the device features: it has no agent of its own.
	pc := apiv1connect.NewAgentServiceClient(apiclient.New([][]byte{e.net.TLSPin}, dk, e.net.NodeID), e.url)
	report := func(pp string, f ...string) {
		t.Helper()
		posture, _ := proto.Marshal(&apiv1.Posture{Features: f, K8SProxyProtocol: pp, KeyProtection: "memory",
			Platform: "linux/amd64"})
		if _, err := pc.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{Posture: posture,
			AgentVersion: Version})); err != nil {
			t.Fatal(err)
		}
		if _, err := e.srv.replicate(ctx, e.srv.postureLog()); err != nil {
			t.Fatal(err)
		}
	}
	features := func() *apiv1.ListFeaturesResponse {
		t.Helper()
		f, err := (&adminService{e.srv}).ListFeatures(sctx, connect.NewRequest(&apiv1.ListFeaturesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return f.Msg
	}
	activeBefore := features().GetActiveDevices()
	report("", devfeature.ServiceIdentitySigned)
	check("waits", "annotation", -1)
	report("v2", devfeature.ServiceIdentitySigned)
	if f := features(); f.GetActiveDevices() != activeBefore {
		t.Errorf("the proxy counts as an active device of the device features: %d, before %d", f.GetActiveDevices(),
			activeBefore)
	} else {
		for _, df := range f.GetDeviceFeatures() {
			if slices.Contains(df.GetLackingDevices(), "gitlab.tools.prod") {
				t.Errorf("the proxy lacks the device feature %s", df.GetName())
			}
		}
	}
	check("active", "", 1)
	snap, _ := e.srv.config(ctx)
	if c := snap.bundles[proxy].GetK8SIdentity().GetCallers()[0]; c.GetKind() != "device" || c.GetName() != "laptop" ||
		len(c.GetGroups()) != 0 { // a host rule: no source group
		t.Errorf("the caller %v", c)
	}

	// The limit: no table, no cut.
	defer func(m int) { fsm.MaxIdentityCallers = m }(fsm.MaxIdentityCallers)
	fsm.MaxIdentityCallers = 0
	check("waits", "limit", -1)
	// ADR-0104 item 9: the metrics name the publication as <cluster>/<namespace>/<Service>.
	text, err := telemetry.Text(e.reg)
	if err != nil {
		t.Fatal(err)
	}
	if w := `magrathea_identity_waiting{id="` + pubID + `",kind="k8s",name="` + cluster.Name +
		`/tools/gitlab",reason="limit"} 1`; !strings.Contains(text, w+"\n") {
		t.Errorf("metrics: no %q", w)
	}
	fsm.MaxIdentityCallers = 2000

	// The gate: a node without k8s/identity (the field stays; the table goes).
	if _, err := e.state.Exec(`DELETE FROM enabled_features WHERE feature = ?`, fsm.FeatureK8sIdentity); err != nil {
		t.Fatal(err)
	}
	check("waits", "gate", -1)
	// Without the gate, a node does not record the report of a proxy (an older node counts each posture as a device
	// of the device features).
	report("", devfeature.ServiceIdentitySigned)
	var pp []byte
	if err := e.state.QueryRow(`SELECT posture FROM device_postures WHERE device_id = ?`, proxy).Scan(&pp); err != nil {
		t.Fatal(err)
	}
	if ps := (&apiv1.Posture{}); proto.Unmarshal(pp, ps) != nil || ps.GetK8SProxyProtocol() != "v2" {
		t.Errorf("a report of the proxy without the gate was recorded: %v", ps)
	}
}
