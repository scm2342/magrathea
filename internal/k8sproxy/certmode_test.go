package k8sproxy

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
	"google.golang.org/protobuf/proto"
)

// TestWithoutRowsMode (plan 77 §4.7, ADR-0104 item 6): state.pb always has the mode table and no path of the
// certificate, also when the list of the rows is empty. Without the table, the answer does not change.
func TestWithoutRowsMode(t *testing.T) {
	path := &apiv1.IdentityCertPath{Zone: "home.internal", AdmitAny: true}
	for _, rows := range [][]*apiv1.ServiceCaller{nil, {{Ip4: "10.87.0.5"}}} {
		res := &apiv1.K8SServiceEnrollProxyResponse{DeviceId: "dev_1", Config: &apiv1.ConfigBundle{
			K8SIdentity: &apiv1.K8SIdentityConfig{Service: "web", Mode: callertable.ModeCertificate,
				CertPath: path, Callers: rows}}}
		got := withoutRows(res).GetConfig().GetK8SIdentity()
		if got.GetMode() != callertable.ModeTable || got.GetCertPath() != nil || len(got.GetCallers()) != 0 ||
			got.GetService() != "web" {
			t.Errorf("%d rows: the stored table %v", len(rows), got)
		}
		if res.GetConfig().GetK8SIdentity().GetMode() != callertable.ModeCertificate ||
			len(res.GetConfig().GetK8SIdentity().GetCallers()) != len(rows) {
			t.Errorf("%d rows: withoutRows changed the answer in memory", len(rows))
		}
	}
	off := &apiv1.K8SServiceEnrollProxyResponse{DeviceId: "dev_1", Config: &apiv1.ConfigBundle{}}
	if got := withoutRows(off); got.GetConfig().GetK8SIdentity() != nil {
		t.Errorf("without the table: %v", got)
	}
}

// TestCertModeRestart (plan 77 §4.7, ADR-0104 item 6): in the mode certificate a reduced caller has a row. After a
// start from state.pb without a server node, the caller stays unknown: the stored table has the mode table, so the
// old certificate of the caller does not give its old identity.
func TestCertModeRestart(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	// The row of the reduced caller: only the addresses (the builder gives such a row, the kind unknown).
	reduced := &apiv1.ServiceCaller{Ip4: "10.87.0.5"}
	p := identityProxy(t, time.Now(), reduced)
	p.bundle.K8SIdentity.Mode = callertable.ModeCertificate
	p.bundle.K8SIdentity.CertPath = &apiv1.IdentityCertPath{Zone: "home.internal", Audience: []string{"dev"},
		AdmitGroups: []string{"dev"}}
	// The old certificate of the caller still has the group dev.
	p.peerCert = func(netip.Addr) *callertable.PeerCert {
		return &callertable.PeerCert{Name: "laptop.anna.home.internal", Key: key,
			Groups:   []string{"mg:member", "u:anna", "dev"},
			Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16")}}
	}
	caller := netip.MustParseAddr("10.87.0.5")
	other := netip.MustParseAddr("10.87.0.6")
	if id := p.caller(caller); id.Kind != serviceid.KindUnknown {
		t.Fatalf("the reduced caller with its row: %+v", id)
	}
	p.peerCert = func(a netip.Addr) *callertable.PeerCert {
		return &callertable.PeerCert{Name: "laptop.anna.home.internal", Key: key,
			Groups:   []string{"mg:member", "u:anna", "dev"},
			Networks: []netip.Prefix{netip.PrefixFrom(a, 16)}}
	}
	if id := p.caller(other); id.Kind != serviceid.KindDevice || id.Device != "laptop" {
		t.Fatalf("a caller without a row in the mode certificate: %+v", id)
	}
	ca, err := pki.NewCA("test", 4*time.Hour, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := p.keys.NebulaPublic()
	crt, err := ca.Issue(pki.HostCertRequest{Name: "web.shop.test.home.internal", PublicKey: pub, Lifetime: time.Hour,
		Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.17/16")}, Groups: []string{"mg:service"}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := crt.MarshalPEM()
	p.last = &apiv1.K8SServiceEnrollProxyResponse{DeviceId: "dev_1", OperationalCert: pem,
		Manifests: []*signv1.Signed{signedtest.Manifest()}, Config: p.bundle}
	store := &memStore{}
	p.store = store
	p.persist(context.Background())
	res := &apiv1.K8SServiceEnrollProxyResponse{}
	if err := proto.Unmarshal(store.k.State, res); err != nil {
		t.Fatal(err)
	}
	if id := res.GetConfig().GetK8SIdentity(); id.GetMode() != callertable.ModeTable || id.GetCertPath() != nil {
		t.Fatalf("the stored table: %v", id)
	}
	q := &Proxy{cfg: p.cfg, log: p.log, version: "test", now: time.Now, fp: p.fp, store: store}
	q.fwd = q.forwarder()
	q.peerCert = p.peerCert
	if err := q.loadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !q.restore() {
		t.Fatal("no start from the state")
	}
	for _, a := range []netip.Addr{caller, other} {
		if id := q.caller(a); id.Kind != serviceid.KindUnknown {
			t.Errorf("%s after a start from the state: %+v", a, id)
		}
	}
}

// TestIdentityPostureCert (plan 77 §4.7): the proxy reports the capability of the mode certificate.
func TestIdentityPostureCert(t *testing.T) {
	p := identityProxy(t, time.Now())
	if fs := p.posture().GetFeatures(); !slices.Contains(fs, devfeature.ServiceIdentityCert) ||
		!slices.Contains(fs, devfeature.ServiceIdentitySigned) {
		t.Errorf("the features of the posture: %v", fs)
	}
}
