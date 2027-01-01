package k8sproxy

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
	"google.golang.org/protobuf/proto"
)

// identityProxy returns a proxy of the test network of signedtest: its keys (the signing key of the test proxy), the
// chain, the statement of its keys, and a bundle with the table of the callers rows.
func identityProxy(t *testing.T, now time.Time, rows ...*apiv1.ServiceCaller) *Proxy {
	t.Helper()
	keys, err := NewKeys()
	if err != nil {
		t.Fatal(err)
	}
	keys.Signing = signedtest.ProxyKey()
	chain, err := manifest.New(signedtest.Manifest(), mustHex(t, signed.TestNetwork))
	if err != nil {
		t.Fatal(err)
	}
	st := signedtest.NewStatement(now)
	if st.NebulaPubkey, err = keys.NebulaPublic(); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := &Proxy{cfg: &Config{ProxyProtocol: "v2", Keys: "memory"}, log: log, version: "test", now: time.Now,
		fp: mustHex(t, signed.TestNetwork), keys: keys, chain: chain, statement: signedtest.Statement(st, signedtest.NodeKey()),
		bundle: &apiv1.ConfigBundle{ConfigVersion: 1, K8SIdentity: &apiv1.K8SIdentityConfig{Service: signedtest.Service,
			Callers: rows}}}
	p.checkStatement()
	if p.statementTo.IsZero() {
		t.Fatal("the statement of the test is not valid")
	}
	p.fwd = p.forwarder()
	return p
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestIdentitySigned (plan 66 §4, §5, ADR-0097): with the table in the bundle and the annotation, the proxy writes the
// signed header for its TCP backend; the verifier of the backend accepts it with the pinned test network and gets the
// caller that the certificate of the tunnel confirms. A new configuration without the row closes the connection, also
// when the reload of Nebula fails.
func TestIdentitySigned(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	laptop := &apiv1.ServiceCaller{Ip4: "127.0.0.1", Kind: "device", CertName: "laptop.anna.home.internal",
		Name: "laptop", Login: "anna", Groups: []string{"dev"}, NebulaPubkey: key}
	p := identityProxy(t, time.Now(), laptop)
	p.peerCert = func(netip.Addr) *callertable.PeerCert {
		return &callertable.PeerCert{Name: "laptop.anna.home.internal", Key: key, Groups: []string{"u:anna", "dev"}}
	}
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ports := (&Config{Backend: "127.0.0.1", ProxyProtocol: "v2", Ports: []Port{{Protocol: "tcp", Port: 443,
		Target: uint16(backend.Addr().(*net.TCPAddr).Port)}}}).forwardPorts()
	if len(ports) != 1 || !ports[0].Signed {
		t.Fatalf("the ports with the annotation: %+v", ports)
	}
	go p.fwd.Serve(l, ports[0])
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b, err := backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	// The proxy of the test is on the loopback address: the verifier needs the start and the destination.
	policy := signedtest.Policy()
	policy.Start = time.Now().Add(-2 * time.Second)
	policy.Destinations = []netip.AddrPort{netip.MustParseAddrPort(backend.Addr().String())}
	v, err := signed.New(policy)
	if err != nil {
		t.Fatal(err)
	}
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	id, err := v.ReadHeader(b, netip.MustParseAddrPort(b.RemoteAddr().String()))
	if err != nil {
		t.Fatalf("the verifier of the backend: %v", err)
	}
	if id.Kind != serviceid.KindDevice || id.Device != "laptop" || id.Login != "anna" || !slices.Equal(id.Groups,
		[]string{"dev"}) || id.Network != signed.TestNetwork || id.Service != signedtest.Service {
		t.Fatalf("the identity: %+v", id)
	}
	// A new configuration without the row: Nebula does not run (the reload fails), and the connection closes.
	if err := p.applyBundle(&apiv1.ConfigBundle{ConfigVersion: 2, K8SIdentity: &apiv1.K8SIdentityConfig{
		Service: signedtest.Service}}); err == nil {
		t.Error("a reload without Nebula did not fail")
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a connection with a changed identity is open")
	}
}

// TestIdentityRows (plan 66 §4): the proxy does not persist the rows. After a start from the stored state, each caller
// is unknown, and the proxy asks for the configuration again. Without the table (off, or waits) the proxy writes no
// identity.
func TestIdentityRows(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	laptop := &apiv1.ServiceCaller{Ip4: "10.87.0.5", Kind: "device", CertName: "laptop.anna.home.internal",
		Name: "laptop", Login: "anna", NebulaPubkey: key}
	p := identityProxy(t, time.Now(), laptop)
	p.peerCert = func(netip.Addr) *callertable.PeerCert {
		return &callertable.PeerCert{Name: "laptop.anna.home.internal", Key: key, Groups: []string{"u:anna"}}
	}
	caller := netip.MustParseAddr("10.87.0.5")
	if id := p.caller(caller); id.Device != "laptop" {
		t.Fatalf("the caller: %+v", id)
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
	if id := res.GetConfig().GetK8SIdentity(); id.GetService() != signedtest.Service || len(id.GetCallers()) != 0 {
		t.Fatalf("the stored table: %v", id)
	}
	if len(p.bundle.GetK8SIdentity().GetCallers()) != 1 {
		t.Fatal("persist changed the table in memory")
	}
	// The start from the stored state: unknown until the first agreed configuration.
	q := &Proxy{cfg: p.cfg, log: p.log, version: "test", now: time.Now, fp: p.fp, store: store}
	q.fwd = q.forwarder()
	q.peerCert = p.peerCert
	if err := q.loadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !q.restore() {
		t.Fatal("no start from the state")
	}
	if !q.refetch {
		t.Error("no new question for the configuration after a start from the state")
	}
	if id := q.caller(caller); id.Kind != serviceid.KindUnknown || id.Service != signedtest.Service {
		t.Errorf("after a start from the state: %+v", id)
	}
	// The first agreed configuration: the rows again.
	_ = q.applyBundle(p.bundle)
	if id := q.caller(caller); id.Device != "laptop" || q.refetch {
		t.Errorf("after the first configuration: %+v", id)
	}
	// Without the table: no writer (the header has only the addresses).
	p.bundle = &apiv1.ConfigBundle{}
	if p.writer() != nil {
		t.Error("a writer without the table")
	}
}

// TestIdentityPosture (plan 66 §4, plan 56 §9.3): the status report of the proxy has the capability, the protection
// of its keys and the annotation.
func TestIdentityPosture(t *testing.T) {
	p := identityProxy(t, time.Now())
	ps := p.posture()
	if !slices.Contains(ps.GetFeatures(), devfeature.ServiceIdentitySigned) || ps.GetKeyProtection() != "memory" ||
		ps.GetK8SProxyProtocol() != "v2" || ps.GetAgentVersion() != "test" || ps.GetConfigVersion() != 1 {
		t.Errorf("the posture: %v", ps)
	}
	p.cfg = &Config{Keys: "secret"}
	if ps := p.posture(); ps.GetKeyProtection() != "k8s-secret" || ps.GetK8SProxyProtocol() != "" {
		t.Errorf("the posture with keys secret and without the annotation: %v", ps)
	}
}

// TestIdentityStatement (plan 66 §5): the proxy writes the signed header only with a statement that a node of the
// newest manifest signed for its own Nebula key and signing key, before its end. Without one (none, another key, an
// expired one, a node key that is not in the newest manifest), it renews early, at most every statementRetry.
func TestIdentityStatement(t *testing.T) {
	now := time.Now()
	p := identityProxy(t, now)
	if p.writer() == nil {
		t.Fatal("no writer with a valid statement")
	}
	if p.statementDue(now) {
		t.Error("an early renewal with a valid statement")
	}
	nebula, _ := p.keys.NebulaPublic()
	statement := func(change func(*signv1.ServiceIdKey), key ed25519.PrivateKey) *signv1.Signed {
		st := signedtest.NewStatement(now)
		st.NebulaPubkey = nebula
		change(st)
		s := &signv1.Signed{}
		if err := proto.Unmarshal(signedtest.Statement(st, key), s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	for name, s := range map[string]*signv1.Signed{
		"none": nil,
		"another signing key": statement(func(st *signv1.ServiceIdKey) {
			st.SigningPubkey = signedtest.OtherKey().Public().(ed25519.PublicKey)
		}, signedtest.NodeKey()),
		"another Nebula key": statement(func(st *signv1.ServiceIdKey) { st.NebulaPubkey = make([]byte, 32) },
			signedtest.NodeKey()),
		"expired": statement(func(st *signv1.ServiceIdKey) { st.NotAfterMs = now.Add(-time.Minute).UnixMilli() },
			signedtest.NodeKey()),
		"a node key that is not in the newest manifest": statement(func(*signv1.ServiceIdKey) {}, signedtest.OtherKey()),
	} {
		p := identityProxy(t, now)
		p.mu.Lock()
		p.setStatement(s)
		p.mu.Unlock()
		if p.writer() != nil {
			t.Errorf("%s: a writer", name)
		}
		if !p.statementDue(now) || p.statementDue(now.Add(time.Minute)) || !p.statementDue(now.Add(statementRetry)) {
			t.Errorf("%s: the early renewals", name)
		}
	}
	// Without the table: no early renewal.
	p.mu.Lock()
	p.setStatement(nil)
	p.bundle = &apiv1.ConfigBundle{ConfigVersion: 2}
	p.mu.Unlock()
	if p.statementDue(now) {
		t.Error("an early renewal without the table")
	}
}

// rotatedManifest returns the manifest version 2 of the chain of identityProxy: the node of the test network with a
// new API key (signedtest.OtherKey), as after admin node rotate-keys.
func rotatedManifest(t *testing.T, p *Proxy) *signv1.Signed {
	t.Helper()
	m2 := proto.CloneOf(p.chain.Current())
	m2.Nodes[0].ApiPubkey = signedtest.OtherKey().Public().(ed25519.PublicKey)
	body, err := p.chain.Next(m2)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := sign.Sign(sign.PurposeManifest, body, sign.NewEd25519Signer(signedtest.NodeKey()),
		sign.NewEd25519Signer(signedtest.OtherKey()))
	if err != nil {
		t.Fatal(err)
	}
	return v2
}

// TestStatementUnavailable: after a rotation of the node keys, the first renewal for a statement can come while the
// server node starts again. No answer is no refusal: the proxy tries again at the next check (each minute), not after
// statementRetry. A refusal waits.
func TestStatementUnavailable(t *testing.T) {
	now := time.Now()
	p := identityProxy(t, now)
	p.mu.Lock()
	p.statement, p.statementTo = nil, time.Time{}
	p.mu.Unlock()
	if !p.statementDue(now) {
		t.Fatal("no renewal without a statement")
	}
	p.renewalFailed(fmt.Errorf("k8s proxy: the enrollment: %w", errors.Join(fmt.Errorf("https://n1: %w",
		connect.NewError(connect.CodeUnavailable, errors.New("tlspin: the server key does not match a pin"))))))
	if !p.statementDue(now.Add(time.Minute)) {
		t.Error("a call without an answer waits for statementRetry")
	}
	p.renewalFailed(connect.NewError(connect.CodePermissionDenied, errors.New("no")))
	if p.statementDue(now.Add(2 * time.Minute)) {
		t.Error("a refusal does not wait for statementRetry")
	}
}

// TestIdentityFollowEarly (S-521): after a rotation of the node keys, the proxy follows the new manifest at once when a
// long-poll answer names a newer version (not after manifestCheck), and renews for a statement of the new key at once
// (not after statementRetry). A statement of a node key that the chain does not know makes the proxy ask for the
// manifests. When the identity turns on, the proxy renews for its first statement at once.
func TestIdentityFollowEarly(t *testing.T) {
	now := time.Now()
	p := identityProxy(t, now)
	p.wake = make(chan struct{}, 1)
	cur := p.chain.Current().GetVersion()
	last := now.Add(-manifestWake) // the last question for manifests
	p.noteManifestVersion(cur)
	if p.manifestsDue(now, last) {
		t.Error("manifests without a newer version")
	}
	p.noteManifestVersion(cur + 1)
	select {
	case <-p.wake:
	default:
		t.Error("no wake for a newer manifest version")
	}
	if !p.manifestsDue(now, last) {
		t.Error("the newer manifest version waits for manifestCheck")
	}
	// The limit: not again before manifestWake.
	p.noteManifestVersion(cur + 1)
	if p.manifestsDue(now, now) {
		t.Error("manifests again at once")
	}
	// The new manifest: the statement of the old node key is not valid; the renewal comes at once, also when the last
	// renewal was a moment ago.
	p.mu.Lock()
	p.statementAt = now
	p.mu.Unlock()
	if err := p.takeManifests([]*signv1.Signed{rotatedManifest(t, p)}); err != nil {
		t.Fatal(err)
	}
	if p.writer() != nil {
		t.Error("a writer with the statement of the old node key")
	}
	if !p.statementDue(now) {
		t.Error("the renewal for a statement of the new node key waits for statementRetry")
	}
	if p.statementDue(now.Add(time.Minute)) {
		t.Error("a second renewal at once")
	}
	// A renewal gives a statement of a node key that the chain does not know yet (the statement before the manifest).
	q := identityProxy(t, now)
	q.wake = make(chan struct{}, 1)
	nebula, _ := q.keys.NebulaPublic()
	st := signedtest.NewStatement(now)
	st.NebulaPubkey = nebula
	s := &signv1.Signed{}
	if err := proto.Unmarshal(signedtest.Statement(st, signedtest.OtherKey()), s); err != nil {
		t.Fatal(err)
	}
	q.mu.Lock()
	q.takeStatement(s)
	q.mu.Unlock()
	if !q.manifestsDue(now, last) {
		t.Error("no question for the manifests after a statement of an unknown node key")
	}
	// The identity turns on: the first statement at once.
	r := identityProxy(t, now)
	r.mu.Lock()
	r.setStatement(nil)
	r.statementAt = now
	r.bundle = &apiv1.ConfigBundle{ConfigVersion: 1}
	r.mu.Unlock()
	_ = r.applyBundle(&apiv1.ConfigBundle{ConfigVersion: 2, K8SIdentity: &apiv1.K8SIdentityConfig{
		Service: signedtest.Service}}) // the reload fails without Nebula
	if !r.statementDue(now) {
		t.Error("the first statement after the identity turned on waits for statementRetry")
	}
}

// TestIdentityOffNoWarning (S-531): a Service with only the annotation of the PROXY protocol (no table: the identity
// is off) gets the header with the addresses; the forwarder of the proxy logs no warning of a statement.
func TestIdentityOffNoWarning(t *testing.T) {
	p := identityProxy(t, time.Now())
	var log strings.Builder
	var mu sync.Mutex
	p.log = slog.New(slog.NewTextHandler(writerFunc(func(b []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return log.Write(b)
	}), nil))
	p.mu.Lock()
	p.bundle = &apiv1.ConfigBundle{ConfigVersion: 2} // the identity is off
	p.mu.Unlock()
	p.fwd = p.forwarder()
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	got := make(chan struct{}, 10)
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c); c.Close(); got <- struct{}{} }()
		}
	}()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ports := (&Config{Backend: "127.0.0.1", ProxyProtocol: "v2", Ports: []Port{{Protocol: "tcp", Port: 443,
		Target: uint16(backend.Addr().(*net.TCPAddr).Port)}}}).forwardPorts()
	go p.fwd.Serve(l, ports[0])
	for range 3 {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		select {
		case <-got:
		case <-time.After(5 * time.Second):
			t.Fatal("no connection to the backend")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(log.String(), "statement") {
		t.Errorf("a warning of the statement without the identity:\n%s", log.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// TestIdentityRenewalKeepsStatement (S-532): a renewal without a statement (for example the signer of the node refused
// it for a time) keeps the old statement while it is valid: it is for the same keys, and each backend accepts it until
// its end. The proxy tries again for a new statement after statementRetry. A renewal with a statement replaces it.
func TestIdentityRenewalKeepsStatement(t *testing.T) {
	now := time.Now()
	p := identityProxy(t, now)
	p.mu.Lock()
	old := p.statement
	p.mu.Unlock()
	oldSigned := &signv1.Signed{}
	if err := proto.Unmarshal(old, oldSigned); err != nil {
		t.Fatal(err)
	}
	p.last = &apiv1.K8SServiceEnrollProxyResponse{ServiceidKey: oldSigned}
	p.renewed([]byte("the new certificate"), nil)
	if p.writer() == nil {
		t.Fatal("the renewal without a statement dropped the valid statement")
	}
	p.mu.Lock()
	kept := p.last.GetServiceidKey()
	p.mu.Unlock()
	if b, _ := proto.Marshal(kept); string(b) != string(old) {
		t.Error("the state of the proxy (state.pb) has not the kept statement")
	}
	p.mu.Lock()
	p.statementAt = now
	p.mu.Unlock()
	if p.statementDue(now.Add(time.Minute)) || !p.statementDue(now.Add(statementRetry)) {
		t.Error("the tries for a new statement after a renewal without one")
	}
	// An expired statement is not kept.
	q := identityProxy(t, now)
	q.mu.Lock()
	q.statementTo = now.Add(-time.Second)
	q.mu.Unlock()
	q.renewed([]byte("the new certificate"), nil)
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.statement) != 0 {
		t.Error("an expired statement was kept")
	}
}

// TestIdentityCertPath (plan 77 §4.1, §4.7): the bundle in the mode certificate gives a caller without a row the
// identity of its certificate. A new configuration with a row of the caller (a reduction) closes its connection.
func TestIdentityCertPath(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	p := identityProxy(t, time.Now())
	path := &apiv1.IdentityCertPath{Zone: "home.internal", Audience: []string{"dev", "ops"}, AdmitGroups: []string{"dev"}}
	p.bundle.K8SIdentity.Mode, p.bundle.K8SIdentity.CertPath = "certificate", path
	p.peerCert = func(netip.Addr) *callertable.PeerCert {
		return &callertable.PeerCert{Name: "laptop.anna.home.internal", Key: key,
			Groups:   []string{"mg:member", "u:anna", "dev", "ops"},
			Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}}
	}
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ports := (&Config{Backend: "127.0.0.1", ProxyProtocol: "v2", Ports: []Port{{Protocol: "tcp", Port: 443,
		Target: uint16(backend.Addr().(*net.TCPAddr).Port)}}}).forwardPorts()
	go p.fwd.Serve(l, ports[0])
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b, err := backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	policy := signedtest.Policy()
	policy.Start = time.Now().Add(-2 * time.Second)
	policy.Destinations = []netip.AddrPort{netip.MustParseAddrPort(backend.Addr().String())}
	v, err := signed.New(policy)
	if err != nil {
		t.Fatal(err)
	}
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	id, err := v.ReadHeader(b, netip.MustParseAddrPort(b.RemoteAddr().String()))
	if err != nil {
		t.Fatalf("the verifier of the backend: %v", err)
	}
	if id.Kind != serviceid.KindDevice || id.Device != "laptop" || id.Login != "anna" ||
		!slices.Equal(id.Groups, []string{"dev", "ops"}) {
		t.Fatalf("the identity from the certificate: %+v", id)
	}
	// A new configuration with the row of the caller without ops: the connection closes.
	_ = p.applyBundle(&apiv1.ConfigBundle{ConfigVersion: 2, K8SIdentity: &apiv1.K8SIdentityConfig{
		Service: signedtest.Service, Mode: "certificate", CertPath: path, Callers: []*apiv1.ServiceCaller{{
			Ip4: "127.0.0.1", Kind: "device", CertName: "laptop.anna.home.internal", Name: "laptop", Login: "anna",
			Groups: []string{"dev"}, NebulaPubkey: key}}}})
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a connection with a reduced identity is open")
	}
}
