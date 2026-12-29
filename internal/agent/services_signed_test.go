package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

// signedHost is a host with one service gitlab and the backend signed:127.0.0.1:8080, the chain of signedtest, and a
// clock.
type signedHost struct {
	t      *testing.T
	a      *Agent
	api    *fakeServiceAPI
	svc    *apiv1.ServiceConfig
	bundle *apiv1.ConfigBundle
	now    time.Time
	life   time.Duration      // the time of a statement (0: 12 h)
	by     ed25519.PrivateKey // the node key that signs the statements (nil: no statement)
}

const signedID = "dsi_01MA6VZFE0X4GD7MFFQVERK5EZ"

func newSignedHost(t *testing.T) *signedHost {
	t.Helper()
	h := &signedHost{t: t, now: time.Now(), by: signedtest.NodeKey()}
	dir := t.TempDir()
	h.a = newAgent(dir, nil)
	h.a.opt.Keys = FileKeys{Dir: filepath.Join(dir, "keys")}
	h.a.opt.Now = func() time.Time { return h.now }
	_, signer, err := h.a.opt.Keys.Make("")
	if err != nil {
		t.Fatal(err)
	}
	h.a.sign, h.a.state = signer, &State{DeviceID: "dev_1", JoinedBy: "4242"}
	fp, _ := hex.DecodeString(signed.TestNetwork)
	if h.a.chain, err = manifest.New(signedtest.Manifest(), fp); err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewCA("test", 48*time.Hour, h.now)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := ca.Cert.MarshalPEM()
	h.svc = &apiv1.ServiceConfig{IdentityId: signedID, ServiceId: "dsv_1", Name: "gitlab",
		CertName: "gitlab.web1.home.internal", Ports: []uint32{443}, NebulaConfig: []byte(bridgeYAML), Ip4: "10.87.0.41",
		IdentityName: "gitlab.web1", SignedState: "possible"} // release 0.59: without signed_service
	h.bundle = &apiv1.ConfigBundle{ConfigVersion: 1, NebulaConfig: []byte(bridgeYAML), CaBundle: caPEM,
		Services: []*apiv1.ServiceConfig{h.svc}}
	h.api = &fakeServiceAPI{ca: ca, name: h.svc.CertName}
	h.api.statement = func(id string, k *signv1.ServiceKeys) *signv1.Signed {
		if h.by == nil || len(k.GetSigningPubkey()) == 0 {
			return nil
		}
		st := signedtest.NewStatement(h.now)
		st.Service, st.PublicationId, st.NebulaPubkey, st.SigningPubkey = "gitlab.web1", id, k.GetNebulaPubkey(),
			k.GetSigningPubkey()
		st.NotAfterMs = h.now.Add(cmp.Or(h.life, 12*time.Hour)).UnixMilli()
		s := &signv1.Signed{}
		if err := proto.Unmarshal(signedtest.Statement(st, h.by), s); err != nil {
			t.Error(err)
		}
		return s
	}
	h.backend("signed:127.0.0.1:8080")
	// The host has a current certificate: its own renewal is not due.
	nk, _, _ := pki.NewNebulaKey()
	c, err := ca.Issue(pki.HostCertRequest{Name: "web1", PublicKey: nk, Lifetime: 40 * time.Hour,
		Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.40/16")}}, h.now)
	if err != nil {
		t.Fatal(err)
	}
	h.api.host, _ = c.MarshalPEM()
	h.write()
	return h
}

func (h *signedHost) backend(b string) {
	h.t.Helper()
	if err := devservice.WriteBackends(filepath.Join(h.a.opt.Dir, devservice.BackendsFile),
		devservice.Backends{"gitlab": {443: b}}); err != nil {
		h.t.Fatal(err)
	}
}

// write writes the bundle as a new generation (a new configuration).
func (h *signedHost) write() {
	h.t.Helper()
	if _, err := h.a.writeGeneration(h.bundle, certs{operational: h.api.host}); err != nil {
		h.t.Fatal(err)
	}
}

// step runs the step and gives the bundle the recorded keys, as the next configuration does.
func (h *signedHost) step() {
	h.t.Helper()
	n := len(h.api.records)
	if err := h.a.serviceStep(context.Background(), h.api); err != nil {
		h.t.Fatal(err)
	}
	if len(h.api.records) > n {
		k := h.api.records[len(h.api.records)-1]
		h.svc.NebulaPubkey, h.svc.SigningPubkey = k.GetNebulaPubkey(), k.GetSigningPubkey()
		h.write()
	}
}

func (h *signedHost) statement() []byte {
	b, _ := h.a.gens.Read(signedID + devservice.StatementExt)
	return b
}

// TestServiceSignedStep (plan 71 §3, §4): with a signed backend, the host records its signing key with the Nebula key
// (version 2), and the statement of the certificate goes into the generation without the key. A new Nebula key has a
// new signing key. Without a signed backend, the state loses the key, and the generation the statement.
func TestServiceSignedStep(t *testing.T) {
	h := newSignedHost(t)
	h.step()
	rec := h.api.records[0]
	if rec.GetVersion() != 2 || len(rec.GetSigningPubkey()) != ed25519.PublicKeySize {
		t.Fatalf("the statement of the keys: %v", rec)
	}
	h.step()
	if len(h.statement()) == 0 || h.api.renews != 1 || h.api.early != 0 {
		t.Fatalf("no statement in the generation, %d renewals, %d early", h.api.renews, h.api.early)
	}
	run, err := devservice.ReadRunFile(filepath.Join(h.a.opt.Dir, "current", signedID+devservice.RunExt))
	if err != nil || run.SignedService != "gitlab.web1" || run.Ports[0].Backend != "signed:127.0.0.1:8080" {
		t.Errorf("the run file: %+v %v", run, err)
	}
	k, _ := h.a.serviceKeys()
	key, err := k.Signing(signedID)
	if err != nil {
		t.Fatal(err)
	}
	files, _ := os.ReadDir(filepath.Join(h.a.opt.Dir, "current"))
	for _, f := range files {
		if b, _ := os.ReadFile(filepath.Join(h.a.opt.Dir, "current", f.Name())); bytes.Contains(b, key.Seed()) {
			t.Errorf("the generation has the signing key in %s", f.Name())
		}
	}
	// Nothing more to do: no call.
	h.now = h.now.Add(time.Hour)
	h.step()
	if h.api.renews != 1 || len(h.api.records) != 1 {
		t.Errorf("calls without a need: %d renewals, %d records", h.api.renews, len(h.api.records))
	}

	// The state ended the keys (a new device key of the host): both keys are new, also in the same run of the agent
	// (S-611).
	h.svc.NebulaPubkey, h.svc.SigningPubkey = nil, nil
	h.write()
	h.step()
	next := h.api.records[len(h.api.records)-1]
	if bytes.Equal(next.GetNebulaPubkey(), rec.GetNebulaPubkey()) || bytes.Equal(next.GetSigningPubkey(), rec.GetSigningPubkey()) ||
		len(next.GetSigningPubkey()) == 0 {
		t.Error("an old key after a new device key of the host")
	}
	h.step()
	if len(h.statement()) == 0 {
		t.Error("no statement for the new keys")
	}

	// The backend is not signed any more: the state loses the key (version 1), the certificate stays.
	h.backend("127.0.0.1:8080")
	renews := h.api.renews
	h.step()
	if last := h.api.records[len(h.api.records)-1]; last.GetVersion() != 1 || len(last.GetSigningPubkey()) != 0 ||
		!bytes.Equal(last.GetNebulaPubkey(), next.GetNebulaPubkey()) {
		t.Errorf("the record without a signed backend: %v", last)
	}
	h.step()
	if len(h.statement()) != 0 || h.api.renews != renews {
		t.Errorf("a statement without a signed backend, %d renewals more", h.api.renews-renews)
	}
}

// TestServiceSignedGate (plan 71 §5): before the gate, the host records only the Nebula key (version 1) and makes no
// signing key; with the identity off, no key and no statement.
func TestServiceSignedGate(t *testing.T) {
	for _, state := range []string{"", "identity-off"} {
		h := newSignedHost(t)
		h.svc.SignedState = state
		h.write()
		for range 3 {
			h.step()
		}
		if r := h.api.records; len(r) != 1 || r[0].GetVersion() != 1 {
			t.Errorf("%q: the records %v", state, r)
		}
		if len(h.statement()) != 0 {
			t.Errorf("%q: a statement", state)
		}
		k, _ := h.a.serviceKeys()
		if _, err := k.Signing(signedID); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%q: a signing key: %v", state, err)
		}
	}
}

// TestServiceEarlyRenewal (plan 71 §4): without a valid statement, the host renews early: at once after the change,
// then after 10 minutes with a double delay, never when its own renewal is due, and at once after a new manifest. A
// new manifest without the node of the statement ends the statement in the generation.
func TestServiceEarlyRenewal(t *testing.T) {
	h := newSignedHost(t)
	h.by = nil // the node gives no statement
	h.step()   // the record
	h.step()   // the first certificate: a normal renewal
	h.step()   // the first early one: at once
	if h.api.renews != 2 || h.api.early != 1 {
		t.Fatalf("%d renewals, %d early", h.api.renews, h.api.early)
	}
	for _, c := range []struct {
		after time.Duration
		want  int
	}{{9 * time.Minute, 1}, {time.Minute, 2}, {19 * time.Minute, 2}, {time.Minute, 3}, {39 * time.Minute, 3}, {time.Minute, 4}} {
		h.now = h.now.Add(c.after)
		h.step()
		if h.api.early != c.want {
			t.Fatalf("%v later: %d early renewals, want %d", c.after, h.api.early, c.want)
		}
	}

	// A valid statement ends the early renewals.
	h.by = signedtest.NodeKey()
	h.now = h.now.Add(3 * time.Hour)
	h.step()
	early := h.api.early
	h.now = h.now.Add(time.Hour)
	h.step()
	if len(h.statement()) == 0 || h.api.early != early {
		t.Fatalf("a statement: %v, %d early renewals more", len(h.statement()) > 0, h.api.early-early)
	}

	// The node has a new key: the old statement leaves the generation, the host renews at once.
	m2 := proto.CloneOf(h.a.chain.Current())
	m2.Nodes[0].ApiPubkey = signedtest.OtherKey().Public().(ed25519.PublicKey)
	body, err := h.a.chain.Next(m2)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := sign.Sign(sign.PurposeManifest, body, sign.NewEd25519Signer(signedtest.NodeKey()),
		sign.NewEd25519Signer(signedtest.OtherKey()))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.a.chain.Append(v2); err != nil {
		t.Fatal(err)
	}
	h.by = nil
	h.step()
	if len(h.statement()) != 0 || h.api.early != early+1 {
		t.Errorf("after a new manifest: a statement %v, %d early renewals more", len(h.statement()) > 0, h.api.early-early)
	}
	h.by = signedtest.OtherKey()
	h.now = h.now.Add(10 * time.Minute)
	h.step()
	if len(h.statement()) == 0 {
		t.Error("no statement of the new node key")
	}

	// The own renewal of the host is due: no early call.
	d := newSignedHost(t)
	d.by, d.api.host = nil, nil
	d.write()
	d.step()
	d.step()
	d.step()
	if d.api.early != 0 {
		t.Errorf("%d early renewals while the renewal of the host is due", d.api.early)
	}
}

// TestServiceEarlyUnavailable: after a rotation of the node keys, the first early renewal comes while the server node
// starts again with its new keys. No answer is no refusal: the host tries again after 15 seconds with a double delay up
// to 10 minutes, the long-poll ends in time for it, and the tries do not use the limit of the early calls. An answer
// "unavailable" (for example no leader) uses the limit; another refusal waits 10 minutes.
func TestServiceEarlyUnavailable(t *testing.T) {
	start := func(err error) *signedHost {
		h := newSignedHost(t)
		h.step() // the record
		h.api.err, h.by = err, nil
		h.step() // the first certificate, without a statement
		if e := h.a.serviceStep(context.Background(), h.api); e == nil || h.api.early != 1 {
			t.Fatalf("the first early renewal: %v, %d", e, h.api.early)
		}
		return h
	}
	early := func(h *signedHost, after time.Duration, want int) {
		t.Helper()
		h.now = h.now.Add(after)
		_ = h.a.serviceStep(context.Background(), h.api)
		if h.api.early != want {
			t.Fatalf("%v later: %d early renewals, want %d", after, h.api.early, want)
		}
	}
	noAnswer := connect.NewError(connect.CodeUnavailable, errors.New("tlspin: the server key does not match a pin"))

	h := start(noAnswer)
	if w := h.a.pollWait(h.now); w > 17*time.Second {
		t.Errorf("the long-poll takes %v, the next try is after 15 s", w)
	}
	early(h, 14*time.Second, 1)
	early(h, time.Second, 2)
	early(h, 29*time.Second, 2)
	early(h, time.Second, 3)
	for i, d := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 10 * time.Minute,
		10 * time.Minute, 10 * time.Minute} {
		early(h, d, 4+i)
	}
	h.api.err, h.by = nil, signedtest.NodeKey()
	h.now = h.now.Add(10 * time.Minute)
	h.step()
	if len(h.statement()) == 0 {
		t.Error("no statement after the server node answers again")
	}

	// The node answered: the limit of 4 early calls holds.
	h = start(connect.NewWireError(connect.CodeUnavailable, errors.New("no leader")))
	early(h, 15*time.Second, 2)
	early(h, 30*time.Second, 3)
	early(h, time.Minute, 4)
	early(h, 2*time.Minute, 4)

	h = start(connect.NewWireError(connect.CodePermissionDenied, errors.New("no")))
	early(h, 9*time.Minute, 1)
	early(h, time.Minute, 2)
}

// TestServiceStatementEnds (plan 71 §4): a statement that ended leaves the generation in the next step, also when the
// host makes no call for a new one (its own renewal is due).
func TestServiceStatementEnds(t *testing.T) {
	h := newSignedHost(t)
	h.life = time.Minute
	h.step()
	h.step()
	if len(h.statement()) == 0 {
		t.Fatal("no statement")
	}
	h.api.host = nil
	h.write()
	h.now = h.now.Add(30 * time.Second)
	h.step()
	if len(h.statement()) == 0 {
		t.Fatal("the statement left before its end")
	}
	renews := h.api.renews
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if len(h.statement()) != 0 || h.api.renews != renews {
		t.Errorf("after the end: a statement %v, %d renewals more", len(h.statement()) > 0, h.api.renews-renews)
	}
}

// TestServiceSignedBackendCall (plan 71 §5): the host sets signed:<loopback address>; another address, or two prefixes,
// are refused. The list has the state. A publish with it needs the action service, also inside a pre-approval.
func TestServiceSignedBackendCall(t *testing.T) {
	h := newSignedHost(t)
	h.a.own = unixUser(uint32(os.Getuid() + 1))
	l := &localService{h.a}
	user := stranger(4242, 100, 77)
	set := func(b string) error {
		_, err := l.SetServiceBackend(user, connect.NewRequest(&localv1.SetServiceBackendRequest{Name: "gitlab",
			Port: 443, Backend: b}))
		return err
	}
	for _, bad := range []string{"signed:10.0.0.1:80", "signed:", "signed:localhost:80", "signed:signed:127.0.0.1:80",
		"signed:unix:/run/x.sock", "signed:127.0.0.1:0"} {
		if err := set(bad); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if err := set("signed:[::1]:8080"); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		t.Helper()
		r, err := l.ListServices(user, connect.NewRequest(&localv1.ListServicesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		p := r.Msg.GetServices()[0].GetPorts()[0]
		want := "gitlab.web1"
		if h.svc.GetSignedState() == "" { // before the gate: no signed identity, so no name of it
			want = ""
		}
		if p.GetBackend() != "signed:[::1]:8080" || !p.GetSigned() || r.Msg.GetServices()[0].GetSignedService() != want {
			t.Errorf("the port: %v", p)
		}
		return p.GetSignedState()
	}
	if s := state(); s != "waits: statement" {
		t.Errorf("the state %q", s)
	}
	h.step()
	h.step()
	if s := state(); s != "ready" {
		t.Errorf("the state with a statement %q", s)
	}
	for _, c := range [][2]string{{"", "waits: gate"}, {"identity-off", "waits: identity off"}} {
		h.svc.SignedState = c[0]
		h.write()
		if s := state(); s != c[1] {
			t.Errorf("the state of %q: %q", c[0], s)
		}
	}
	_, err := l.PublishService(user, connect.NewRequest(&localv1.PublishServiceRequest{Name: "x",
		Ports: []uint32{3000}, Own: true, Backends: map[uint32]string{3000: "signed:127.0.0.1:3000"}}))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a publish with only the action use: %v", err)
	}
	al := &localv1.ServiceAllow{Ports: []*localv1.PortRange{{From: 1, To: 65000}}, Own: true,
		UntilMs: time.Now().Add(time.Hour).UnixMilli()}
	if backendsInside(al, map[uint32]string{3000: "signed:127.0.0.1:3000"}, nil) {
		t.Error("a signed backend inside the pre-approval")
	}
}

// TestStartAtNode: an early renewal starts at the next node; the other nodes stay as the fallback.
func TestStartAtNode(t *testing.T) {
	ts := []target{{base: "a1", node: "a"}, {base: "b1", node: "b"}, {base: "a2", node: "a"}, {base: "c1", node: "c"}}
	for n, want := range []string{"a1a2b1c1", "b1a1a2c1", "c1a1b1a2", "a1a2b1c1"} {
		got := ""
		for _, x := range startAtNode(ts, n) {
			got += x.base
		}
		if got != want {
			t.Errorf("%d: %s, want %s", n, got, want)
		}
	}
}
