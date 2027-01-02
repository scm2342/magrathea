package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/zone"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/nebularun"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/servernode"
	"github.com/scm2342/magrathea/internal/telemetry"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestMain(m *testing.M) {
	// The overlay address of the node does not exist in this test: fail fast to the underlay endpoint.
	apiclient.DialTimeout = 200 * time.Millisecond
	// A test without these options must not read the status files of the agent of the host.
	nebulaSocketDefault = "/nonexistent/magrathea/nebula.sock"
	servicesStatusDir = "/nonexistent/magrathea-services"
	os.Exit(m.Run())
}

// node runs a server node in this process. stop ends it.
type node struct {
	joinText string
	stop     func()
	dir      string // the data directory of the node
	addr     string // the address of its API
}

func startNode(t *testing.T) *node {
	t.Helper()
	needServerNode(t)
	// The port is free when it is selected, but the node binds it only after Init: another test can take it in between
	// (seen on the runners of GitHub, "address already in use"). Then the node starts again with another port.
	for try := 1; ; try++ {
		n, err := startNodeOnce(t)
		if err == nil {
			return n
		}
		if !strings.Contains(err.Error(), "address already in use") || try == 5 {
			t.Fatalf("server: %v", err)
		}
		t.Logf("server: %v; again with another port", err)
	}
}

func startNodeOnce(t *testing.T) (*node, error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	dir := t.TempDir()
	res, err := servernode.Init(context.Background(), servernode.InitOptions{Dir: dir, Logger: quiet,
		Network: server.NetworkParams{Name: "home", NodeName: "n1", OwnerLogin: "alice", Endpoints: []string{"192.0.2.1:4242"},
			Cidr4: netip.MustParsePrefix("10.87.0.0/16")},
		NodeConfig: servernode.NodeConfig{Listen: addr, APIEndpoints: []string{"https://" + addr},
			NebulaSocket: filepath.Join(dir, "neb.sock")}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	leader := make(chan struct{})
	go func() {
		done <- servernode.RunWith(ctx, dir, servernode.RunOptions{Logger: quiet, OnLeader: func() { close(leader) }})
	}()
	// The node accepts changes only after its election (some seconds on a slow disk).
	select {
	case <-leader:
	case err := <-done:
		cancel()
		return nil, err
	case <-time.After(3 * time.Minute): // E-05: an election under the load of check
		t.Fatal("the server node did not become the leader")
	}
	n := &node{joinText: res.JoinText, dir: dir, addr: addr}
	stopped := false
	n.stop = func() {
		if !stopped {
			stopped = true
			cancel()
			if err := <-done; err != nil {
				t.Errorf("server: %v", err)
			}
		}
	}
	t.Cleanup(n.stop)
	return n, nil
}

func newAgent(dir string, now func() time.Time) *Agent {
	return New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1, Now: now})
}

func readCert(t *testing.T, path string) cert.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestJoinAndLoop(t *testing.T) {
	// No device features (release 0.35 has device/consent): the step of the leader can move one to the phase notice
	// during the step of the agent below, a real change of the bundle, and the test checks a step without a change.
	old := devfeature.Features
	devfeature.Features = nil
	t.Cleanup(func() { devfeature.Features = old })
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()

	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return false }); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("join without confirmation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "keys")); err == nil {
		t.Error("keys written before the confirmation")
	}
	var seen Confirmation
	resp, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(c Confirmation) bool { seen = c; return true })
	if err != nil {
		t.Fatal(err)
	}
	if seen.NetworkName != "home" || len(seen.Fingerprint) != 32 || resp.GetDeviceId() == "" {
		t.Errorf("confirmation %+v", seen)
	}
	for file, mode := range map[string]os.FileMode{"keys/signing.key": 0o600, "keys/nebula.key": 0o640, "agent.json": 0o640,
		"trust/manifests/1.pb": 0o640} {
		if fi, err := os.Stat(filepath.Join(dir, file)); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", file, fi, err)
		}
	}
	host := readCert(t, filepath.Join(dir, "current", "host.crt"))
	if host.Name() != "laptop.alice.home.internal" {
		t.Errorf("host certificate %s, want the operational certificate", host.Name())
	}
	// The zone view of the laptop in dns.json (plans/21): the stub listens on the overlay addresses.
	raw, err := os.ReadFile(filepath.Join(dir, "current", zone.FileName))
	if err != nil {
		t.Fatal(err)
	}
	zf, err := zone.Parse(raw)
	if err != nil {
		t.Fatalf("dns.json: %v\n%s", err, raw)
	}
	if zf.Mode != zone.ModeSplit || zf.Zone != "home.internal" || zf.Dev != defaultTunDev || len(zf.Addresses) != 2 ||
		zf.Addresses[0] != host.Networks()[0].Addr().String() || !strings.Contains(string(raw), `"laptop.alice.home.internal"`) {
		t.Errorf("dns.json:\n%s", raw)
	}
	off := New(Options{Dir: dir, NoDNS: true}).dnsFile(&apiv1.ConfigBundle{Dns: &apiv1.ZoneView{Zone: "home.internal"}}, nil)
	if off.Mode != zone.ModeOff || !strings.Contains(off.Reason, "-dns=false") {
		t.Errorf("-dns=false: %+v", off)
	}
	if old := New(Options{Dir: dir}).dnsFile(&apiv1.ConfigBundle{}, nil); old.Mode != zone.ModeOff || !strings.Contains(old.Reason, "older") {
		t.Errorf("a server node without a zone view: %+v", old)
	}
	if code := nebularun.Main([]string{"-config", filepath.Join(dir, "current", "nebula.yml"), "-test"}, "test"); code != 0 {
		t.Errorf("magrathea nebula -test of the agent generation: %d", code)
	}
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err == nil {
		t.Error("second join accepted")
	}

	// The loop: no change, then a renewal after 1/4 of the lifetime (8 hours of 32).
	a := newAgent(dir, nil)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	gen, _ := a.gens.Current()
	if err := a.Step(ctx, a.newClient(), 500*time.Millisecond); err != nil {
		t.Fatalf("step: %v", err)
	}
	if g, _ := a.gens.Current(); g != gen {
		t.Errorf("new generation %d without a change", g)
	}
	time.Sleep(1100 * time.Millisecond) // a renewal in the same second gives the same certificate
	reg := prometheus.NewRegistry()
	later := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1, Registry: reg,
		Now: func() time.Time { return time.Now().Add(9 * time.Hour) }})
	if err := later.Load(); err != nil {
		t.Fatal(err)
	}
	if err := later.Step(ctx, later.newClient(), 500*time.Millisecond); err != nil {
		t.Fatalf("step with renewal: %v", err)
	}
	renewed := readCert(t, filepath.Join(dir, "current", "host.crt"))
	if fp1, _ := host.Fingerprint(); func() bool { fp2, _ := renewed.Fingerprint(); return fp1 == fp2 }() {
		t.Error("the operational certificate was not renewed")
	}

	wantMetrics(t, reg, `magrathea_agent_renewals_total{result="ok"} 1`, `magrathea_agent_host_cert_operational 1`,
		`magrathea_agent_cert_expiry_seconds{kind="operational"}`, `magrathea_agent_config_version`)

	// The server is down shortly before the expiry: the agent installs the bootstrap certificate.
	n.stop()
	end := renewed.NotAfter()
	reg = prometheus.NewRegistry()
	late := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1, Registry: reg,
		Now: func() time.Time { return end.Add(-time.Minute) }})
	if err := late.Load(); err != nil {
		t.Fatal(err)
	}
	if err := late.Step(ctx, late.newClient(), 500*time.Millisecond); err == nil {
		t.Error("step without a server succeeded")
	}
	hostNow, _ := os.ReadFile(filepath.Join(dir, "current", "host.crt"))
	boot, _ := os.ReadFile(filepath.Join(dir, "current", "bootstrap.crt"))
	if !bytes.Equal(hostNow, boot) {
		t.Error("the bootstrap certificate was not installed")
	}
	wantMetrics(t, reg, `magrathea_agent_renewals_total{result="error"} 1`, `magrathea_agent_bootstrap_fallbacks_total 1`,
		`magrathea_agent_host_cert_operational 0`)
	if err := late.Ready(ctx); err != nil {
		t.Errorf("ready with the bootstrap certificate: %v", err)
	}
	if err := New(Options{Dir: dir, Now: func() time.Time { return end.Add(1000 * 24 * time.Hour) }}).Ready(ctx); err == nil {
		t.Error("ready with expired certificates")
	}
}

// wantMetrics checks that the metrics text of reg contains each line prefix.
func wantMetrics(t *testing.T, reg prometheus.Gatherer, want ...string) {
	t.Helper()
	text, err := telemetry.Text(reg)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("metrics: no %s in\n%s", w, text)
		}
	}
}

func TestLoadRefusesChangedManifest(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	if _, err := newAgent(dir, nil).Join(context.Background(), n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "trust", "manifests", "1.pb")
	// A change of the body (the signatures: a signature of a key that does not vote does not count, ADR-0048).
	b, _ := os.ReadFile(p)
	signed := &signv1.Signed{}
	if err := proto.Unmarshal(b, signed); err != nil {
		t.Fatal(err)
	}
	signed.Body[len(signed.Body)-1] ^= 1
	b, _ = proto.Marshal(signed)
	if err := os.WriteFile(p, b, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := newAgent(dir, nil).Load(); err == nil {
		t.Error("changed manifest accepted")
	}
	// A valid manifest of another network: the fingerprint in agent.json refuses it.
	other, err := server.NewNetwork(server.NetworkParams{Name: "evil", NodeName: "n1", OwnerLogin: "mallory"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := proto.Marshal(other.Manifest)
	if err := os.WriteFile(p, raw, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := newAgent(dir, nil).Load(); err == nil {
		t.Error("manifest of another network accepted")
	}
	if err := newAgent(t.TempDir(), nil).Load(); !errors.Is(err, ErrNotEnrolled) {
		t.Errorf("empty directory: %v", err)
	}
}

// TestJoinWritesStateLast: the path unit of the agent starts the agent when agent.json exists. Thus, join writes
// agent.json after the first generation; else the new agent and join write generation 1 at the same time (found
// by the VM test plain-systemd: Nebula failed with an empty certificate).
func TestJoinWritesStateLast(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	if _, err := newAgent(dir, nil).Join(context.Background(), n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	state, err := os.Stat(filepath.Join(dir, "agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"host.crt", "nebula.yml", "bundle.pb"} {
		fi, err := os.Stat(filepath.Join(dir, "current", f))
		if err != nil {
			t.Fatal(err)
		}
		if state.ModTime().Before(fi.ModTime()) {
			t.Errorf("agent.json (%v) is older than current/%s (%v)", state.ModTime(), f, fi.ModTime())
		}
	}
}

// TestStepAfterRefusedRenewal (S-26, SR-2026-12-02): a refused renewal (idle, confirmation, update) does not stop the
// long-poll of the configuration and the manifests; Step returns the refusal after it.
func TestStepAfterRefusedRenewal(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := newAgent(dir, nil)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	a.renewFn = func(context.Context, *client) error {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("idle: no renewal for 31 days"))
	}
	// The long-poll ran after the refusal (a count, not a time: a change of the node can end the poll early; the
	// check of the time failed under the load of check, 2026-12-05).
	polls := a.watchCalls.Load()
	err := a.Step(ctx, a.newClient(), 700*time.Millisecond)
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("the step: %v, want the refusal", err)
	}
	if n := a.watchCalls.Load() - polls; n != 1 {
		t.Errorf("%d long-polls of the configuration after the refusal, want 1", n)
	}
	// Plan 68 §4.6: a rate-limited renewal does not skip the configuration step either.
	a.renewFn = func(context.Context, *client) error {
		return connect.NewError(connect.CodeResourceExhausted, errors.New("too many renewals"))
	}
	polls = a.watchCalls.Load()
	if err := a.Step(ctx, a.newClient(), 700*time.Millisecond); connect.CodeOf(err) != connect.CodeResourceExhausted ||
		a.watchCalls.Load()-polls != 1 {
		t.Errorf("a rate-limited renewal: %v, %d long-polls", err, a.watchCalls.Load()-polls)
	}
	a.renewFn = func(context.Context, *client) error {
		return connect.NewError(connect.CodeUnavailable, errors.New("down"))
	}
	polls = a.watchCalls.Load()
	if err := a.Step(ctx, a.newClient(), 700*time.Millisecond); connect.CodeOf(err) != connect.CodeUnavailable ||
		a.watchCalls.Load() != polls {
		t.Errorf("another error of the renewal ends the step at once (no long-poll): %v", err)
	}
}
