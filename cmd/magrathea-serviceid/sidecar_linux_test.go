package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

// syncBuffer is the log of a sidecar in a test.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// testSidecar is a sidecar on a loopback port with a backend on a unix socket of the test (the uid of the test).
type testSidecar struct {
	s       *sidecar
	addr    string
	log     *syncBuffer
	backend chan net.Conn // the connections that the backend accepted
}

// startSidecar starts a sidecar. edit changes the configuration; tune changes the sidecar before it serves.
func startSidecar(t *testing.T, edit func(*sidecarConfig), tune func(*sidecar)) *testSidecar {
	t.Helper()
	dir, err := os.MkdirTemp("", "sid") // a short path: the limit of a unix socket path is 108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "b.sock")
	// The backend admits only the uid of the sidecar: the uid of the test.
	bl, err := serviceid.Listen(sock, serviceid.Policy{ProxyUID: os.Getuid(), Network: signed.TestNetwork,
		Service: signedtest.Service})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bl.Close() })
	ts := &testSidecar{log: &syncBuffer{}, backend: make(chan net.Conn, 16)}
	go func() {
		for {
			c, err := bl.Accept()
			if err != nil {
				return
			}
			ts.backend <- c
		}
	}()
	chain := filepath.Join(dir, "chain")
	if err := os.WriteFile(chain, signedtest.Chain(), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := sidecarConfig{Backend: "unix:" + sock, BackendUID: os.Getuid(), Network: signed.TestNetwork,
		Service: signedtest.Service, ChainFile: chain, MaxPending: 64, testAnchor: true}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.onHost(ln.Addr(), time.Now().Add(-2*time.Second)) // the tests do not wait for the next second
	if edit != nil {
		edit(&cfg)
	}
	// The sidecar has another uid than the backend in a pod; here both are the test.
	s, err := newSidecar(cfg, os.Getuid()+1, slog.New(slog.NewTextHandler(ts.log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if tune != nil {
		tune(s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	ts.s, ts.addr = s, ln.Addr().String()
	return ts
}

// dial connects to the sidecar and returns the connection and its addresses.
func (ts *testSidecar) dial(t *testing.T) (net.Conn, signed.Conn) {
	t.Helper()
	c, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	conn := signedtest.Conn(time.Now())
	conn.Src = c.LocalAddr().(*net.TCPAddr).AddrPort()
	conn.Dst = c.RemoteAddr().(*net.TCPAddr).AddrPort()
	return c, conn
}

// header returns a valid header of the test proxy for the connection.
func header(t *testing.T, conn signed.Conn, w *signed.Writer) []byte {
	t.Helper()
	if w == nil {
		w = signedtest.Writer(conn.Time)
	}
	h, err := w.Header(conn, signedtest.Identity())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// closed reports whether the sidecar closes the connection within 5 seconds without data.
func closed(t *testing.T, c net.Conn) bool {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(make([]byte, 1))
	return n == 0 && err != nil && !isTimeout(err)
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// passes checks that the backend gets the connection with the identity of version 1, and that the data goes both ways.
func (ts *testSidecar) passes(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var b net.Conn
	select {
	case b = <-ts.backend:
	case <-time.After(5 * time.Second):
		t.Fatalf("the backend got no connection; the log:\n%s", ts.log)
	}
	defer b.Close()
	id, err := serviceid.From(b)
	if err != nil {
		t.Fatalf("the identity at the backend: %v", err)
	}
	if id.V != serviceid.Version || id.Login != "anna" || id.Device != "laptop" || id.Service != signedtest.Service ||
		id.Source != signedtest.Caller || id.Destination != signedtest.ServiceAddr {
		t.Fatalf("the identity at the backend: %+v", id)
	}
	buf := make([]byte, 4)
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(b, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("the backend read %q, %v", buf, err)
	}
	if _, err := b.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("the caller read %q, %v", buf, err)
	}
}

// noBackend checks that the backend got no connection.
func (ts *testSidecar) noBackend(t *testing.T) {
	t.Helper()
	select {
	case b := <-ts.backend:
		_ = b.Close()
		t.Fatal("the backend got a connection of a refused header")
	default:
	}
}

// TestSidecarPasses: a valid header goes to the backend as the header of version 1 with the identity; the data goes
// both ways.
func TestSidecarPasses(t *testing.T) {
	ts := startSidecar(t, nil, nil)
	c, conn := ts.dial(t)
	if _, err := c.Write(header(t, conn, nil)); err != nil {
		t.Fatal(err)
	}
	ts.passes(t, c)
	if n := ts.s.stats.get("accepted"); n != 1 {
		t.Fatalf("accepted: %d", n)
	}
}

// TestSidecarRefuses: each reason code closes the connection before the backend, counts it and logs it with its
// reason, never with a field of 0xE0.
func TestSidecarRefuses(t *testing.T) {
	// Behind a permitted prefix (127.0.0.0/8), the headers of signedtest (the source 10.244.1.7) get to the other
	// checks, and the reason replay is possible.
	ts := startSidecar(t, func(c *sidecarConfig) {
		c.Prefixes = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
		c.Destinations, c.Start = nil, time.Time{} // the headers of a proxy in another pod
	}, nil)
	want := map[signed.Reason]uint64{}
	now := time.Now()
	for _, tc := range signedtest.Cases(now) {
		if tc.Reason == "" || tc.Reason == signed.ReasonSrcMismatch {
			continue // valid behind the prefix
		}
		c, _ := ts.dial(t)
		if _, err := c.Write(tc.Header); err != nil {
			t.Fatal(err)
		}
		if !closed(t, c) {
			t.Errorf("%s: the connection stays open", tc.Name)
		}
		want[tc.Reason]++
	}
	ts.noBackend(t)
	// The same valid header two times through the prefix: the second is a replay.
	good := signedtest.Valid(now)
	c, _ := ts.dial(t)
	_, _ = c.Write(good)
	ts.passes(t, c)
	c, _ = ts.dial(t)
	_, _ = c.Write(good)
	if !closed(t, c) {
		t.Error("replay: the connection stays open")
	}
	want[signed.ReasonReplay]++
	ts.noBackend(t)

	// Without a prefix: the header of another source.
	ts2 := startSidecar(t, func(c *sidecarConfig) { c.Destinations, c.Start = nil, time.Time{} }, nil)
	c, _ = ts2.dial(t)
	_, _ = c.Write(good)
	if !closed(t, c) {
		t.Error("src-mismatch: the connection stays open")
	}
	ts2.noBackend(t)
	if n := ts2.s.stats.get(string(signed.ReasonSrcMismatch)); n != 1 {
		t.Errorf("src-mismatch: %d", n)
	}
	if l := ts2.log.String(); !strings.Contains(l, "reason=src-mismatch") || !strings.Contains(l, "10.244.1.7:40000") {
		t.Errorf("the log of src-mismatch has not the reason and the signed source:\n%s", l)
	}

	log := ts.log.String()
	for r, n := range want {
		if got := ts.s.stats.get(string(r)); got != n {
			t.Errorf("the counter %s: %d, want %d", r, got, n)
		}
		if !strings.Contains(log, "reason="+string(r)) {
			t.Errorf("the log has no line with the reason %s", r)
		}
	}
	if !strings.Contains(log, "skew=") {
		t.Error("the log of clock has no skew")
	}
	for _, field := range []string{"anna", "laptop", "mallory"} {
		if strings.Contains(log+ts2.log.String(), field) {
			t.Errorf("the log has the field %q of 0xE0:\n%s", field, log)
		}
	}
}

// TestSidecarUID: the sidecar does not start with the uid of the backend, and it does not write the header to a
// listener of another uid.
func TestSidecarUID(t *testing.T) {
	cfg := sidecarConfig{Backend: "unix:/run/app/s.sock", BackendUID: 1000, Network: signed.TestNetwork,
		Service: signedtest.Service, ChainFile: "/nonexistent", testAnchor: true}
	if _, err := newSidecar(cfg, 1000, slog.New(slog.DiscardHandler)); err == nil ||
		!strings.Contains(err.Error(), "the same uid") {
		t.Fatalf("the uid of the backend: %v", err)
	}
	ts := startSidecar(t, func(c *sidecarConfig) { c.BackendUID = os.Getuid() + 7 }, nil)
	c, conn := ts.dial(t)
	_, _ = c.Write(header(t, conn, nil))
	if !closed(t, c) {
		t.Fatal("a listener of another uid: the connection stays open")
	}
	if n := ts.s.stats.get(resultBackendUID); n != 1 {
		t.Fatalf("%s: %d", resultBackendUID, n)
	}
	// The backend can get the connect, but never a header.
	select {
	case b := <-ts.backend:
		defer b.Close()
		if id, err := serviceid.From(b); err == nil {
			t.Fatalf("the backend got an identity from a sidecar that refused its uid: %+v", id)
		}
	case <-time.After(200 * time.Millisecond):
	}
	if !strings.Contains(ts.log.String(), "uid") {
		t.Fatalf("the log:\n%s", ts.log)
	}
}

// TestSidecarHeaderTimeout: a connection without a header is closed after the header timeout.
func TestSidecarHeaderTimeout(t *testing.T) {
	ts := startSidecar(t, nil, func(s *sidecar) { s.headerTimeout = 200 * time.Millisecond })
	c, _ := ts.dial(t)
	start := time.Now()
	if !closed(t, c) {
		t.Fatal("the connection without a header stays open")
	}
	if d := time.Since(start); d < 150*time.Millisecond || d > 3*time.Second {
		t.Fatalf("closed after %v", d)
	}
	if n := ts.s.stats.get(string(signed.ReasonBadHeader)); n != 1 {
		t.Fatalf("bad-header: %d", n)
	}
	if !strings.Contains(ts.log.String(), "timeout") {
		t.Fatalf("the log:\n%s", ts.log)
	}
}

// TestSidecarPendingLimit: when the limit of the connections without a header is full, a new connection is closed at
// once.
func TestSidecarPendingLimit(t *testing.T) {
	ts := startSidecar(t, func(c *sidecarConfig) { c.MaxPending = 1 }, nil)
	c1, _ := ts.dial(t) // sends nothing: it holds the place
	deadline := time.Now().Add(5 * time.Second)
	for len(ts.s.pending) != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c2, _ := ts.dial(t)
	start := time.Now()
	if !closed(t, c2) || time.Since(start) > 2*time.Second {
		t.Fatal("the connection over the limit stays open")
	}
	if n := ts.s.stats.get(resultLimit); n != 1 {
		t.Fatalf("%s: %d", resultLimit, n)
	}
	_ = c1.Close()
	// After the end of the first connection, a valid header passes.
	deadline = time.Now().Add(5 * time.Second)
	for len(ts.s.pending) != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c3, conn := ts.dial(t)
	_, _ = c3.Write(header(t, conn, nil))
	ts.passes(t, c3)
}

// TestSidecarPendingPerSource (S-534): one source address can take at most a quarter of -max-pending places; a
// valid header of another source (the proxy) still passes while that source holds its places.
func TestSidecarPendingPerSource(t *testing.T) {
	ts := startSidecar(t, func(c *sidecarConfig) { c.MaxPending = 8 }, nil)
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}
	var idle []net.Conn
	for range 8 {
		c, err := d.Dial("tcp", ts.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		idle = append(idle, c) // sends nothing: it holds a place
	}
	deadline := time.Now().Add(5 * time.Second)
	for ts.s.stats.get(resultLimit) < 6 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := ts.s.stats.get(resultLimit); n != 6 {
		t.Fatalf("%s for one source with 8 connections: %d, want 6 (a quarter of 8 is 2)", resultLimit, n)
	}
	c, conn := ts.dial(t)
	_, _ = c.Write(header(t, conn, nil))
	ts.passes(t, c)
	// The places of the source come back after its connections end.
	for _, c := range idle {
		_ = c.Close()
	}
	deadline = time.Now().Add(5 * time.Second)
	for len(ts.s.pending) != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	ts.s.mu.Lock()
	left := len(ts.s.perSource)
	ts.s.mu.Unlock()
	if left != 0 {
		t.Errorf("the count of the sources after the end: %d", left)
	}
}

// chainOf returns a chain file of the test network with a version 2 that has the nodes of nodes, signed by the voter
// of version 1.
func chainOf(t *testing.T, nodes ...*signv1.ManifestNode) []byte {
	t.Helper()
	v1 := signedtest.Manifest()
	c, err := manifest.New(v1, manifest.Fingerprint(v1))
	if err != nil {
		t.Fatal(err)
	}
	body, err := c.Next(&signv1.Manifest{VersionFormat: 1, NetworkId: signedtest.NetworkID, Nodes: nodes})
	if err != nil {
		t.Fatal(err)
	}
	v2, err := sign.Sign(sign.PurposeManifest, body, sign.NewEd25519Signer(signedtest.NodeKey()))
	if err != nil {
		t.Fatal(err)
	}
	f, err := signed.ChainFile([]*signv1.Signed{v1, v2})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// replaceFile writes a file as the kubelet updates a ConfigMap volume: a new file and a rename.
func replaceFile(t *testing.T, path string, b []byte) {
	t.Helper()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// TestSidecarChainReload: the sidecar takes a new chain file; a chain that is not valid keeps the old chain.
func TestSidecarChainReload(t *testing.T) {
	var chainPath string
	ts := startSidecar(t, func(c *sidecarConfig) { chainPath = c.ChainFile },
		func(s *sidecar) { s.chainInterval = 20 * time.Millisecond })
	// A second server node: only the chain with its manifest knows its key.
	k2 := signedtest.OtherKey()
	st2 := signedtest.NewStatement(time.Now())
	st2.NodeId = "node_2"
	w2 := &signed.Writer{Statement: signedtest.Statement(st2, k2), Key: signedtest.ProxyKey()}
	c, conn := ts.dial(t)
	_, _ = c.Write(header(t, conn, w2))
	if !closed(t, c) || ts.s.stats.get(string(signed.ReasonBadChain)) != 1 {
		t.Fatal("a statement of a node outside the chain passes")
	}
	replaceFile(t, chainPath, chainOf(t,
		&signv1.ManifestNode{Id: signedtest.NodeID, Role: signv1.ManifestNode_ROLE_VOTER,
			ApiPubkey: signedtest.NodeKey().Public().(ed25519.PublicKey)},
		&signv1.ManifestNode{Id: "node_2", Role: signv1.ManifestNode_ROLE_NONVOTER,
			ApiPubkey: k2.Public().(ed25519.PublicKey)}))
	waitLog(t, ts, "the chain changed")
	c, conn = ts.dial(t)
	_, _ = c.Write(header(t, conn, w2))
	ts.passes(t, c)
	// A chain that is not valid: the sidecar keeps the chain with node 2.
	replaceFile(t, chainPath, []byte("x"))
	waitLog(t, ts, "keeps the old chain")
	c, conn = ts.dial(t)
	_, _ = c.Write(header(t, conn, w2))
	ts.passes(t, c)
}

// TestSidecarChainAfterBadChain (S-521): after a refusal with bad-chain, the sidecar reads the chain file at once, not
// only at the next chainInterval: after a rotation of the node keys, the proxy has the new statement and the kubelet
// the new chain file. The reads after a bad-chain have a limit (chainRecheck).
func TestSidecarChainAfterBadChain(t *testing.T) {
	var chainPath string
	ts := startSidecar(t, func(c *sidecarConfig) { chainPath = c.ChainFile },
		func(s *sidecar) { s.chainInterval = time.Hour })
	k2 := signedtest.OtherKey()
	st2 := signedtest.NewStatement(time.Now())
	st2.NodeId = "node_2"
	w2 := &signed.Writer{Statement: signedtest.Statement(st2, k2), Key: signedtest.ProxyKey()}
	replaceFile(t, chainPath, chainOf(t,
		&signv1.ManifestNode{Id: signedtest.NodeID, Role: signv1.ManifestNode_ROLE_VOTER,
			ApiPubkey: signedtest.NodeKey().Public().(ed25519.PublicKey)},
		&signv1.ManifestNode{Id: "node_2", Role: signv1.ManifestNode_ROLE_NONVOTER,
			ApiPubkey: k2.Public().(ed25519.PublicKey)}))
	c, conn := ts.dial(t)
	_, _ = c.Write(header(t, conn, w2))
	if !closed(t, c) || ts.s.stats.get(string(signed.ReasonBadChain)) != 1 {
		t.Fatal("a statement of a node outside the old chain passes")
	}
	waitLog(t, ts, "the chain changed")
	c, conn = ts.dial(t)
	_, _ = c.Write(header(t, conn, w2))
	ts.passes(t, c)
	// The limit: many refusals in a short time read the file at most once in chainRecheck.
	ts.s.mu.Lock()
	reads := ts.s.chainReads
	ts.s.mu.Unlock()
	for range 5 {
		c, _ := ts.dial(t)
		_, _ = c.Write(header(t, signedtest.Conn(time.Now()), w2)) // a wrong source: refused, not bad-chain
		closed(t, c)
		ts.s.chainKick()
	}
	time.Sleep(100 * time.Millisecond)
	ts.s.mu.Lock()
	more := ts.s.chainReads - reads
	ts.s.mu.Unlock()
	if more > 1 {
		t.Errorf("%d reads of the chain file in a short time", more)
	}
}

func waitLog(t *testing.T, ts *testSidecar, s string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(ts.log.String(), s) {
		if time.Now().After(deadline) {
			t.Fatalf("the log has no %q:\n%s", s, ts.log)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestSidecarHealth: the health port answers the probes of the kubelet and gives the counters.
func TestSidecarHealth(t *testing.T) {
	ts := startSidecar(t, nil, nil)
	c, _ := ts.dial(t)
	_, _ = c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	closed(t, c)
	srv := httptest.NewServer(ts.s.healthHandler())
	defer srv.Close()
	for path, want := range map[string]string{
		"/healthz": "ok",
		"/metrics": `magrathea_serviceid_connections_total{result="bad-header"} 1`,
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), want) {
			t.Errorf("%s: %d\n%s", path, resp.StatusCode, b)
		}
	}
}

// TestSidecarConfig: the sidecar refuses a configuration that is not complete or not safe.
func TestSidecarConfig(t *testing.T) {
	dir := t.TempDir()
	chain := filepath.Join(dir, "chain")
	if err := os.WriteFile(chain, signedtest.Chain(), 0o600); err != nil {
		t.Fatal(err)
	}
	good := sidecarConfig{Backend: "unix:/run/app/s.sock", BackendUID: 1000, Network: signed.TestNetwork,
		Service: signedtest.Service, ChainFile: chain, MaxPending: 1, testAnchor: true}
	if _, err := newSidecar(good, 1001, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*sidecarConfig){
		"a TCP backend":         func(c *sidecarConfig) { c.Backend = "tcp:127.0.0.1:80" },
		"a relative path":       func(c *sidecarConfig) { c.Backend = "unix:s.sock" },
		"no uid of the backend": func(c *sidecarConfig) { c.BackendUID = -1 },
		"no chain file":         func(c *sidecarConfig) { c.ChainFile = filepath.Join(dir, "none") },
		"a bad chain": func(c *sidecarConfig) {
			c.ChainFile = filepath.Join(dir, "x")
			_ = os.WriteFile(c.ChainFile, []byte("x"), 0o600)
		},
		"no service":       func(c *sidecarConfig) { c.Service = "" },
		"the test network": func(c *sidecarConfig) { c.testAnchor = false },
		"no pending":       func(c *sidecarConfig) { c.MaxPending = 0 },
	} {
		c := good
		edit(&c)
		if _, err := newSidecar(c, 1001, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// TestSidecarOnHost (S-613): on a loopback address, the sidecar refuses a header from before its start and a header for
// another port: a local process could copy it (plan 71 §6a).
func TestSidecarOnHost(t *testing.T) {
	ts := startSidecar(t, nil, nil)
	for reason, edit := range map[signed.Reason]func(*signed.Conn){
		signed.ReasonBeforeStart:      func(c *signed.Conn) { c.Time = c.Time.Add(-10 * time.Second) },
		signed.ReasonWrongDestination: func(c *signed.Conn) { c.Dst = netip.AddrPortFrom(c.Dst.Addr(), c.Dst.Port()-1) },
	} {
		c, conn := ts.dial(t)
		edit(&conn)
		_, _ = c.Write(header(t, conn, nil))
		if !closed(t, c) {
			t.Errorf("%s: the connection stays open", reason)
		}
		if n := ts.s.stats.get(string(reason)); n != 1 {
			t.Errorf("%s: %d", reason, n)
		}
	}
	c, conn := ts.dial(t)
	_, _ = c.Write(header(t, conn, nil))
	ts.passes(t, c)
	var pod sidecarConfig
	pod.onHost(&net.TCPAddr{IP: net.IPv4zero, Port: 8080}, time.Now())
	if len(pod.Destinations) != 0 || !pod.Start.IsZero() {
		t.Errorf("a sidecar in a pod: %+v", pod)
	}
}
