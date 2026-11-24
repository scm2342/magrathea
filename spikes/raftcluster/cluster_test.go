// Spike raftcluster (plans/23, step 0.6a): three Magrathea-like nodes with hashicorp/raft over mutual TLS. One TLS
// port for each node: ALPN "magrathea-raft/1" goes to Raft, all other connections to HTTP (the API). The peers
// are pinned (SHA-256 of the SPKI), as in the cluster manifest. Raft addresses are node IDs; a
// ServerAddressProvider resolves them (plans/07). A fault switch in each stream layer makes partitions.
package raftcluster

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
)

const alpnRaft = "magrathea-raft/1"

// counterFSM adds the uint64 of each entry; its state is the sum and the number of entries.
type counterFSM struct {
	mu       sync.Mutex
	sum, ops uint64
}

func (f *counterFSM) Apply(l *raft.Log) any {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sum += binary.BigEndian.Uint64(l.Data)
	f.ops++
	return f.sum
}

func (f *counterFSM) state() [2]uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return [2]uint64{f.sum, f.ops}
}

type snap struct{ s [2]uint64 }

func (s snap) Persist(sink raft.SnapshotSink) error {
	b := make([]byte, 16)
	binary.BigEndian.PutUint64(b, s.s[0])
	binary.BigEndian.PutUint64(b[8:], s.s[1])
	if _, err := sink.Write(b); err != nil {
		sink.Cancel()
		return err
	}
	return sink.Close()
}
func (snap) Release() {}

func (f *counterFSM) Snapshot() (raft.FSMSnapshot, error) { return snap{f.state()}, nil }
func (f *counterFSM) Restore(r io.ReadCloser) error {
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil || len(b) != 16 {
		return fmt.Errorf("restore: %v", err)
	}
	f.mu.Lock()
	f.sum, f.ops = binary.BigEndian.Uint64(b), binary.BigEndian.Uint64(b[8:])
	f.mu.Unlock()
	return nil
}

// cluster is the shared directory: node ID -> address and pin (the manifest of the spike).
type cluster struct {
	mu    sync.Mutex
	addrs map[string]string
	pins  map[[32]byte]string // SPKI hash -> node ID
}

// node is one server node: a TLS listener that splits Raft and HTTP by ALPN.
type node struct {
	id      string
	c       *cluster
	cert    tls.Certificate
	ln      net.Listener
	raftCh  chan net.Conn
	httpLn  *chanListener
	blocked map[string]bool // fault switch: no traffic with these nodes
	bmu     sync.Mutex
	conns   []net.Conn
	r       *raft.Raft
	fsm     *counterFSM
	logs    *raft.InmemStore
	snaps   raft.SnapshotStore
	trans   *raft.NetworkTransport
	httpSrv *http.Server
	httpHit int
}

func selfSigned(t *testing.T) (tls.Certificate, [32]byte) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(pub)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, sha256.Sum256(spki)
}

// peerID returns the node ID of the pinned peer certificate, or an error.
func (c *cluster) peerID(rawCerts [][]byte) (string, error) {
	if len(rawCerts) != 1 {
		return "", errors.New("one certificate expected")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id, ok := c.pins[sha256.Sum256(cert.RawSubjectPublicKeyInfo)]
	if !ok {
		return "", errors.New("peer not in the manifest")
	}
	return id, nil
}

type chanListener struct {
	ch     chan net.Conn
	addr   net.Addr
	closed chan struct{}
	once   sync.Once
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *chanListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *chanListener) Addr() net.Addr { return l.addr }

func (n *node) isBlocked(id string) bool {
	n.bmu.Lock()
	defer n.bmu.Unlock()
	return n.blocked[id]
}

// block cuts the traffic with these nodes (both directions are set by the test on both sides).
func (n *node) block(ids ...string) {
	n.bmu.Lock()
	for _, id := range ids {
		n.blocked[id] = true
	}
	conns := n.conns
	n.bmu.Unlock()
	for _, c := range conns {
		if tc, ok := c.(*tls.Conn); ok {
			if id, err := n.c.peerID(rawOf(tc)); err == nil && n.isBlocked(id) {
				c.Close()
			}
		}
	}
}

func (n *node) unblock() {
	n.bmu.Lock()
	n.blocked = map[string]bool{}
	n.bmu.Unlock()
}

func rawOf(c *tls.Conn) [][]byte {
	var out [][]byte
	for _, cert := range c.ConnectionState().PeerCertificates {
		out = append(out, cert.Raw)
	}
	return out
}

func (n *node) tlsConfig() *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{n.cert}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAnyClientCert, InsecureSkipVerify: true, // the pins replace the chain
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			id, err := n.c.peerID(raw)
			if err == nil && n.isBlocked(id) {
				return errors.New("blocked")
			}
			return err
		}}
}

// serve accepts TLS connections and splits them by ALPN.
func (n *node) serve() {
	for {
		c, err := n.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			tc := c.(*tls.Conn)
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			if err := tc.Handshake(); err != nil {
				c.Close()
				return
			}
			_ = tc.SetDeadline(time.Time{})
			n.bmu.Lock()
			n.conns = append(n.conns, c)
			n.bmu.Unlock()
			if tc.ConnectionState().NegotiatedProtocol == alpnRaft {
				n.raftCh <- c
			} else {
				n.httpLn.ch <- c
			}
		}()
	}
}

// The StreamLayer of Raft.
func (n *node) Accept() (net.Conn, error) {
	select {
	case c := <-n.raftCh:
		return c, nil
	case <-n.httpLn.closed:
		return nil, net.ErrClosed
	}
}
func (n *node) Close() error   { return nil }
func (n *node) Addr() net.Addr { return n.ln.Addr() }
func (n *node) Dial(address raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	id := string(address)
	n.c.mu.Lock()
	addr := n.c.addrs[id]
	n.c.mu.Unlock()
	if n.isBlocked(id) || addr == "" {
		return nil, fmt.Errorf("no route to %s", id)
	}
	cfg := n.tlsConfig()
	cfg.NextProtos = []string{alpnRaft}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	if got, err := n.c.peerID(rawOf(c)); err != nil || got != id {
		c.Close()
		return nil, fmt.Errorf("dialed %s, got %s (%v)", id, got, err)
	}
	n.bmu.Lock()
	n.conns = append(n.conns, c)
	n.bmu.Unlock()
	return c, nil
}

// addrProvider resolves node IDs (the Raft addresses) through the manifest.
type addrProvider struct{}

func (addrProvider) ServerAddr(id raft.ServerID) (raft.ServerAddress, error) { return raft.ServerAddress(id), nil }

func newNode(t *testing.T, c *cluster, id string) *node {
	t.Helper()
	cert, pin := selfSigned(t)
	n := &node{id: id, c: c, cert: cert, raftCh: make(chan net.Conn, 16), blocked: map[string]bool{},
		fsm: &counterFSM{}, logs: raft.NewInmemStore(), snaps: raft.NewInmemSnapshotStore()}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", func() *tls.Config {
		cfg := n.tlsConfig()
		cfg.NextProtos = []string{alpnRaft, "h2", "http/1.1"}
		return cfg
	}())
	if err != nil {
		t.Fatal(err)
	}
	n.ln = ln
	n.httpLn = &chanListener{ch: make(chan net.Conn, 16), addr: ln.Addr(), closed: make(chan struct{})}
	n.httpSrv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.httpHit++
		fmt.Fprint(w, "api of "+id)
	})}
	go n.httpSrv.Serve(n.httpLn)
	go n.serve()
	c.mu.Lock()
	c.addrs[id], c.pins[pin] = ln.Addr().String(), id
	c.mu.Unlock()
	n.trans = raft.NewNetworkTransportWithConfig(&raft.NetworkTransportConfig{Stream: n, MaxPool: 3,
		Timeout: 2 * time.Second, ServerAddressProvider: addrProvider{}, Logger: quietLogger()})
	return n
}

func (n *node) start(t *testing.T, bootstrap bool) {
	t.Helper()
	cfg := raft.DefaultConfig()
	cfg.LocalID = raft.ServerID(n.id)
	cfg.HeartbeatTimeout, cfg.ElectionTimeout, cfg.LeaderLeaseTimeout = 300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond
	cfg.SnapshotThreshold, cfg.TrailingLogs, cfg.SnapshotInterval = 20, 5, 200*time.Millisecond
	cfg.Logger = quietLogger()
	if bootstrap {
		if err := raft.BootstrapCluster(cfg, n.logs, n.logs, n.snaps, n.trans, raft.Configuration{Servers: []raft.Server{
			{Suffrage: raft.Voter, ID: raft.ServerID(n.id), Address: raft.ServerAddress(n.id)}}}); err != nil {
			t.Fatal(err)
		}
	}
	r, err := raft.NewRaft(cfg, n.fsm, n.logs, n.logs, n.snaps, n.trans)
	if err != nil {
		t.Fatal(err)
	}
	n.r = r
}

func (n *node) stop() {
	if n.r != nil {
		n.r.Shutdown().Error()
	}
	n.trans.Close()
	n.httpLn.Close()
	n.ln.Close()
}

func waitLeader(t *testing.T, nodes []*node, timeout time.Duration) (*node, time.Duration) {
	t.Helper()
	start := time.Now()
	for time.Since(start) < timeout {
		for _, n := range nodes {
			if n.r.State() == raft.Leader {
				return n, time.Since(start)
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no leader among %d nodes in %v", len(nodes), timeout)
	return nil, 0
}

func apply(n *node, v uint64) error {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return n.r.Apply(b, 2*time.Second).Error()
}

func waitState(t *testing.T, want [2]uint64, nodes ...*node) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for _, n := range nodes {
		for n.fsm.state() != want {
			if time.Now().After(deadline) {
				t.Fatalf("%s: state %v, want %v", n.id, n.fsm.state(), want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

var results = map[string]string{}

func TestMain(m *testing.M) {
	code := m.Run()
	fmt.Println("\n===== spike raftcluster: results =====")
	for _, k := range []string{"R1 election of 3 nodes", "R2 HTTP on the same port", "R3 foreign certificate refused",
		"R4 new leader after the leader stops", "R5 partition 2/1: majority writes", "R5 partition 2/1: minority refuses",
		"R5 partition healed: minority catches up", "R6 loss of 2 of 3 voters: no write", "R6 RecoverCluster: writes again",
		"R7 snapshot to a new node"} {
		fmt.Printf("%-48s %s\n", k, results[k])
	}
	os.Exit(code)
}

func TestCluster(t *testing.T) {
	c := &cluster{addrs: map[string]string{}, pins: map[[32]byte]string{}}
	n1, n2, n3 := newNode(t, c, "nod_1"), newNode(t, c, "nod_2"), newNode(t, c, "nod_3")
	all := []*node{n1, n2, n3}
	defer func() {
		for _, n := range all {
			n.stop()
		}
	}()
	n1.start(t, true)
	if _, d := waitLeader(t, []*node{n1}, 5*time.Second); true {
		results["R1 election of 3 nodes"] = "single voter leader after " + d.Round(time.Millisecond).String()
	}
	n2.start(t, false)
	n3.start(t, false)
	for _, n := range []*node{n2, n3} {
		if err := n1.r.AddVoter(raft.ServerID(n.id), raft.ServerAddress(n.id), 0, 5*time.Second).Error(); err != nil {
			t.Fatalf("add %s: %v", n.id, err)
		}
	}
	for i := uint64(1); i <= 10; i++ {
		if err := apply(n1, i); err != nil {
			t.Fatal(err)
		}
	}
	waitState(t, [2]uint64{55, 10}, n1, n2, n3)
	results["R1 election of 3 nodes"] += "; 3 voters replicate"

	// R2: HTTP on the same TLS port (no ALPN raft).
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: func() *tls.Config {
		cfg := n3.tlsConfig()
		cfg.NextProtos = []string{"http/1.1"}
		return cfg
	}()}}
	resp, err := cl.Get("https://" + c.addrs["nod_2"] + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	results["R2 HTTP on the same port"] = fmt.Sprint(string(body) == "api of nod_2")

	// R3: a certificate that is not in the manifest.
	stranger, _ := selfSigned(t)
	_, err = tls.Dial("tcp", c.addrs["nod_1"], &tls.Config{Certificates: []tls.Certificate{stranger}, InsecureSkipVerify: true,
		NextProtos: []string{alpnRaft}})
	if err == nil {
		// TLS 1.3: the server checks the client certificate after the client handshake; the first read fails.
		conn, _ := tls.Dial("tcp", c.addrs["nod_1"], &tls.Config{Certificates: []tls.Certificate{stranger}, InsecureSkipVerify: true,
			NextProtos: []string{alpnRaft}})
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, err = conn.Read(make([]byte, 1))
		conn.Close()
	}
	results["R3 foreign certificate refused"] = fmt.Sprint(err != nil)

	// R4: the leader stops.
	leader, _ := waitLeader(t, all, 5*time.Second)
	var rest []*node
	for _, n := range all {
		if n != leader {
			rest = append(rest, n)
		}
	}
	leader.block(rest[0].id, rest[1].id)
	rest[0].block(leader.id)
	rest[1].block(leader.id)
	newLeader, d := waitLeader(t, rest, 10*time.Second)
	results["R4 new leader after the leader stops"] = d.Round(time.Millisecond).String()
	if err := apply(newLeader, 100); err != nil {
		t.Fatal(err)
	}
	for _, n := range all {
		n.unblock()
	}
	waitState(t, [2]uint64{155, 11}, n1, n2, n3)

	// R5: partition 2/1.
	leader, _ = waitLeader(t, all, 5*time.Second)
	var minority *node
	for _, n := range all {
		if n != leader {
			minority = n
			break
		}
	}
	var majority []*node
	for _, n := range all {
		if n != minority {
			majority = append(majority, n)
			n.block(minority.id)
			minority.block(n.id)
		}
	}
	ml, _ := waitLeader(t, majority, 10*time.Second)
	results["R5 partition 2/1: majority writes"] = fmt.Sprint(apply(ml, 1000) == nil)
	time.Sleep(time.Second)
	results["R5 partition 2/1: minority refuses"] = fmt.Sprint(minority.r.State() != raft.Leader && apply(minority, 1) != nil)
	for _, n := range all {
		n.unblock()
	}
	waitState(t, [2]uint64{1155, 12}, minority)
	results["R5 partition healed: minority catches up"] = "true"

	// R7: snapshot to a new node (the log before the snapshot is gone).
	leader, _ = waitLeader(t, all, 5*time.Second)
	for i := 0; i < 50; i++ {
		if err := apply(leader, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := leader.r.Snapshot().Error(); err != nil {
		t.Fatal(err)
	}
	n4 := newNode(t, c, "nod_4")
	all = append(all, n4)
	n4.start(t, false)
	if err := leader.r.AddNonvoter("nod_4", "nod_4", 0, 5*time.Second).Error(); err != nil {
		t.Fatal(err)
	}
	waitState(t, [2]uint64{1205, 62}, n4)
	results["R7 snapshot to a new node"] = fmt.Sprintf("non-voter at %v", n4.fsm.state())

	// R6: loss of 2 of 3 voters (the leader and one more); the non-voter nod_4 can not form a quorum.
	leader, _ = waitLeader(t, all, 5*time.Second)
	var survivor *node
	for _, n := range all[:3] {
		if n != leader {
			survivor = n
		}
	}
	var lost []*node
	for _, n := range all[:3] {
		if n != survivor {
			lost = append(lost, n)
		}
	}
	for _, n := range lost {
		n.stop()
	}
	time.Sleep(2 * time.Second)
	results["R6 loss of 2 of 3 voters: no write"] = fmt.Sprint(apply(survivor, 1) != nil)
	// recover --from-local: stop the survivor, write a configuration with only it, start it again.
	state := survivor.fsm.state()
	survivor.r.Shutdown().Error()
	cfg := raft.DefaultConfig()
	cfg.LocalID = raft.ServerID(survivor.id)
	cfg.Logger = quietLogger()
	survivor.fsm = &counterFSM{}
	if err := raft.RecoverCluster(cfg, survivor.fsm, survivor.logs, survivor.logs, survivor.snaps, survivor.trans,
		raft.Configuration{Servers: []raft.Server{{Suffrage: raft.Voter, ID: raft.ServerID(survivor.id),
			Address: raft.ServerAddress(survivor.id)}}}); err != nil {
		t.Fatal(err)
	}
	survivor.fsm = &counterFSM{}
	survivor.start(t, false)
	waitLeader(t, []*node{survivor}, 10*time.Second)
	waitState(t, state, survivor)
	results["R6 RecoverCluster: writes again"] = fmt.Sprint(apply(survivor, 1) == nil)
	for k, v := range results {
		if v == "false" || v == "" {
			t.Errorf("%s: %s", k, v)
		}
	}
}

func quietLogger() hclog.Logger { return hclog.New(&hclog.LoggerOptions{Output: io.Discard}) }
