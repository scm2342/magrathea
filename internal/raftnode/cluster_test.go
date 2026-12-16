package raftnode

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	"github.com/scm2342/magrathea/internal/cluster"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/store"
	"github.com/scm2342/magrathea/internal/tlspin"
)

// peers is the manifest of the test: node ID -> pin and address.
type peers struct {
	mu    sync.Mutex
	pins  map[string][]byte
	addrs map[string]string
	log   io.Writer // the log of Raft of all nodes; nil: no log
}

func (p *peers) NodeOfPin(pin []byte) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, q := range p.pins {
		if string(q) == string(pin) {
			return id, true
		}
	}
	return "", false
}

// IsVoter: the test peers have no roles (the rule of ADR-0042 is tested in internal/cluster).
func (p *peers) IsVoter(string) bool { return true }

func (p *peers) Pin(id string) ([]byte, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	q, ok := p.pins[id]
	return q, ok
}

func (p *peers) Addresses(id string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return []string{p.addrs[id]}
}

type clusterNode struct {
	id  string
	dir string
	n   *Node
	db  *sql.DB
	mux *cluster.Mux
}

func startClusterNode(t *testing.T, p *peers, id string, bootstrap bool) *clusterNode {
	t.Helper()
	return startClusterNodeIn(t, p, nil, id, t.TempDir(), bootstrap, !bootstrap)
}

// refusing is the view of one node: it refuses the Raft connections of the nodes in no (non-voters, ADR-0042).
type refusing struct {
	*peers
	no map[string]bool
}

func (r refusing) IsVoter(id string) bool { return !r.no[id] }

// clusterTune are the Raft timeouts of the nodes of a test cluster: longer than fast(). Under the I/O of the full
// check the fsync of a vote can take longer than 200 ms; with three nodes each election then fails, and on
// 2026-12-16 TestOldClusterAfterRecovery had no leader for 60 s.
func clusterTune(c *raft.Config) {
	c.HeartbeatTimeout = time.Second
	c.ElectionTimeout = time.Second
	c.LeaderLeaseTimeout = time.Second
	c.CommitTimeout = 5 * time.Millisecond
}

// startClusterNodeIn starts a node with the data in dir (a restart when dir has a state); refuse (may be nil) are
// the nodes whose Raft connections it refuses.
func startClusterNodeIn(t *testing.T, p *peers, refuse map[string]bool, id, dir string, bootstrap, join bool) *clusterNode {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	f, err := fsm.New(db, fsm.Config{NetworkFingerprint: fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	cert, pin, err := tlspin.Certificate(key, id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.pins[id], p.addrs[id] = pin, l.Addr().String()
	p.mu.Unlock()
	quietLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := cluster.Listen(l, tlspin.ServerConfig(cert), refusing{p, refuse}, quietLog)
	d := &cluster.Dialer{Cert: cert, Peers: p}
	raftLog := io.Writer(io.Discard)
	if p.log != nil {
		raftLog = p.log
	}
	trans := raft.NewNetworkTransportWithConfig(&raft.NetworkTransportConfig{Stream: mux.StreamLayer(d), MaxPool: 3,
		Timeout: 5 * time.Second, ServerAddressProvider: cluster.IDProvider{}})
	n, err := Open(ctx, Config{NodeID: id, DataDir: dir, FSM: f, DB: db, Bootstrap: bootstrap, Join: join,
		LogOutput: raftLog, Transport: trans, Tune: clusterTune,
		Forward: func(ctx context.Context, leader string, entry []byte) (fsm.Result, error) {
			r, err := d.Forward(ctx, leader, entry)
			if err == nil && r.Error != "" {
				err = &forwardError{r.Error}
			}
			return fsm.Result{Index: r.Index, Skipped: r.Skipped, Reason: r.Reason}, err
		}})
	if err != nil {
		t.Fatal(err)
	}
	cn := &clusterNode{id: id, dir: dir, n: n, db: db, mux: mux}
	sctx, cancel := context.WithCancel(ctx)
	go mux.ServeForward(sctx, func(ctx context.Context, entry []byte) cluster.Result {
		r, err := n.ApplyLocal(ctx, entry)
		out := cluster.Result{Index: r.Index, Skipped: r.Skipped, Reason: r.Reason}
		if err != nil {
			out.Error = err.Error()
		}
		return out
	})
	t.Cleanup(func() {
		cancel()
		n.Close()
		mux.Close()
		db.Close()
	})
	return cn
}

type forwardError struct{ msg string }

func (e *forwardError) Error() string { return "leader: " + e.msg }

// TestCluster (plans/23, step 0.6b): three nodes over the TLS transport of internal/cluster; a follower forwards
// an entry to the leader; all nodes apply it; after the loss of the leader, the others elect a new one.
func TestCluster(t *testing.T) {
	p := &peers{pins: map[string][]byte{}, addrs: map[string]string{}}
	n1 := startClusterNode(t, p, "nod_1", true)
	wctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := n1.n.WaitLeader(wctx); err != nil {
		t.Fatal(err)
	}
	n2, n3 := startClusterNode(t, p, "nod_2", false), startClusterNode(t, p, "nod_3", false)
	nodes := []*clusterNode{n1, n2, n3}
	for _, n := range []*clusterNode{n2, n3} {
		// Through the current leader, again after a lost leadership: under load (check runs the VM tests at the
		// same time) an election can come between (the reconciliation of servernode also tries again).
		deadline := time.Now().Add(60 * time.Second)
		for {
			var err error
			for _, l := range nodes {
				if l.n.IsLeader() {
					err = l.n.AddVoter(n.id, 10*time.Second)
					break
				}
			}
			if err == nil {
				if s, _ := n1.n.Servers(); s[n.id] {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("add %s: %v", n.id, err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	servers, err := n1.n.Servers()
	if err != nil || len(servers) != 3 || !servers["nod_3"] {
		t.Fatalf("servers %v %v", servers, err)
	}
	// A follower forwards; the FSM rejects the junk entry deterministically on all nodes. The state machine of the
	// follower is slow: raft counts an entry as applied when it gives it to the state machine, not when it is in the
	// state (the VM test cluster: "no change set" after a forwarded submit).
	slow := func() { time.Sleep(300 * time.Millisecond) }
	n3.n.adapter.beforeApply.Store(&slow)
	// An election can come between under load (as above): the leader then refuses the entry before it appends it,
	// so the same entry again is safe.
	var res fsm.Result
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		res, err = n3.n.Apply(context.Background(), junk(1))
		if err == nil || !strings.Contains(err.Error(), "not the leader") || time.Now().After(deadline) {
			break
		}
	}
	if err != nil || !res.Rejected() {
		t.Fatalf("forwarded apply: %+v %v", res, err)
	}
	// Read your write: the follower has the entry when the forwarded Apply returns (found by the VM test cluster:
	// the API read the new change set from the state of the follower).
	if got := rejections(t, n3.db); got != 1 {
		t.Fatalf("the follower has %d rejections after its forwarded Apply, want 1", got)
	}
	n3.n.adapter.beforeApply.Store(nil)
	waitRejections := func(want int, nodes ...*clusterNode) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for _, n := range nodes {
			for rejections(t, n.db) != want {
				if time.Now().After(deadline) {
					t.Fatalf("%s: %d rejections, want %d", n.id, rejections(t, n.db), want)
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
	}
	waitRejections(1, n1, n2, n3)
	if n3.n.Leader() != "nod_1" || n3.n.IsLeader() {
		t.Errorf("leader seen by nod_3: %q", n3.n.Leader())
	}
	// The leader goes away: the other two elect a new leader and accept writes.
	n1.n.Close()
	n1.mux.Close()
	deadline := time.Now().Add(2 * time.Minute) // E-05: an election under the load of check
	for !n2.n.IsLeader() && !n3.n.IsLeader() {
		if time.Now().After(deadline) {
			t.Fatal("no new leader")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if res, err := n2.n.Apply(context.Background(), junk(2)); err != nil || !res.Rejected() {
		t.Fatalf("apply after the loss of the leader: %+v %v", res, err)
	}
	waitRejections(2, n2, n3)

	// The freshness (plans/08 G3): both are fresh (a follower from its second check); without quorum, the last
	// node is not fresh any more.
	waitFresh := func(n *clusterNode, want bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for n.n.CheckFresh() != want {
			if time.Now().After(deadline) {
				t.Fatalf("%s: fresh is not %v", n.id, want)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	waitFresh(n2, true)
	waitFresh(n3, true)
	n3.n.Close()
	n3.mux.Close()
	waitFresh(n2, false)

	// Recovery (plans/08 G8): 2 of 3 voters are lost. n2 becomes the only voter of a new configuration and
	// accepts writes alone; its state stays.
	before := rejections(t, n2.db)
	n2.n.Close()
	n2.mux.Close()
	f, err := fsm.New(n2.db, fsm.Config{NetworkFingerprint: fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	if err := Recover(Config{NodeID: n2.id, DataDir: n2.dir, FSM: f, DB: n2.db, LogOutput: testWriter{t}}); err != nil {
		t.Fatalf("recover: %v", err)
	}
	r, err := Open(context.Background(), Config{NodeID: n2.id, DataDir: n2.dir, FSM: f, DB: n2.db, LogOutput: testWriter{t}, Tune: fast})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	wctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	if err := r.WaitLeader(wctx2); err != nil {
		t.Fatalf("no leader after the recovery: %v", err)
	}
	if res, err := r.Apply(context.Background(), junk(3)); err != nil || !res.Rejected() {
		t.Fatalf("write after the recovery: %+v %v", res, err)
	}
	if got := rejections(t, n2.db); got != before+1 {
		t.Errorf("rejections %d, want %d (the state stays)", got, before+1)
	}
	if servers, err := r.Servers(); err != nil || len(servers) != 1 || !servers[n2.id] {
		t.Errorf("configuration after the recovery: %v %v", servers, err)
	}
}
