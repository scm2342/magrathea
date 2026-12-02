package raftnode

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	wal "github.com/hashicorp/raft-wal"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/store"
)

// TestDivergeGuard: the deletion of applied entries at the end of the log halts the node; a compaction and the
// deletion of entries that are not applied are permitted.
func TestDivergeGuard(t *testing.T) {
	s := raft.NewInmemStore()
	for i := uint64(1); i <= 10; i++ {
		if err := s.StoreLog(&raft.Log{Index: i, Term: 1}); err != nil {
			t.Fatal(err)
		}
	}
	var halted error
	g := &divergeGuard{LogStore: s, halt: func(err error) { halted = err }}
	applied := func() uint64 { return 8 }
	g.applied.Store(&applied)
	if err := g.DeleteRange(9, 10); err != nil || halted != nil {
		t.Fatalf("the entries that are not applied: %v %v", err, halted)
	}
	if err := g.DeleteRange(1, 3); err != nil || halted != nil {
		t.Fatalf("a compaction: %v %v", err, halted)
	}
	if err := g.DeleteRange(6, 8); !errors.Is(err, ErrDiverged) || !errors.Is(halted, ErrDiverged) {
		t.Fatalf("applied entries: %v %v", err, halted)
	}
	if last, _ := s.LastIndex(); last != 8 {
		t.Errorf("last index %d, want 8 (nothing deleted)", last)
	}
	if g.IsMonotonic() {
		t.Error("the wrapper of InmemStore is monotonic")
	}
	w, err := wal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if !(&divergeGuard{LogStore: w}).IsMonotonic() {
		t.Error("the wrapper of raft-wal is not monotonic")
	}
}

// TestOldClusterAfterRecovery (ADR-0063): after the recovery of nod_1, the old voters nod_2 and nod_3 start with
// their old data without nod_1 and elect a leader of the old cluster, which applies a change. Then nod_1 (which
// refuses their Raft connections, as non-voters) adds them as non-voters and sends them its log. Their logs differ
// from the log of nod_1 in applied entries: both halt with ErrDiverged, and they do not take the entries of nod_1
// on top of their own state.
func TestOldClusterAfterRecovery(t *testing.T) {
	p := &peers{pins: map[string][]byte{}, addrs: map[string]string{}}
	dirs := map[string]string{"nod_1": t.TempDir(), "nod_2": t.TempDir(), "nod_3": t.TempDir()}
	n1 := startClusterNodeIn(t, p, nil, "nod_1", dirs["nod_1"], true, false)
	n2 := startClusterNodeIn(t, p, nil, "nod_2", dirs["nod_2"], false, true)
	n3 := startClusterNodeIn(t, p, nil, "nod_3", dirs["nod_3"], false, true)
	wctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := n1.n.WaitLeader(wctx); err != nil {
		t.Fatal(err)
	}
	for _, n := range []*clusterNode{n2, n3} {
		if err := n1.n.AddVoter(n.id, 10*time.Second); err != nil {
			t.Fatalf("add %s: %v", n.id, err)
		}
	}
	waitRej := func(want int, nodes ...*clusterNode) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for _, n := range nodes {
			for rejections(t, n.db) != want {
				if time.Now().After(deadline) {
					t.Fatalf("%s: %d rejections, want %d", n.id, rejections(t, n.db), want)
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
	}
	if _, err := n1.n.Apply(context.Background(), junk(1)); err != nil {
		t.Fatal(err)
	}
	waitRej(1, n1, n2, n3)
	for _, n := range []*clusterNode{n1, n2, n3} {
		n.n.Close()
		n.mux.Close()
		n.db.Close()
	}

	// The recovery of nod_1 (stopped).
	db, err := store.Open(context.Background(), filepath.Join(dirs["nod_1"], "state.db"), store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	f, err := fsm.New(db, fsm.Config{NetworkFingerprint: fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	if err := Recover(Config{NodeID: "nod_1", DataDir: dirs["nod_1"], FSM: f, DB: db, LogOutput: testWriter{t}}); err != nil {
		t.Fatal(err)
	}
	db.Close()

	// The old cluster: nod_2 and nod_3 without nod_1. Its leader applies a change.
	p.mu.Lock()
	p.addrs["nod_1"] = "127.0.0.1:1" // nod_1 is not reachable
	p.mu.Unlock()
	o2 := startClusterNodeIn(t, p, nil, "nod_2", dirs["nod_2"], false, false)
	o3 := startClusterNodeIn(t, p, nil, "nod_3", dirs["nod_3"], false, false)
	deadline := time.Now().Add(30 * time.Second)
	for !o2.n.IsLeader() && !o3.n.IsLeader() {
		if time.Now().After(deadline) {
			t.Fatal("no leader of the old cluster")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := o2.n.Apply(context.Background(), junk(2)); err != nil {
		t.Fatalf("apply in the old cluster: %v", err)
	}
	waitRej(2, o2, o3)

	// The recovered cluster: nod_1 refuses the Raft connections of the old voters and adds them as non-voters.
	r1 := startClusterNodeIn(t, p, map[string]bool{"nod_2": true, "nod_3": true}, "nod_1", dirs["nod_1"], false, false)
	wctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	if err := r1.n.WaitLeader(wctx2); err != nil {
		t.Fatal(err)
	}
	for i := 3; i <= 5; i++ {
		if _, err := r1.n.Apply(context.Background(), junk(i)); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []*clusterNode{o2, o3} {
		if err := r1.n.AddNonvoter(n.id, 10*time.Second); err != nil {
			t.Fatalf("add %s: %v", n.id, err)
		}
	}
	for _, n := range []*clusterNode{o2, o3} {
		select {
		case <-n.n.Fatal():
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: no halt; rejections %d (nod_1: %d)", n.id, rejections(t, n.db), rejections(t, r1.db))
		}
		if !errors.Is(n.n.Err(), ErrDiverged) {
			t.Errorf("%s: %v, want ErrDiverged", n.id, n.n.Err())
		}
	}
}
