package raftnode

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/store"
)

// slowHash makes each state hash of the node wait; next lets one hash go on, open all of them.
func slowHash(t *testing.T, n *node) (started <-chan struct{}, next func(), open func()) {
	t.Helper()
	in, out := make(chan struct{}, 100), make(chan struct{})
	f := func() { in <- struct{}{}; <-out }
	n.adapter.beforeHash.Store(&f)
	var once sync.Once
	open = func() { once.Do(func() { close(out) }) }
	return in, func() { out <- struct{}{} }, open
}

// applyIn applies an entry and reports whether it applied in the limit (Apply waits for a slow state machine).
func applyIn(t *testing.T, n *node, i int, limit time.Duration) bool {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := n.Apply(context.Background(), junk(i))
		done <- err
	}()
	select {
	case err := <-done:
		return err == nil
	case <-time.After(limit):
		return false
	}
}

func (n *node) complete(t *testing.T) []uint64 {
	t.Helper()
	cps, err := n.adapter.checkpoints()
	if err != nil {
		t.Fatal(err)
	}
	return cps
}

// TestS593EntriesDuringHash (S-593): the state hash of a checkpoint runs from the copy: entries apply in that time. The
// checkpoint is not there before its hash; a snapshot uses the last complete checkpoint, a backup waits for the hash,
// and the next checkpoint waits too. The hash is the hash of the state at the checkpoint, not of the later state.
func TestS593EntriesDuringHash(t *testing.T) {
	testCheckpointEvery = 1 << 30 // only the checkpoints of the test
	defer func() { testCheckpointEvery = 0 }()
	n := mustStart(t, t.TempDir(), true, func(c *raft.Config) {
		c.SnapshotThreshold, c.SnapshotInterval = 1<<30, time.Hour
	})
	defer n.stop(t)
	check := func(from int) { // as the state machine at a checkpoint: no entry applies during the call
		done := make(chan struct{})
		f := func() {
			n.adapter.beforeApply.Store(nil)
			n.adapter.checkpoint(applied(t, n.db))
			close(done)
		}
		n.adapter.beforeApply.Store(&f)
		if !applyIn(t, n, from, 10*time.Second) {
			t.Fatal("no entry applied during the state hash")
		}
		<-done
	}
	n.apply(t, junk(0))
	check(1)
	if _, _, _, _, err := n.BackupSnapshot(); err != nil {
		t.Fatal(err)
	}
	first := n.complete(t)
	if len(first) != 1 {
		t.Fatalf("checkpoints %v, want one", first)
	}

	started, next, open := slowHash(t, n)
	defer open() // before the stop of the node, which waits for the hash
	want, err := fsm.StateHash(context.Background(), n.db)
	if err != nil {
		t.Fatal(err)
	}
	second := applied(t, n.db)
	check(2)
	<-started
	for i := 3; i < 8; i++ {
		if !applyIn(t, n, i, 10*time.Second) {
			t.Fatal("no entry applied during the state hash")
		}
	}
	if got := n.complete(t); len(got) != 1 || got[0] != first[0] {
		t.Fatalf("checkpoints %v before the hash, want %v", got, first)
	}
	if err := n.raft.Snapshot().Error(); err != nil { // from the first checkpoint
		t.Fatal(err)
	}

	backup := make(chan uint64, 1)
	go func() {
		cp, _, _, _, err := n.BackupSnapshot()
		if err != nil {
			t.Error(err)
		}
		backup <- cp
	}()
	select {
	case cp := <-backup:
		t.Fatalf("a backup from checkpoint %d did not wait for the hash", cp)
	case <-time.After(200 * time.Millisecond):
	}
	next()
	if cp := <-backup; cp != second {
		t.Errorf("a backup from checkpoint %d, want %d", cp, second)
	}
	stored, _ := os.ReadFile(n.adapter.checkpointFile(second) + ".hash")
	if strings.TrimSpace(string(stored)) != hex.EncodeToString(want[:]) {
		t.Errorf("the hash %s, want the hash of the state at the checkpoint %x", stored, want)
	}

	// The next checkpoint waits for the hash before it.
	check(8)
	<-started
	var mu sync.Mutex
	late := false
	go func() {
		time.Sleep(200 * time.Millisecond)
		mu.Lock()
		late = true
		mu.Unlock()
		open()
	}()
	check(9)
	mu.Lock()
	defer mu.Unlock()
	if !late {
		t.Error("a checkpoint did not wait for the hash before it")
	}
}

// TestS593Leftovers (S-593): a copy without its hash (the node stopped in that time) goes away at the start.
func TestS593Leftovers(t *testing.T) {
	dir := t.TempDir()
	n := mustStart(t, dir, true, nil)
	n.apply(t, junk(0))
	n.stop(t)
	left := n.adapter.checkpointFile(7) + ".tmp"
	for _, p := range []string{left, left + "-journal"} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n = mustStart(t, dir, false, nil)
	defer n.stop(t)
	if files, _ := filepath.Glob(left + "*"); len(files) != 0 {
		t.Errorf("the copies %v are still there", files)
	}
}

// BenchmarkCheckpoint measures the parts of a checkpoint (S-593): the copy stops the state machine, the hash does not.
// The generated state has the two large tables: the issue log after the removal of S-592 (three certificates a day for
// each device, 14 days with their groups) and the audit log. Run: go test -run - -bench Checkpoint -benchtime 1x
func BenchmarkCheckpoint(b *testing.B) {
	for _, size := range []struct{ devices, audit int }{{50, 20_000}, {500, 100_000}, {5000, 1_000_000}} {
		b.Run(fmt.Sprintf("devices=%d,audit=%d", size.devices, size.audit), func(b *testing.B) {
			ctx := context.Background()
			dir := b.TempDir()
			db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
			if err != nil {
				b.Fatal(err)
			}
			defer db.Close()
			db.SetMaxOpenConns(1) // the pragma is for one connection
			for _, q := range []string{`PRAGMA foreign_keys = OFF`,
				fmt.Sprintf(`INSERT INTO issued_certs (fingerprint, network_id, device_id, node_id, kind, not_before_ms, not_after_ms,
					key_epoch) WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < %d)
					SELECT randomblob(32), 'net_1', 'dev_' || (i %% %d), 'nod_1', 'operational', i, i + 1000, 0 FROM n`,
					size.devices*42-1, size.devices),
				`INSERT INTO issued_cert_groups SELECT fingerprint, 'group-' || value FROM issued_certs, json_each('[1,2,3,4]')`,
				fmt.Sprintf(`INSERT INTO audit_events (id, network_id, time_ms, node_id, actor, action, target, details, seq,
					prev_hash, hash) WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < %d)
					SELECT 'aud_' || hex(randomblob(13)), 'net_1', i, 'nod_1', 'usr_' || (i %% 50), 'device.renewed',
					'dev_' || (i %% %d), randomblob(80), i, randomblob(32), randomblob(32) FROM n`, size.audit-1, size.devices)} {
				if _, err := db.ExecContext(ctx, q); err != nil {
					b.Fatal(err)
				}
			}
			a := &adapter{db: db, checkpointDir: dir}
			var copies, hashes time.Duration
			index := uint64(0)
			for b.Loop() {
				index++
				a.checkpoint(index)
				a.waitHash()
				copies += time.Duration(a.copyTime.Load())
				hashes += time.Duration(a.hashTime.Load())
			}
			if cps, err := a.checkpoints(); err != nil || len(cps) == 0 || cps[len(cps)-1] != index {
				b.Fatalf("checkpoints %v (%v), want the last %d", cps, err, index)
			}
			i, err := os.Stat(a.checkpointFile(index))
			if err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(float64(i.Size())/(1<<20), "MiB")
			b.ReportMetric(copies.Seconds()/float64(b.N), "copy-s/op")
			b.ReportMetric(hashes.Seconds()/float64(b.N), "hash-s/op")
		})
	}
}
