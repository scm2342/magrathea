package admin

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/servernode"
)

// TestJoinBySnapshot (ADR-0042, F16): the first node takes snapshots early and keeps no log; a new node gets the
// state only through a snapshot with a checkpoint, and restores it after the attestation of the voter (through the
// cluster connection, ALPN magrathea-attest/1).
func TestJoinBySnapshot(t *testing.T) {
	const every = 8
	tune := func(c *raft.Config) {
		c.SnapshotThreshold, c.SnapshotInterval, c.TrailingLogs = 4, 200*time.Millisecond, 0
	}
	// Small segments of the log: raft-wal removes compacted entries only with a whole segment; with one large
	// segment, n1 could still send its whole log instead of the snapshot.
	first := ownerNodeOpts(t, nil, func(o *servernode.RunOptions) {
		o.CheckpointEvery, o.RaftTune, o.RaftSegmentSize = every, tune, 4096
	})
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	for i := range 12 {
		id, err := alice.NewID(ids.Group)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := alice.Submit(ctx, Op(&raftv1.CreateGroup{Id: id, Name: fmt.Sprintf("g%d", i)})); err != nil {
			t.Fatalf("group %d: %v", i, err)
		}
	}
	// n1 has a checkpoint and a snapshot.
	deadline := time.Now().Add(60 * time.Second)
	extra := 0
	for {
		cps, _ := filepath.Glob(filepath.Join(first.dir, "raft", "checkpoints", "checkpoint-*.db"))
		// A real snapshot (raft/snapshots always has the directory "snapshots"): Raft compacted the log, so n2 must
		// get the snapshot.
		snaps, _ := filepath.Glob(filepath.Join(first.dir, "raft", "snapshots", "snapshots", "*", "state.bin"))
		// And the first segment of the log is gone (the compaction after the snapshot can come later under load):
		// else n1 sends its log from index 1, and n2 needs no snapshot (the full check found it).
		first1, _ := filepath.Glob(filepath.Join(first.dir, "raft", "wal", "00000000000000000001-*.wal"))
		if len(cps) > 0 && len(snaps) > 0 && len(first1) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("n1: %d checkpoints, %d snapshots, the first log segment %v", len(cps), len(snaps), first1)
		}
		// More entries: a segment goes only when a snapshot after it exists and newer entries are in a later
		// segment; without new entries, that can wait for ever (the full check failed once).
		if extra++; extra%5 == 0 {
			id, err := alice.NewID(ids.Group)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := alice.Submit(ctx, Op(&raftv1.CreateGroup{Id: id, Name: fmt.Sprintf("x%d", extra)})); err != nil {
				t.Fatalf("group x%d: %v", extra, err)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	dir := t.TempDir()
	text, err := servernode.PrepareJoin(servernode.PrepareOptions{Dir: dir, Name: "n2", NebulaEndpoints: []string{"192.0.2.2:4242"},
		NodeConfig: servernode.NodeConfig{Listen: addr, APIPort: uint16(p), APIEndpoints: []string{"https://" + addr},
			NebulaSocket: filepath.Join(dir, "neb.sock")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.AddNode(ctx, text, "nonvoter", nil); err != nil {
		t.Fatalf("add node: %v", err)
	}
	if _, err := servernode.Join(ctx, dir, "https://"+first.addr, first.fingerprint); err != nil {
		t.Fatalf("join: %v", err)
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	var n2log syncBuffer
	go func() {
		// n2: the same checkpoints, but no early snapshots of its own: its store keeps the snapshot of n1.
		done <- servernode.RunWith(rctx, dir, servernode.RunOptions{Logger: slog.New(slog.NewTextHandler(&n2log, nil)),
			CheckpointEvery: every})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		if t.Failed() {
			t.Logf("log of n2:\n%s", n2log.String())
		}
	})

	// n2 has the groups of n1, from the snapshot (it has the snapshot in its store).
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "state.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	deadline = time.Now().Add(90 * time.Second)
	for {
		var groups int
		err := db.QueryRow(`SELECT count(*) FROM groups WHERE name LIKE 'g%'`).Scan(&groups)
		snaps, _ := filepath.Glob(filepath.Join(dir, "raft", "snapshots", "snapshots", "*", "state.bin"))
		if err == nil && groups == 12 && len(snaps) > 0 {
			break
		}
		if time.Now().After(deadline) {
			var tree []string
			_ = filepath.WalkDir(filepath.Join(dir, "raft"), func(p string, d fs.DirEntry, _ error) error {
				if fi, err := d.Info(); err == nil {
					tree = append(tree, fmt.Sprintf("%s %d", p, fi.Size()))
				}
				return nil
			})
			t.Fatalf("n2: %d groups (%v), %d snapshots; raft/:\n%s", groups, err, len(snaps), strings.Join(tree, "\n"))
		}
		time.Sleep(500 * time.Millisecond)
	}
	// The snapshot of n2 came from n1 with a checkpoint: its restore needed the attestation of the voter n1.
	files, _ := filepath.Glob(filepath.Join(dir, "raft", "snapshots", "snapshots", "*", "state.bin"))
	if len(files) == 0 {
		t.Fatal("no snapshot file on n2")
	}
	b, err := os.ReadFile(files[0])
	if err != nil || len(b) < 16 || string(b[:8]) != "MGSNAP2\n" {
		t.Fatalf("the snapshot of n2 is not of ADR-0042 (%v)", err)
	}
	if cp := binary.BigEndian.Uint64(b[8:16]); cp == 0 {
		t.Fatal("the snapshot of n2 has no checkpoint")
	} else {
		t.Logf("n2 restored the snapshot with checkpoint %d", cp)
	}
}

// syncBuffer is a bytes.Buffer for a log of another goroutine.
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
