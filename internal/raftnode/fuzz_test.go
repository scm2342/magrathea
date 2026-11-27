package raftnode

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/store"
)

// testAdapter is the adapter of a state database without Raft: for the restore of a snapshot.
func testAdapter(tb testing.TB) *adapter {
	tb.Helper()
	dir := tb.TempDir()
	db, err := store.Open(context.Background(), filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { db.Close() })
	f, err := fsm.New(db, fsm.Config{NetworkFingerprint: fingerprint, CheckpointEvery: 4})
	if err != nil {
		tb.Fatal(err)
	}
	return &adapter{fsm: f, db: db, tmpDir: dir, fatal: make(chan struct{}), changed: make(chan struct{}),
		checkpointDir: filepath.Join(dir, "checkpoints"),
		checkSnapshot: func(context.Context, *sql.DB, uint64, [32]byte) error {
			return errors.New("no voter attests it")
		}}
}

// TestSnapshotPartAllocation: the length of a part comes from the sender; the node allocates only the bytes that
// come, not the length of the header (a snapshot of 25 bytes must not allocate 1 GiB).
func TestSnapshotPartAllocation(t *testing.T) {
	a := testAdapter(t)
	snap := append(append([]byte{}, snapshotMagic...), binary.BigEndian.AppendUint64(nil, 4)...)
	snap = binary.BigEndian.AppendUint64(snap, 1<<30-1) // the checkpoint: almost 1 GiB, but no data
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err := a.restore(io.NopCloser(bytes.NewReader(snap)), true)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrSnapshotRefused) {
		t.Fatalf("restore: %v", err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 64<<20 {
		t.Fatalf("the restore allocated %d MiB for a snapshot of %d bytes", n>>20, len(snap))
	}
}

// FuzzRestore (plan 30, the process of release 0.13): a snapshot of another node is input of a voter. The restore
// never panics, and it refuses each snapshot whose checkpoint the voters do not attest; an error is
// ErrSnapshotRefused (or a valid snapshot of the empty state with entries that the state machine checks).
func FuzzRestore(f *testing.F) {
	a := testAdapter(f)
	empty := append(append([]byte{}, snapshotMagic...), make([]byte, 16)...)
	f.Add(empty)
	f.Add(append(append([]byte{}, empty...), binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(
		binary.BigEndian.AppendUint64(nil, 1), 1), 3)...))
	f.Add(append(append([]byte{}, snapshotMagic...), binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, 4), 100)...))
	f.Add([]byte("SQLite format 3\x00"))
	f.Fuzz(func(t *testing.T, snap []byte) {
		err := a.restore(io.NopCloser(bytes.NewReader(snap)), true)
		if err != nil && !errors.Is(err, ErrSnapshotRefused) {
			t.Fatalf("restore: %v", err)
		}
	})
}
