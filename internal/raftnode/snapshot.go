package raftnode

// The snapshot of ADR-0042 (finding F16 of the security review): the last checkpoint of the state and the
// entries after it. A node restores the snapshot of another node only when the checkpoint is attested
// (Config.CheckSnapshot) and the entries apply through the state machine with all its checks.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/hashicorp/raft"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/store"
)

// snapshotMagic starts a snapshot of ADR-0042; an older snapshot is a SQLite file ("SQLite format 3").
var (
	snapshotMagic = []byte("MGSNAP2\n")
	sqliteMagic   = []byte("SQLite format 3\x00")
)

// maxSnapshotPart limits each part of a snapshot that a node reads (the checkpoint, an entry).
const maxSnapshotPart = 1 << 30

// ErrSnapshotRefused: the snapshot of another node can not be checked or does not pass the checks (ADR-0042).
var ErrSnapshotRefused = errors.New("raftnode: snapshot refused")

// writeSnapshot writes the snapshot: the magic, the checkpoint index, the checkpoint state (empty: no checkpoint
// yet, the state is empty), and the command entries after the checkpoint (index, term, data).
func (a *adapter) writeSnapshot(path string, applied uint64) error {
	cps, err := a.checkpoints()
	if err != nil {
		return err
	}
	var cp uint64
	for _, i := range cps {
		if i <= applied {
			cp = i
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	bw := bufio.NewWriter(f)
	// The writer keeps the first error, and Flush returns it.
	w := func(b []byte) { _, _ = bw.Write(b) }
	w(snapshotMagic)
	w(binary.BigEndian.AppendUint64(nil, cp))
	if cp > 0 {
		b, err := os.ReadFile(a.checkpointFile(cp))
		if err != nil {
			return err
		}
		w(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
		w(b)
	} else {
		w(binary.BigEndian.AppendUint64(nil, 0))
	}
	if a.logs == nil {
		return errors.New("raftnode: no log store for the snapshot")
	}
	for i := cp + 1; i <= applied; i++ {
		var l raft.Log
		if err := a.logs.GetLog(i, &l); err != nil {
			return fmt.Errorf("raftnode: snapshot: entry %d: %w", i, err)
		}
		if l.Type != raft.LogCommand {
			continue
		}
		w(binary.BigEndian.AppendUint64(nil, l.Index))
		w(binary.BigEndian.AppendUint64(nil, l.Term))
		w(binary.BigEndian.AppendUint64(nil, uint64(len(l.Data))))
		w(l.Data)
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	return f.Sync()
}

func readPart(r io.Reader) ([]byte, error) {
	var n [8]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint64(n[:])
	if size > maxSnapshotPart {
		return nil, fmt.Errorf("a part of %d bytes", size)
	}
	// The size comes from the sender: the memory grows only with the bytes that come (not a buffer of the size).
	b, err := io.ReadAll(io.LimitReader(r, int64(size)))
	if err != nil {
		return nil, err
	}
	if uint64(len(b)) != size {
		return nil, io.ErrUnexpectedEOF
	}
	return b, nil
}

func readUint64(r io.Reader) (uint64, error) {
	var n [8]byte
	_, err := io.ReadFull(r, n[:])
	return binary.BigEndian.Uint64(n[:]), err
}

// restore replaces the state with a snapshot. remote: the snapshot of another node (InstallSnapshot): the
// checkpoint needs CheckSnapshot, and an older format is refused. Else it is the own snapshot of this node (the
// start after a power loss, plan 07).
func (a *adapter) restore(rc io.ReadCloser, remote bool) error {
	defer rc.Close()
	ctx := context.Background()
	r := bufio.NewReader(rc)
	head, err := r.Peek(len(sqliteMagic))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSnapshotRefused, err)
	}
	if bytes.Equal(head, sqliteMagic) {
		if remote {
			return fmt.Errorf("%w: a snapshot without a checkpoint (an older release) can not be checked", ErrSnapshotRefused)
		}
		return a.restoreFile(ctx, r) // the own snapshot of an older release
	}
	if !bytes.Equal(head[:len(snapshotMagic)], snapshotMagic) {
		return fmt.Errorf("%w: not a snapshot", ErrSnapshotRefused)
	}
	if _, err := r.Discard(len(snapshotMagic)); err != nil {
		return err
	}
	refuse := func(format string, args ...any) error {
		err := fmt.Errorf("%w: %s", ErrSnapshotRefused, fmt.Sprintf(format, args...))
		if a.log != nil {
			a.log.Error("snapshot refused", "error", err.Error())
		}
		return err
	}
	cpIndex, err := readUint64(r)
	if err != nil {
		return refuse("%v", err)
	}
	cpBytes, err := readPart(r)
	if err != nil {
		return refuse("checkpoint: %v", err)
	}
	if (cpIndex == 0) != (len(cpBytes) == 0) {
		return refuse("checkpoint %d without a state, or a state without a checkpoint", cpIndex)
	}
	path := filepath.Join(a.tmpDir, fmt.Sprintf("restore-%d.db", os.Getpid()))
	defer func() {
		for _, s := range []string{"", "-wal", "-shm"} {
			os.Remove(path + s)
		}
	}()
	for _, s := range []string{"", "-wal", "-shm"} {
		os.Remove(path + s)
	}
	if len(cpBytes) > 0 {
		if err := os.WriteFile(path, cpBytes, 0o600); err != nil {
			return err
		}
	}
	cp, err := store.Open(ctx, path, store.KindState) // checks the kind; an empty file: the empty state
	if err != nil {
		return refuse("checkpoint state: %v", err)
	}
	defer cp.Close()
	f2, err := fsm.New(cp, a.fsm.Config())
	if err != nil {
		return err
	}
	applied, _, err := f2.AppliedIndex(ctx)
	if err != nil || applied != cpIndex {
		return refuse("the checkpoint state is at index %d, not %d (%v)", applied, cpIndex, err)
	}
	if cpIndex > 0 && remote {
		h, err := fsm.StateHash(ctx, cp)
		if err != nil {
			return err
		}
		if a.checkSnapshot == nil {
			return refuse("no check of the checkpoint on this node")
		}
		if err := a.checkSnapshot(ctx, cp, cpIndex, h); err != nil {
			return refuse("checkpoint %d: %v", cpIndex, err)
		}
	}
	// The entries after the checkpoint, through the state machine: the signatures of the users and the nodes are
	// checked as for each entry.
	last := cpIndex
	for {
		idx, err := readUint64(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return refuse("entry: %v", err)
		}
		term, err := readUint64(r)
		if err != nil {
			return refuse("entry %d: %v", idx, err)
		}
		data, err := readPart(r)
		if err != nil {
			return refuse("entry %d: %v", idx, err)
		}
		if idx <= last {
			return refuse("entry %d after %d", idx, last)
		}
		if _, err := f2.Apply(ctx, idx, term, data); err != nil {
			return refuse("entry %d: %v", idx, err)
		}
		last = idx
	}
	local, _, err := a.fsm.AppliedIndex(ctx)
	if err != nil {
		return err
	}
	if remote && last < local {
		return refuse("the snapshot (index %d) is older than this state (index %d)", last, local)
	}
	if err := cp.Close(); err != nil {
		return err
	}
	if err := copyTables(ctx, a.db, path); err != nil {
		return err
	}
	a.notify()
	return nil
}

// restoreFile restores the own snapshot of an older release: a copy of the state database.
func (a *adapter) restoreFile(ctx context.Context, r io.Reader) error {
	f, err := os.CreateTemp(a.tmpDir, "restore-*.db")
	if err != nil {
		return err
	}
	path := f.Name()
	defer func() {
		for _, s := range []string{"", "-wal", "-shm"} {
			os.Remove(path + s)
		}
	}()
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	snap, err := store.Open(ctx, path, store.KindState)
	if err != nil {
		return fmt.Errorf("raftnode: snapshot: %w", err)
	}
	if err := snap.Close(); err != nil {
		return err
	}
	if err := copyTables(ctx, a.db, path); err != nil {
		return err
	}
	a.notify()
	return nil
}
