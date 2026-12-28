// Package raftnode runs the replicated state machine (internal/fsm) on hashicorp/raft with raft-wal (plans/07,
// ADR-0008). Phase 1 has one voter. All installations use the same code: one node is a cluster with one voter.
//
// Layout in the data directory: raft/wal (log and stable store), raft/snapshots (file snapshots: copies of the
// state database), raft/tmp (temporary files of snapshots and restores).
//
// The state database is persistent, so raft does not restore a snapshot at the start
// (NoSnapshotRestoreOnStart); the state machine skips entries that it applied before. Exception: if the database is
// older than the newest snapshot (possible after a power loss with synchronous=NORMAL, plans/15), the node
// restores that snapshot before raft starts, because raft does not apply entries up to the snapshot index again.
package raftnode

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	wal "github.com/hashicorp/raft-wal"
	"github.com/scm2342/magrathea/internal/fsm"
)

// leaderWait is the longest wait of Apply for the leadership.
const leaderWait = 5 * time.Second

// Errors of Node.
var (
	ErrNotLeader = errors.New("raftnode: this node is not the leader")
	ErrNoState   = errors.New("raftnode: no Raft state; bootstrap the cluster (server init) or join it")
)

// Config is the configuration of a node.
type Config struct {
	NodeID    string   // node ID (ids.Node); also the Raft server ID and address
	DataDir   string   // directory for raft/
	FSM       *fsm.FSM // state machine on DB
	DB        *sql.DB  // state database (store.KindState)
	Bootstrap bool     // make a new cluster with this node as the only voter if there is no Raft state
	Join      bool     // start without Raft state: the leader adds this node (plans/23)
	LogOutput io.Writer
	// Tune changes the Raft configuration (tests use shorter timeouts). Optional.
	Tune func(*raft.Config)
	// SegmentSize is the size of the segments of the log (raft-wal; 0: 64 MiB). Tests only: raft-wal removes
	// compacted entries only with a whole segment, so a test that needs a removed entry uses small segments.
	SegmentSize int
	// Transport is the network between the nodes (plans/23: internal/cluster); nil: in memory (one node).
	Transport raft.Transport
	// Forward sends an entry to the leader on another node and returns its result (plans/23); nil: no forwarding.
	Forward func(ctx context.Context, leaderID string, entry []byte) (fsm.Result, error)
	// OnCheckpoint is called after the state hash of each checkpoint of the state (ADR-0042), with its index and its
	// state hash, in the goroutine of the hash (S-593): the server node signs its attestation. Optional.
	OnCheckpoint func(index uint64, stateHash [32]byte)
	// CheckSnapshot checks the checkpoint of a snapshot from another node (ADR-0042): the manifest chain and the
	// attestations of more than half of the voters for its state hash. Without it, the node refuses each snapshot
	// with a checkpoint from another node.
	CheckSnapshot func(ctx context.Context, checkpoint *sql.DB, index uint64, stateHash [32]byte) error
}

// Node is one member of the Raft cluster.
type Node struct {
	freshCommit atomic.Uint64 // the commit index of the last CheckFresh
	raft        *raft.Raft
	wal         *wal.WAL
	adapter     *adapter
	forward     func(ctx context.Context, leaderID string, entry []byte) (fsm.Result, error)
	diverged    chan error
}

// Open starts the node.
func Open(ctx context.Context, cfg Config) (*Node, error) {
	if cfg.NodeID == "" || cfg.FSM == nil || cfg.DB == nil {
		return nil, errors.New("raftnode: NodeID, FSM and DB are necessary")
	}
	out := cfg.LogOutput
	if out == nil {
		out = os.Stderr
	}
	logger := hclog.New(&hclog.LoggerOptions{Name: "raft", Output: out, Level: hclog.Info, JSONFormat: true})
	base := filepath.Join(cfg.DataDir, "raft")
	for _, d := range []string{"wal", "snapshots", "tmp"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o700); err != nil {
			return nil, err
		}
	}
	var w *wal.WAL
	var err error
	if cfg.SegmentSize > 0 {
		w, err = wal.Open(filepath.Join(base, "wal"), wal.WithSegmentSize(cfg.SegmentSize))
	} else {
		w, err = wal.Open(filepath.Join(base, "wal"))
	}
	if err != nil {
		return nil, fmt.Errorf("raftnode: raft-wal: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			w.Close()
		}
	}()
	snaps, err := raft.NewFileSnapshotStoreWithLogger(filepath.Join(base, "snapshots"), 2, logger)
	if err != nil {
		return nil, err
	}
	ad := &adapter{fsm: cfg.FSM, db: cfg.DB, tmpDir: filepath.Join(base, "tmp"), fatal: make(chan struct{}), changed: make(chan struct{}),
		log: logger, checkpointDir: filepath.Join(base, "checkpoints"), onCheckpoint: cfg.OnCheckpoint, logs: w,
		checkSnapshot: cfg.CheckSnapshot}
	if err := os.MkdirAll(ad.checkpointDir, 0o700); err != nil {
		return nil, err
	}
	ad.removeUnfinished()

	rc := raft.DefaultConfig()
	rc.LocalID = raft.ServerID(cfg.NodeID)
	rc.Logger = logger
	rc.NoSnapshotRestoreOnStart = true
	if cfg.Tune != nil {
		cfg.Tune(rc)
	}
	// A snapshot is the newest checkpoint and the entries after it (ADR-0042): Raft must keep these entries after a
	// compaction. The newest checkpoint can wait for its hash, and the one before it is less than two distances old
	// (S-593): three distances are enough (the default of Raft, 10240, is more).
	every := cfg.FSM.Config().CheckpointEvery
	if every == 0 {
		every = fsm.DefaultCheckpointEvery
	}
	rc.TrailingLogs = max(rc.TrailingLogs, 3*every)
	// The address is the node ID. The network transport (plans/23) resolves node IDs to addresses, so the stored
	// configuration stays valid; without it, the transport is in memory (one node).
	addr, trans := raft.ServerAddress(cfg.NodeID), cfg.Transport
	if trans == nil {
		addr, trans = raft.NewInmemTransport(addr)
	}
	if nt, ok := trans.(*raft.NetworkTransport); ok {
		trans = noPipeline{nt}
	}

	exists, err := raft.HasExistingState(w, w, snaps)
	if err != nil {
		return nil, err
	}
	if !exists && cfg.Join {
		// A new node of a cluster: no bootstrap; the leader sends the snapshot and the log.
	} else if !exists {
		if !cfg.Bootstrap {
			return nil, ErrNoState
		}
		conf := raft.Configuration{Servers: []raft.Server{{Suffrage: raft.Voter, ID: rc.LocalID, Address: addr}}}
		if err := raft.BootstrapCluster(rc, w, w, snaps, trans, conf); err != nil {
			return nil, fmt.Errorf("raftnode: bootstrap: %w", err)
		}
	}
	if err := restoreIfBehind(ctx, ad, snaps); err != nil {
		return nil, err
	}
	guard := &divergeGuard{LogStore: w, restored: &ad.restored, diverged: make(chan error, 1)}
	r, err := raft.NewRaft(rc, ad, guard, w, snaps, trans)
	if err != nil {
		return nil, err
	}
	applied := r.AppliedIndex
	guard.applied.Store(&applied)
	ok = true
	return &Node{raft: r, wal: w, adapter: ad, forward: cfg.Forward, diverged: guard.diverged}, nil
}

// restoreIfBehind restores the newest snapshot if the state database is older than it.
func restoreIfBehind(ctx context.Context, ad *adapter, snaps raft.SnapshotStore) error {
	list, err := snaps.List()
	if err != nil || len(list) == 0 {
		return err
	}
	applied, _, err := ad.fsm.AppliedIndex(ctx)
	if err != nil {
		return err
	}
	newest := list[0]
	if applied >= newest.Index {
		return nil
	}
	_, rc, err := snaps.Open(newest.ID)
	if err != nil {
		return err
	}
	if err := ad.restore(rc, false); err != nil { // its own snapshot
		return fmt.Errorf("raftnode: restore snapshot %s (database at index %d): %w", newest.ID, applied, err)
	}
	return nil
}

// WaitLeader waits until this node is the leader. With one voter, this takes about one election timeout.
func (n *Node) WaitLeader(ctx context.Context) error {
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for n.raft.State() != raft.Leader {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-n.Fatal():
			return n.Err()
		case <-t.C:
		}
	}
	return nil
}

// Apply puts one entry (a signed raftv1.Envelope) into the log and waits until the state machine applied it.
// A rejection is a Result with a reason, not an error. An error is ErrNotLeader, a Raft error, or a fatal error of
// the state machine (the node must stop).
func (n *Node) Apply(ctx context.Context, entry []byte) (fsm.Result, error) {
	return n.apply(ctx, entry, true)
}

// ApplyLocal applies an entry on this node, which must be the leader (the answer to a forwarded entry). It does not
// forward again.
func (n *Node) ApplyLocal(ctx context.Context, entry []byte) (fsm.Result, error) {
	if n.raft.State() != raft.Leader {
		return fsm.Result{}, ErrNotLeader
	}
	return n.apply(ctx, entry, false)
}

func (n *Node) apply(ctx context.Context, entry []byte, forward bool) (fsm.Result, error) {
	if err := n.adapter.haltErr(); err != nil {
		return fsm.Result{}, fmt.Errorf("%w: %v", ErrHalted, err)
	}
	// After a start, a single voter needs about one election timeout to become the leader; a follower forwards
	// the entry to the leader (plans/23).
	deadline := time.Now().Add(leaderWait)
	for n.raft.State() != raft.Leader {
		if _, leader := n.raft.LeaderWithID(); leader != "" && forward && n.forward != nil {
			res, err := n.forward(ctx, string(leader), entry)
			if err == nil {
				err = n.waitApplied(ctx, res.Index)
			}
			return res, err
		}
		if time.Now().After(deadline) {
			return fsm.Result{}, ErrNotLeader
		}
		select {
		case <-ctx.Done():
			return fsm.Result{}, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	timeout := 10 * time.Second
	if d, ok := ctx.Deadline(); ok {
		timeout = time.Until(d)
	}
	f := n.raft.Apply(entry, timeout)
	if err := f.Error(); err != nil {
		if errors.Is(err, raft.ErrNotLeader) || errors.Is(err, raft.ErrLeadershipLost) {
			return fsm.Result{}, ErrNotLeader
		}
		return fsm.Result{}, err
	}
	r, ok := f.Response().(response)
	if !ok {
		return fsm.Result{}, fmt.Errorf("raftnode: unexpected response %T", f.Response())
	}
	return r.res, r.err
}

// AddVoter adds a node as a voter (plans/23); AddNonvoter as a non-voter. Only the leader can do it.
func (n *Node) AddVoter(id string, timeout time.Duration) error {
	return n.raft.AddVoter(raft.ServerID(id), raft.ServerAddress(id), 0, timeout).Error()
}

func (n *Node) AddNonvoter(id string, timeout time.Duration) error {
	return n.raft.AddNonvoter(raft.ServerID(id), raft.ServerAddress(id), 0, timeout).Error()
}

// DemoteVoter makes a voter a non-voter.
func (n *Node) DemoteVoter(id string, timeout time.Duration) error {
	return n.raft.DemoteVoter(raft.ServerID(id), 0, timeout).Error()
}

// RemoveServer removes a node from the Raft configuration.
func (n *Node) RemoveServer(id string, timeout time.Duration) error {
	return n.raft.RemoveServer(raft.ServerID(id), 0, timeout).Error()
}

// Leader returns the ID of the current leader, or "".
func (n *Node) Leader() string {
	_, id := n.raft.LeaderWithID()
	return string(id)
}

// IsLeader reports whether this node is the leader.
func (n *Node) IsLeader() bool { return n.raft.State() == raft.Leader }

// Servers returns the Raft configuration: node ID and voter or not.
func (n *Node) Servers() (map[string]bool, error) {
	f := n.raft.GetConfiguration()
	if err := f.Error(); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, s := range f.Configuration().Servers {
		out[string(s.ID)] = s.Suffrage == raft.Voter
	}
	return out, nil
}

// Diverged gets an error when a node sends a log that replaces applied entries (ErrDiverged; the node refused it).
func (n *Node) Diverged() <-chan error { return n.diverged }

// Fatal is closed when the state machine stops (Err returns the reason). The node must then shut down.
func (n *Node) Fatal() <-chan struct{} { return n.adapter.fatal }

// Changed returns a channel that is closed after the next applied entry (also a rejected one) or restore. Take
// a new channel after each wake-up.
func (n *Node) Changed() <-chan struct{} { return n.adapter.changedCh() }

// Err returns the reason why the state machine stopped, or nil.
func (n *Node) Err() error { return n.adapter.haltErr() }

// Snapshot takes a snapshot now (it also lets raft compact the log).
func (n *Node) Snapshot() error { return n.raft.Snapshot().Error() }

// AppliedIndex returns the last index that raft applied (also entries that do not go to the state machine).
func (n *Node) AppliedIndex() uint64 { return n.raft.AppliedIndex() }

// Close stops raft and closes the log store. The state database stays open; its owner closes it.
func (n *Node) Close() error {
	err := n.raft.Shutdown().Error()
	n.adapter.waitHash()
	if cerr := n.wal.Close(); err == nil {
		err = cerr
	}
	return err
}

// CheckFresh reports whether the state of this node is current now (plans/08 G3, ADR-0027): a leader confirms its
// leadership with a quorum; a follower had contact with the leader in the last 5 s and applied each entry that was
// committed at the previous check. The last contact alone is not enough: a node that can not apply has contact,
// but old data.
func (n *Node) CheckFresh() bool {
	if n.raft.State() == raft.Leader {
		return n.raft.VerifyLeader().Error() == nil
	}
	prev := n.freshCommit.Swap(n.raft.CommitIndex())
	return prev > 0 && time.Since(n.raft.LastContact()) < 5*time.Second && n.raft.AppliedIndex() >= prev
}

// Recover makes this node the only voter of its Raft configuration (plans/08 G8: `magrathea server recover
// --from-local`, after the permanent loss of the quorum). The node must be stopped. Raft applies the stored log to
// the FSM (entries that the state has are skipped) and writes a snapshot with the new configuration. The term goes up
// by recoveryTermGap (ADR-0063).
func Recover(cfg Config) error {
	if cfg.NodeID == "" || cfg.FSM == nil || cfg.DB == nil {
		return errors.New("raftnode: NodeID, FSM and DB are necessary")
	}
	out := cfg.LogOutput
	if out == nil {
		out = os.Stderr
	}
	logger := hclog.New(&hclog.LoggerOptions{Name: "raft", Output: out, Level: hclog.Info, JSONFormat: true})
	base := filepath.Join(cfg.DataDir, "raft")
	w, err := wal.Open(filepath.Join(base, "wal"))
	if err != nil {
		return fmt.Errorf("raftnode: raft-wal: %w", err)
	}
	defer w.Close()
	snaps, err := raft.NewFileSnapshotStoreWithLogger(filepath.Join(base, "snapshots"), 2, logger)
	if err != nil {
		return err
	}
	exists, err := raft.HasExistingState(w, w, snaps)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNoState
	}
	ad := &adapter{fsm: cfg.FSM, db: cfg.DB, tmpDir: filepath.Join(base, "tmp"), fatal: make(chan struct{}), changed: make(chan struct{}),
		log: logger, logs: w}
	rc := raft.DefaultConfig()
	rc.LocalID = raft.ServerID(cfg.NodeID)
	rc.Logger = logger
	rc.NoSnapshotRestoreOnStart = true
	addr, trans := raft.NewInmemTransport(raft.ServerAddress(cfg.NodeID))
	conf := raft.Configuration{Servers: []raft.Server{{Suffrage: raft.Voter, ID: rc.LocalID, Address: addr}}}
	if err := raft.RecoverCluster(rc, ad, w, w, snaps, trans, conf); err != nil {
		return fmt.Errorf("raftnode: recover: %w", err)
	}
	// ADR-0063: the entries of the recovered cluster get a higher term than the entries of an old cluster.
	if err := raiseTerm(w); err != nil {
		return fmt.Errorf("raftnode: recover: the term: %w", err)
	}
	return nil
}

// InstallBackup puts the snapshot of a backup (ADR-0046) into a new node: the state gets it now (the restore
// checks the backup before), and the Raft snapshot store gets it with the configuration of this node as the only
// voter at the index last, so that the node starts with it and new entries follow it. The node must not have a Raft
// state yet.
func InstallBackup(cfg Config, snap []byte, last uint64) error {
	if cfg.NodeID == "" || cfg.FSM == nil || cfg.DB == nil {
		return errors.New("raftnode: NodeID, FSM and DB are necessary")
	}
	out := cfg.LogOutput
	if out == nil {
		out = os.Stderr
	}
	logger := hclog.New(&hclog.LoggerOptions{Name: "raft", Output: out, Level: hclog.Info, JSONFormat: true})
	base := filepath.Join(cfg.DataDir, "raft")
	for _, d := range []string{"tmp", "wal"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o750); err != nil {
			return err
		}
	}
	w, err := wal.Open(filepath.Join(base, "wal"))
	if err != nil {
		return fmt.Errorf("raftnode: raft-wal: %w", err)
	}
	defer w.Close()
	snaps, err := raft.NewFileSnapshotStoreWithLogger(filepath.Join(base, "snapshots"), 2, logger)
	if err != nil {
		return err
	}
	exists, err := raft.HasExistingState(w, w, snaps)
	if err != nil {
		return err
	}
	if exists {
		return errors.New("raftnode: the node has a Raft state already")
	}
	// The state first: the restore of the own snapshot format (the checkpoint and the entries).
	ad := &adapter{fsm: cfg.FSM, db: cfg.DB, tmpDir: filepath.Join(base, "tmp"), fatal: make(chan struct{}),
		changed: make(chan struct{}), log: logger}
	if err := ad.restore(io.NopCloser(bytes.NewReader(snap)), false); err != nil {
		return fmt.Errorf("raftnode: the state of the backup: %w", err)
	}
	addr, trans := raft.NewInmemTransport(raft.ServerAddress(cfg.NodeID))
	conf := raft.Configuration{Servers: []raft.Server{{Suffrage: raft.Voter, ID: raft.ServerID(cfg.NodeID), Address: addr}}}
	sink, err := snaps.Create(raft.SnapshotVersionMax, last, 1, conf, last, trans)
	if err != nil {
		return err
	}
	if _, err := sink.Write(snap); err != nil {
		_ = sink.Cancel()
		return err
	}
	if err := sink.Close(); err != nil {
		return err
	}
	return w.SetUint64([]byte("CurrentTerm"), 1)
}

// ErrNoCheckpoint: the node has no checkpoint of the state yet (BackupSnapshot).
var ErrNoCheckpoint = errors.New("raftnode: no checkpoint of the state yet")

// BackupSnapshot returns the data of a backup (ADR-0046): the newest checkpoint (its index and state hash), the
// index of the last applied entry, and the snapshot of ADR-0042 (the checkpoint and the entries after it).
func (n *Node) BackupSnapshot() (checkpoint uint64, stateHash [32]byte, last uint64, snap []byte, err error) {
	a := n.adapter
	a.waitHash() // the checkpoint that the caller made for the backup
	applied, _, err := a.fsm.AppliedIndex(context.Background())
	if err != nil {
		return 0, stateHash, 0, nil, err
	}
	cps, err := a.checkpoints()
	if err != nil {
		return 0, stateHash, 0, nil, err
	}
	for _, i := range cps {
		if i <= applied {
			checkpoint = i
		}
	}
	if checkpoint == 0 {
		return 0, stateHash, 0, nil, ErrNoCheckpoint
	}
	b, err := os.ReadFile(a.checkpointFile(checkpoint) + ".hash")
	if err != nil {
		return 0, stateHash, 0, nil, err
	}
	h, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(h) != 32 {
		return 0, stateHash, 0, nil, fmt.Errorf("raftnode: the state hash of checkpoint %d", checkpoint)
	}
	copy(stateHash[:], h)
	f, err := os.CreateTemp(a.tmpDir, "backup-*.snap")
	if err != nil {
		return 0, stateHash, 0, nil, err
	}
	path := f.Name()
	f.Close()
	os.Remove(path)
	defer os.Remove(path)
	if err := a.writeSnapshot(path, applied); err != nil {
		return 0, stateHash, 0, nil, err
	}
	snap, err = os.ReadFile(path)
	return checkpoint, stateHash, applied, snap, err
}

// waitApplied waits until this node applied the entry at index (read your write after a forwarded Apply: the
// caller reads the state of this node next). It waits at most 10 s, or until ctx ends.
func (n *Node) waitApplied(ctx context.Context, index uint64) error {
	if index == 0 {
		return nil
	}
	// The index of the state machine, not raft.AppliedIndex: raft counts an entry as applied when it gives it to
	// the state machine (processLogs), before the state has it.
	deadline := time.Now().Add(10 * time.Second)
	for {
		applied, _, err := n.adapter.fsm.AppliedIndex(ctx)
		if err != nil {
			return err
		}
		if applied >= index {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("raftnode: the leader applied entry %d, but this node did not apply it in 10 s", index)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-n.Fatal():
			return n.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// noPipeline is the network transport without the pipeline of the replication: Raft then sends each AppendEntries and
// waits for the answer. In hashicorp/raft v1.8.0 the sender of the pipeline can block forever after its decoder
// stops (a stale term or a rejected entry): the follower then gets no more entries, and the shutdown of the leader
// hangs (third_party/raft-pipeline-deadlock.md). The embedded pointer keeps the other interfaces of the transport
// (WithClose, WithPreVote).
type noPipeline struct{ *raft.NetworkTransport }

// AppendEntriesPipeline refuses the pipeline; Raft uses the normal replication.
func (noPipeline) AppendEntriesPipeline(raft.ServerID, raft.ServerAddress) (raft.AppendPipeline, error) {
	return nil, raft.ErrPipelineReplicationNotSupported
}
