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
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	LogOutput io.Writer
	// Tune changes the Raft configuration (tests use shorter timeouts). Optional.
	Tune func(*raft.Config)
}

// Node is one member of the Raft cluster.
type Node struct {
	raft    *raft.Raft
	wal     *wal.WAL
	adapter *adapter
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
	w, err := wal.Open(filepath.Join(base, "wal"))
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
	ad := &adapter{fsm: cfg.FSM, db: cfg.DB, tmpDir: filepath.Join(base, "tmp"), fatal: make(chan struct{}), changed: make(chan struct{})}

	rc := raft.DefaultConfig()
	rc.LocalID = raft.ServerID(cfg.NodeID)
	rc.Logger = logger
	rc.NoSnapshotRestoreOnStart = true
	if cfg.Tune != nil {
		cfg.Tune(rc)
	}
	// The address is the node ID. Phase 1 has one voter and no network transport. A network transport (Phase 3)
	// resolves node IDs to addresses, so the stored configuration stays valid.
	addr, trans := raft.NewInmemTransport(raft.ServerAddress(cfg.NodeID))

	exists, err := raft.HasExistingState(w, w, snaps)
	if err != nil {
		return nil, err
	}
	if !exists {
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
	r, err := raft.NewRaft(rc, ad, w, w, snaps, trans)
	if err != nil {
		return nil, err
	}
	ok = true
	return &Node{raft: r, wal: w, adapter: ad}, nil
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
	if err := ad.Restore(rc); err != nil {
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
	if err := n.adapter.haltErr(); err != nil {
		return fsm.Result{}, fmt.Errorf("%w: %v", ErrHalted, err)
	}
	if n.raft.State() != raft.Leader {
		// After a start, a single voter needs about one election timeout to become the leader.
		wctx, cancel := context.WithTimeout(ctx, leaderWait)
		err := n.WaitLeader(wctx)
		cancel()
		if err != nil {
			return fsm.Result{}, ErrNotLeader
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
	if cerr := n.wal.Close(); err == nil {
		err = cerr
	}
	return err
}
