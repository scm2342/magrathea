package raftnode

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/store"
)

// ErrHalted means that the state machine stopped at an entry (fsm.ErrUnknownCommand or a database failure). The
// node must stop; after a restart (or an upgrade) it applies the entry again.
var ErrHalted = errors.New("raftnode: the state machine stopped; restart the node")

// response is the response of the adapter for raft.ApplyFuture.Response.
type response struct {
	res fsm.Result
	err error
}

// adapter connects the state machine to hashicorp/raft. Raft calls Apply and Snapshot from one goroutine, so a
// snapshot has exactly the state at the last applied index.
type adapter struct {
	fsm    *fsm.FSM
	db     *sql.DB
	tmpDir string

	mu      sync.Mutex
	halted  error
	fatal   chan struct{} // closed at the first fatal error
	changed chan struct{} // closed and replaced after each applied entry
	hashing chan struct{} // closed when the state hash of the last checkpoint is there (nil: no checkpoint yet)

	beforeApply atomic.Pointer[func()] // tests: a slow state machine
	beforeHash  atomic.Pointer[func()] // tests: a slow state hash of a checkpoint
	restored    atomic.Bool            // a snapshot of the leader was restored; Raft removes the old entries next
	log         hclog.Logger           // may be nil

	checkpointDir string                                 // the copies of the last checkpoints (ADR-0042)
	onCheckpoint  func(index uint64, stateHash [32]byte) // may be nil
	logs          raft.LogStore                          // the entries of a snapshot
	copyTime      atomic.Int64                           // the last checkpoint: nanoseconds of the copy, of the hash
	hashTime      atomic.Int64
	failures      atomic.Int64 // failed checkpoints since the start (S-601)
	refused       atomic.Int64 // refused snapshots of other nodes since the start (S-602)
	checkSnapshot func(ctx context.Context, checkpoint *sql.DB, index uint64, stateHash [32]byte) error
}

// keepCheckpoints is the number of checkpoint copies that a node keeps.
const keepCheckpoints = 2

// checkpointFile is the copy of the state at a checkpoint.
func (a *adapter) checkpointFile(index uint64) string {
	return filepath.Join(a.checkpointDir, fmt.Sprintf("checkpoint-%020d.db", index))
}

// checkpoint copies the state after the entry index (ADR-0042). It runs in the goroutine of the state machine: no entry
// applies during the copy. The state hash comes from the copy, in its own goroutine (S-593); the checkpoint is complete
// only with its hash, and a new checkpoint waits for the hash before it. An error does not stop the node (its snapshots
// use the checkpoint before); it is logged.
func (a *adapter) checkpoint(index uint64) {
	if a.checkpointDir == "" {
		return
	}
	a.waitHash()
	start := time.Now()
	tmp := a.checkpointFile(index) + ".tmp"
	os.Remove(tmp)
	if _, err := a.db.Exec(`VACUUM INTO ?`, tmp); err != nil {
		os.Remove(tmp)
		a.checkpointFailed(index, err)
		return
	}
	a.copyTime.Store(int64(time.Since(start)))
	done := make(chan struct{})
	a.mu.Lock()
	a.hashing = done
	a.mu.Unlock()
	go func() {
		defer close(done)
		start := time.Now()
		if err := a.completeCheckpoint(index, tmp); err != nil {
			os.Remove(tmp)
			a.checkpointFailed(index, err)
			return
		}
		a.hashTime.Store(int64(time.Since(start)))
	}()
}

func (a *adapter) checkpointFailed(index uint64, err error) {
	a.failures.Add(1)
	if a.log != nil {
		a.log.Error("checkpoint of the state", "index", index, "error", err.Error())
	}
}

// waitHash waits for the state hash of the last checkpoint, if it runs.
func (a *adapter) waitHash() {
	a.mu.Lock()
	done := a.hashing
	a.mu.Unlock()
	if done != nil {
		<-done
	}
}

// completeCheckpoint calculates the state hash of the copy tmp, calls onCheckpoint, gives the copy its name and removes
// the older copies.
func (a *adapter) completeCheckpoint(index uint64, tmp string) error {
	if f := a.beforeHash.Load(); f != nil {
		(*f)()
	}
	// Not store.Open: it changes the file. immutable: nothing writes the copy.
	cp, err := sql.Open("sqlite", store.URI(tmp, "mode=ro&immutable=1"))
	if err != nil {
		return err
	}
	h, err := fsm.StateHash(context.Background(), cp)
	if cerr := cp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.WriteFile(a.checkpointFile(index)+".hash", []byte(hex.EncodeToString(h[:])+"\n"), 0o600); err != nil {
		return err
	}
	// Before the checkpoint has its name: a snapshot uses only a checkpoint that this node attested.
	if a.onCheckpoint != nil {
		a.onCheckpoint(index, h)
	}
	if err := os.Rename(tmp, a.checkpointFile(index)); err != nil {
		return err
	}
	idx, _ := a.checkpoints()
	for i := 0; i+keepCheckpoints < len(idx); i++ {
		os.Remove(a.checkpointFile(idx[i]))
		os.Remove(a.checkpointFile(idx[i]) + ".hash")
	}
	return nil
}

// removeUnfinished removes the copies without a hash: the node stopped in that time. The state machine does not apply
// their entry again.
func (a *adapter) removeUnfinished() {
	files, _ := filepath.Glob(filepath.Join(a.checkpointDir, "checkpoint-*.db.tmp*"))
	for _, f := range files {
		os.Remove(f)
	}
}

// checkpoints returns the indexes of the checkpoint copies, ascending.
func (a *adapter) checkpoints() ([]uint64, error) {
	names, err := filepath.Glob(filepath.Join(a.checkpointDir, "checkpoint-*.db"))
	if err != nil {
		return nil, err
	}
	var out []uint64
	for _, n := range names {
		var i uint64
		if _, err := fmt.Sscanf(filepath.Base(n), "checkpoint-%020d.db", &i); err == nil {
			out = append(out, i)
		}
	}
	slices.Sort(out)
	return out, nil
}

// busyLimit is the time that Apply waits for a locked state database before the node halts (F01).
const busyLimit = 5 * time.Minute

// notify wakes the waiters of Changed.
func (a *adapter) notify() {
	a.mu.Lock()
	defer a.mu.Unlock()
	close(a.changed)
	a.changed = make(chan struct{})
}

// changedCh returns the channel that is closed at the next applied entry.
func (a *adapter) changedCh() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.changed
}

func (a *adapter) halt(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.halted == nil {
		a.halted = err
		close(a.fatal)
	}
}

func (a *adapter) haltErr() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.halted
}

// Apply applies one committed entry. After a fatal error it applies nothing more: raft would otherwise apply the
// next entries and skip the entry that stopped the state machine.
func (a *adapter) Apply(l *raft.Log) any {
	if err := a.haltErr(); err != nil {
		return response{err: fmt.Errorf("%w: %v", ErrHalted, err)}
	}
	if f := a.beforeApply.Load(); f != nil {
		(*f)()
	}
	res, err := a.fsm.Apply(context.Background(), l.Index, l.Term, l.Data)
	// A locked database (F01) is not a fault of the entry or of this node: wait and try again.
	for start, pause := time.Now(), 50*time.Millisecond; err != nil && fsm.Transient(err) && time.Since(start) < busyLimit; pause = min(2*pause, 2*time.Second) {
		if a.log != nil {
			a.log.Warn("the state database is locked: the entry waits", "index", l.Index, "error", err.Error())
		}
		time.Sleep(pause)
		res, err = a.fsm.Apply(context.Background(), l.Index, l.Term, l.Data)
	}
	if err != nil {
		a.halt(err)
		return response{res: res, err: err}
	}
	if !res.Skipped {
		if res.Checkpoint {
			a.checkpoint(l.Index)
		}
		a.notify()
	}
	return response{res: res}
}

// Snapshot writes the snapshot of ADR-0042: the last checkpoint and the entries after it. It refuses after a fatal
// error: a snapshot would tell raft that the entry that stopped the state machine is applied.
func (a *adapter) Snapshot() (raft.FSMSnapshot, error) {
	if err := a.haltErr(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHalted, err)
	}
	applied, _, err := a.fsm.AppliedIndex(context.Background())
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(a.tmpDir, "snapshot-*.snap")
	if err != nil {
		return nil, err
	}
	path := f.Name()
	f.Close()
	os.Remove(path)
	if err := a.writeSnapshot(path, applied); err != nil {
		os.Remove(path)
		return nil, err
	}
	return &snapshot{path: path}, nil
}

// Restore replaces the state with the snapshot of another node (InstallSnapshot), after the checks of ADR-0042.
// The live *sql.DB stays the same for its other users.
func (a *adapter) Restore(rc io.ReadCloser) error {
	a.waitHash() // a checkpoint of the state before the restore does not end after it
	err := a.restore(rc, true)
	if err == nil {
		a.restored.Store(true) // Raft removes the old entries next (divergeGuard)
	}
	return err
}

// copyTables replaces the content of each table of db with the content of the same table in the file at path.
func copyTables(ctx context.Context, db *sql.DB, path string) (err error) {
	conn, err := db.Conn(ctx) // ATTACH is per connection
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `ATTACH DATABASE ? AS snap`, path); err != nil {
		return err
	}
	defer func() {
		if _, derr := conn.ExecContext(ctx, `DETACH DATABASE snap`); err == nil {
			err = derr
		}
	}()
	var tables []string
	rows, err := conn.QueryContext(ctx, `SELECT name FROM main.sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		tables = append(tables, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// Foreign keys off for the copy, then an explicit check: the deferred foreign key counter of SQLite fails the
	// commit when the copy replaces rows with references, although the result is consistent (TestRestoreOverState).
	// The pragma works only outside a transaction, on this connection.
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer func() {
		if _, ferr := conn.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err == nil {
			err = ferr
		}
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, t := range tables {
		for _, q := range []string{fmt.Sprintf(`DELETE FROM main."%s"`, t),
			fmt.Sprintf(`INSERT INTO main."%s" SELECT * FROM snap."%s"`, t, t)} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("raftnode: restore table %s: %w", t, err)
			}
		}
	}
	// The references of the result, before the commit.
	rows, err = tx.QueryContext(ctx, `PRAGMA main.foreign_key_check`)
	if err != nil {
		return err
	}
	var bad []string
	for rows.Next() {
		var table, parent string
		var rowid, fkid sql.NullInt64
		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			rows.Close()
			return err
		}
		bad = append(bad, fmt.Sprintf("%s row %d -> %s", table, rowid.Int64, parent))
	}
	rows.Close()
	if len(bad) > 0 {
		return fmt.Errorf("raftnode: restore: the snapshot has dangling references: %s", strings.Join(bad[:min(len(bad), 5)], "; "))
	}
	return tx.Commit()
}

// snapshot is a copy of the state database in a temporary file.
type snapshot struct{ path string }

func (s *snapshot) Persist(sink raft.SnapshotSink) error {
	f, err := os.Open(s.path)
	if err != nil {
		_ = sink.Cancel()
		return err
	}
	defer f.Close()
	if _, err := io.Copy(sink, f); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}

func (s *snapshot) Release() { os.Remove(s.path) }
