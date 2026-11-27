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

	beforeApply atomic.Pointer[func()] // tests: a slow state machine
	log         hclog.Logger           // may be nil

	checkpointDir string                                 // the copies of the last checkpoints (ADR-0042)
	onCheckpoint  func(index uint64, stateHash [32]byte) // may be nil
}

// keepCheckpoints is the number of checkpoint copies that a node keeps.
const keepCheckpoints = 2

// checkpointFile is the copy of the state at a checkpoint.
func (a *adapter) checkpointFile(index uint64) string {
	return filepath.Join(a.checkpointDir, fmt.Sprintf("checkpoint-%020d.db", index))
}

// checkpoint copies the state after the entry index (ADR-0042), calculates its state hash, removes older copies
// and calls onCheckpoint. It runs in the goroutine of the state machine: no entry applies during the copy. An
// error does not stop the node (it can not send a snapshot until the next checkpoint); it is logged.
func (a *adapter) checkpoint(index uint64) {
	if a.checkpointDir == "" {
		return
	}
	fail := func(err error) {
		if a.log != nil {
			a.log.Error("checkpoint of the state", "index", index, "error", err.Error())
		}
	}
	h, err := fsm.StateHash(context.Background(), a.db)
	if err != nil {
		fail(err)
		return
	}
	tmp := a.checkpointFile(index) + ".tmp"
	os.Remove(tmp)
	if _, err := a.db.Exec(`VACUUM INTO ?`, tmp); err != nil {
		os.Remove(tmp)
		fail(err)
		return
	}
	if err := os.WriteFile(a.checkpointFile(index)+".hash", []byte(hex.EncodeToString(h[:])+"\n"), 0o600); err != nil {
		os.Remove(tmp)
		fail(err)
		return
	}
	if err := os.Rename(tmp, a.checkpointFile(index)); err != nil {
		fail(err)
		return
	}
	idx, _ := a.checkpoints()
	for i := 0; i+keepCheckpoints < len(idx); i++ {
		os.Remove(a.checkpointFile(idx[i]))
		os.Remove(a.checkpointFile(idx[i]) + ".hash")
	}
	if a.onCheckpoint != nil {
		a.onCheckpoint(index, h)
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

// Snapshot copies the state database (VACUUM INTO). It refuses after a fatal error: a snapshot would tell raft that
// the entry that stopped the state machine is applied.
func (a *adapter) Snapshot() (raft.FSMSnapshot, error) {
	if err := a.haltErr(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHalted, err)
	}
	f, err := os.CreateTemp(a.tmpDir, "snapshot-*.db")
	if err != nil {
		return nil, err
	}
	path := f.Name()
	f.Close()
	os.Remove(path) // VACUUM INTO needs a file that does not exist
	if _, err := a.db.Exec(`VACUUM INTO ?`, path); err != nil {
		os.Remove(path)
		return nil, err
	}
	return &snapshot{path: path}, nil
}

// Restore replaces the state with the snapshot. The snapshot file is opened as a state database (which checks the
// kind and migrates an older schema; a newer schema is refused), then all tables are copied into the live database
// in one transaction. The live *sql.DB stays the same for its other users.
func (a *adapter) Restore(rc io.ReadCloser) error {
	defer rc.Close()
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
	if _, err := io.Copy(f, rc); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	ctx := context.Background()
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
	defer tx.Rollback()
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
		sink.Cancel()
		return err
	}
	defer f.Close()
	if _, err := io.Copy(sink, f); err != nil {
		sink.Cancel()
		return err
	}
	return sink.Close()
}

func (s *snapshot) Release() { os.Remove(s.path) }
