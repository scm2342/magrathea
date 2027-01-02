// Package store opens the SQLite databases of a node and migrates their schema (plans/07, plans/15).
//
// A node has two files:
//   - the state database: the replicated state machine. Only FSM.Apply writes to it. All nodes have the same
//     content at the same Raft index.
//   - the local database: node-local data (issue log and audit log before replication, local queue).
//
// Migrations are Go code. The binary contains all of them. The schema version is PRAGMA user_version (the
// number of applied migrations). PRAGMA application_id identifies the kind of file, so that a node cannot open
// the local file as the state file. A file with a schema version that the binary does not know is refused.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite" // driver "sqlite", no cgo (spike cross-sqlite)
)

// Kind is the kind of a database file.
type Kind int

// Kinds of database files.
const (
	KindState Kind = iota + 1 // replicated state machine
	KindLocal                 // node-local data
)

// Application IDs ("MGST" and "MGLO") in PRAGMA application_id.
const (
	appIDState int32 = 0x4d475354
	appIDLocal int32 = 0x4d474c4f
)

// Errors of Open and Migrate.
var (
	ErrWrongFile = errors.New("store: the file is not a Magrathea database of this kind")
	ErrTooNew    = errors.New("store: the schema version is newer than this binary")
)

func (k Kind) String() string {
	switch k {
	case KindState:
		return "state"
	case KindLocal:
		return "local"
	}
	return fmt.Sprintf("Kind(%d)", int(k))
}

func (k Kind) appID() int32 {
	if k == KindState {
		return appIDState
	}
	return appIDLocal
}

func (k Kind) migrations() []Migration {
	if k == KindState {
		return stateMigrations
	}
	return localMigrations
}

// SchemaVersion returns the schema version that this binary makes for the kind.
func (k Kind) SchemaVersion() int { return len(k.migrations()) }

// Open opens (or makes) the database file at path and migrates it to the schema version of this binary.
//
// Connection settings: foreign keys on, WAL journal, synchronous NORMAL, busy timeout 5 s, write transactions
// start with BEGIN IMMEDIATE. NORMAL can lose the last transactions at a power loss, but not corrupt the file.
// For the state file this is safe: the applied Raft index is in the same transaction as the data, so the node
// applies the lost entries again from the Raft log.
func Open(ctx context.Context, path string, kind Kind) (*sql.DB, error) {
	if kind != KindState && kind != KindLocal {
		return nil, fmt.Errorf("store: unknown kind %d", int(kind))
	}
	q := url.Values{}
	for _, p := range []string{"foreign_keys(1)", "journal_mode(WAL)", "synchronous(NORMAL)", "busy_timeout(5000)"} {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	if err := ownerOnly(path); err != nil {
		return nil, fmt.Errorf("store: %s database %s: %w", kind, path, err)
	}
	db, err := sql.Open("sqlite", URI(path, q.Encode()))
	if err != nil {
		return nil, err
	}
	if err := Migrate(ctx, db, kind.appID(), kind.migrations()); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: %s database %s: %w", kind, path, err)
	}
	return db, nil
}

// URI is the name of a database file for sql.Open with the parameters query. SQLite reads the name as a URI: a path with
// %, ? or # is escaped, else the name ends there, and two databases of one directory are the same file.
func URI(path, query string) string {
	return "file:" + strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(filepath.ToSlash(path)) + "?" + query
}

// OpenAt is Open with the schema version at most version (the tests of a node that runs an older release and
// migrates later, at another Raft index).
func OpenAt(ctx context.Context, path string, kind Kind, version int) (*sql.DB, error) {
	if kind != KindState && kind != KindLocal {
		return nil, fmt.Errorf("store: unknown kind %d", int(kind))
	}
	ms := kind.migrations()
	if version < 1 || version > len(ms) {
		return nil, fmt.Errorf("store: schema version %d (1 to %d)", version, len(ms))
	}
	if err := ownerOnly(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", URI(path, "_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_txlock=immediate"))
	if err != nil {
		return nil, err
	}
	if err := Migrate(ctx, db, kind.appID(), ms[:version]); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// ownerOnly makes the database and the files next to it readable only for their user (S-599): the Nebula of a server
// node has the group of the server process. SQLite gives new files the mode of the database.
func ownerOnly(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	for _, s := range []string{"", "-wal", "-shm"} {
		if err := os.Chmod(path+s, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Migration changes the schema from version Version-1 to Version. Up runs in one transaction with the change of
// the version. Up must be deterministic: it must not read the clock or make random values. Never change a
// migration after a release; add a new one.
type Migration struct {
	Version int
	Name    string
	Up      func(ctx context.Context, tx *sql.Tx) error
}

// Migrate applies the missing migrations, each in its own transaction. A new (empty) file gets appID. A file with
// another application ID, or with a version above len(ms), is refused without a change.
func Migrate(ctx context.Context, db *sql.DB, appID int32, ms []Migration) error {
	for i, m := range ms {
		if m.Version != i+1 {
			return fmt.Errorf("store: migration %d (%s) has version %d", i+1, m.Name, m.Version)
		}
	}
	for {
		done, err := migrateOne(ctx, db, appID, ms)
		if err != nil || done {
			return err
		}
	}
}

// migrateOne applies the next migration. It reads the version in the same transaction, so that two processes
// cannot apply the same migration.
func migrateOne(ctx context.Context, db *sql.DB, appID int32, ms []Migration) (done bool, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() {
		if err != nil || done {
			_ = tx.Rollback()
		}
	}()
	var gotID int32
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&gotID); err != nil {
		return false, err
	}
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return false, err
	}
	switch {
	case gotID == 0 && version == 0:
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema").Scan(&n); err != nil {
			return false, err
		}
		if n != 0 {
			return false, fmt.Errorf("%w: application_id 0 with %d schema objects", ErrWrongFile, n)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", appID)); err != nil {
			return false, err
		}
	case gotID != appID:
		return false, fmt.Errorf("%w: application_id %#x, want %#x", ErrWrongFile, gotID, appID)
	}
	if version > len(ms) {
		return false, fmt.Errorf("%w: file has version %d, binary knows %d", ErrTooNew, version, len(ms))
	}
	if version == len(ms) {
		return true, nil
	}
	m := ms[version]
	if err := m.Up(ctx, tx); err != nil {
		return false, fmt.Errorf("store: migration %d (%s): %w", m.Version, m.Name, err)
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", m.Version)); err != nil {
		return false, err
	}
	return false, tx.Commit()
}

// execAll runs SQL statements in order. It is the body of most migrations.
func execAll(stmts ...string) func(context.Context, *sql.Tx) error {
	return func(ctx context.Context, tx *sql.Tx) error {
		for _, s := range stmts {
			if _, err := tx.ExecContext(ctx, s); err != nil {
				return fmt.Errorf("%w\n%s", err, s)
			}
		}
		return nil
	}
}
