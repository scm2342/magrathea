package raftnode

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/store"
	"google.golang.org/protobuf/proto"
)

var fingerprint = bytes.Repeat([]byte{1}, 32)

// testWriter sends the raft log to the test log.
type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Helper()
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

// node is a node with its own state database, in dir.
type node struct {
	*Node
	db  *sql.DB
	dir string
}

// fast are short timeouts for the tests. 200 ms, not 50 ms: under the load of check (the packages at once, next to the
// VM tests) a starved node missed heartbeats of 50 ms, and the elections did not settle for a minute.
func fast(c *raft.Config) {
	c.HeartbeatTimeout = testRaftTimeout
	c.ElectionTimeout = testRaftTimeout
	c.LeaderLeaseTimeout = testRaftTimeout
	c.CommitTimeout = 5 * time.Millisecond
}

const testRaftTimeout = 200 * time.Millisecond

// testCheckpointEvery and testOnCheckpoint are the checkpoint settings of start (0, nil: the defaults).
var (
	testCheckpointEvery uint64
	testOnCheckpoint    func(uint64, [32]byte)
)

func start(t *testing.T, dir string, bootstrap bool, tune func(*raft.Config)) (*node, error) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	f, err := fsm.New(db, fsm.Config{NetworkFingerprint: fingerprint, CheckpointEvery: testCheckpointEvery})
	if err != nil {
		t.Fatal(err)
	}
	n, err := Open(ctx, Config{NodeID: "nod_test", DataDir: dir, FSM: f, DB: db, Bootstrap: bootstrap,
		LogOutput: testWriter{t}, OnCheckpoint: testOnCheckpoint, Tune: func(c *raft.Config) {
			fast(c)
			if tune != nil {
				tune(c)
			}
		}})
	if err != nil {
		db.Close()
		return nil, err
	}
	// Under heavy I/O (all checks in parallel), the fsync of the own vote can take longer than the short election
	// timeout of fast(); raft then picks the timer or the vote at random and starts a new election. Each election
	// still wins with a probability of about 1/2, so wait long enough for some of them.
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := n.WaitLeader(wctx); err != nil {
		t.Fatalf("leader: %v", err)
	}
	return &node{Node: n, db: db, dir: dir}, nil
}

func mustStart(t *testing.T, dir string, bootstrap bool, tune func(*raft.Config)) *node {
	t.Helper()
	n, err := start(t, dir, bootstrap, tune)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (n *node) stop(t *testing.T) {
	t.Helper()
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.db.Close(); err != nil {
		t.Fatal(err)
	}
}

// junk returns an entry that the state machine rejects deterministically (malformed envelope). It is enough to
// see that each entry is applied exactly once: each makes one row in command_rejections.
func junk(i int) []byte { return []byte(fmt.Sprintf("\xff junk %d", i)) }

func unknownCommand() []byte {
	b, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType(99)})
	return b
}

func (n *node) apply(t *testing.T, entry []byte) fsm.Result {
	t.Helper()
	res, err := n.Apply(context.Background(), entry)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return res
}

func rejections(t *testing.T, db *sql.DB) int {
	t.Helper()
	var c int
	if err := db.QueryRow(`SELECT count(*) FROM command_rejections`).Scan(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

func applied(t *testing.T, db *sql.DB) uint64 {
	t.Helper()
	var i uint64
	if err := db.QueryRow(`SELECT applied_index FROM fsm_state`).Scan(&i); err != nil {
		t.Fatal(err)
	}
	return i
}

func TestSingleVoter(t *testing.T) {
	n := mustStart(t, t.TempDir(), true, nil)
	defer n.stop(t)
	var last uint64
	for i := range 3 {
		res := n.apply(t, junk(i))
		if !res.Rejected() || res.Index <= last {
			t.Fatalf("result %+v after index %d", res, last)
		}
		last = res.Index
	}
	if got := applied(t, n.db); got != last {
		t.Errorf("applied index %d, want %d", got, last)
	}
	if rejections(t, n.db) != 3 {
		t.Errorf("rejections %d", rejections(t, n.db))
	}
}

func TestChanged(t *testing.T) {
	n := mustStart(t, t.TempDir(), true, nil)
	defer n.stop(t)
	ch := n.Changed()
	select {
	case <-ch:
		t.Fatal("changed before an entry")
	default:
	}
	n.apply(t, junk(0))
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("not woken after an entry")
	}
	if n.Changed() == ch {
		t.Error("the channel was not replaced")
	}
}

func TestNoStateWithoutBootstrap(t *testing.T) {
	if _, err := start(t, t.TempDir(), false, nil); !errors.Is(err, ErrNoState) {
		t.Fatalf("err = %v", err)
	}
}

// TestRestart: the node keeps its state and its log, does not bootstrap again, and applies no entry twice.
func TestRestart(t *testing.T) {
	dir := t.TempDir()
	n := mustStart(t, dir, true, nil)
	for i := range 3 {
		n.apply(t, junk(i))
	}
	n.stop(t)
	n = mustStart(t, dir, true, nil) // Bootstrap is ignored when state exists
	defer n.stop(t)
	n.apply(t, junk(3))
	if rejections(t, n.db) != 4 {
		t.Errorf("rejections %d, want 4", rejections(t, n.db))
	}
}

// TestDatabaseBehindSnapshot: the state database lost its newest transactions (here: all of them), and the log
// before the snapshot is compacted. The node restores the snapshot, then raft applies the entries after it.
func TestDatabaseBehindSnapshot(t *testing.T) {
	dir := t.TempDir()
	compact := func(c *raft.Config) { c.TrailingLogs = 0 }
	n := mustStart(t, dir, true, compact)
	for i := range 5 {
		n.apply(t, junk(i))
	}
	if err := n.Snapshot(); err != nil {
		t.Fatal(err)
	}
	for i := 5; i < 8; i++ {
		n.apply(t, junk(i))
	}
	want := dumpState(t, n.db)
	n.stop(t)

	for _, s := range []string{"", "-wal", "-shm"} {
		os.Remove(filepath.Join(dir, "state.db"+s))
	}
	n = mustStart(t, dir, false, compact)
	defer n.stop(t)
	waitApplied(t, n, 8)
	if got := dumpState(t, n.db); got != want {
		t.Errorf("state after restore differs:\n%s\n---\n%s", got, want)
	}
}

// waitApplied waits until the state machine applied n rejections (raft applies the log after the start).
func waitApplied(t *testing.T, n *node, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for rejections(t, n.db) < want {
		if time.Now().After(deadline) {
			t.Fatalf("rejections %d, want %d", rejections(t, n.db), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func dumpState(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT raft_index, reason FROM command_rejections ORDER BY raft_index`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var i int
		var r string
		if err := rows.Scan(&i, &r); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%d %s\n", i, r)
	}
	fmt.Fprintf(&b, "applied %d\n", applied(t, db))
	return b.String()
}

// TestHaltOnUnknownCommand: the node stops at an entry that it does not know. It applies no later entry, takes no
// snapshot, and applies the entry again after a restart (here it stops again, as the binary is the same).
// enableUnknownCommand writes a node that reported the feature of unknownCommand into the state: the feature gate
// of the FSM (plans/23) then enables it, and a node that does not know it stops.
func enableUnknownCommand(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO networks (id, name, cidr4, cidr6, dns_zone, cert_version, created_ms) VALUES ('net_t', 't', '', '', '', 2, 0)`,
		`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state, created_ms, credential_share_pubkey, strict_outbound, relay) VALUES ('nod_t', 'net_t', 'n1', 'voter', '', '', zeroblob(32), zeroblob(32), 1, 'active', 0, NULL, 0, 0)`,
		`INSERT INTO node_versions (node_id, binary_version, features, reported_index) VALUES ('nod_t', '0.9.0', 'cmd/99/1', 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHaltOnUnknownCommand(t *testing.T) {
	dir := t.TempDir()
	n := mustStart(t, dir, true, nil)
	enableUnknownCommand(t, n.db)
	n.apply(t, junk(0))
	before := applied(t, n.db)
	_, err := n.Apply(context.Background(), unknownCommand())
	if !errors.Is(err, fsm.ErrUnknownCommand) {
		t.Fatalf("err = %v", err)
	}
	select {
	case <-n.Fatal():
	default:
		t.Fatal("Fatal not closed")
	}
	if !errors.Is(n.Err(), fsm.ErrUnknownCommand) {
		t.Errorf("Err = %v", n.Err())
	}
	if _, err := n.Apply(context.Background(), junk(1)); !errors.Is(err, ErrHalted) {
		t.Errorf("Apply after halt: %v", err)
	}
	if err := n.Snapshot(); err == nil {
		t.Error("snapshot after halt")
	}
	if applied(t, n.db) != before {
		t.Error("applied index moved")
	}
	n.stop(t)

	// Restart: raft applies the entry again, and the node stops again at the same index.
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	f, _ := fsm.New(db, fsm.Config{NetworkFingerprint: fingerprint})
	n2, err := Open(ctx, Config{NodeID: "nod_test", DataDir: dir, FSM: f, DB: db, LogOutput: testWriter{t}, Tune: fast})
	if err != nil {
		t.Fatal(err)
	}
	defer n2.Close()
	select {
	case <-n2.Fatal():
	case <-time.After(5 * time.Second):
		t.Fatal("the node did not stop at the unknown entry after the restart")
	}
	if applied(t, db) != before {
		t.Errorf("applied index %d, want %d", applied(t, db), before)
	}
}

// TestRestoreRefusesOtherFiles: a snapshot that is not a state database is refused.
func TestRestoreRefusesOtherFiles(t *testing.T) {
	n := mustStart(t, t.TempDir(), true, nil)
	defer n.stop(t)
	local := filepath.Join(t.TempDir(), "local.db")
	ldb, err := store.Open(context.Background(), local, store.KindLocal)
	if err != nil {
		t.Fatal(err)
	}
	ldb.Close()
	f, err := os.Open(local)
	if err != nil {
		t.Fatal(err)
	}
	// A plain database file (the snapshot of a release before 0.13): refused, also as the own snapshot.
	if err := n.adapter.Restore(f); !errors.Is(err, ErrSnapshotRefused) {
		t.Errorf("err = %v", err)
	}
	f, _ = os.Open(local)
	if err := n.adapter.restore(f, false); !errors.Is(err, ErrSnapshotRefused) {
		t.Errorf("own: err = %v", err)
	}
	if err := n.adapter.Restore(ioNopCloser{strings.NewReader("not sqlite, and long enough")}); err == nil {
		t.Error("garbage restored")
	}
}

type ioNopCloser struct{ *strings.Reader }

func (ioNopCloser) Close() error { return nil }

// TestRestoreOverState: a snapshot replaces a state that has rows with references (a follower that is far
// behind, or the start after a recovery, plans/08 G8). Found by TestRecoverCluster: the deferred foreign key
// counter of SQLite failed the commit, although the result had no dangling reference.
func TestRestoreOverState(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`INSERT INTO networks (id, name, cidr4, cidr6, dns_zone, cert_version, created_ms) VALUES ('net_t', 't', '', '', '', 2, 0)`,
		`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state, created_ms, credential_share_pubkey, strict_outbound, relay) VALUES ('nod_t', 'net_t', 'n1', 'voter', '', '', zeroblob(32), zeroblob(32), 1, 'active', 0, NULL, 0, 0)`,
		`INSERT INTO users (id, network_id, login, display_name, kind, state, created_ms) VALUES ('usr_t', 'net_t', 'a', 'A', 'local', 'active', 0)`,
		`INSERT INTO devices (id, network_id, name, owner_user_id, owner_profile_id, state, nebula_pubkey, signing_pubkey, signing_key_id, key_epoch, host_number, ip4, ip6, created_ms, suspended_with_owner) VALUES ('dev_t', 'net_t', 'd', 'usr_t', NULL, 'active', randomblob(32), randomblob(32), randomblob(16), 0, 16, '10.0.0.16', 'fd00::10', 0, 0)`,
		`INSERT INTO ip_allocations VALUES ('net_t', 16, 'dev_t', NULL, NULL)`,
		`INSERT INTO ip_allocations VALUES ('net_t', 1, NULL, 'nod_t', NULL)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	snap := filepath.Join(dir, "snap.db")
	if _, err := db.Exec(`VACUUM INTO ?`, snap); err != nil {
		t.Fatal(err)
	}
	want := dumpState(t, db)
	if err := copyTables(ctx, db, snap); err != nil {
		t.Fatalf("restore over the state: %v", err)
	}
	if got := dumpState(t, db); got != want {
		t.Errorf("state after the restore differs")
	}
}

// TestBusyDatabaseDoesNotHalt (F01 of the security review of 0.11.0): another transaction holds the write lock of
// the state database longer than the busy timeout (5 s; for example many previews of change sets). The state
// machine waits and applies the entry; it does not halt the node.
func TestBusyDatabaseDoesNotHalt(t *testing.T) {
	n := mustStart(t, t.TempDir(), true, nil)
	defer n.stop(t)
	n.apply(t, junk(0))
	tx, err := n.db.BeginTx(context.Background(), nil) // BEGIN IMMEDIATE: the write lock
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE fsm_state SET applied_index = applied_index`); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(7 * time.Second)
		_ = tx.Rollback()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := n.Apply(ctx, junk(1))
	if err != nil {
		t.Fatalf("Apply with a busy database: %v", err)
	}
	if !res.Rejected() {
		t.Fatalf("result %+v", res)
	}
	n.apply(t, junk(2)) // the node goes on
}

// TestCheckpoints (ADR-0042): the node copies the state at each checkpoint, writes its state hash, keeps the last
// two copies and calls OnCheckpoint.
func TestCheckpoints(t *testing.T) {
	var mu sync.Mutex
	var seen []uint64
	testCheckpointEvery = 4
	testOnCheckpoint = func(i uint64, h [32]byte) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, i)
	}
	defer func() { testCheckpointEvery, testOnCheckpoint = 0, nil }()
	n := mustStart(t, t.TempDir(), true, nil)
	defer n.stop(t)
	for i := range 14 {
		n.apply(t, junk(i))
	}
	mu.Lock()
	got := append([]uint64{}, seen...)
	mu.Unlock()
	if len(got) < 3 {
		t.Fatalf("checkpoints at %v", got)
	}
	for _, i := range got {
		if i%4 > 2 { // the first entry of the state machine at or after a multiple of 4 (config entries take indexes)
			t.Errorf("checkpoint at %d", i)
		}
	}
	files, _ := filepath.Glob(filepath.Join(n.dir, "raft", "checkpoints", "checkpoint-*.db"))
	if len(files) != 2 {
		t.Fatalf("checkpoint copies %v", files)
	}
	last := files[len(files)-1]
	cp, err := store.Open(context.Background(), last, store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	h, err := fsm.StateHash(context.Background(), cp)
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := os.ReadFile(last + ".hash")
	if strings.TrimSpace(string(stored)) != hex.EncodeToString(h[:]) {
		t.Fatalf("the stored hash %q is not the hash of the copy %x", stored, h)
	}
}

// TestSnapshotChecked (ADR-0042, F16): a node restores the snapshot of another node only with the checkpoint that
// the voters attest; a changed checkpoint is refused, and the state stays as it was.
func TestSnapshotChecked(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	attested := map[uint64][32]byte{}
	testCheckpointEvery = 4
	testOnCheckpoint = func(i uint64, h [32]byte) {
		mu.Lock()
		defer mu.Unlock()
		attested[i] = h
	}
	defer func() { testCheckpointEvery, testOnCheckpoint = 0, nil }()
	a := mustStart(t, t.TempDir(), true, nil)
	defer a.stop(t)
	for i := range 10 {
		a.apply(t, junk(i))
	}
	applied, _, err := a.adapter.fsm.AppliedIndex(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(t.TempDir(), "s.snap")
	if err := a.adapter.writeSnapshot(snapPath, applied); err != nil {
		t.Fatal(err)
	}
	snap, _ := os.ReadFile(snapPath)
	cpIndex := binary.BigEndian.Uint64(snap[len(snapshotMagic):])
	if cpIndex == 0 {
		t.Fatal("no checkpoint in the snapshot")
	}

	b := mustStart(t, t.TempDir(), true, nil)
	defer b.stop(t)
	b.apply(t, junk(100))
	before, _ := fsm.StateHash(ctx, b.db)
	check := func(_ context.Context, _ *sql.DB, index uint64, h [32]byte) error {
		mu.Lock()
		defer mu.Unlock()
		if attested[index] != h {
			return errors.New("the voters attest another state hash")
		}
		return nil
	}

	// No check on the node: refused.
	if err := b.adapter.Restore(io.NopCloser(bytes.NewReader(snap))); !errors.Is(err, ErrSnapshotRefused) {
		t.Fatalf("a snapshot without a check: %v", err)
	}
	b.adapter.checkSnapshot = check

	// A changed checkpoint: one more row in the state of the checkpoint.
	forged := forgeCheckpoint(t, snap)
	if err := b.adapter.Restore(io.NopCloser(bytes.NewReader(forged))); !errors.Is(err, ErrSnapshotRefused) ||
		!strings.Contains(err.Error(), "another state hash") {
		t.Fatalf("a forged checkpoint: %v", err)
	} else {
		t.Logf("refused: %v", err)
	}
	if after, _ := fsm.StateHash(ctx, b.db); after != before {
		t.Fatal("the state changed with a refused snapshot")
	}

	// The real snapshot: the same state as on a.
	if err := b.adapter.Restore(io.NopCloser(bytes.NewReader(snap))); err != nil {
		t.Fatalf("the real snapshot: %v", err)
	}
	ha, _ := fsm.StateHash(ctx, a.db)
	hb, _ := fsm.StateHash(ctx, b.db)
	if ha != hb {
		t.Fatal("the state after the restore is not the state of the sender")
	}
}

// forgeCheckpoint returns the snapshot with a row added to the state of its checkpoint.
func forgeCheckpoint(t *testing.T, snap []byte) []byte {
	t.Helper()
	off := len(snapshotMagic) + 8
	size := binary.BigEndian.Uint64(snap[off:])
	cp := snap[off+8 : off+8+int(size)]
	rest := snap[off+8+int(size):]
	path := filepath.Join(t.TempDir(), "cp.db")
	if err := os.WriteFile(path, cp, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(context.Background(), path, store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO command_rejections VALUES (999999, 1, 1, 'nod_evil', 'forged')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	b, _ := os.ReadFile(path)
	out := append([]byte{}, snap[:off]...)
	out = binary.BigEndian.AppendUint64(out, uint64(len(b)))
	out = append(out, b...)
	return append(out, rest...)
}

// TestBackupSnapshot (ADR-0046): the backup has the newest checkpoint, its state hash, and the entries after it.
func TestBackupSnapshot(t *testing.T) {
	testCheckpointEvery = 4
	defer func() { testCheckpointEvery = 0 }()
	n := mustStart(t, t.TempDir(), true, nil)
	defer n.stop(t)
	if _, _, _, _, err := n.BackupSnapshot(); err == nil {
		t.Fatal("a backup without a checkpoint")
	}
	for i := 0; i < 10; i++ {
		n.apply(t, junk(i))
	}
	cp, h, last, snap, err := n.BackupSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if cp == 0 || cp > last || last != applied(t, n.db) || !bytes.HasPrefix(snap, snapshotMagic) {
		t.Fatalf("checkpoint %d, last %d (applied %d), %d bytes", cp, last, applied(t, n.db), len(snap))
	}
	b, _ := os.ReadFile(filepath.Join(n.dir, "raft", "checkpoints", fmt.Sprintf("checkpoint-%020d.db.hash", cp)))
	if hex.EncodeToString(h[:]) != strings.TrimSpace(string(b)) {
		t.Errorf("state hash %x, file %s", h, b)
	}
}

// TestInstallBackup (ADR-0046): the snapshot of a backup goes into the state and the snapshot store of a new node;
// the node starts with it as the only voter, and new entries follow the restored index.
func TestInstallBackup(t *testing.T) {
	testCheckpointEvery = 4
	defer func() { testCheckpointEvery = 0 }()
	src := mustStart(t, t.TempDir(), true, nil)
	for i := 0; i < 10; i++ {
		src.apply(t, junk(i))
	}
	_, _, last, snap, err := src.BackupSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	want := rejections(t, src.db)
	src.stop(t)

	dir := t.TempDir()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	f, err := fsm.New(db, fsm.Config{NetworkFingerprint: fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallBackup(Config{NodeID: "nod_test", DataDir: dir, FSM: f, DB: db, LogOutput: testWriter{t}}, snap, last); err != nil {
		t.Fatal(err)
	}
	if got := rejections(t, db); got != want || applied(t, db) != last {
		t.Fatalf("installed: %d rejections (want %d), applied %d (want %d)", got, want, applied(t, db), last)
	}
	if err := InstallBackup(Config{NodeID: "nod_test", DataDir: dir, FSM: f, DB: db}, snap, last); err == nil {
		t.Error("installed over an existing state")
	}
	db.Close()
	// The node starts with the restored state as the only voter; a new entry follows the restored index.
	n := mustStart(t, dir, false, nil)
	defer n.stop(t)
	n.apply(t, junk(99))
	if got := applied(t, n.db); got <= last || rejections(t, n.db) != want+1 {
		t.Errorf("after the start: applied %d (restored %d), %d rejections", got, last, rejections(t, n.db))
	}
}

// TestTrailingLogsKeepCheckpointEntries (ADR-0042): a snapshot is the newest checkpoint and the entries after it, so
// Raft must keep these entries after a compaction. A tune with fewer trailing logs (the test TestJoinBySnapshot
// had 0) gets at least two checkpoint distances; else each snapshot after the first compaction fails.
func TestTrailingLogsKeepCheckpointEntries(t *testing.T) {
	testCheckpointEvery = 8
	defer func() { testCheckpointEvery = 0 }()
	n := mustStart(t, t.TempDir(), true, func(c *raft.Config) {
		c.SnapshotThreshold, c.SnapshotInterval, c.TrailingLogs = 1<<30, time.Hour, 0
	})
	defer n.stop(t)
	for round := 0; round < 4; round++ {
		for i := 0; i < 5; i++ {
			n.apply(t, junk(round*10+i))
		}
		if err := n.raft.Snapshot().Error(); err != nil {
			t.Fatalf("snapshot %d: %v", round, err)
		}
	}
}
