package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden schema files in testdata/")

func open(t *testing.T, kind Kind) (*sql.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), kind.String()+".db")
	db, err := Open(context.Background(), path, kind)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, path
}

func pragma[T any](t *testing.T, db *sql.DB, name string) T {
	t.Helper()
	var v T
	if err := db.QueryRow("PRAGMA " + name).Scan(&v); err != nil {
		t.Fatalf("PRAGMA %s: %v", name, err)
	}
	return v
}

// schema returns the SQL of all schema objects, sorted by name.
func schema(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT type, name, sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var typ, name, text string
		if err := rows.Scan(&typ, &name, &text); err != nil {
			t.Fatal(err)
		}
		b.WriteString("-- " + typ + " " + name + "\n" + text + ";\n\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestOpenNew(t *testing.T) {
	for _, kind := range []Kind{KindState, KindLocal} {
		t.Run(kind.String(), func(t *testing.T) {
			db, _ := open(t, kind)
			if got := pragma[int](t, db, "user_version"); got != kind.SchemaVersion() || got < 1 {
				t.Errorf("user_version = %d, want %d", got, kind.SchemaVersion())
			}
			if got := pragma[int32](t, db, "application_id"); got != kind.appID() {
				t.Errorf("application_id = %#x, want %#x", got, kind.appID())
			}
			if got := pragma[int](t, db, "foreign_keys"); got != 1 {
				t.Errorf("foreign_keys = %d", got)
			}
			if got := pragma[string](t, db, "journal_mode"); got != "wal" {
				t.Errorf("journal_mode = %q", got)
			}
			if got := pragma[string](t, db, "integrity_check"); got != "ok" {
				t.Errorf("integrity_check = %q", got)
			}
		})
	}
}

// TestOpenSpecialPath: a directory name with the special characters of a URI gives each database its own file.
func TestOpenSpecialPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a#b%41c")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []Kind{KindState, KindLocal} {
		path := filepath.Join(dir, kind.String()+".db")
		db, err := Open(context.Background(), path, kind)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
			t.Errorf("the database %s: %v %v", path, fi, err)
		}
	}
}

// TestGoldenSchema makes sure that the schema of released migrations does not change by accident. After an
// intended change (a new migration), run: go test ./internal/store -run TestGoldenSchema -update
func TestGoldenSchema(t *testing.T) {
	for _, kind := range []Kind{KindState, KindLocal} {
		t.Run(kind.String(), func(t *testing.T) {
			db, _ := open(t, kind)
			got := schema(t, db)
			file := filepath.Join("testdata", kind.String()+"_schema.sql")
			if *update {
				if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("schema differs from %s (run with -update after an intended change):\n%s", file, got)
			}
		})
	}
}

// TestDeterministicSchema checks the rules of plans/07 and plans/15 on the state schema.
func TestDeterministicSchema(t *testing.T) {
	db, _ := open(t, KindState)
	s := strings.ToLower(schema(t, db))
	for _, bad := range []string{"current_time", "current_date", "random(", "randomblob(", "'now'", "autoincrement"} {
		if strings.Contains(s, bad) {
			t.Errorf("state schema contains %q", bad)
		}
	}
	rows, err := db.Query(`SELECT name, strict FROM pragma_table_list WHERE schema = 'main' AND type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var name string
		var strict int
		if err := rows.Scan(&name, &strict); err != nil {
			t.Fatal(err)
		}
		n++
		if strict != 1 {
			t.Errorf("table %s is not STRICT", name)
		}
	}
	if n < 20 {
		t.Errorf("only %d tables", n)
	}
}

func TestReopen(t *testing.T) {
	db, path := open(t, KindState)
	before := schema(t, db)
	if _, err := db.Exec(`UPDATE fsm_state SET applied_index = 7`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db2, err := Open(context.Background(), path, KindState)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if after := schema(t, db2); after != before {
		t.Error("schema changed at reopen")
	}
	if got := pragma[int](t, db2, "user_version"); got != KindState.SchemaVersion() {
		t.Errorf("user_version = %d", got)
	}
	var idx int
	if err := db2.QueryRow(`SELECT applied_index FROM fsm_state`).Scan(&idx); err != nil || idx != 7 {
		t.Errorf("applied_index = %d, %v", idx, err)
	}
}

func TestWrongFile(t *testing.T) {
	ctx := context.Background()
	_, localPath := open(t, KindLocal)
	if _, err := Open(ctx, localPath, KindState); !errors.Is(err, ErrWrongFile) {
		t.Errorf("local file as state: %v", err)
	}
	// A SQLite file of another program.
	other := filepath.Join(t.TempDir(), "other.db")
	db, err := sql.Open("sqlite", other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE t (x)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Open(ctx, other, KindState); !errors.Is(err, ErrWrongFile) {
		t.Errorf("foreign file: %v", err)
	}
}

func TestTooNew(t *testing.T) {
	db, path := open(t, KindState)
	if _, err := db.Exec("PRAGMA user_version = 999"); err != nil {
		t.Fatal(err)
	}
	before := schema(t, db)
	db.Close()
	if _, err := Open(context.Background(), path, KindState); !errors.Is(err, ErrTooNew) {
		t.Fatalf("err = %v, want ErrTooNew", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if pragma[int](t, db, "user_version") != 999 || schema(t, db) != before {
		t.Error("refused file was changed")
	}
}

func TestFailedMigrationRollsBack(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "m.db")+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const id = 0x01020304
	ms := []Migration{
		{Version: 1, Name: "one", Up: execAll(`CREATE TABLE a (x INTEGER) STRICT`)},
		{Version: 2, Name: "two", Up: execAll(`CREATE TABLE b (x INTEGER) STRICT`, `INSERT INTO nothing VALUES (1)`)},
	}
	if err := Migrate(ctx, db, id, ms); err == nil {
		t.Fatal("migration 2 did not fail")
	}
	if v := pragma[int](t, db, "user_version"); v != 1 {
		t.Errorf("user_version = %d, want 1", v)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE name = 'b'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("table b of the failed migration exists (%d, %v)", n, err)
	}
	ms[1].Up = execAll(`CREATE TABLE b (x INTEGER) STRICT`)
	if err := Migrate(ctx, db, id, ms); err != nil {
		t.Fatal(err)
	}
	if v := pragma[int](t, db, "user_version"); v != 2 {
		t.Errorf("user_version = %d, want 2", v)
	}
}

func TestMigrationNumbering(t *testing.T) {
	for _, kind := range []Kind{KindState, KindLocal} {
		for i, m := range kind.migrations() {
			if m.Version != i+1 || m.Name == "" || m.Up == nil {
				t.Errorf("%s migration %d: version %d, name %q", kind, i+1, m.Version, m.Name)
			}
		}
	}
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	bad := []Migration{{Version: 2, Name: "gap", Up: execAll()}}
	if err := Migrate(context.Background(), db, 1, bad); err == nil {
		t.Error("migration with a gap accepted")
	}
}

// TestMigrationOfReleasedState: a state of release 0.1 (migration 1, with a network) migrates to the current
// schema; the network keeps its data and gets min_change_set_version 1 (plans/19).
func TestMigrationOfReleasedState(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db, KindState.appID(), stateMigrations[:1]); err != nil {
		t.Fatal(err)
	}
	// The insert of release 0.1 (positional, 7 columns).
	if _, err := db.Exec(`INSERT INTO networks VALUES ('net_1', 'home', '10.87.0.0/16', 'fd00::/64', 'home.internal', 2, 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = Open(ctx, path, KindState)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var name string
	var v int
	if err := db.QueryRow(`SELECT name, min_change_set_version FROM networks`).Scan(&name, &v); err != nil || name != "home" || v != 1 {
		t.Errorf("network after the migration: %q %d %v", name, v, err)
	}
	if got := pragma[int](t, db, "user_version"); got != KindState.SchemaVersion() {
		t.Errorf("user_version %d, want %d", got, KindState.SchemaVersion())
	}
}

// TestMigrationDeviceKeys (migration 12): the change of the CHECK of devices.signing_pubkey keeps the rows of the
// devices and of the tables that refer to them.
func TestMigrationDeviceKeys(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate&_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db, KindState.appID(), stateMigrations[:11]); err != nil {
		t.Fatal(err)
	}
	k := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	for _, q := range []string{
		`INSERT INTO networks (id, name, cidr4, cidr6, dns_zone, cert_version, created_ms) VALUES ('net_1', 'home', '10.87.0.0/16', 'fd00::/64', 'home.internal', 2, 1)`,
		`INSERT INTO users (id, network_id, login, display_name, email, kind, state, created_ms) VALUES ('usr_1', 'net_1', 'alice', 'Alice', NULL, 'local', 'active', 1)`,
		`INSERT INTO groups (id, network_id, name, description, created_ms) VALUES ('grp_1', 'net_1', 'staff', '', 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := db.Exec(insDevice, "dev_1", "laptop", "usr_1", nil, "active", k(10), k(11), 16); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO device_groups VALUES ('dev_1', 'grp_1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(insDevice, "dev_2", "phone", "usr_1", nil, "active", k(20), bytes.Repeat([]byte{4}, 65), 17); err == nil {
		t.Fatal("schema 11 accepted a key of 65 bytes")
	}
	db.Close()
	db, err = Open(ctx, path, KindState)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM devices d JOIN device_groups g ON g.device_id = d.id`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("devices with groups after the migration: %d %v", n, err)
	}
	if _, err := db.Exec(insDevice, "dev_2", "phone", "usr_1", nil, "active", k(20), bytes.Repeat([]byte{4}, 65), 17); err != nil {
		t.Fatalf("schema 12: %v", err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM pragma_integrity_check WHERE integrity_check <> 'ok'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("integrity check: %d %v", n, err)
	}
}
