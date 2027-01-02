package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lastRelease is the last tagged release and the number of its migrations. Its golden schemas are
// testdata/<kind>_schema_<release>.sql (git show <tag>:internal/store/testdata/<kind>_schema.sql). Change it with each
// release (release/README.md: the rotation of the upgrade test).
var lastRelease = struct {
	tag          string
	state, local int
}{"v0.60.0", 98, 5}

func (k Kind) released() int {
	if k == KindState {
		return lastRelease.state
	}
	return lastRelease.local
}

// rawDB opens a database without migrations.
func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func golden(t *testing.T, kind Kind) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", fmt.Sprintf("%s_schema_%s.sql", kind, lastRelease.tag)))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestReleasedMigrationsFrozen (S-403, SR-2026-12-18): the migrations of the last release give its schema. A change
// of a released migration never reaches a network that updates: it must be a new migration.
func TestReleasedMigrationsFrozen(t *testing.T) {
	for _, kind := range []Kind{KindState, KindLocal} {
		t.Run(kind.String(), func(t *testing.T) {
			db := rawDB(t, filepath.Join(t.TempDir(), "x.db"))
			if err := Migrate(context.Background(), db, kind.appID(), kind.migrations()[:kind.released()]); err != nil {
				t.Fatal(err)
			}
			if got, want := schema(t, db), golden(t, kind); got != want {
				t.Errorf("the migrations 1 to %d differ from the schema of %s: a released migration changed; add a new "+
					"migration instead", kind.released(), lastRelease.tag)
			}
		})
	}
}

// TestUpgradeFromLastRelease (S-403): a file with the schema of the last release gets the schema of a new file.
func TestUpgradeFromLastRelease(t *testing.T) {
	for _, kind := range []Kind{KindState, KindLocal} {
		t.Run(kind.String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "old.db")
			db := rawDB(t, path)
			// The golden file is in the order of the names: the tables first, then their indexes and triggers.
			var tables, others []string
			for _, stmt := range strings.Split(golden(t, kind), ";\n\n") {
				switch {
				case strings.TrimSpace(stmt) == "", strings.HasPrefix(stmt, "-- table sqlite_"): // SQLite makes its own tables
				case strings.HasPrefix(stmt, "-- table "):
					tables = append(tables, stmt)
				default:
					others = append(others, stmt)
				}
			}
			for _, stmt := range append(tables, others...) {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatalf("%v\n%s", err, stmt)
				}
			}
			for _, p := range []string{fmt.Sprintf("application_id = %d", kind.appID()),
				fmt.Sprintf("user_version = %d", kind.released())} {
				if _, err := db.Exec("PRAGMA " + p); err != nil {
					t.Fatal(err)
				}
			}
			db.Close()
			up, err := Open(context.Background(), path, kind)
			if err != nil {
				t.Fatal(err)
			}
			defer up.Close()
			fresh, _ := open(t, kind)
			if got, want := schema(t, up), schema(t, fresh); got != want {
				t.Errorf("the schema after the upgrade from %s differs from a new file", lastRelease.tag)
			}
		})
	}
}
