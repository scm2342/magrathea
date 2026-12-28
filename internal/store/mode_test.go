//go:build unix

package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestS599DatabaseMode (S-599): only the user of the server process reads the databases: the Nebula of a server node has
// the same group. Also the files next to the database, and a database of an older release.
func TestS599DatabaseMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	check := func(when string) {
		t.Helper()
		for _, s := range []string{"", "-wal", "-shm"} {
			i, err := os.Stat(path + s)
			if err != nil {
				t.Fatal(err)
			}
			if i.Mode().Perm() != 0o600 {
				t.Errorf("%s: %s has the mode %o, want 600", when, filepath.Base(path)+s, i.Mode().Perm())
			}
		}
	}
	db, err := Open(context.Background(), path, KindState)
	if err != nil {
		t.Fatal(err)
	}
	check("a new database")
	// An older release stopped without a clean close: the files stay.
	for _, s := range []string{"", "-wal", "-shm"} {
		if err := os.Chmod(path+s, 0o640); err != nil { //nolint:gosec // the mode of an older release
			t.Fatal(err)
		}
	}
	db2, err := Open(context.Background(), path, KindState)
	if err != nil {
		t.Fatal(err)
	}
	check("a database of an older release")
	db2.Close()
	db.Close()
}
