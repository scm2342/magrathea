package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestOverlayInPrivateDirectory (F07 of the security review of 0.11.0): the overlay copy of the state is not a file
// in the shared temporary directory (a name that another user can take first), but in a new directory of mode 0700.
func TestOverlayInPrivateDirectory(t *testing.T) {
	e := newEnv(t, time.Second)
	db, path, err := e.srv.buildOverlay(context.Background(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	dir := filepath.Dir(path)
	if dir == filepath.Clean(os.TempDir()) {
		t.Fatalf("the overlay %s is directly in the shared temporary directory", path)
	}
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("directory %s: %v %v", dir, fi, err)
	}
	e.srv.over.db, e.srv.over.path = db, path
	e.srv.dropOverlay()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the directory stays: %v", err)
	}
}
