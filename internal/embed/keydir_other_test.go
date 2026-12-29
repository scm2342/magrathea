//go:build !unix

package embed

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestKeyDirOnlyUnix (plan 73 DR-15): a key directory only on a Unix system; elsewhere openKeyDir refuses it.
func TestKeyDirOnlyUnix(t *testing.T) {
	if _, err := openKeyDir(filepath.Join(t.TempDir(), "keys"), nil); err == nil || !strings.Contains(err.Error(), "Unix") {
		t.Errorf("a key directory on %v", err)
	}
}
