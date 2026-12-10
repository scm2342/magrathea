//go:build !unix

package hooks

import (
	"path/filepath"
	"testing"
)

func mkfifo(t *testing.T, dir string) string { return filepath.Join(dir, "none.json") }
