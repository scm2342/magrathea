package syscmd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestPath (F29 of plan 30): a helper comes from an absolute path of the environment (the unit) or a fixed system
// directory, never from PATH.
func TestPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the programs of Unix (an executable bit): the system programs of Windows are plan 52 steps d to f")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "nft")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	dirs = []string{t.TempDir()} // no system directory with nft
	t.Setenv("MAGRATHEA_NFT", "")
	if p, err := Path("nft"); err == nil {
		t.Fatalf("found in PATH: %s", p)
	}
	t.Setenv("MAGRATHEA_NFT", "nft") // not absolute
	if _, err := Path("nft"); err == nil {
		t.Fatal("a relative path of the environment")
	}
	t.Setenv("MAGRATHEA_NFT", fake)
	if p, err := Path("nft"); err != nil || p != fake {
		t.Fatalf("environment: %q %v", p, err)
	}
	t.Setenv("MAGRATHEA_NFT", "")
	dirs = []string{dir}
	if p, err := Path("nft"); err != nil || p != fake {
		t.Fatalf("system directory: %q %v", p, err)
	}
	if _, err := Path("../nft"); err == nil {
		t.Fatal("a name with a path")
	}
}
