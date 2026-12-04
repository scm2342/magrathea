package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestJoinAgentOnly (S-97, SR-2026-12-04): with -agent-only (the wrapper magrathea-join of the OpenRC service, which
// runs as root), the join goes only through the agent socket. When no agent answers in the mode "not joined", the
// join fails and writes nothing: before, root joined directly and wrote the keys into the directory of the agent.
func TestJoinAgentOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	join := filepath.Join(t.TempDir(), "x.mgjoin")
	if err := os.WriteFile(join, []byte("MGJ1:AAAA"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := run([]string{"join", "-dir", dir, "-agent-socket", filepath.Join(t.TempDir(), "none.sock"), "-agent-only",
		"-yes", join}, &out, &errb)
	if code == 0 || !strings.Contains(errb.String(), "no agent answers in the mode \"not joined\"") {
		t.Fatalf("exit %d: %s%s", code, out.String(), errb.String())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the join wrote %s: %v", dir, err)
	}
}
