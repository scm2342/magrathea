//go:build !magrathea_agent

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/testplatform"
)

// TestWritePrivate (S-203, SR-2026-12-09): config export -out gives the file the mode 0600, also a file that exists
// (for example 0644 from a checkout), before it writes the document.
func TestWritePrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "network.yaml")
	if err := os.WriteFile(p, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(p, []byte("new")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil || (testplatform.UnixModes() && fi.Mode().Perm() != 0o600) {
		t.Fatalf("the mode: %v %v", fi.Mode(), err)
	}
	if b, _ := os.ReadFile(p); string(b) != "new" {
		t.Errorf("the content: %q", b)
	}
}

// TestConfigTypesClean (S-209, SR-2026-12-09): the object types from a node go to the terminal without control
// characters (a node could hide the lines of a plan).
func TestConfigTypesClean(t *testing.T) {
	var b strings.Builder
	evil := "policy\x1b[2K\x1b[1A"
	writePlan(&b, &apiv1.PlanResponse{Types: []string{evil}})
	writeDrift(&b, []*apiv1.TypeStatus{{Type: evil, Revision: 1}})
	if strings.Contains(b.String(), "\x1b") {
		t.Errorf("an escape sequence of a node:\n%q", b.String())
	}
}
