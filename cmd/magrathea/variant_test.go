package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/devfeature"
)

// TestVariant (release 0.33, plan 41 §2.5, ADR-0067, P-14): the minimal build has the agent and the local commands of
// the device, and none of the full build; `magrathea version` names the variant; the device features of the gate are
// the same in both builds (one list in internal/devfeature).
func TestVariant(t *testing.T) {
	names := map[string]bool{}
	for _, c := range commands().subs {
		names[c.name] = true
	}
	for _, n := range []string{"agent", "nebula", "join", "up", "down", "status", "connect", "disconnect", "forget",
		"exit", "tunnel", "settings", "install", "uninstall", "version", "help"} {
		if !names[n] {
			t.Errorf("the build %s has no command %s", Variant, n)
		}
	}
	for _, n := range []string{"server", "signer", "edge", "admin", "tui", "gui", "mcp", "monitor", "change", "tray", "login"} {
		if names[n] != (Variant == "full") {
			t.Errorf("the build %s: command %s present %v", Variant, n, names[n])
		}
	}
	var out bytes.Buffer
	if code := run([]string{"version"}, &out, &out); code != 0 ||
		strings.Contains(out.String(), "magrathea-agent") != (Variant == "agent") {
		t.Errorf("version (%s): %d %q", Variant, code, out.String())
	}
	// The device features of the gate (plan 23): one list in internal/devfeature for both builds.
	if !slices.Equal(devfeature.Report(), devfeature.Features) {
		t.Errorf("the device features of the build %s: %v", Variant, devfeature.Report())
	}
}

// TestNoBuildTagsInInternal (P-14): the build tag of the minimal build only in cmd/magrathea.
func TestNoBuildTagsInInternal(t *testing.T) {
	root := filepath.Join("..", "..", "internal")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") {
			return err
		}
		b, err := os.ReadFile(p)
		for _, l := range strings.Split(string(b), "\n") {
			if (strings.HasPrefix(l, "//go:build") || strings.HasPrefix(l, "// +build")) && strings.Contains(l, "magrathea_agent") {
				t.Errorf("%s has the build tag magrathea_agent (only cmd/magrathea may have it)", p)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
