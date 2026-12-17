//go:build !magrathea_agent

package main

import (
	"bytes"
	"flag"
	"strings"
	"testing"
)

// TestNodeOnly (S-391): on a system that is not a server node (Windows), the commands of a node (server, signer)
// stop before they write a key; their flags stay (the completion and -h). On the other systems they run.
func TestNodeOnly(t *testing.T) {
	ran := false
	setup := func(fs *flag.FlagSet, _ cmdIO) func() int {
		fs.String("dir", "", "the directory")
		return func() int { ran = true; return 0 }
	}
	var errb bytes.Buffer
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	if code := nodeOnly("Windows", "server init", setup)(fs, cmdIO{stderr: &errb})(); code != 1 || ran ||
		!strings.Contains(errb.String(), "magrathea server init: Windows is not a server node") {
		t.Errorf("Windows: code %d, ran %v, %q", code, ran, errb.String())
	}
	if fs.Lookup("dir") == nil {
		t.Error("the flags are gone")
	}
	if code := nodeOnly("", "server init", setup)(flag.NewFlagSet("init", flag.ContinueOnError), cmdIO{})(); code != 0 ||
		!ran {
		t.Errorf("another system: code %d, ran %v", code, ran)
	}
	// The commands of a node in the binary of this system.
	for _, args := range [][]string{{"server", "init", "-network", "x"}, {"signer"}} {
		var out, errb bytes.Buffer
		if serverNodeUnsupported == "" {
			continue // they run here: the other tests
		}
		if code := run(append(args, "-dir", t.TempDir()), &out, &errb); code != 1 ||
			!strings.Contains(errb.String(), "is not a server node") {
			t.Errorf("%v: code %d, %q", args, code, errb.String())
		}
	}
}
