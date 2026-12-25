package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/hint"
)

// TestSocketErrorHint (plan 67 B8, CLI-11): when the agent does not answer, connect, disconnect and forget give the
// next step, as the other commands of the agent socket.
func TestSocketErrorHint(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	for _, args := range [][]string{
		{"connect", "-socket", sock},
		{"disconnect", "-socket", sock},
		{"forget", "-socket", sock, "-network", "home"},
		{"exit", "-socket", sock},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 1 {
			t.Errorf("%v: exit code %d", args, code)
		}
		if !strings.Contains(errb.String(), hint.AgentStatus) || !strings.Contains(errb.String(), "agent socket "+sock) {
			t.Errorf("%v: no next step:\n%s", args, errb.String())
		}
	}
}
