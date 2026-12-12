//go:build !magrathea_agent

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/gateway"
)

// TestS274GatewayCheckStaleStatus (SR-2026-12-12): the status file stays after magrathea nebula stops (the runtime
// directory stays); gateway check must not show an old status as the current mode. Before the fix it printed
// "Mode:     managed" for a file of any age.
func TestS274GatewayCheckStaleStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), gateway.StatusFile)
	b, _ := json.Marshal(gateway.Status{Mode: gateway.ModeManaged, Time: time.Now().Add(-10 * time.Minute)})
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	run := gatewayCheckMain(fs, cmdIO{stdout: &out, stderr: &errb})
	if err := fs.Parse([]string{"-status", path}); err != nil {
		t.Fatal(err)
	}
	run()
	if strings.HasPrefix(out.String(), "Mode:     managed") || !strings.Contains(out.String(), "no current status") {
		t.Errorf("a status of 10 minutes ago:\n%s", out.String())
	}
}
