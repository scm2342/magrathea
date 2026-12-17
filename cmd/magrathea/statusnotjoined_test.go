//go:build !magrathea_agent

package main

import (
	"bytes"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
)

// TestStatusNotJoinedAgent: before the join the folder of the agent has no agent.json; status asks the agent socket
// (the service runs, in the mode "not joined") instead of the error "not enrolled". Found by the VM test services of
// Windows (plan 52 step d), where the agent runs before the join.
func TestStatusNotJoinedAgent(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agent.sock")
	l, err := listenAgent(sock)
	if err != nil {
		t.Fatal(err)
	}
	_, h := localv1connect.NewLocalAgentServiceHandler(&notJoinedAgent{})
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	old := clientSocket
	clientSocket = sock
	t.Cleanup(func() { clientSocket = old })
	var out, errb bytes.Buffer
	code := run([]string{"status", "-dir", t.TempDir()}, &out, &errb)
	if code != 0 || !strings.Contains(out.String(), "not joined yet") {
		t.Errorf("exit %d: %s%s", code, out.String(), errb.String())
	}
}
