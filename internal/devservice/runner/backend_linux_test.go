package runner

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/devservice"
)

// TestBackendConnect (plan 64 §4, questions 542, 543): the proxy asks its supervisor for a connection to the backend
// of a port of its own service; the supervisor connects, checks the uid of the listener against the recorded owner,
// and passes the descriptor. Another owner, a port of another service or a TCP port gets no descriptor.
func TestBackendConnect(t *testing.T) {
	dir, err := os.MkdirTemp("", "b") // a short path for the socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	me := os.Getuid()
	var checked []string
	srvConn, child, err := socketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	s := &backendServer{conn: srvConn, log: slog.New(slog.NewTextHandler(io.Discard, nil)), id: "dsi_x",
		check: func(p string, owner uint32) error {
			checked = append(checked, p+" "+strconv.FormatUint(uint64(owner), 10))
			return nil
		}}
	ports := []devservice.Port{
		{Port: 443, Backend: devservice.UnixBackend{Path: path, Owner: uint32(me)}.String()},
		{Port: 444, Backend: devservice.UnixBackend{Path: path, Owner: uint32(me) + 1}.String()},
		{Port: 80, Backend: "127.0.0.1:80"},
	}
	s.ports.Store(&ports)
	go s.serve()
	cc, err := net.FileConn(child)
	if err != nil {
		t.Fatal(err)
	}
	c := &backendClient{conn: cc.(*net.UnixConn)}
	ctx := context.Background()

	conn, err := c.Connect(ctx, 443)
	if err != nil {
		t.Fatalf("the backend of the service: %v", err)
	}
	accepted, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = conn.Write([]byte("hello")); _ = conn.Close() }()
	if b, err := io.ReadAll(accepted); err != nil || string(b) != "hello" {
		t.Errorf("the passed connection: %q %v", b, err)
	}
	if len(checked) != 1 || checked[0] != path+" "+strconv.Itoa(me) {
		t.Errorf("the path check: %v", checked)
	}
	if _, err := c.Connect(ctx, 444); err == nil || !strings.Contains(err.Error(), "not the recorded owner") {
		t.Errorf("a socket of another owner: %v", err)
	}
	for _, p := range []uint16{80, 8080} {
		if _, err := c.Connect(ctx, p); err == nil {
			t.Errorf("port %d: a descriptor", p)
		}
	}
	// The client still works after the refusals.
	if conn, err := c.Connect(ctx, 443); err != nil {
		t.Errorf("again: %v", err)
	} else {
		_ = conn.Close()
	}
}
