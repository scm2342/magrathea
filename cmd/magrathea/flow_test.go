package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/servernode"
)

func TestMain(m *testing.M) {
	// The overlay addresses do not exist in these tests: fail fast to the underlay endpoint.
	apiclient.DialTimeout = 200 * time.Millisecond
	os.Exit(m.Run())
}

// cli runs the binary in this process and returns stdout; it fails the test on a non-zero exit code.
func cli(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code != 0 {
		t.Fatalf("magrathea %s: exit %d\n%s%s", strings.Join(args, " "), code, out.String(), errOut.String())
	}
	return out.String()
}

func cliFails(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code == 0 {
		t.Fatalf("magrathea %s: success, want a failure\n%s", strings.Join(args, " "), out.String())
	}
	return errOut.String()
}

// TestCLIFlow: init, run, join, profile, token, second join, approve, policy, revoke.
func TestCLIFlow(t *testing.T) {
	base := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	srvDir := filepath.Join(base, "server")
	cli(t, "server", "init", "-dir", srvDir, "-network", "home", "-owner", "alice", "-node-name", "n1",
		"-endpoint", "127.0.0.1", "-api-port", strconv.Itoa(port), "-no-offline-root", "-cidr4", "10.87.0.0/16",
		"-nebula-socket", filepath.Join(base, "srv.sock"))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- servernode.Run(ctx, srvDir, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("server: %v", err)
		}
	}()
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", l.Addr().String()); err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	laptop, db := filepath.Join(base, "laptop"), filepath.Join(base, "db")
	agentFlags := func(dir string) []string {
		return []string{"-dir", dir, "-nebula-socket", filepath.Join(dir, "neb.sock")}
	}
	out := cli(t, append(append([]string{"join"}, agentFlags(laptop)...), "-yes", "-name", "laptop",
		filepath.Join(srvDir, "owner.mgjoin"))...)
	if !strings.Contains(out, "State: active") || !strings.Contains(out, "Offline root: none") {
		t.Errorf("join output:\n%s", out)
	}
	adm := func(args ...string) string { return cli(t, append([]string{"admin", "-dir", laptop}, args...)...) }
	adm("profile", "put", "-name", "server", "-mode", "holding", "-outage-budget", "72h")
	tokFile := filepath.Join(base, "db.mgjoin")
	out = adm("token", "create", "-profile", "server", "-mode", "holding", "-uses", "0", "-out", tokFile)
	if !strings.Contains(out, "MGJ1:") {
		t.Errorf("token output:\n%s", out)
	}
	out = cli(t, append(append([]string{"join"}, agentFlags(db)...), "-yes", "-name", "db", tokFile)...)
	if !strings.Contains(out, "State: quarantined") {
		t.Errorf("second join:\n%s", out)
	}
	// The device without admin roles can not make tokens (the FSM checks the roles).
	errOut := cliFails(t, "admin", "-dir", db, "token", "create", "-profile", "server")
	if !strings.Contains(errOut, "only an active device") {
		t.Errorf("token by a quarantined device: %s", errOut)
	}
	adm("device", "approve", "db")
	policy := filepath.Join(base, "policy.mgpolicy")
	if err := os.WriteFile(policy, []byte("allow from user:alice to device:db icmp, tcp/22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	adm("policy", "set", policy)
	if out := adm("policy", "show"); !strings.Contains(out, "device:db") {
		t.Errorf("policy show:\n%s", out)
	}
	if err := os.WriteFile(policy, []byte("allow from group:nope to any icmp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if errOut := cliFails(t, "admin", "-dir", laptop, "policy", "set", policy); !strings.Contains(errOut, "group:nope does not exist") {
		t.Errorf("bad policy: %s", errOut)
	}
	list := adm("device", "list")
	if !strings.Contains(list, "db") || !strings.Contains(list, "active") {
		t.Errorf("device list:\n%s", list)
	}
	adm("device", "revoke", "db")
	if list := adm("device", "list"); !strings.Contains(list, "revoked") {
		t.Errorf("device list after revoke:\n%s", list)
	}
	if errOut := cliFails(t, "admin", "-dir", laptop, "device", "revoke", "db"); !strings.Contains(errOut, `no device "db"`) {
		t.Errorf("second revoke: %s", errOut)
	}
}
