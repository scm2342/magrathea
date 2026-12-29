package embed

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// TestConfigCheck (plan 73 §4): the protection of the keys from the configuration, and the refused combinations.
func TestConfigCheck(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	for _, c := range []struct {
		name string
		cfg  Config
		want string // the protection; "" with an error
	}{
		{"file", Config{Join: "j", StateDir: "/d"}, KeysFile},
		{"encrypted", Config{Join: "j", StateDir: "/d", WrappingKey: key}, KeysEncrypted},
		{"memory", Config{Join: "j", K8sTokenFile: "/t", Class: "app"}, KeysMemory},
		{"memory with a class token", Config{Join: "j"}, ""},
		{"no join text", Config{StateDir: "/d"}, ""},
		{"no class in the configuration (Start takes it from the join text)", Config{Join: "j", K8sTokenFile: "/t"},
			KeysMemory},
		{"both tokens", Config{Join: "j", K8sTokenFile: "/t", Class: "app", Token: "mgw_x"}, ""},
		{"a short wrapping key", Config{Join: "j", StateDir: "/d", WrappingKey: key[:16]}, ""},
		{"a wrapping key in memory", Config{Join: "j", K8sTokenFile: "/t", Class: "app", WrappingKey: key}, ""},
	} {
		got, err := c.cfg.check()
		if got != c.want || (c.want == "") != (err != nil) {
			t.Errorf("%s: %q %v", c.name, got, err)
		}
	}
}

// TestKeyDir (plan 73 §4, DR-15): a directory of another user or with bits for others is refused; a second process
// does not get the lock; the state file has the mode 0600, and with a wrapping key it is encrypted.
func TestKeyDir(t *testing.T) {
	base := t.TempDir()
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := openKeyDir(open, nil); err == nil || !strings.Contains(err.Error(), "other users") {
		t.Errorf("a directory with bits for others: %v", err)
	}
	if _, err := openKeyDir("relative", nil); err == nil {
		t.Error("a relative path")
	}
	dir := filepath.Join(base, "keys") // made by openKeyDir
	k, err := openKeyDir(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the mode of the new directory: %v %v", fi.Mode(), err)
	}
	if _, err := openKeyDir(dir, nil); err == nil || !strings.Contains(err.Error(), "another process") {
		t.Errorf("the lock: %v", err)
	}
	if st, err := k.load(); st != nil || err != nil {
		t.Errorf("an empty directory: %v %v", st, err)
	}
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	st := &state{Version: 1, Fingerprint: []byte{1}, DeviceID: "dev_1", NebulaKey: bytes.Repeat([]byte{2}, 32),
		SigningKey: signing.Seed()}
	if err := k.save(st); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, stateFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the mode of the state file: %v %v", fi.Mode(), err)
	}
	if got, err := k.load(); err != nil || got.DeviceID != "dev_1" {
		t.Errorf("load: %v %v", got, err)
	}
	k.close()

	// Encrypted: the file does not show the keys, and it opens only with the wrapping key.
	wrap := bytes.Repeat([]byte{7}, 32)
	enc := filepath.Join(base, "enc")
	k, err = openKeyDir(enc, wrap)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.save(st); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(enc, stateFile))
	if bytes.Contains(raw, []byte("dev_1")) || k.protection() != KeysEncrypted {
		t.Error("the state file is not encrypted")
	}
	k.close()
	other, err := openKeyDir(enc, bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.load(); err == nil {
		t.Error("the state opened with another wrapping key")
	}
	other.close()
}

// TestInstanceDefaults (plan 73 §5, DR-13): a random UDP port, no answer to an unknown index, and no outbound rule.
func TestInstanceDefaults(t *testing.T) {
	y, err := instanceDefaults("listen:\n  host: 0.0.0.0\n  port: 4242\nfirewall:\n  outbound: []\n  inbound:\n" +
		"  - {port: 443, proto: tcp, host: any}\n")
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := yaml.Unmarshal([]byte(y), &m); err != nil {
		t.Fatal(err)
	}
	l := m["listen"].(map[string]any)
	if l["port"] != 0 || l["send_recv_error"] != "never" || l["host"] != "0.0.0.0" {
		t.Errorf("listen: %v", l)
	}
	if _, err := instanceDefaults("firewall:\n  outbound:\n  - {port: any, proto: any, host: any}\n"); err == nil ||
		!strings.Contains(err.Error(), "outbound") {
		t.Errorf("an outbound rule: %v", err)
	}
}

// TestCallerRecheck (plan 73 §5, §6): an accepted connection gets the identity of its caller from the caller table of
// the bundle; without the table, the kind unknown. A new configuration without the caller closes its connection.
func TestCallerRecheck(t *testing.T) {
	remote := netip.MustParseAddr("10.87.0.16")
	table := &apiv1.K8SIdentityConfig{Service: "app", Callers: []*apiv1.ServiceCaller{{Ip4: remote.String(),
		Kind: "device", Name: "laptop", Login: "alice", CertName: "laptop.alice.home.internal",
		NebulaPubkey: bytes.Repeat([]byte{3}, 32)}}}
	in := &Instance{log: slog.Default(), fp: bytes.Repeat([]byte{0xab}, 32), conns: map[*conn]bool{},
		bundle: &apiv1.ConfigBundle{WorkloadIdentity: table}}
	in.peerCert = func(a netip.Addr) *callertable.PeerCert {
		if a != remote {
			return nil
		}
		return &callertable.PeerCert{Name: "laptop.alice.home.internal", Key: bytes.Repeat([]byte{3}, 32),
			Groups: []string{"u:alice"}}
	}
	id := in.caller(remote)
	if id.Kind != serviceid.KindDevice || id.Device != "laptop" || id.Login != "alice" || id.Service != "app" {
		t.Fatalf("the identity of the caller: %+v", id)
	}
	if got := in.caller(netip.MustParseAddr("10.87.0.17")); got.Kind != serviceid.KindUnknown {
		t.Errorf("a caller without a tunnel: %+v", got)
	}
	a, b := net.Pipe()
	defer b.Close()
	c := &conn{Conn: a, in: in, remote: remote, id: id}
	in.conns[c], in.nconns = true, 1
	in.recheck() // the same table: the connection stays
	if in.nconns != 1 {
		t.Fatal("a connection closed without a change")
	}
	in.bundle = &apiv1.ConfigBundle{} // the option identity off: the kind unknown, with the network
	if got := in.caller(remote); got.Kind != serviceid.KindUnknown || got.Network != strings.Repeat("ab", 32) {
		t.Errorf("without a table: %+v", got)
	}
	in.recheck()
	if in.nconns != 0 || len(in.conns) != 0 {
		t.Error("the connection of a changed caller stays open")
	}
}

// TestListenBeforeStart (plan 73 DR-7): Listen operates before Nebula runs, and Accept waits; Close and Stop end a
// listener that did not open.
func TestListenBeforeStart(t *testing.T) {
	done := make(chan struct{})
	close(done)
	in := &Instance{log: slog.Default(), conns: map[*conn]bool{}, running: make(chan struct{}), done: done,
		cancel: func() {}}
	if _, err := in.Listen(0); err == nil {
		t.Error("port 0")
	}
	a, err := in.Listen(443)
	if err != nil {
		t.Fatal(err)
	}
	b, err := in.Listen(8443)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.pending) != 2 {
		t.Fatalf("the waiting listeners: %d", len(in.pending))
	}
	accepted := make(chan error, 1)
	go func() {
		_, _, err := a.Accept()
		accepted <- err
	}()
	_ = a.Close()
	if err := <-accepted; !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept after Close: %v", err)
	}
	in.Stop()
	if _, _, err := b.Accept(); !errors.Is(err, ErrStopped) {
		t.Errorf("Accept after Stop: %v", err)
	}
	if _, err := in.Listen(80); !errors.Is(err, ErrStopped) {
		t.Errorf("Listen after Stop: %v", err)
	}
}

// TestStatusRunning (plan 73 §7): the status says whether Nebula runs.
func TestStatusRunning(t *testing.T) {
	in := &Instance{log: slog.Default(), conns: map[*conn]bool{}, running: make(chan struct{})}
	if in.Status().Running {
		t.Error("running before the start")
	}
	close(in.running)
	if !in.Status().Running {
		t.Error("not running after the start")
	}
}

// TestConnCloseWrite (plan 73 §7): a connection closes its write side only, so that the copy to the socket pair of
// the C library gives the end of the data and still reads the answer.
func TestConnCloseWrite(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	in := &Instance{conns: map[*conn]bool{}}
	c := &conn{Conn: server, in: in}
	in.conns[c], in.nconns = true, 1
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := client.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Errorf("the peer after CloseWrite: %d %v", n, err)
	}
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(make([]byte, 1)); n != 1 || err != nil {
		t.Errorf("the read after CloseWrite: %d %v", n, err)
	}
	if in.nconns != 1 {
		t.Error("CloseWrite freed the place in the limit")
	}
	_ = c.Close()
}

// TestClassFromJoinText (plan 73 §14): in the ServiceAccount mode, the class name comes from the configuration or
// from the join text of the class; without both, Start refuses.
func TestClassFromJoinText(t *testing.T) {
	signer, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	text := func(class string) string {
		sd, err := joindesc.Make(joindesc.Params{NetworkName: "home", Fingerprint: make([]byte, 32),
			Endpoints: []string{"https://127.0.0.1:1"}, Expires: time.Now().Add(time.Hour), WorkloadClass: class},
			signer, nil)
		if err != nil {
			t.Fatal(err)
		}
		s, err := joindesc.EncodeText(sd)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cfg := Config{Join: text("app"), K8sTokenFile: "/nonexistent/token", Log: slog.New(slog.DiscardHandler)}
	in, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if in.cfg.Class != "app" {
		t.Errorf("the class: %q", in.cfg.Class)
	}
	in.Stop()
	cfg.Class = "web" // the configuration wins
	if in, err = Start(cfg); err != nil || in.cfg.Class != "web" {
		t.Fatalf("the class of the configuration: %v", err)
	}
	in.Stop()
	cfg.Join, cfg.Class = text(""), ""
	if _, err := Start(cfg); err == nil || !strings.Contains(err.Error(), "class name") {
		t.Errorf("no class name: %v", err)
	}
}

// TestFetchChainNoEndpoint: a join text without an endpoint gives a clear error, not the text of a nil error.
func TestFetchChainNoEndpoint(t *testing.T) {
	in := &Instance{desc: &signv1.Descriptor{}}
	_, err := in.fetchChain(context.Background())
	if err == nil || strings.Contains(err.Error(), "%!") || !strings.Contains(err.Error(), "no endpoint") {
		t.Errorf("no endpoint: %v", err)
	}
}
